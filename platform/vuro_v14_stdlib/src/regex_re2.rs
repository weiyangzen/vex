// SPDX-License-Identifier: Apache-2.0
//! Linear-time RE2-style Thompson-NFA regular expression engine.
//!
//! Guarantees `O(state_count * input_chars)` worst-case time using generation-stamped parallel
//! state sets (immune to catastrophic backtracking ReDoS). `find` picks leftmost-longest spans.

use std::fmt;

/// Upper bound on compiled NFA state slots to guard against amplification patterns.
pub const MAX_STATES: usize = 4096;
/// Upper bound on bounded quantifier counts `{m,n}`.
pub const MAX_REPEAT: usize = 256;

/// Compilation error returned by [`Regex::compile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegexError {
    UnexpectedChar { ch: char, pos: usize },
    UnexpectedEof,
    UnclosedGroup { pos: usize },
    UnclosedClass { pos: usize },
    InvalidEscape { ch: char, pos: usize },
    InvalidCharClass { pos: usize },
    InvalidQuantifier { pos: usize },
    NothingToRepeat { pos: usize },
    PatternTooLarge { limit: usize },
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedChar { ch, pos } => write!(f, "unexpected char `{ch}` at offset {pos}"),
            Self::UnexpectedEof => f.write_str("unexpected end of pattern"),
            Self::UnclosedGroup { pos } => write!(f, "unclosed group opened at offset {pos}"),
            Self::UnclosedClass { pos } => write!(f, "unclosed char class opened at offset {pos}"),
            Self::InvalidEscape { ch, pos } => write!(f, "invalid escape `\\{ch}` at offset {pos}"),
            Self::InvalidCharClass { pos } => write!(f, "invalid char class at offset {pos}"),
            Self::InvalidQuantifier { pos } => write!(f, "invalid quantifier at offset {pos}"),
            Self::NothingToRepeat { pos } => write!(f, "quantifier has nothing to repeat at {pos}"),
            Self::PatternTooLarge { limit } => write!(f, "compiled regex exceeds limit {limit}"),
        }
    }
}

impl std::error::Error for RegexError {}

/// Byte-offset span returned by [`Regex::find`] and [`Regex::find_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchSpan {
    pub start: usize,
    pub end: usize,
}

impl MatchSpan {
    pub fn as_str<'a>(&self, input: &'a str) -> &'a str { &input[self.start..self.end] }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shorthand { Digit, NotDigit, Word, NotWord, Space, NotSpace }

impl Shorthand {
    fn matches(self, c: char) -> bool {
        match self {
            Self::Digit => c.is_ascii_digit(),
            Self::NotDigit => !c.is_ascii_digit(),
            Self::Word => c.is_ascii_alphanumeric() || c == '_',
            Self::NotWord => !(c.is_ascii_alphanumeric() || c == '_'),
            Self::Space => matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'),
            Self::NotSpace => !matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClassItem { Single(char), Range(char, char), Short(Shorthand) }

impl ClassItem {
    fn matches(&self, c: char) -> bool {
        match *self {
            Self::Single(x) => c == x,
            Self::Range(lo, hi) => (lo..=hi).contains(&c),
            Self::Short(s) => s.matches(c),
        }
    }
}

#[derive(Debug, Clone)]
enum Expr {
    Empty,
    Literal(char),
    Any,
    Class { negated: bool, items: Vec<ClassItem> },
    AnchorStart,
    AnchorEnd,
    Concat(Vec<Expr>),
    Alt(Vec<Expr>),
    Repeat { inner: Box<Expr>, min: usize, max: Option<usize> },
}

struct Parser { chars: Vec<char>, pos: usize }

impl Parser {
    fn peek(&self) -> Option<char> { self.chars.get(self.pos).copied() }
    fn bump(&mut self) -> Option<char> { let c = self.peek()?; self.pos += 1; Some(c) }

    fn parse_alt(&mut self) -> Result<Expr, RegexError> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some('|') { self.bump(); branches.push(self.parse_concat()?); }
        Ok(if branches.len() == 1 { branches.pop().unwrap() } else { Expr::Alt(branches) })
    }

    fn parse_concat(&mut self) -> Result<Expr, RegexError> {
        let mut parts = Vec::new();
        while !matches!(self.peek(), None | Some(')' | '|')) {
            parts.push(self.parse_quantified()?);
        }
        Ok(match parts.len() {
            0 => Expr::Empty,
            1 => parts.pop().unwrap(),
            _ => Expr::Concat(parts),
        })
    }

    fn parse_quantified(&mut self) -> Result<Expr, RegexError> {
        let start = self.pos;
        let (atom, repeatable) = self.parse_atom()?;
        let (min, max) = match self.peek() {
            Some('*') => { self.bump(); (0, None) }
            Some('+') => { self.bump(); (1, None) }
            Some('?') => { self.bump(); (0, Some(1)) }
            Some('{') => self.parse_brace_quantifier()?,
            _ => return Ok(atom),
        };
        if !repeatable { return Err(RegexError::NothingToRepeat { pos: start }); }
        if self.peek() == Some('?') { self.bump(); }
        if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
            return Err(RegexError::InvalidQuantifier { pos: self.pos });
        }
        Ok(Expr::Repeat { inner: Box::new(atom), min, max })
    }

    fn parse_brace_quantifier(&mut self) -> Result<(usize, Option<usize>), RegexError> {
        let start = self.pos;
        self.bump();
        let min = self.parse_uint().ok_or(RegexError::InvalidQuantifier { pos: start })?;
        if min > MAX_REPEAT { return Err(RegexError::PatternTooLarge { limit: MAX_REPEAT }); }
        let max = match self.bump() {
            Some('}') => Some(min),
            Some(',') if self.peek() == Some('}') => { self.bump(); None }
            Some(',') => {
                let hi = self.parse_uint().ok_or(RegexError::InvalidQuantifier { pos: start })?;
                if self.bump() != Some('}') || hi < min {
                    return Err(RegexError::InvalidQuantifier { pos: start });
                }
                if hi > MAX_REPEAT { return Err(RegexError::PatternTooLarge { limit: MAX_REPEAT }); }
                Some(hi)
            }
            _ => return Err(RegexError::InvalidQuantifier { pos: start }),
        };
        Ok((min, max))
    }

    fn parse_uint(&mut self) -> Option<usize> {
        let (start, mut val) = (self.pos, 0usize);
        while let Some(d) = self.peek().and_then(|c| c.to_digit(10)) {
            self.bump();
            val = val.saturating_mul(10).saturating_add(d as usize);
        }
        (self.pos > start).then_some(val)
    }

    fn parse_atom(&mut self) -> Result<(Expr, bool), RegexError> {
        let pos = self.pos;
        match self.bump().ok_or(RegexError::UnexpectedEof)? {
            '*' | '+' | '?' | '{' => Err(RegexError::NothingToRepeat { pos }),
            ch @ ('}' | ')') => Err(RegexError::UnexpectedChar { ch, pos }),
            '.' => Ok((Expr::Any, true)),
            '^' => Ok((Expr::AnchorStart, false)),
            '$' => Ok((Expr::AnchorEnd, false)),
            '\\' => match self.parse_escape(pos)? {
                ClassItem::Single(c) => Ok((Expr::Literal(c), true)),
                item => Ok((Expr::Class { negated: false, items: vec![item] }, true)),
            },
            '[' => Ok((self.parse_class(pos)?, true)),
            '(' => {
                if self.peek() == Some('?') {
                    self.bump();
                    if self.bump() != Some(':') {
                        return Err(RegexError::UnexpectedChar { ch: '?', pos: pos + 1 });
                    }
                }
                let inner = self.parse_alt()?;
                if self.bump() != Some(')') { return Err(RegexError::UnclosedGroup { pos }); }
                Ok((inner, true))
            }
            lit => Ok((Expr::Literal(lit), true)),
        }
    }

    fn parse_escape(&mut self, pos: usize) -> Result<ClassItem, RegexError> {
        match self.bump().ok_or(RegexError::UnexpectedEof)? {
            'd' => Ok(ClassItem::Short(Shorthand::Digit)),
            'D' => Ok(ClassItem::Short(Shorthand::NotDigit)),
            'w' => Ok(ClassItem::Short(Shorthand::Word)),
            'W' => Ok(ClassItem::Short(Shorthand::NotWord)),
            's' => Ok(ClassItem::Short(Shorthand::Space)),
            'S' => Ok(ClassItem::Short(Shorthand::NotSpace)),
            'n' => Ok(ClassItem::Single('\n')),
            'r' => Ok(ClassItem::Single('\r')),
            't' => Ok(ClassItem::Single('\t')),
            c @ ('.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' | '\\' | '-') => {
                Ok(ClassItem::Single(c))
            }
            ch => Err(RegexError::InvalidEscape { ch, pos }),
        }
    }

    fn parse_class(&mut self, open_pos: usize) -> Result<Expr, RegexError> {
        let negated = self.peek() == Some('^');
        if negated { self.bump(); }
        let mut items = Vec::new();
        while let Some(ch) = self.bump() {
            if ch == ']' && !items.is_empty() {
                return Ok(Expr::Class { negated, items });
            }
            let first = if ch == '\\' { self.parse_escape(self.pos - 1)? } else { ClassItem::Single(ch) };
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).copied() != Some(']') {
                let dash_pos = self.pos;
                self.bump();
                let next_ch = self.bump().ok_or(RegexError::UnclosedClass { pos: open_pos })?;
                let second = if next_ch == '\\' { self.parse_escape(self.pos - 1)? } else { ClassItem::Single(next_ch) };
                match (first, second) {
                    (ClassItem::Single(lo), ClassItem::Single(hi)) if lo <= hi => items.push(ClassItem::Range(lo, hi)),
                    _ => return Err(RegexError::InvalidCharClass { pos: dash_pos }),
                }
            } else {
                items.push(first);
            }
        }
        Err(RegexError::UnclosedClass { pos: open_pos })
    }
}

const DANGLING: usize = usize::MAX;

#[derive(Debug, Clone)]
enum State {
    Match,
    Char(char, usize),
    Any(usize),
    Class { negated: bool, items: Vec<ClassItem>, out: usize },
    AnchorStart(usize),
    AnchorEnd(usize),
    Split(usize, usize),
    Jump(usize),
}

#[derive(Clone, Copy)]
enum Patch { Out(usize), SplitRight(usize) }

struct Frag { start: usize, outs: Vec<Patch> }

struct Compiler { states: Vec<State> }

impl Compiler {
    fn emit(&mut self, state: State) -> Result<usize, RegexError> {
        if self.states.len() >= MAX_STATES { return Err(RegexError::PatternTooLarge { limit: MAX_STATES }); }
        let id = self.states.len();
        self.states.push(state);
        Ok(id)
    }

    fn emit_single(&mut self, state: State) -> Result<Frag, RegexError> {
        let id = self.emit(state)?;
        Ok(Frag { start: id, outs: vec![Patch::Out(id)] })
    }

    fn patch(&mut self, patches: Vec<Patch>, target: usize) {
        for p in patches {
            match (p, &mut self.states[match p { Patch::Out(i) | Patch::SplitRight(i) => i }]) {
                (Patch::Out(_), State::Char(_, o) | State::Any(o) | State::Class { out: o, .. } | State::AnchorStart(o) | State::AnchorEnd(o) | State::Jump(o)) => *o = target,
                (Patch::SplitRight(_), State::Split(_, rhs)) => *rhs = target,
                _ => unreachable!(),
            }
        }
    }

    fn chain(&mut self, frags: Vec<Frag>) -> Result<Frag, RegexError> {
        let mut iter = frags.into_iter();
        let Some(mut acc) = iter.next() else { return self.emit_single(State::Jump(DANGLING)); };
        for next in iter {
            self.patch(acc.outs, next.start);
            acc.outs = next.outs;
        }
        Ok(acc)
    }

    fn compile_expr(&mut self, expr: &Expr) -> Result<Frag, RegexError> {
        match expr {
            Expr::Empty => self.emit_single(State::Jump(DANGLING)),
            Expr::Literal(c) => self.emit_single(State::Char(*c, DANGLING)),
            Expr::Any => self.emit_single(State::Any(DANGLING)),
            Expr::Class { negated, items } => self.emit_single(State::Class { negated: *negated, items: items.clone(), out: DANGLING }),
            Expr::AnchorStart => self.emit_single(State::AnchorStart(DANGLING)),
            Expr::AnchorEnd => self.emit_single(State::AnchorEnd(DANGLING)),
            Expr::Concat(parts) => {
                let frags = parts.iter().map(|e| self.compile_expr(e)).collect::<Result<Vec<_>, _>>()?;
                self.chain(frags)
            }
            Expr::Alt(branches) => {
                let mut iter = branches.iter();
                let mut acc = self.compile_expr(iter.next().unwrap())?;
                for branch in iter {
                    let rhs = self.compile_expr(branch)?;
                    acc.start = self.emit(State::Split(acc.start, rhs.start))?;
                    acc.outs.extend(rhs.outs);
                }
                Ok(acc)
            }
            Expr::Repeat { inner, min, max } => {
                let mut frags = Vec::new();
                for _ in 0..*min { frags.push(self.compile_expr(inner)?); }
                match max {
                    Some(hi) => for _ in *min..*hi {
                        let body = self.compile_expr(inner)?;
                        let split = self.emit(State::Split(body.start, DANGLING))?;
                        let mut outs = body.outs;
                        outs.push(Patch::SplitRight(split));
                        frags.push(Frag { start: split, outs });
                    },
                    None => {
                        let body = self.compile_expr(inner)?;
                        let split = self.emit(State::Split(body.start, DANGLING))?;
                        self.patch(body.outs, split);
                        frags.push(Frag { start: split, outs: vec![Patch::SplitRight(split)] });
                    }
                }
                self.chain(frags)
            }
        }
    }
}

struct StateSet { active: Vec<usize>, starts: Vec<usize>, visited: Vec<u32>, gen: u32 }

impl StateSet {
    fn new(n: usize) -> Self {
        Self { active: Vec::with_capacity(n.min(64)), starts: vec![0; n], visited: vec![0; n], gen: 1 }
    }

    fn clear(&mut self) {
        self.active.clear();
        if self.gen == u32::MAX { self.visited.fill(0); self.gen = 1; } else { self.gen += 1; }
    }

    fn add_closure(&mut self, nfa: &[State], root: usize, start_ch: usize, pos: usize, len: usize, stack: &mut Vec<usize>) {
        stack.clear();
        stack.push(root);
        while let Some(id) = stack.pop() {
            if self.visited[id] == self.gen { continue; }
            self.visited[id] = self.gen;
            self.starts[id] = start_ch;
            match nfa[id] {
                State::Jump(out) => stack.push(out),
                State::Split(a, b) => { stack.push(b); stack.push(a); }
                State::AnchorStart(out) if pos == 0 => stack.push(out),
                State::AnchorEnd(out) if pos == len => stack.push(out),
                State::AnchorStart(_) | State::AnchorEnd(_) => {}
                State::Char(_, _) | State::Any(_) | State::Class { .. } | State::Match => self.active.push(id),
            }
        }
    }

    fn contains(&self, id: usize) -> bool { self.visited[id] == self.gen }
}

/// Compiled linear-time Thompson-NFA regular expression.
#[derive(Debug, Clone)]
pub struct Regex {
    pattern: String,
    states: Vec<State>,
    start: usize,
    match_state: usize,
}

impl Regex {
    pub fn compile(pattern: &str) -> Result<Self, RegexError> {
        let mut parser = Parser { chars: pattern.chars().collect(), pos: 0 };
        let ast = parser.parse_alt()?;
        if let Some(ch) = parser.peek() { return Err(RegexError::UnexpectedChar { ch, pos: parser.pos }); }
        let mut compiler = Compiler { states: Vec::new() };
        let frag = compiler.compile_expr(&ast)?;
        let match_state = compiler.emit(State::Match)?;
        compiler.patch(frag.outs, match_state);
        Ok(Self { pattern: pattern.to_owned(), states: compiler.states, start: frag.start, match_state })
    }

    pub fn pattern(&self) -> &str { &self.pattern }
    pub fn state_count(&self) -> usize { self.states.len() }

    /// Returns `true` iff the entire input matches the pattern.
    pub fn is_full_match(&self, input: &str) -> bool {
        let chars: Vec<char> = input.chars().collect();
        let (len, mut curr, mut next, mut stack) = (chars.len(), StateSet::new(self.states.len()), StateSet::new(self.states.len()), Vec::new());
        curr.add_closure(&self.states, self.start, 0, 0, len, &mut stack);
        for (pos, &ch) in chars.iter().enumerate() {
            next.clear();
            self.step(&curr, &mut next, ch, pos + 1, len, None, &mut stack);
            std::mem::swap(&mut curr, &mut next);
            if curr.active.is_empty() { return false; }
        }
        curr.contains(self.match_state)
    }

    /// Returns `true` iff any substring of `input` matches in `O(states * input_chars)` time.
    pub fn is_match(&self, input: &str) -> bool {
        let chars: Vec<char> = input.chars().collect();
        let (len, mut curr, mut next, mut stack) = (chars.len(), StateSet::new(self.states.len()), StateSet::new(self.states.len()), Vec::new());
        for pos in 0..=len {
            curr.add_closure(&self.states, self.start, pos, pos, len, &mut stack);
            if curr.contains(self.match_state) { return true; }
            if pos == len { break; }
            next.clear();
            self.step(&curr, &mut next, chars[pos], pos + 1, len, None, &mut stack);
            std::mem::swap(&mut curr, &mut next);
        }
        false
    }

    /// Finds the leftmost-longest match span in `O(states * input_chars)` time.
    pub fn find(&self, input: &str) -> Option<MatchSpan> {
        let chars: Vec<(usize, char)> = input.char_indices().collect();
        self.find_from_chars(input.len(), &chars, 0)
    }

    /// Finds all non-overlapping matches from left to right.
    pub fn find_all(&self, input: &str) -> Vec<MatchSpan> {
        let chars: Vec<(usize, char)> = input.char_indices().collect();
        let (mut matches, mut cursor) = (Vec::new(), 0usize);
        while cursor <= chars.len() {
            let Some(span) = self.find_from_chars(input.len(), &chars, cursor) else { break; };
            let end_char = chars.partition_point(|&(b, _)| b < span.end);
            matches.push(span);
            cursor = if end_char == cursor { cursor + 1 } else { end_char };
        }
        matches
    }

    fn find_from_chars(&self, byte_len: usize, chars: &[(usize, char)], from: usize) -> Option<MatchSpan> {
        let len = chars.len();
        let (mut curr, mut next, mut stack) = (StateSet::new(self.states.len()), StateSet::new(self.states.len()), Vec::new());
        let mut best: Option<(usize, usize)> = None;
        for pos in from..=len {
            if curr.contains(self.match_state) {
                let st = curr.starts[self.match_state];
                if best.map_or(true, |(bs, be)| st < bs || (st == bs && pos > be)) { best = Some((st, pos)); }
            }
            if best.is_none() {
                curr.add_closure(&self.states, self.start, pos, pos, len, &mut stack);
                if curr.contains(self.match_state) { best = Some((curr.starts[self.match_state], pos)); }
            }
            if pos == len { break; }
            next.clear();
            self.step(&curr, &mut next, chars[pos].1, pos + 1, len, best.map(|(bs, _)| bs), &mut stack);
            if best.is_some() && next.active.is_empty() { break; }
            std::mem::swap(&mut curr, &mut next);
        }
        best.map(|(s, e)| MatchSpan {
            start: if s < len { chars[s].0 } else { byte_len },
            end: if e < len { chars[e].0 } else { byte_len },
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn step(&self, curr: &StateSet, next: &mut StateSet, ch: char, next_pos: usize, len: usize, max_start: Option<usize>, stack: &mut Vec<usize>) {
        for &id in &curr.active {
            let start = curr.starts[id];
            if max_start.is_some_and(|limit| start > limit) { continue; }
            let target = match &self.states[id] {
                State::Char(expected, out) if *expected == ch => Some(*out),
                State::Any(out) if ch != '\n' => Some(*out),
                State::Class { negated, items, out } if items.iter().any(|i| i.matches(ch)) != *negated => Some(*out),
                _ => None,
            };
            if let Some(out) = target {
                next.add_closure(&self.states, out, start, next_pos, len, stack);
            }
        }
    }
}
