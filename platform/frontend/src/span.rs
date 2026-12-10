use std::sync::OnceLock;

/// Compact 20-byte source span attached to tokens, AST nodes, and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Span {
    pub file_id: u32,
    pub start: u32,
    pub end: u32,
    pub line: u32,
    pub col: u32,
}

impl Span {
    #[inline]
    pub const fn new(file_id: u32, start: u32, end: u32, line: u32, col: u32) -> Self {
        Self { file_id, start, end, line, col }
    }

    #[inline]
    pub const fn merge(self, other: Span) -> Span {
        let end = if other.end >= self.end { other.end } else { self.end };
        if self.start <= other.start {
            Span { file_id: self.file_id, start: self.start, end, line: self.line, col: self.col }
        } else {
            Span { file_id: other.file_id, start: other.start, end, line: other.line, col: other.col }
        }
    }
}

/// Resolved 1-indexed line/column coordinates matching `diagnostics_schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineColRange {
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
    pub byte_start: u32,
    pub byte_end: u32,
}

/// Single VURO source file with lazy line-offset table (zero cost on diagnostic-free builds).
#[derive(Debug)]
pub struct SourceFile {
    pub id: u32,
    pub path: String,
    pub content: String,
    line_starts: OnceLock<Vec<u32>>,
}

impl SourceFile {
    pub fn new(id: u32, path: impl Into<String>, content: impl Into<String>) -> Self {
        let mut p = path.into();
        if p.is_empty() {
            p = "<input>".to_string();
        }
        Self { id, path: p, content: content.into(), line_starts: OnceLock::new() }
    }

    fn line_starts(&self) -> &[u32] {
        self.line_starts.get_or_init(|| {
            let bytes = self.content.as_bytes();
            let mut starts = Vec::with_capacity(bytes.len() / 40 + 16);
            starts.push(0);
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'\n' {
                    starts.push((i + 1) as u32);
                }
            }
            starts
        })
    }

    pub fn offset_to_line_col(&self, byte_offset: u32) -> (u32, u32) {
        let clamped = (byte_offset as usize).min(self.content.len()) as u32;
        let starts = self.line_starts();
        let line_idx = match starts.binary_search(&clamped) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        ((line_idx as u32) + 1, clamped.saturating_sub(starts[line_idx]) + 1)
    }

    pub fn resolve_span(&self, span: Span) -> LineColRange {
        let len = self.content.len() as u32;
        let start = span.start.min(len);
        let end = span.end.max(start).min(len);
        let (sl, sc) = if span.line >= 1 && span.col >= 1 {
            (span.line, span.col)
        } else {
            self.offset_to_line_col(start)
        };
        let (el, ec) = self.offset_to_line_col(end);
        LineColRange {
            start_line: sl.max(1),
            start_col: sc.max(1),
            end_line: el.max(sl.max(1)),
            end_col: ec.max(1),
            byte_start: start,
            byte_end: end,
        }
    }
}
