// SPDX-License-Identifier: Apache-2.0
//! TypeScript 5.x type annotation and generic parameter parsing for `Parser`.

use crate::ast::*;
use crate::lexer::{Kw, TokKind};
use crate::parser::{PResult, Parser};

impl<'a> Parser<'a> {
    pub(crate) fn parse_type_params(&mut self) -> PResult<Vec<TypeParamDecl>> {
        let start = self.expect(TokKind::Lt, "E_TYPE", "expected `<`")?;
        self.with_depth(start, |p| {
            let mut params = Vec::new();
            while !p.peek(false).kind.is_gt_prefix() && !p.at_eof() {
                let s = p.peek(false).span;
                let is_const = p.eat_kw(Kw::Const);
                while p.eat_variance_kw() {}
                let (name, nspan) = p.expect_binding_ident()?;
                let constraint = p.eat_kw(Kw::Extends).then(|| p.parse_type().map(Box::new)).transpose()?;
                let default = p.eat(TokKind::Eq).then(|| p.parse_type().map(Box::new)).transpose()?;
                params.push(TypeParamDecl { is_const, name, constraint, default, span: s.merge(nspan) });
                if !p.eat(TokKind::Comma) { break; }
            }
            p.expect_type_gt()?;
            Ok(params)
        })
    }
    pub(crate) fn parse_type_args(&mut self) -> PResult<Vec<TypeAnn>> {
        let start = self.expect(TokKind::Lt, "E_TYPE", "expected `<`")?;
        self.with_depth(start, |p| {
            let mut args = Vec::new();
            while !p.peek(false).kind.is_gt_prefix() && !p.at_eof() {
                args.push(p.parse_type()?);
                if !p.eat(TokKind::Comma) { break; }
            }
            p.expect_type_gt()?;
            Ok(args)
        })
    }
    pub(crate) fn parse_return_type(&mut self) -> PResult<TypeAnn> {
        let cp = self.checkpoint();
        if self.eat_kw(Kw::Asserts) {
            if let Ok((param, _)) = self.expect_ident_or_this() {
                let ty = self.eat_kw(Kw::Is).then(|| self.parse_type().map(Box::new)).transpose()?;
                return Ok(TypeAnn::Predicate { asserts: true, param, ty });
            }
        } else if let Ok((param, _)) = self.expect_ident_or_this() {
            if !self.peek(false).had_newline_before && self.eat_kw(Kw::Is) {
                return Ok(TypeAnn::Predicate { asserts: false, param, ty: Some(Box::new(self.parse_type()?)) });
            }
        }
        self.restore(cp);
        self.parse_type()
    }
    pub(crate) fn parse_type(&mut self) -> PResult<TypeAnn> { self.parse_type_inner(true) }
    fn parse_type_inner(&mut self, allow_cond: bool) -> PResult<TypeAnn> {
        let span = self.peek(false).span;
        self.with_depth(span, |p| {
            if matches!(p.peek(false).kind, TokKind::Lt | TokKind::LParen | TokKind::Kw(Kw::New | Kw::Abstract, _)) {
                let cp = p.checkpoint();
                if let Ok(fn_ty) = p.try_parse_fn_type() { return Ok(fn_ty); }
                if p.hit_depth_limit { return Err(()); }
                p.restore(cp);
            }
            let check = p.parse_union_type()?;
            if allow_cond && !p.peek(false).had_newline_before && p.eat_kw(Kw::Extends) {
                let extends = p.parse_type_inner(false)?;
                p.expect(TokKind::Question, "E_TYPE", "expected `?` in conditional type")?;
                let true_ty = p.parse_type()?;
                p.expect(TokKind::Colon, "E_TYPE", "expected `:` in conditional type")?;
                let false_ty = p.parse_type()?;
                return Ok(TypeAnn::Conditional { check: Box::new(check), extends: Box::new(extends), true_ty: Box::new(true_ty), false_ty: Box::new(false_ty) });
            }
            Ok(check)
        })
    }
    fn try_parse_fn_type(&mut self) -> PResult<TypeAnn> {
        let _ = self.eat_kw(Kw::Abstract);
        let is_constructor = self.eat_kw(Kw::New);
        let type_params = if self.at(TokKind::Lt) { self.parse_type_params()? } else { Vec::new() };
        self.expect(TokKind::LParen, "E_TYPE", "expected `(`")?;
        let params = self.parse_fn_type_params()?;
        self.expect(TokKind::Arrow, "E_TYPE", "expected `=>`")?;
        Ok(TypeAnn::Function { is_constructor, type_params, params, ret: Box::new(self.parse_return_type()?) })
    }
    fn try_parse_label_prefix(&mut self) -> Option<(String, bool)> {
        let cp = self.checkpoint();
        if let Ok((n, _)) = self.expect_prop_ident() {
            let opt = self.eat(TokKind::Question);
            if self.eat(TokKind::Colon) { return Some((n, opt)); }
        }
        self.restore(cp);
        None
    }
    pub(crate) fn parse_fn_type_params(&mut self) -> PResult<Vec<FnTypeParam>> {
        let mut params = Vec::new();
        while !self.at(TokKind::RParen) && !self.at_eof() {
            let is_rest = self.eat(TokKind::DotDotDot);
            let (name, optional) = self.try_parse_label_prefix().map_or((None, false), |(n, o)| (Some(n), o));
            params.push(FnTypeParam { name, optional, is_rest, ty: self.parse_type()? });
            if !self.eat(TokKind::Comma) { break; }
        }
        self.expect(TokKind::RParen, "E_TYPE", "expected `)` after type parameter list")?;
        Ok(params)
    }
    fn parse_union_type(&mut self) -> PResult<TypeAnn> {
        let _ = self.eat(TokKind::Pipe);
        let first = self.parse_intersection_type()?;
        if !self.at(TokKind::Pipe) { return Ok(first); }
        let mut items = vec![first];
        while self.eat(TokKind::Pipe) { items.push(self.parse_intersection_type()?); }
        Ok(TypeAnn::Union(items))
    }
    fn parse_intersection_type(&mut self) -> PResult<TypeAnn> {
        let _ = self.eat(TokKind::Amp);
        let first = self.parse_prefix_type()?;
        if !self.at(TokKind::Amp) { return Ok(first); }
        let mut items = vec![first];
        while self.eat(TokKind::Amp) { items.push(self.parse_prefix_type()?); }
        Ok(TypeAnn::Intersection(items))
    }
    fn parse_prefix_type(&mut self) -> PResult<TypeAnn> {
        if self.eat_kw(Kw::Readonly) { return Ok(TypeAnn::Readonly(Box::new(self.parse_prefix_type()?))); }
        if self.eat_kw(Kw::KeyOf) { return Ok(TypeAnn::KeyOf(Box::new(self.parse_prefix_type()?))); }
        if self.eat_kw(Kw::Unique) { let _ = self.expect_prop_ident()?; return Ok(TypeAnn::Primitive(PrimType::Symbol)); }
        if self.eat_kw(Kw::Infer) {
            let (name, _) = self.expect_binding_ident()?;
            if self.eat_kw(Kw::Extends) { let _ = self.parse_prefix_type()?; }
            return Ok(TypeAnn::Infer(name));
        }
        if self.eat_kw(Kw::TypeOf) {
            return if self.at_kw(Kw::Import) { self.parse_import_type() } else { Ok(TypeAnn::TypeOf(self.parse_qualified_name()?)) };
        }
        let mut ty = self.parse_primary_type()?;
        while !self.peek(false).had_newline_before && self.eat(TokKind::LBracket) {
            ty = if self.eat(TokKind::RBracket) {
                TypeAnn::Array(Box::new(ty))
            } else {
                let index = self.parse_type()?;
                self.expect(TokKind::RBracket, "E_TYPE", "expected `]` in indexed access type")?;
                TypeAnn::IndexedAccess { object: Box::new(ty), index: Box::new(index) }
            };
        }
        Ok(ty)
    }
    fn parse_primary_type(&mut self) -> PResult<TypeAnn> {
        let tok = self.peek(false).clone();
        match tok.kind {
            TokKind::LParen => {
                self.bump(false);
                let inner = self.parse_type()?;
                self.expect(TokKind::RParen, "E_TYPE", "expected `)` in type")?;
                Ok(TypeAnn::Paren(Box::new(inner)))
            }
            TokKind::LBracket => self.parse_tuple_type(),
            TokKind::LBrace => self.parse_object_or_mapped_type(),
            TokKind::Str(s) => { self.bump(false); Ok(TypeAnn::LitStr(s)) }
            TokKind::Num { raw, .. } => { self.bump(false); Ok(TypeAnn::LitNum(raw)) }
            TokKind::Minus => {
                self.bump(false);
                match self.bump(false).kind {
                    TokKind::Num { raw, .. } => Ok(TypeAnn::LitNum(format!("-{raw}"))),
                    _ => { self.error(tok.span, "E_TYPE", "expected numeric literal after `-` in type"); Err(()) }
                }
            }
            TokKind::Kw(Kw::True, _) => { self.bump(false); Ok(TypeAnn::LitBool(true)) }
            TokKind::Kw(Kw::False, _) => { self.bump(false); Ok(TypeAnn::LitBool(false)) }
            TokKind::Kw(Kw::Null, _) => { self.bump(false); Ok(TypeAnn::Primitive(PrimType::Null)) }
            TokKind::Kw(Kw::Void, _) => { self.bump(false); Ok(TypeAnn::Primitive(PrimType::Void)) }
            TokKind::Kw(Kw::This, _) => { self.bump(false); Ok(TypeAnn::Ref { name: "this".into(), args: Vec::new() }) }
            TokKind::Kw(Kw::Import, _) => self.parse_import_type(),
            TokKind::TemplateNoSub(s) => { self.bump(false); Ok(TypeAnn::TemplateLit { quasis: vec![s], types: Vec::new() }) }
            TokKind::TemplateHead(head) => {
                self.bump(false);
                let (mut quasis, mut types) = (vec![head], Vec::new());
                loop {
                    types.push(self.parse_type()?);
                    if self.at_eof() { break; }
                    self.unread_peek();
                    match self.lexer.scan_template_tail(&mut self.diags).kind {
                        TokKind::TemplateMiddle(s) => quasis.push(s),
                        TokKind::TemplateTail(s) => { quasis.push(s); break; }
                        _ => break,
                    }
                }
                Ok(TypeAnn::TemplateLit { quasis, types })
            }
            TokKind::Ident(ref s) if !self.peek_next_is_dot() => {
                if let Some(prim) = str_to_prim(s) { self.bump(false); Ok(TypeAnn::Primitive(prim)) } else { self.parse_type_ref() }
            }
            TokKind::Ident(_) | TokKind::Kw(_, _) => self.parse_type_ref(),
            _ => { self.error(tok.span, "E_TYPE", "expected type annotation"); Err(()) }
        }
    }
    fn parse_import_type(&mut self) -> PResult<TypeAnn> {
        self.expect_kw_or_err(Kw::Import, "expected `import`")?;
        self.expect(TokKind::LParen, "E_TYPE", "expected `(`")?;
        let (specifier, _) = self.expect_str()?;
        self.expect(TokKind::RParen, "E_TYPE", "expected `)`")?;
        let qualifier = self.eat(TokKind::Dot).then(|| self.parse_qualified_name()).transpose()?;
        let args = if self.at(TokKind::Lt) { self.parse_type_args()? } else { Vec::new() };
        Ok(TypeAnn::Import { specifier, qualifier, args })
    }
    pub(crate) fn parse_type_ref(&mut self) -> PResult<TypeAnn> {
        let name = self.parse_qualified_name()?;
        let args = if !self.peek(false).had_newline_before && self.at(TokKind::Lt) { self.parse_type_args()? } else { Vec::new() };
        Ok(TypeAnn::Ref { name, args })
    }
    pub(crate) fn parse_qualified_name(&mut self) -> PResult<String> {
        let (mut name, _) = self.expect_prop_ident()?;
        while self.eat(TokKind::Dot) { name.push('.'); name.push_str(&self.expect_prop_ident()?.0); }
        Ok(name)
    }
    fn parse_tuple_type(&mut self) -> PResult<TypeAnn> {
        self.bump(false);
        let mut elems = Vec::new();
        while !self.at(TokKind::RBracket) && !self.at_eof() {
            let is_rest = self.eat(TokKind::DotDotDot);
            let (label, mut optional) = self.try_parse_label_prefix().map_or((None, false), |(n, o)| (Some(n), o));
            let ty = self.parse_type()?;
            if label.is_none() && self.eat(TokKind::Question) { optional = true; }
            elems.push(TupleElem { label, optional, is_rest, ty });
            if !self.eat(TokKind::Comma) { break; }
        }
        self.expect(TokKind::RBracket, "E_TYPE", "expected `]` closing tuple type")?;
        Ok(TypeAnn::Tuple(elems))
    }
    fn eat_mapped_mod(&mut self, eat_flag: impl FnOnce(&mut Self) -> bool) -> Option<bool> {
        let sign = if self.eat(TokKind::Plus) { Some(true) } else if self.eat(TokKind::Minus) { Some(false) } else { None };
        eat_flag(self).then(|| sign.unwrap_or(true))
    }
    fn parse_object_or_mapped_type(&mut self) -> PResult<TypeAnn> {
        let cp = self.checkpoint();
        self.bump(false);
        let readonly_mod = self.eat_mapped_mod(|p| p.eat_kw(Kw::Readonly));
        if self.eat(TokKind::LBracket) {
            if let Ok((param, _)) = self.expect_binding_ident() {
                if self.eat_kw(Kw::In) {
                    let constraint = Box::new(self.parse_type()?);
                    let name_type = self.eat_kw(Kw::As).then(|| self.parse_type().map(Box::new)).transpose()?;
                    self.expect(TokKind::RBracket, "E_TYPE", "expected `]` in mapped type")?;
                    let optional_mod = self.eat_mapped_mod(|p| p.eat(TokKind::Question));
                    self.expect(TokKind::Colon, "E_TYPE", "expected `:` in mapped type")?;
                    let value = Box::new(self.parse_type()?);
                    let _ = self.eat(TokKind::Semi) || self.eat(TokKind::Comma);
                    self.expect(TokKind::RBrace, "E_TYPE", "expected `}` closing mapped type")?;
                    return Ok(TypeAnn::Mapped { readonly_mod, param, constraint, name_type, optional_mod, value });
                }
            }
        }
        self.restore(cp);
        Ok(TypeAnn::Object(self.parse_type_member_block()?))
    }
    pub(crate) fn parse_type_member_block(&mut self) -> PResult<Vec<TypeMember>> {
        self.expect(TokKind::LBrace, "E_TYPE", "expected `{`")?;
        let mut members = Vec::new();
        while !self.at(TokKind::RBrace) && !self.at_eof() {
            if self.eat(TokKind::Semi) || self.eat(TokKind::Comma) { continue; }
            let span = self.peek(false).span;
            if matches!(self.peek(false).kind, TokKind::LParen | TokKind::Lt)
                || (self.at_kw(Kw::New) && matches!(self.peek_second_kind(), Some(TokKind::LParen | TokKind::Lt)))
            {
                let is_constructor = self.eat_kw(Kw::New);
                let type_params = if self.at(TokKind::Lt) { self.parse_type_params()? } else { Vec::new() };
                self.expect(TokKind::LParen, "E_TYPE", "expected `(`")?;
                let params = self.parse_fn_type_params()?;
                let ret = if self.eat(TokKind::Colon) { self.parse_return_type()? } else { TypeAnn::Primitive(PrimType::Any) };
                members.push(TypeMember::CallSig { is_constructor, type_params, params, ret, span });
            } else {
                let is_readonly = self.at_kw(Kw::Readonly) && self.modifier_continues() && self.peek_second_kind() != Some(TokKind::Comma);
                if is_readonly { self.bump(false); }
                if let Some(sig) = self.try_parse_index_sig(is_readonly, span)? {
                    members.push(TypeMember::IndexSig(sig));
                } else {
                    let key = self.parse_prop_key()?;
                    let optional = self.eat(TokKind::Question);
                    if self.at(TokKind::Lt) || self.at(TokKind::LParen) {
                        let type_params = if self.at(TokKind::Lt) { self.parse_type_params()? } else { Vec::new() };
                        self.expect(TokKind::LParen, "E_TYPE", "expected `(`")?;
                        let params = self.parse_fn_type_params()?;
                        let ret = if self.eat(TokKind::Colon) { self.parse_return_type()? } else { TypeAnn::Primitive(PrimType::Void) };
                        members.push(TypeMember::Method { optional, key, type_params, params, ret, span });
                    } else {
                        let ty = if self.eat(TokKind::Colon) { self.parse_type()? } else { TypeAnn::Primitive(PrimType::Any) };
                        members.push(TypeMember::Property { is_readonly, optional, key, ty, span });
                    }
                }
            }
            let _ = self.eat(TokKind::Semi) || self.eat(TokKind::Comma);
        }
        self.expect(TokKind::RBrace, "E_TYPE", "expected `}`")?;
        Ok(members)
    }
    pub(crate) fn try_parse_index_sig(&mut self, is_readonly: bool, span: Span) -> PResult<Option<IndexSig>> {
        if !self.at(TokKind::LBracket) { return Ok(None); }
        let cp = self.checkpoint();
        self.bump(false);
        if let Ok((param, _)) = self.expect_binding_ident() {
            if self.eat(TokKind::Colon) {
                let key_ty = self.parse_type()?;
                self.expect(TokKind::RBracket, "E_TYPE", "expected `]` in index signature")?;
                let value_ty = if self.eat(TokKind::Colon) { self.parse_type()? } else { TypeAnn::Primitive(PrimType::Any) };
                return Ok(Some(IndexSig { is_readonly, param, key_ty, value_ty, span }));
            }
        }
        self.restore(cp);
        Ok(None)
    }
}
fn str_to_prim(s: &str) -> Option<PrimType> {
    Some(match s {
        "string" => PrimType::String, "number" => PrimType::Number, "boolean" => PrimType::Boolean,
        "bigint" => PrimType::BigInt, "symbol" => PrimType::Symbol, "void" => PrimType::Void,
        "undefined" => PrimType::Undefined, "null" => PrimType::Null, "never" => PrimType::Never,
        "unknown" => PrimType::Unknown, "any" => PrimType::Any, "object" => PrimType::Object,
        _ => return None,
    })
}
