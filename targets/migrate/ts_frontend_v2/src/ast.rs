// SPDX-License-Identifier: Apache-2.0
//! Strongly typed AST for ES2024 + TypeScript 5.x + JSX/TSX modules.

use std::path::Path;

/// Inclusive-start, exclusive-end byte span with 1-based start line and column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)] pub struct Span { pub start: usize, pub end: usize, pub line: u32, pub col: u32 }

impl Span {
    pub const fn new(start: usize, end: usize, line: u32, col: u32) -> Self { Self { start, end, line, col } }
    pub const fn merge(self, other: Self) -> Self {
        Self { start: self.start, end: if other.end >= self.end { other.end } else { self.end }, line: self.line, col: self.col }
    }
}

/// Structured lexer, parser, or resolver diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)] pub struct Diagnostic { pub span: Span, pub code: &'static str, pub message: String }

impl Diagnostic {
    pub fn new(span: Span, code: &'static str, message: impl Into<String>) -> Self {
        Self { span, code, message: message.into() }
    }
}

/// Dialect flags selecting TypeScript type syntax and JSX tag scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum SourceMode { Js, Ts, Jsx, Tsx }

impl SourceMode {
    pub const fn allows_ts(self) -> bool { matches!(self, Self::Ts | Self::Tsx) }
    pub const fn allows_jsx(self) -> bool { matches!(self, Self::Jsx | Self::Tsx) }
    pub fn from_path(path: &Path) -> Self {
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.ends_with(".d.ts") || name.ends_with(".d.mts") || name.ends_with(".d.cts") { return Self::Ts; }
        match path.extension().and_then(|s| s.to_str()).unwrap_or("") {
            "ts" | "mts" | "cts" => Self::Ts, "tsx" => Self::Tsx, "jsx" => Self::Jsx, _ => Self::Js,
        }
    }
}

#[derive(Debug, Clone, PartialEq)] pub struct Program { pub mode: SourceMode, pub items: Vec<ModuleItem>, pub span: Span }

#[derive(Debug, Clone, PartialEq)]
pub enum ModuleItem {
    Import(ImportDecl),
    ExportNamed { is_type: bool, decl: Option<Box<Stmt>>, specifiers: Vec<ExportSpec>, source: Option<String>, span: Span },
    ExportDefault { value: ExportDefaultValue, span: Span },
    ExportAll { is_type: bool, alias: Option<String>, source: String, span: Span },
    Stmt(Stmt),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImportDecl {
    pub is_type: bool, pub default_binding: Option<String>, pub namespace: Option<String>,
    pub named: Vec<ImportSpec>, pub source: String, pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSpec { pub is_type: bool, pub imported: String, pub local: String, pub span: Span }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSpec { pub is_type: bool, pub local: String, pub exported: String, pub span: Span }

#[derive(Debug, Clone, PartialEq)] pub enum ExportDefaultValue { Fn(FnDecl), Class(ClassDecl), Expr(Expr) }

#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum VarKind { Let, Const, Var }

#[derive(Debug, Clone, PartialEq)]
pub struct VarDeclarator { pub pat: Pattern, pub ty: Option<TypeAnn>, pub definite: bool, pub init: Option<Expr>, pub span: Span }

#[derive(Debug, Clone, PartialEq)] pub struct Block { pub stmts: Vec<Stmt>, pub span: Span }

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    VarDecl { kind: VarKind, declare: bool, decls: Vec<VarDeclarator>, span: Span },
    FnDecl(FnDecl),
    ClassDecl(ClassDecl),
    InterfaceDecl { declare: bool, name: String, type_params: Vec<TypeParamDecl>, extends: Vec<TypeAnn>, members: Vec<TypeMember>, span: Span },
    TypeAlias { declare: bool, name: String, type_params: Vec<TypeParamDecl>, ty: TypeAnn, span: Span },
    EnumDecl { declare: bool, is_const: bool, name: String, members: Vec<EnumMember>, span: Span },
    NamespaceDecl { declare: bool, name: String, is_module_literal: bool, body: Vec<ModuleItem>, span: Span },
    Block(Block),
    If { cond: Expr, then_branch: Box<Stmt>, else_branch: Option<Box<Stmt>>, span: Span },
    Switch { disc: Expr, cases: Vec<SwitchCase>, span: Span },
    For { init: Option<ForInit>, cond: Option<Expr>, update: Option<Expr>, body: Box<Stmt>, span: Span },
    ForOf { is_await: bool, left: ForHead, right: Expr, body: Box<Stmt>, span: Span },
    ForIn { left: ForHead, right: Expr, body: Box<Stmt>, span: Span },
    While { cond: Expr, body: Box<Stmt>, span: Span },
    DoWhile { body: Box<Stmt>, cond: Expr, span: Span },
    Try { block: Block, catch: Option<CatchClause>, finally: Option<Block>, span: Span },
    Return(Option<Expr>, Span),
    Throw(Expr, Span),
    Break(Option<String>, Span),
    Continue(Option<String>, Span),
    Labeled { label: String, body: Box<Stmt>, span: Span },
    Expr(Expr, Span),
    Empty(Span),
}

#[derive(Debug, Clone, PartialEq)] pub struct EnumMember { pub name: String, pub init: Option<Expr>, pub span: Span }

#[derive(Debug, Clone, PartialEq)] pub struct SwitchCase { pub test: Option<Expr>, pub stmts: Vec<Stmt>, pub span: Span }

#[derive(Debug, Clone, PartialEq)] pub enum ForInit { Var(VarKind, Vec<VarDeclarator>), Expr(Expr) }

#[derive(Debug, Clone, PartialEq)] pub enum ForHead { Var(VarKind, Pattern, Option<TypeAnn>), Expr(Expr) }

#[derive(Debug, Clone, PartialEq)]
pub struct CatchClause { pub param: Option<Pattern>, pub ty: Option<TypeAnn>, pub body: Block, pub span: Span }

#[derive(Debug, Clone, PartialEq)] pub struct Decorator { pub expr: Expr, pub span: Span }

#[derive(Debug, Clone, PartialEq)]
pub struct FnDecl {
    pub is_async: bool, pub is_generator: bool, pub declare: bool, pub name: Option<String>,
    pub type_params: Vec<TypeParamDecl>, pub params: Vec<Param>, pub ret_type: Option<Box<TypeAnn>>,
    pub body: Option<Block>, pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum Visibility { Public, Protected, Private }

#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum MethodKind { Method, Get, Set, Constructor }

#[derive(Debug, Clone, PartialEq)]
pub struct ClassDecl {
    pub decorators: Vec<Decorator>, pub declare: bool, pub is_abstract: bool, pub name: Option<String>,
    pub type_params: Vec<TypeParamDecl>, pub extends: Option<(Box<Expr>, Vec<TypeAnn>)>,
    pub implements: Vec<TypeAnn>, pub members: Vec<ClassMember>, pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ClassMember {
    Field {
        decorators: Vec<Decorator>, visibility: Option<Visibility>, is_static: bool, is_readonly: bool,
        is_abstract: bool, is_override: bool, optional: bool, definite: bool, key: PropKey,
        ty: Option<TypeAnn>, init: Option<Expr>, span: Span,
    },
    Method {
        decorators: Vec<Decorator>, visibility: Option<Visibility>, is_static: bool, is_abstract: bool,
        is_override: bool, is_async: bool, is_generator: bool, kind: MethodKind, optional: bool,
        key: PropKey, type_params: Vec<TypeParamDecl>, params: Vec<Param>, ret_type: Option<TypeAnn>,
        body: Option<Block>, span: Span,
    },
    IndexSig(IndexSig),
    StaticBlock(Block, Span),
}

#[derive(Debug, Clone, PartialEq)] pub enum PropKey { Ident(String), Private(String), Str(String), Num(String), Computed(Box<Expr>) }

impl PropKey {
    pub fn static_name(&self) -> Option<&str> {
        match self {
            Self::Ident(s) | Self::Private(s) | Self::Str(s) | Self::Num(s) => Some(s.as_str()),
            Self::Computed(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    pub decorators: Vec<Decorator>, pub visibility: Option<Visibility>, pub is_readonly: bool,
    pub is_rest: bool, pub pat: Pattern, pub optional: bool, pub ty: Option<TypeAnn>,
    pub default: Option<Expr>, pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Pattern {
    Ident(String, Span),
    Array(Vec<Option<Pattern>>, Span),
    Object(Vec<ObjPatProp>, Span),
    Rest(Box<Pattern>, Span),
    Assign { left: Box<Pattern>, default: Box<Expr>, span: Span },
}

#[derive(Debug, Clone, PartialEq)]
pub enum ObjPatProp {
    KeyValue { key: PropKey, value: Pattern, shorthand: bool, span: Span },
    Rest(Pattern, Span),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp { Not, BitNot, Plus, Minus, Inc, Dec, TypeOf, Void, Delete, Await, Yield, YieldDelegate }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add, Sub, Mul, Div, Rem, Pow, Eq, Ne, StrictEq, StrictNe, Lt, Le, Gt, Ge,
    Shl, Shr, UShr, BitAnd, BitOr, BitXor, And, Or, Nullish, InstanceOf, In, Comma,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp { Assign, Add, Sub, Mul, Div, Rem, Pow, BitAnd, BitOr, BitXor, Shl, Shr, UShr, And, Or, Nullish, }

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Ident(String, Span), PrivateIdent(String, Span), This(Span), Super(Span),
    Number { raw: String, value: f64, is_bigint: bool, span: Span },
    Str(String, Span), Bool(bool, Span), Null(Span),
    Regex { pattern: String, flags: String, span: Span },
    Template { quasis: Vec<String>, exprs: Vec<Expr>, span: Span },
    TaggedTemplate { tag: Box<Expr>, quasis: Vec<String>, exprs: Vec<Expr>, span: Span },
    Array(Vec<Option<Expr>>, Span),
    Object(Vec<ObjProp>, Span),
    Unary { op: UnaryOp, arg: Box<Expr>, prefix: bool, span: Span },
    Binary { op: BinaryOp, left: Box<Expr>, right: Box<Expr>, span: Span },
    Assign { op: AssignOp, left: Box<Expr>, right: Box<Expr>, span: Span },
    Ternary { cond: Box<Expr>, then_expr: Box<Expr>, else_expr: Box<Expr>, span: Span },
    Member { object: Box<Expr>, prop: MemberProp, optional: bool, span: Span },
    Call { callee: Box<Expr>, type_args: Vec<TypeAnn>, args: Vec<Expr>, optional: bool, is_new: bool, span: Span },
    Arrow { is_async: bool, type_params: Vec<TypeParamDecl>, params: Vec<Param>, ret_type: Option<Box<TypeAnn>>, body: ArrowBody, span: Span },
    FnExpr(Box<FnDecl>),
    ClassExpr(Box<ClassDecl>),
    As { expr: Box<Expr>, ty: Box<TypeAnn>, span: Span },
    Satisfies { expr: Box<Expr>, ty: Box<TypeAnn>, span: Span },
    NonNull { expr: Box<Expr>, span: Span },
    Spread(Box<Expr>, Span),
    Paren(Box<Expr>, Span),
    JsxElement(JsxElement),
    JsxFragment { children: Vec<JsxChild>, span: Span },
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Self::Ident(_, s) | Self::PrivateIdent(_, s) | Self::This(s) | Self::Super(s)
            | Self::Number { span: s, .. } | Self::Str(_, s) | Self::Bool(_, s) | Self::Null(s)
            | Self::Regex { span: s, .. } | Self::Template { span: s, .. }
            | Self::TaggedTemplate { span: s, .. } | Self::Array(_, s) | Self::Object(_, s)
            | Self::Unary { span: s, .. } | Self::Binary { span: s, .. }
            | Self::Assign { span: s, .. } | Self::Ternary { span: s, .. }
            | Self::Member { span: s, .. } | Self::Call { span: s, .. }
            | Self::Arrow { span: s, .. } | Self::As { span: s, .. }
            | Self::Satisfies { span: s, .. } | Self::NonNull { span: s, .. }
            | Self::Spread(_, s) | Self::Paren(_, s) | Self::JsxFragment { span: s, .. } => *s,
            Self::FnExpr(f) => f.span, Self::ClassExpr(c) => c.span, Self::JsxElement(e) => e.span,
        }
    }
}

#[derive(Debug, Clone, PartialEq)] pub enum MemberProp { Ident(String), Private(String), Computed(Box<Expr>) }

#[derive(Debug, Clone, PartialEq)] pub enum ArrowBody { Block(Block), Expr(Box<Expr>) }

#[derive(Debug, Clone, PartialEq)]
pub enum ObjProp {
    KeyValue { key: PropKey, value: Expr, shorthand: bool, span: Span },
    Method {
        kind: MethodKind, is_async: bool, is_generator: bool, key: PropKey,
        type_params: Vec<TypeParamDecl>, params: Vec<Param>, ret_type: Option<TypeAnn>, body: Block, span: Span,
    },
    Spread(Expr, Span),
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsxElement {
    pub name: String, pub type_args: Vec<TypeAnn>, pub attrs: Vec<JsxAttr>,
    pub children: Vec<JsxChild>, pub self_closing: bool, pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum JsxAttr { Named { name: String, value: Option<JsxAttrValue>, span: Span }, Spread(Expr, Span) }

#[derive(Debug, Clone, PartialEq)] pub enum JsxAttrValue { Str(String), Expr(Expr), Element(Box<JsxElement>), Fragment(Vec<JsxChild>) }

#[derive(Debug, Clone, PartialEq)] pub enum JsxChild { Text(String), Expr(Option<Expr>), Element(JsxElement), Fragment(Vec<JsxChild>) }

#[derive(Debug, Clone, PartialEq)]
pub struct TypeParamDecl {
    pub is_const: bool, pub name: String, pub constraint: Option<Box<TypeAnn>>,
    pub default: Option<Box<TypeAnn>>, pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimType { String, Number, Boolean, BigInt, Symbol, Void, Undefined, Null, Never, Unknown, Any, Object }

#[derive(Debug, Clone, PartialEq)]
pub enum TypeAnn {
    Primitive(PrimType), LitStr(String), LitNum(String), LitBool(bool),
    Ref { name: String, args: Vec<TypeAnn> },
    Union(Vec<TypeAnn>), Intersection(Vec<TypeAnn>),
    Array(Box<TypeAnn>), Readonly(Box<TypeAnn>), Tuple(Vec<TupleElem>),
    Function { is_constructor: bool, type_params: Vec<TypeParamDecl>, params: Vec<FnTypeParam>, ret: Box<TypeAnn> },
    Object(Vec<TypeMember>),
    IndexedAccess { object: Box<TypeAnn>, index: Box<TypeAnn> },
    Conditional { check: Box<TypeAnn>, extends: Box<TypeAnn>, true_ty: Box<TypeAnn>, false_ty: Box<TypeAnn> },
    Mapped {
        readonly_mod: Option<bool>, param: String, constraint: Box<TypeAnn>,
        name_type: Option<Box<TypeAnn>>, optional_mod: Option<bool>, value: Box<TypeAnn>,
    },
    KeyOf(Box<TypeAnn>), TypeOf(String), Infer(String),
    Predicate { asserts: bool, param: String, ty: Option<Box<TypeAnn>> },
    TemplateLit { quasis: Vec<String>, types: Vec<TypeAnn> },
    Import { specifier: String, qualifier: Option<String>, args: Vec<TypeAnn> },
    Paren(Box<TypeAnn>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct TupleElem { pub label: Option<String>, pub optional: bool, pub is_rest: bool, pub ty: TypeAnn }

#[derive(Debug, Clone, PartialEq)]
pub struct FnTypeParam { pub name: Option<String>, pub optional: bool, pub is_rest: bool, pub ty: TypeAnn }

#[derive(Debug, Clone, PartialEq)]
pub struct IndexSig { pub is_readonly: bool, pub param: String, pub key_ty: TypeAnn, pub value_ty: TypeAnn, pub span: Span }

#[derive(Debug, Clone, PartialEq)]
pub enum TypeMember {
    Property { is_readonly: bool, optional: bool, key: PropKey, ty: TypeAnn, span: Span },
    Method { optional: bool, key: PropKey, type_params: Vec<TypeParamDecl>, params: Vec<FnTypeParam>, ret: TypeAnn, span: Span },
    CallSig { is_constructor: bool, type_params: Vec<TypeParamDecl>, params: Vec<FnTypeParam>, ret: TypeAnn, span: Span },
    IndexSig(IndexSig),
}
