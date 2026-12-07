use crate::intern::{ExprId, PrimType, SymId, TypeId};
use crate::span::Span;

/// Algebraic effect lattice: `Pure (0) <= Io (1) <= Async (2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Effect { Pure = 0, Io = 1, Async = 2 }

impl Effect {
    #[inline] pub const fn rank(self) -> u8 { self as u8 }
    #[inline] pub const fn le(callee: Effect, caller: Effect) -> bool { callee.rank() <= caller.rank() }
    #[inline] pub const fn join(a: Effect, b: Effect) -> Effect { if a.rank() >= b.rank() { a } else { b } }

    pub const fn as_str(self) -> &'static str {
        match self { Effect::Pure => "pure", Effect::Io => "io", Effect::Async => "async" }
    }

    pub const fn lean_name(self) -> &'static str {
        match self { Effect::Pure => "Effect.pure", Effect::Io => "Effect.io", Effect::Async => "Effect.async" }
    }

    pub const fn meta(self) -> (&'static str, &'static str, u8) {
        (self.as_str(), self.lean_name(), self.rank())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModulePath { pub segments: Vec<SymId>, pub span: Span }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDecl { pub path: ModulePath, pub span: Span }

#[derive(Debug, Clone)]
pub struct ModuleAst {
    pub file_id: u32,
    pub module_path: ModulePath,
    pub imports: Vec<ImportDecl>,
    pub structs: Vec<StructDecl>,
    pub functions: Vec<FnDecl>,
    pub expr_count: u32,
}

#[derive(Debug, Clone)]
pub struct StructDecl { pub name: SymId, pub name_span: Span, pub fields: Vec<FieldDecl>, pub span: Span }

#[derive(Debug, Clone)]
pub struct FieldDecl { pub name: SymId, pub name_span: Span, pub ty: TypeExpr, pub span: Span }

#[derive(Debug, Clone)]
pub struct TypeExpr { pub kind: TypeExprKind, pub span: Span }

#[derive(Debug, Clone)]
pub enum TypeExprKind {
    Prim(PrimType),
    Table(Box<TypeExpr>),
    Pool(Box<TypeExpr>),
    Handle(Box<TypeExpr>),
    Slice(Box<TypeExpr>),
    Option(Box<TypeExpr>),
    Arena,
    Named(ModulePath),
}

#[derive(Debug, Clone)]
pub struct FnDecl {
    pub name: SymId,
    pub name_span: Span,
    pub params: Vec<Param>,
    pub ret_type: TypeExpr,
    pub effect: Effect,
    pub effect_span: Span,
    pub pre_clauses: Vec<PreClause>,
    pub post_clauses: Vec<PostClause>,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Param { pub name: SymId, pub name_span: Span, pub is_inout: bool, pub ty: TypeExpr, pub span: Span }

#[derive(Debug, Clone)]
pub struct PreClause { pub expr: Expr, pub span: Span }

#[derive(Debug, Clone)]
pub struct PostClause { pub ret_bind: SymId, pub ret_bind_span: Span, pub expr: Expr, pub span: Span }

#[derive(Debug, Clone)]
pub struct Block { pub stmts: Vec<Stmt>, pub span: Span }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp { Eq, AddEq, SubEq, MulEq, DivEq }

#[derive(Debug, Clone)]
pub enum ElseBranch { ElseIf(Box<Stmt>), ElseBlock(Block) }

#[derive(Debug, Clone)]
pub enum Stmt {
    Let { is_mut: bool, name: SymId, name_span: Span, ty: TypeExpr, init: Expr, span: Span },
    Assign { target: Expr, op: AssignOp, value: Expr, span: Span },
    ExprStmt { expr: Expr, span: Span },
    If { cond: Expr, then_block: Block, else_branch: Option<ElseBranch>, span: Span },
    While { cond: Expr, body: Block, span: Span },
    For { var: SymId, var_span: Span, start: Expr, end: Expr, body: Block, span: Span },
    MatchOption { scrutinee: Expr, some_var: SymId, some_var_span: Span, some_block: Block, none_block: Block, span: Span },
    Return { value: Option<Expr>, span: Span },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntSuffix { I32, I64, U32, U64 }

impl IntSuffix {
    #[inline]
    pub const fn to_type_id(self) -> TypeId {
        match self { IntSuffix::I32 => TypeId::I32, IntSuffix::I64 => TypeId::I64, IntSuffix::U32 => TypeId::U32, IntSuffix::U64 => TypeId::U64 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatSuffix { F32, F64 }

impl FloatSuffix {
    #[inline]
    pub const fn to_type_id(self) -> TypeId {
        match self { FloatSuffix::F32 => TypeId::F32, FloatSuffix::F64 => TypeId::F64 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp { Neg, Not, BitNot }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Or, And, Eq, Ne, Lt, Le, Gt, Ge, BitOr, BitXor, BitAnd, Shl, Shr, Add, Sub, Mul, Div, Mod,
}

#[derive(Debug, Clone)]
pub struct CallArg { pub is_inout: bool, pub expr: Expr, pub span: Span }

#[derive(Debug, Clone)]
pub enum PipelineStage {
    Where { bind: SymId, bind_span: Span, pred: Box<Expr> },
    Update { bind: SymId, bind_span: Span, body: Block },
    Map { bind: SymId, bind_span: Span, expr: Box<Expr> },
    Sum { bind: SymId, bind_span: Span, expr: Box<Expr> },
    Count,
}

#[derive(Debug, Clone)]
pub struct Expr { pub id: ExprId, pub kind: ExprKind, pub span: Span }

#[derive(Debug, Clone)]
pub enum ExprKind {
    IntLit { value: u64, suffix: Option<IntSuffix> },
    FloatLit { value: f64, suffix: Option<FloatSuffix> },
    BoolLit(bool),
    StrLit(SymId),
    Some(Box<Expr>),
    None,
    Path(ModulePath),
    StructLit { path: ModulePath, fields: Vec<(SymId, Span, Expr)> },
    Unary { op: UnaryOp, operand: Box<Expr> },
    Binary { op: BinOp, lhs: Box<Expr>, rhs: Box<Expr> },
    Field { base: Box<Expr>, field: SymId, field_span: Span },
    Index { base: Box<Expr>, index: Box<Expr> },
    Call { callee: Box<Expr>, args: Vec<CallArg> },
    MethodCall { receiver: Box<Expr>, method: SymId, method_span: Span, args: Vec<CallArg> },
    Pipeline { receiver: Box<Expr>, stage: PipelineStage },
    Error,
}
