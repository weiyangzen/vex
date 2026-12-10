//! Abstract Syntax Tree for VURO v1.0 + v1.1–v1.2.

use vuro_frontend::{Effect, Span};
use vuro_hardening::TypedArrayKind;

use crate::lexer::NumSuffix;

/// All 12 canonical VURO v1.1–v1.2 scalar numeric types (1:1 with WebIDL `TypedArray`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScalarType { U8, I8, U16, I16, U32, I32, U64, I64, F16, F32, F64, U8Clamped }

impl ScalarType {
    pub const ALL: [Self; 12] = [
        Self::U8, Self::I8, Self::U16, Self::I16, Self::U32, Self::I32,
        Self::U64, Self::I64, Self::F16, Self::F32, Self::F64, Self::U8Clamped,
    ];
    pub const fn from_suffix(s: NumSuffix) -> Self {
        match s {
            NumSuffix::U8 => Self::U8, NumSuffix::I8 => Self::I8, NumSuffix::U16 => Self::U16,
            NumSuffix::I16 => Self::I16, NumSuffix::U32 => Self::U32, NumSuffix::I32 => Self::I32,
            NumSuffix::U64 => Self::U64, NumSuffix::I64 => Self::I64, NumSuffix::U8Clamped => Self::U8Clamped,
            NumSuffix::F16 => Self::F16, NumSuffix::F32 => Self::F32, NumSuffix::F64 => Self::F64,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::U8 => "u8", Self::I8 => "i8", Self::U16 => "u16", Self::I16 => "i16",
            Self::U32 => "u32", Self::I32 => "i32", Self::U64 => "u64", Self::I64 => "i64",
            Self::F16 => "f16", Self::F32 => "f32", Self::F64 => "f64", Self::U8Clamped => "u8_clamped",
        }
    }
    pub const fn byte_width(self) -> u32 {
        match self {
            Self::U8 | Self::I8 | Self::U8Clamped => 1,
            Self::U16 | Self::I16 | Self::F16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
        }
    }
    pub const fn shift_bits(self) -> u32 {
        match self.byte_width() { 1 => 0, 2 => 1, 4 => 2, _ => 3 }
    }
    pub const fn is_float(self) -> bool { matches!(self, Self::F16 | Self::F32 | Self::F64) }
    pub const fn is_int(self) -> bool { !self.is_float() }
    pub const fn is_signed(self) -> bool {
        matches!(self, Self::I8 | Self::I16 | Self::I32 | Self::I64 | Self::F16 | Self::F32 | Self::F64)
    }
    pub const fn to_typed_array_kind(self) -> TypedArrayKind {
        match self {
            Self::U8 => TypedArrayKind::U8, Self::I8 => TypedArrayKind::I8, Self::U16 => TypedArrayKind::U16,
            Self::I16 => TypedArrayKind::I16, Self::U32 => TypedArrayKind::U32, Self::I32 => TypedArrayKind::I32,
            Self::U64 => TypedArrayKind::U64, Self::I64 => TypedArrayKind::I64, Self::F16 => TypedArrayKind::F16,
            Self::F32 => TypedArrayKind::F32, Self::F64 => TypedArrayKind::F64, Self::U8Clamped => TypedArrayKind::U8Clamped,
        }
    }
    pub const fn c11_type(self) -> &'static str {
        match self {
            Self::U8 | Self::U8Clamped => "uint8_t", Self::I8 => "int8_t",
            Self::U16 | Self::F16 => "uint16_t", Self::I16 => "int16_t",
            Self::U32 => "uint32_t", Self::I32 => "int32_t",
            Self::U64 => "uint64_t", Self::I64 => "int64_t",
            Self::F32 => "float", Self::F64 => "double",
        }
    }
    pub const fn wgsl_type(self) -> &'static str {
        match self {
            Self::U8 | Self::U8Clamped | Self::U16 | Self::U32 | Self::U64 => "u32",
            Self::I8 | Self::I16 | Self::I32 | Self::I64 => "i32",
            Self::F16 => "f16", Self::F32 | Self::F64 => "f32",
        }
    }
    pub const fn wasm_type(self) -> &'static str {
        match self {
            Self::U8 | Self::I8 | Self::U8Clamped | Self::U16 | Self::I16 | Self::U32 | Self::I32 => "i32",
            Self::U64 | Self::I64 => "i64", Self::F16 | Self::F32 => "f32", Self::F64 => "f64",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeExprKind {
    Scalar(ScalarType), Bool, Str, Void, Arena,
    Table(Box<TypeExpr>), Pool(Box<TypeExpr>), Handle(Box<TypeExpr>),
    Slice(Box<TypeExpr>), SharedSlice(Box<TypeExpr>), Buffer(Box<TypeExpr>),
    Option(Box<TypeExpr>), Result(Box<TypeExpr>, Box<TypeExpr>), Named(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeExpr { pub kind: TypeExprKind, pub span: Span }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectSpec { pub kind: Effect, pub noalloc: bool, pub span: Span }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportTarget { Napi { batch: bool }, Web, Faas }
impl ExportTarget {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Napi { batch: false } => "napi", Self::Napi { batch: true } => "napi_batch", Self::Web => "web", Self::Faas => "faas" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FnAttr {
    Export { target: ExportTarget, span: Span },
    Shader { workgroup: u32, span: Span },
    MaxDepth { depth: u32, span: Span },
    FastMathReassoc { span: Span },
}

#[derive(Debug, Clone)] pub struct Param { pub name: String, pub is_inout: bool, pub ty: TypeExpr, pub span: Span }
#[derive(Debug, Clone)] pub struct FieldDecl { pub name: String, pub ty: TypeExpr, pub span: Span }
#[derive(Debug, Clone)] pub struct StructDecl { pub name: String, pub fields: Vec<FieldDecl>, pub span: Span }

#[derive(Debug, Clone)]
pub enum ExternDecl {
    HostFn { name: String, params: Vec<Param>, ret_type: TypeExpr, effect: EffectSpec, span: Span },
    WebIdl { path: String, alias: String, span: Span },
    Wit { path: String, alias: String, span: Span },
}

#[derive(Debug, Clone)]
pub struct ReactiveDecl { pub is_signal: bool, pub name: String, pub ty: TypeExpr, pub expr: Expr, pub span: Span }
#[derive(Debug, Clone)] pub struct PreClause { pub expr: Expr, pub span: Span }
#[derive(Debug, Clone)] pub struct PostClause { pub bind: String, pub expr: Expr, pub span: Span }

#[derive(Debug, Clone)]
pub struct FnDecl {
    pub attrs: Vec<FnAttr>, pub name: String, pub params: Vec<Param>, pub ret_type: TypeExpr,
    pub effect: EffectSpec, pub pre_clauses: Vec<PreClause>, pub post_clauses: Vec<PostClause>,
    pub body: Block, pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ModuleAst {
    pub module_path: Vec<String>, pub imports: Vec<Vec<String>>, pub externs: Vec<ExternDecl>,
    pub structs: Vec<StructDecl>, pub reactives: Vec<ReactiveDecl>, pub functions: Vec<FnDecl>, pub span: Span,
}
impl ModuleAst { pub fn module_name(&self) -> String { self.module_path.join("::") } }

#[derive(Debug, Clone)] pub struct Block { pub stmts: Vec<Stmt>, pub span: Span }
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum AssignOp { Assign, AddAssign, SubAssign, MulAssign, DivAssign }
#[derive(Debug, Clone)] pub enum ElseBranch { Block(Block), ElseIf(Box<Stmt>) }

#[derive(Debug, Clone)]
pub enum MatchArms {
    Option { some_var: String, some_body: Block, none_body: Block },
    Result { ok_var: String, ok_body: Block, err_var: String, err_body: Block },
    /// Rejected statically with `VURO5102`: `!Terminate` is uncatchable.
    IllegalTerminate { term_span: Span },
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Let { is_mut: bool, name: String, ty: TypeExpr, init: Expr, span: Span },
    Assign { lhs: Expr, op: AssignOp, rhs: Expr, span: Span },
    Expr { expr: Expr, span: Span },
    If { cond: Expr, then_block: Block, else_branch: Option<ElseBranch>, span: Span },
    While { cond: Expr, body: Block, span: Span },
    For { var: String, start: Expr, end: Expr, body: Block, span: Span },
    Match { scrutinee: Expr, arms: MatchArms, span: Span },
    Lease { target: Expr, view_name: String, body: Block, span: Span },
    Return { value: Option<Expr>, span: Span },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp { Or, And, Eq, Ne, Lt, Le, Gt, Ge, BitOr, BitXor, BitAnd, Shl, Shr, Add, Sub, Mul, Div, Mod }
impl BinOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Or => "||", Self::And => "&&", Self::Eq => "==", Self::Ne => "!=",
            Self::Lt => "<", Self::Le => "<=", Self::Gt => ">", Self::Ge => ">=",
            Self::BitOr => "|", Self::BitXor => "^", Self::BitAnd => "&", Self::Shl => "<<",
            Self::Shr => ">>", Self::Add => "+", Self::Sub => "-", Self::Mul => "*", Self::Div => "/", Self::Mod => "%",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)] pub enum UnaryOp { Neg, Not, BitNot }
#[derive(Debug, Clone)] pub struct CallArg { pub is_inout: bool, pub expr: Expr, pub span: Span }

#[derive(Debug, Clone)]
pub enum PipelineStage {
    Where { var: String, pred: Expr, span: Span },
    Update { var: String, body: Block, span: Span },
    Map { var: String, expr: Expr, span: Span },
    Sum { var: String, expr: Expr, span: Span },
    Count { span: Span },
}

#[derive(Debug, Clone)]
pub enum ExprKind {
    IntLit { value: u64, suffix: Option<NumSuffix> },
    FloatLit { value: f64, suffix: Option<NumSuffix> },
    BoolLit(bool), StrLit(String), NoneLit, Ident(String), Path(Vec<String>),
    SomeExpr(Box<Expr>), OkExpr(Box<Expr>), ErrExpr(Box<Expr>), Try(Box<Expr>),
    StructLit { path: Vec<String>, fields: Vec<(String, Expr)> },
    Unary { op: UnaryOp, operand: Box<Expr> },
    Binary { op: BinOp, lhs: Box<Expr>, rhs: Box<Expr> },
    Field { base: Box<Expr>, field: String },
    Index { base: Box<Expr>, index: Box<Expr> },
    Call { callee: Box<Expr>, args: Vec<CallArg> },
    MethodCall { receiver: Box<Expr>, method: String, args: Vec<CallArg> },
    Pipeline { base: Box<Expr>, stages: Vec<PipelineStage> },
}

#[derive(Debug, Clone)] pub struct Expr { pub kind: ExprKind, pub span: Span }
