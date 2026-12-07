pub mod ast;
pub mod checker;
pub mod diag;
pub mod intern;
pub mod lexer;
pub mod parser;
pub mod span;
pub mod workspace;

pub use ast::{
    AssignOp, BinOp, Block, CallArg, Effect, ElseBranch, Expr, ExprKind, FieldDecl, FloatSuffix,
    FnDecl, ImportDecl, IntSuffix, ModuleAst, ModulePath, Param, PipelineStage, PostClause,
    PreClause, Stmt, StructDecl, TypeExpr, TypeExprKind, UnaryOp,
};
pub use checker::{
    AccessMode, BuiltinMethod, FnSig, LocalInfo, ModuleExports, OwnershipMode, Resolution,
    StructInfo, TypedField, TypedFnInfo, TypedModule, TypedParam,
};
pub use diag::{
    diagnostics_to_batch_json, Confidence, Counterexample, CounterexampleBinding,
    CounterexampleKind, Diagnostic, FixHint, RelatedLocation, Severity, TextEdit,
};
pub use intern::{ExprId, FnId, InternPool, LocalId, ModuleId, PrimType, StructId, SymId, TypeId, TypeKind, TypePool};
pub use lexer::{Lexer, Token, TokenKind};
pub use parser::Parser;
pub use span::{LineColRange, SourceFile, Span};
pub use workspace::{
    compile_workspace, generate_synthetic_workspace, load_sources_from_paths, CheckOutput,
    CompileConfig, CompileStats, TypedProgram,
};

/// Convenience helper: check in-memory `(path, source)` modules using all available CPU cores.
pub fn check_sources(inputs: Vec<(String, String)>) -> CheckOutput {
    compile_workspace(inputs, &CompileConfig::default())
}
