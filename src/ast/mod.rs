//! Abstract Syntax Tree (AST) for Synvra.
//! Combines Python simplicity, Zig control/defer, and Kotlin Android interop.

#[derive(Clone, Debug, PartialEq)]
pub enum Type {
    Void,
    Bool,
    I8,
    U8,
    I16,
    U16,
    I32,
    I64,
    F32,
    F64,
    Str,
    Array(Box<Type>),
    Class(String), // DEX descriptor e.g. "Landroid/content/Context;"
    Ref(Box<Type>, bool), // Borrowed reference: (Type, is_mut)
    Custom(String),
    Generic(String, Vec<Type>), // Generic type instantiation e.g. Box<i32> or Pair<i32, f32>
    ErrorUnion(Box<Type>), // Lightweight error union: !Type
    TypedErrorUnion(Box<Type>, String), // Typed error union: Type ! ErrorSet (Swift 6 + Zig)
    Inferred,
}

pub fn type_mangle_tag(ty: &Type) -> String {
    match ty {
        Type::I8 => "i8".to_string(),
        Type::U8 => "u8".to_string(),
        Type::I16 => "i16".to_string(),
        Type::U16 => "u16".to_string(),
        Type::I32 => "i32".to_string(),
        Type::I64 => "i64".to_string(),
        Type::F32 => "f32".to_string(),
        Type::F64 => "f64".to_string(),
        Type::Bool => "bool".to_string(),
        Type::Str => "str".to_string(),
        Type::Custom(n) => n.replace('.', "_"),
        Type::Generic(n, args) => mangle_generic_name(n, args),
        Type::Array(inner) => format!("Arr_{}", type_mangle_tag(inner)),
        _ => "Obj".to_string(),
    }
}

pub fn mangle_generic_name(base: &str, args: &[Type]) -> String {
    let tags: Vec<String> = args.iter().map(type_mangle_tag).collect();
    format!("{}__{}", base, tags.join("_"))
}

#[derive(Clone, Debug, PartialEq)]
pub enum Literal {
    Int(i64),
    Float(f64),
    String(String),
    Bool(bool),
    Null,
}

#[derive(Clone, Debug, PartialEq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Ushr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug, PartialEq)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Clone, Debug, PartialEq)]
pub enum LogicalOp {
    And,
    Or,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractPolicy {
    Enforce,
    Observe,
    Guard,
    Quick,
    Ignore,
}

impl Default for ContractPolicy {
    fn default() -> Self {
        Self::Enforce
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ContractClause {
    pub cond: Expr,
    pub message: Option<String>,
    pub ret_binding: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum StringPart {
    Literal(String),
    Expr(Expr),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Literal(Literal),
    StringInterp(Vec<StringPart>),
    Ident(String),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Logical {
        op: LogicalOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
    },
    MemberAccess {
        object: Box<Expr>,
        member: String,
    },
    /// Null-safe property read: `obj?.member` -> `null` when `obj == null`
    SafeMemberAccess {
        object: Box<Expr>,
        member: String,
    },
    /// Null-safe method call: `obj?.method(args...)` -> `null` (or skips void call) when `obj == null`
    SafeCall {
        object: Box<Expr>,
        member: String,
        args: Vec<Expr>,
    },
    Borrow {
        is_mut: bool,
        expr: Box<Expr>,
    },
    Deref(Box<Expr>),
    ArrayLit(Vec<Expr>),
    ArrayAccess {
        array: Box<Expr>,
        index: Box<Expr>,
    },
    Cast {
        expr: Box<Expr>,
        target: Type,
    },
    /// Safe cast: `expr as? Target` -> instance if matching, else null
    SafeCast {
        expr: Box<Expr>,
        target: Type,
    },
    /// Runtime type check: `expr is Target` / `expr is not Target`
    IsType {
        expr: Box<Expr>,
        target: Type,
        negated: bool,
    },
    /// Null-coalescing: `left ?? right`
    NullCoalesce {
        left: Box<Expr>,
        right: Box<Expr>,
    },
    /// Ternary conditional expression: `cond ? then_expr : else_expr`
    Ternary {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    /// Fixed/sized array allocation: `[f32; 9]` or `[Object; n]`
    NewArray {
        elem_type: Type,
        size: Box<Expr>,
    },
    /// JVM class literal: `BlurDrawer.class` or `String.class`
    ClassLiteral(Type),
    Await(Box<Expr>),
    /// Postcondition state before call: `old(expr)`
    Old(Box<Expr>),
    /// Compile-time evaluated expression / encrypted string: `comptime <expr>`
    Comptime(Box<Expr>),
    /// Lightweight error constructor: `error.Name`
    Error(String),
    /// Error propagation operator: `try expr` (returns error early if error union failed)
    TryPropagate(Box<Expr>),
    /// Inline error union handler: `expr catch [|err|] fallback`
    CatchError {
        expr: Box<Expr>,
        err_var: Option<String>,
        fallback: Box<Expr>,
    },
    /// Compile-time dynamic field read inside `comptime for`: `obj.[field]`
    ComptimeFieldAccess {
        object: Box<Expr>,
        field_var: String,
    },
}

/// Element in a Rust 2024-style `if let` condition chain.
#[derive(Clone, Debug, PartialEq)]
pub enum IfCondPart {
    Expr(Expr),
    Let {
        name: String,
        explicit_type: Option<Type>,
        value: Expr,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Stmt {
    /// Python-style variable declaration/assignment: `x = 10` or `x: i32 = 10`
    Assign {
        target: String,
        explicit_type: Option<Type>,
        value: Expr,
    },
    /// Reassignment to member: `obj.field = value`
    MemberAssign {
        object: Expr,
        member: String,
        value: Expr,
    },
    /// Array element assignment: `arr[i] = value`
    ArrayAssign {
        array: Expr,
        index: Expr,
        value: Expr,
    },
    /// Expression statement (e.g. function call)
    Expr(Expr),
    /// Zig-style defer statement: guaranteed execution on scope exit
    Defer(Box<Stmt>),
    /// Zig-style errdefer statement: guaranteed execution only on error/exception exit
    ErrDefer(Box<Stmt>),
    /// Swift/Rust-style guard statement: condition
    Guard {
        cond: Expr,
        else_branch: Vec<Stmt>,
    },
    /// Guard with variable assignment: `guard val x = expr else: ...` or `guard x = expr else: ...`
    GuardLet {
        target: String,
        explicit_type: Option<Type>,
        value: Expr,
        else_branch: Vec<Stmt>,
    },
    /// Explicit exception throw statement
    Throw(Expr),
    /// Contextual receiver block: `with expr: ...`
    With {
        target: Expr,
        body: Vec<Stmt>,
    },
    /// Tuple/array destructuring declaration: `val (a, b) = expr`
    Destructure {
        names: Vec<String>,
        value: Expr,
    },
    /// If-else conditional
    If {
        cond: Expr,
        then_branch: Vec<Stmt>,
        else_branch: Option<Vec<Stmt>>,
    },
    /// While loop
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
    /// Range loop: `for i in start..end:`
    For {
        var: String,
        start: Expr,
        end: Expr,
        body: Vec<Stmt>,
    },
    /// Collection/array loop: `for item in collection:`
    ForEach {
        var: String,
        iterable: Expr,
        body: Vec<Stmt>,
    },
    /// Monitor synchronization block: `lock obj:`
    Lock {
        obj: Expr,
        body: Vec<Stmt>,
    },
    Break,
    Continue,
    /// Native ART try/catch block: `try: ... catch [e [as Exception]]: ...`
    TryCatch {
        try_body: Vec<Stmt>,
        catch_var: Option<String>,
        catch_type: Option<String>,
        catch_body: Vec<Stmt>,
    },
    /// Inline contract assertion: `assert cond[, "msg"]`
    ContractAssert {
        cond: Expr,
        message: Option<String>,
    },
    /// Return statement
    Return(Option<Expr>),
    /// Scoped statement block (used by `when` desugaring / structured blocks)
    Block(Vec<Stmt>),
    /// Scoped zero-GC arena allocator block: `arena <name>:`
    Arena {
        name: String,
        body: Vec<Stmt>,
    },
    /// Inline Dalvik ASM block: `asm:`
    Asm(Vec<String>),
    /// Rust 2024 `if let` chain: `if let a = f() and cond and let b = g(a): ... else: ...`
    IfChain {
        parts: Vec<IfCondPart>,
        then_branch: Vec<Stmt>,
        else_branch: Option<Vec<Stmt>>,
    },
    /// Compile-time unrolled loop over fields of a type: `comptime for f in fieldsOf(T):`
    ComptimeFor {
        var: String,
        target_type: String,
        body: Vec<Stmt>,
    },
    /// Metadata wrapper around desugared `when`/`match` for exhaustiveness checking
    ExhaustiveWhen {
        subject: Expr,
        covered_variants: Vec<String>,
        has_else: bool,
        desugared: Box<Stmt>,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Param {
    pub name: String,
    pub param_type: Type,
    pub default_value: Option<Expr>,
    pub is_consume: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadAffinity {
    MainThread,
    Worker,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FunctionDef {
    pub name: String,
    pub receiver: Option<Type>,
    pub params: Vec<Param>,
    pub return_type: Type,
    pub preconditions: Vec<ContractClause>,
    pub postconditions: Vec<ContractClause>,
    pub body: Vec<Stmt>,
    pub is_async: bool,
    pub is_static: bool,
    pub is_inline: bool,
    pub takes_self: bool,
    pub consumes_self: bool,
    pub thread_affinity: Option<ThreadAffinity>,
    pub deleted_reason: Option<String>,
    pub deprecated_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GlobalDef {
    pub name: String,
    pub var_type: Option<Type>,
    pub value: Expr,
    pub is_volatile: bool,
    pub is_const: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeDeclKind {
    Struct,
    Class,
    Object,
    Enum,
    ErrorSet,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PropertyDecl {
    pub name: String,
    pub backing_field: String,
    pub prop_type: Type,
    pub getter_name: String,
    pub setter_name: Option<String>,
    pub is_static: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EnumVariant {
    pub name: String,
    pub tag: i32,
    pub payload: Vec<Param>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FieldDecl {
    pub name: String,
    pub field_type: Type,
    pub default_value: Option<Expr>,
    pub is_static: bool,
    pub is_volatile: bool,
    pub is_const: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ConstructorDecl {
    pub params: Vec<Param>,
    pub body: Vec<Stmt>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TypeDecl {
    pub kind: TypeDeclKind,
    pub name: String,
    pub type_params: Vec<String>,
    /// Whether instances are managed without GC via BorrowChecker (true for `struct`)
    pub is_no_gc: bool,
    /// Unboxed value struct (pure registers in DEX, zero heap allocation)
    pub is_value: bool,
    /// Linear / noncopyable type (`linear struct` / `@noncopyable` / `~Copyable`): must be consumed
    pub is_linear: bool,
    /// Thread-safe value/object checked for Sendable field invariants (`@sendable`)
    pub is_sendable: bool,
    /// Variants for `enum` or `error` set
    pub variants: Vec<EnumVariant>,
    /// Invariants checked at method entry/exit
    pub invariants: Vec<Expr>,
    pub fields: Vec<FieldDecl>,
    pub properties: Vec<PropertyDecl>,
    pub static_init_stmts: Vec<Stmt>,
    pub constructors: Vec<ConstructorDecl>,
    pub methods: Vec<FunctionDef>,
    pub hooks: Vec<HookDef>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ImportSpec {
    pub path: String,
    pub alias: Option<String>,
    pub line: usize,
    pub col: usize,
}

impl ImportSpec {
    /// Local binding name introduced in module scope (`alias` if set, otherwise leaf class/package name).
    pub fn binding(&self) -> &str {
        if let Some(alias) = self.alias.as_deref() {
            return alias;
        }
        let trimmed = self.path.trim_start_matches('.');
        trimmed.rsplit('.').next().unwrap_or(trimmed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookPhase {
    Chain,
    Before,
    After,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HookDef {
    pub target_class: String,
    pub target_method: String,
    pub target_signature: Option<String>,
    pub priority: i32,
    pub phase: HookPhase,
    pub function: FunctionDef,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiKind {
    Panel,
    Menu,
    Screen,
    Dialog,
    Component,
}

impl UiKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            UiKind::Panel => "panel",
            UiKind::Menu => "menu",
            UiKind::Screen => "screen",
            UiKind::Dialog => "dialog",
            UiKind::Component => "component",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct UiProp {
    pub key: String,
    pub value: Expr,
    pub line: usize,
    pub col: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UiNode {
    pub widget: String,
    pub props: Vec<UiProp>,
    pub children: Vec<UiNode>,
    pub line: usize,
    pub col: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UiDecl {
    pub kind: UiKind,
    pub name: String,
    pub props: Vec<UiProp>,
    pub children: Vec<UiNode>,
    pub line: usize,
    pub col: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NativeFnSig {
    pub name: String,
    pub symbol: Option<String>,
    pub params: Vec<Param>,
    pub return_type: Type,
    pub line: usize,
    pub col: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NativeLibDecl {
    pub lib_path: String,
    pub alias: String,
    pub abi: String,
    pub functions: Vec<NativeFnSig>,
    pub line: usize,
    pub col: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TestDef {
    pub name: String,
    pub body: Vec<Stmt>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Module {
    pub name: String,
    pub package: Option<String>,
    pub module_class: Option<String>,
    pub imports: Vec<ImportSpec>,
    pub stub_hints: Vec<String>,
    pub globals: Vec<GlobalDef>,
    pub init_stmts: Vec<Stmt>,
    pub types: Vec<TypeDecl>,
    pub functions: Vec<FunctionDef>,
    pub hooks: Vec<HookDef>,
    pub ui_decls: Vec<UiDecl>,
    pub native_libs: Vec<NativeLibDecl>,
    pub tests: Vec<TestDef>,
    pub is_library: bool,
    pub source_dir: Option<std::path::PathBuf>,
}

/// Integer semantics shared by constant folding and the UI executor.
/// Only the left operand controls the width of shifts.
pub fn integer_binary(op: &BinaryOp, a: i64, b: i64, wide: bool) -> Option<Literal> {
    use BinaryOp::*;
    let shift = b as u32 & if wide { 63 } else { 31 };
    let n = match op {
        Eq => return Some(Literal::Bool(a == b)),
        Ne => return Some(Literal::Bool(a != b)),
        Lt => return Some(Literal::Bool(a < b)),
        Le => return Some(Literal::Bool(a <= b)),
        Gt => return Some(Literal::Bool(a > b)),
        Ge => return Some(Literal::Bool(a >= b)),
        Add => a.wrapping_add(b),
        Sub => a.wrapping_sub(b),
        Mul => a.wrapping_mul(b),
        Div | Mod if b == 0 => return None,
        Div => a.wrapping_div(b),
        Mod => a.wrapping_rem(b),
        And => a & b,
        Or => a | b,
        Xor => a ^ b,
        Shl => a.wrapping_shl(shift),
        Shr => a.wrapping_shr(shift),
        Ushr if wide => ((a as u64) >> shift) as i64,
        Ushr => ((a as u32) >> shift) as i64,
    };
    Some(Literal::Int(if wide { n } else { n as i32 as i64 }))
}
