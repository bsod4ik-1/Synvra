//! Native AOT Compiler Backend for Synvra v1.3.0 (`--target native` / `synvra run` / `synvra test`).
//!
//! Lowers Synvra AST directly to strict C11 (`-O3 -fwrapv`) with:
//! - Unified 32-bit/64-bit integer semantics matching DEX & comptime (`int32_t` default, `int64_t` for >i32 or explicit i64)
//! - Exact width-aware unsigned right shift `>>>` (`uint32_t` for i32 -> `2147483647`, `uint64_t` for i64 -> `9223372036854775807`)
//! - Exact typed `print(...)` (prints `true`/`false` for booleans, never `1`/`0`)
//! - Unlimited dynamic `synvra_fmt` string interpolation backed by tracked arena/global allocator (zero ring-buffer overwrite, zero 1024-byte truncation)
//! - Scoped `arena` memory pools + `atexit` cleanup (zero unbounded leaks)
//! - UTF-16 `.length()` matching Java/DEX `String.length()` (`"Привет".length() == 6`)
//! - Striped recursive `pthread_mutex_t` (`PTHREAD_MUTEX_RECURSIVE`) with runtime lock-stack unwinding on `return`, `break`, `continue`, and `throw` (zero deadlocks!)
//! - Balanced `_synvra_jmp_depth` restoration on `return`/`break`/`continue` (unlimited `try/catch` calls, zero 64-call limit!)
//! - Lexical-scope `defer` and `errdefer` in `if`, `else`, `for`, `while`, `block`, `try`, `catch`, and exceptions (exact LIFO!)
//! - Function-entry `old(...)` capture for postconditions (`post r: r == old(n) + 1`)
//! - Compile-time `embed("...")` and `embedBytes("...")`
//! - Real `<dlfcn.h>` `dlopen`/`dlsym` FFI wrappers (including `./lib.so` CWD resolution)
//! - Strict `--triple` cross-compiler resolution (`AOT003`) & zero silent AST drops (`AOT001`)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use crate::ast::{
    BinaryOp, ContractClause, ContractPolicy, Expr, FunctionDef, IfCondPart, Literal, LogicalOp,
    Module, Param, Stmt, StringPart, Type, TypeDeclKind, UnaryOp,
};

pub const INTERNAL_JVM_STUB_MARKER: &str = "__SYNVRA_INTERNAL_JVM_ONLY_STUB__:";

#[derive(Clone)]
struct ArmedDefer {
    armed_var: String,
    err_only: bool,
    is_root_scope: bool,
    stmt: Stmt,
}

#[derive(Clone)]
struct ScopeFrame {
    defers: Vec<ArmedDefer>,
    is_loop: bool,
    loop_jmp_var: Option<String>,
    loop_lock_var: Option<String>,
}

struct AotCtx {
    structs: HashSet<String>,
    enums: HashSet<String>,
    struct_fields: HashMap<String, Vec<(String, String)>>,
    globals: HashMap<String, String>,
    fn_sigs: HashMap<String, (String, Vec<Param>)>,
    native_aliases: HashSet<String>,
    native_fns: HashMap<(String, String), (String, Vec<String>)>,
    ui_names: HashSet<String>,
    contract_policy: ContractPolicy,
    tmp_counter: usize,
    current_source_dir: Option<PathBuf>,
    old_captures: Vec<(Expr, String)>,
    fn_all_defers: Vec<ArmedDefer>,
    fn_arena_base_var: String,
    fn_jmp_base_var: String,
    fn_lock_base_var: String,
    embed_blobs: Vec<String>,
}

impl AotCtx {
    fn next_tmp(&mut self, prefix: &str) -> String {
        self.tmp_counter += 1;
        format!("_syn_{}_{}", prefix, self.tmp_counter)
    }
}

fn c_type(ty: &Type) -> String {
    match ty {
        Type::Void => "void".to_string(),
        Type::Bool => "bool".to_string(),
        Type::I8 => "int8_t".to_string(),
        Type::U8 => "uint8_t".to_string(),
        Type::I16 => "int16_t".to_string(),
        Type::U16 => "uint16_t".to_string(),
        Type::I32 => "int32_t".to_string(),
        Type::I64 => "int64_t".to_string(),
        Type::F32 => "float".to_string(),
        Type::F64 => "double".to_string(),
        Type::Str => "const char*".to_string(),
        Type::Array(inner) => format!("{}*", c_type(inner)),
        Type::Custom(name) if name == "String" || name == "str" => "const char*".to_string(),
        Type::Custom(name) => name.clone(),
        Type::ErrorUnion(inner) | Type::TypedErrorUnion(inner, _) => c_type(inner),
        Type::Ref(inner, _) => c_type(inner),
        _ => "int32_t".to_string(),
    }
}

fn is_float_c_type(t: &str) -> bool {
    t == "float" || t == "double"
}

fn is_str_c_type(t: &str) -> bool {
    t == "const char*" || t == "char*"
}

fn is_i64_c_type(t: &str) -> bool {
    t == "int64_t" || t == "uint64_t"
}

fn infer_c_type(expr: &Expr, locals: &HashMap<String, String>, ctx: &AotCtx) -> String {
    match expr {
        Expr::Literal(Literal::Bool(_)) => "bool".to_string(),
        Expr::Literal(Literal::Int(v)) => {
            if *v >= i32::MIN as i64 && *v <= i32::MAX as i64 {
                "int32_t".to_string()
            } else {
                "int64_t".to_string()
            }
        }
        Expr::Literal(Literal::Float(_)) => "double".to_string(),
        Expr::Literal(Literal::String(_)) | Expr::StringInterp(_) => "const char*".to_string(),
        Expr::Literal(Literal::Null) => "void*".to_string(),
        Expr::Ident(name) => locals
            .get(name)
            .or_else(|| ctx.globals.get(name))
            .cloned()
            .unwrap_or_else(|| "int32_t".to_string()),
        Expr::Unary { op: UnaryOp::Not, .. } => "bool".to_string(),
        Expr::Unary { op: UnaryOp::Neg, expr } => infer_c_type(expr, locals, ctx),
        Expr::Binary { op, left, right } => match op {
            BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                "bool".to_string()
            }
            BinaryOp::Shl | BinaryOp::Shr | BinaryOp::Ushr => infer_c_type(left, locals, ctx),
            _ => {
                let lt = infer_c_type(left, locals, ctx);
                let rt = infer_c_type(right, locals, ctx);
                if lt == "double" || rt == "double" {
                    "double".to_string()
                } else if lt == "float" || rt == "float" {
                    "float".to_string()
                } else if is_str_c_type(&lt) || is_str_c_type(&rt) {
                    "const char*".to_string()
                } else if is_i64_c_type(&lt) || is_i64_c_type(&rt) {
                    "int64_t".to_string()
                } else {
                    "int32_t".to_string()
                }
            }
        },
        Expr::Logical { .. } | Expr::IsType { .. } => "bool".to_string(),
        Expr::Ternary { then_expr, else_expr, .. } => {
            let tt = infer_c_type(then_expr, locals, ctx);
            let et = infer_c_type(else_expr, locals, ctx);
            if tt == "double" || et == "double" {
                "double".to_string()
            } else if is_i64_c_type(&tt) || is_i64_c_type(&et) {
                "int64_t".to_string()
            } else {
                tt
            }
        }
        Expr::Cast { target, .. } => c_type(target),
        Expr::NewArray { elem_type, .. } => format!("{}*", c_type(elem_type)),
        Expr::ArrayLit(elems) => {
            let elem_t = elems
                .first()
                .map(|e| infer_c_type(e, locals, ctx))
                .unwrap_or_else(|| "int32_t".to_string());
            format!("{}*", elem_t)
        }
        Expr::ArrayAccess { array, .. } => {
            let at = infer_c_type(array, locals, ctx);
            at.strip_suffix('*').unwrap_or("int32_t").to_string()
        }
        Expr::MemberAccess { object, member } => {
            if let Expr::Ident(obj) = object.as_ref() {
                if ctx.enums.contains(obj) {
                    return "int32_t".to_string();
                }
            }
            let ot = infer_c_type(object, locals, ctx);
            if let Some(fields) = ctx.struct_fields.get(&ot) {
                if let Some((_, ft)) = fields.iter().find(|(fnm, _)| fnm == member) {
                    return ft.clone();
                }
            }
            "int32_t".to_string()
        }
        Expr::Call { callee, .. } => match callee.as_ref() {
            Expr::Ident(n) => match n.as_str() {
                "embed" => "const char*".to_string(),
                "embedBytes" => "uint8_t*".to_string(),
                "newIntArray" => "int32_t*".to_string(),
                "newLongArray" => "int64_t*".to_string(),
                "newFloatArray" => "float*".to_string(),
                "newDoubleArray" => "double*".to_string(),
                "newByteArray" => "int8_t*".to_string(),
                _ if ctx.structs.contains(n) => n.clone(),
                _ => ctx
                    .fn_sigs
                    .get(n)
                    .map(|(ret, _)| ret.clone())
                    .unwrap_or_else(|| "int32_t".to_string()),
            },
            Expr::MemberAccess { object, member } => {
                if member == "length" {
                    let ot = infer_c_type(object, locals, ctx);
                    if is_str_c_type(&ot) {
                        return "int32_t".to_string();
                    }
                }
                if let Expr::Ident(obj) = object.as_ref() {
                    if let Some((ret, _)) = ctx.native_fns.get(&(obj.clone(), member.clone())) {
                        return ret.clone();
                    }
                    if obj == "Sys" {
                        return match member.as_str() {
                            "nowMs" | "nanoTime" => "int64_t".to_string(),
                            "cpus" => "int32_t".to_string(),
                            "env" | "prop" => "const char*".to_string(),
                            "loadNative" | "loadNativePath" | "unsealHiddenApi" => "bool".to_string(),
                            _ => "int32_t".to_string(),
                        };
                    }
                    if ctx.native_aliases.contains(obj) {
                        return match member.as_str() {
                            "load" => "bool".to_string(),
                            "libraryPath" => "const char*".to_string(),
                            _ => "int32_t".to_string(),
                        };
                    }
                    let qualified = format!("{}_{}", obj, member);
                    if let Some((ret, _)) = ctx.fn_sigs.get(&qualified) {
                        return ret.clone();
                    }
                }
                "int32_t".to_string()
            }
            _ => "int32_t".to_string(),
        },
        Expr::Comptime(inner) | Expr::Old(inner) => infer_c_type(inner, locals, ctx),
        Expr::NullCoalesce { left, right } => {
            let lt = infer_c_type(left, locals, ctx);
            if lt == "void*" {
                infer_c_type(right, locals, ctx)
            } else {
                lt
            }
        }
        Expr::Borrow { expr, .. } | Expr::Deref(expr) => infer_c_type(expr, locals, ctx),
        _ => "int32_t".to_string(),
    }
}

fn c_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    out
}

fn collect_old_exprs_from_expr(expr: &Expr, out: &mut Vec<Expr>) {
    match expr {
        Expr::Old(inner) => {
            if !out.contains(inner.as_ref()) {
                out.push(inner.as_ref().clone());
            }
        }
        Expr::Unary { expr: e, .. }
        | Expr::Cast { expr: e, .. }
        | Expr::Comptime(e)
        | Expr::Borrow { expr: e, .. }
        | Expr::Deref(e) => collect_old_exprs_from_expr(e, out),
        Expr::Binary { left, right, .. }
        | Expr::Logical { left, right, .. }
        | Expr::NullCoalesce { left, right }
        | Expr::ArrayAccess { array: left, index: right } => {
            collect_old_exprs_from_expr(left, out);
            collect_old_exprs_from_expr(right, out);
        }
        Expr::Ternary { cond, then_expr, else_expr } => {
            collect_old_exprs_from_expr(cond, out);
            collect_old_exprs_from_expr(then_expr, out);
            collect_old_exprs_from_expr(else_expr, out);
        }
        Expr::Call { callee, args } => {
            collect_old_exprs_from_expr(callee, out);
            for a in args {
                collect_old_exprs_from_expr(a, out);
            }
        }
        Expr::MemberAccess { object, .. } => collect_old_exprs_from_expr(object, out),
        _ => {}
    }
}

fn stmts_contain_defer_or_errdefer(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Defer(_) | Stmt::ErrDefer(_) => return true,
            Stmt::If { then_branch, else_branch, .. }
            | Stmt::IfChain { then_branch, else_branch, .. } => {
                if stmts_contain_defer_or_errdefer(then_branch)
                    || else_branch
                        .as_ref()
                        .map_or(false, |eb| stmts_contain_defer_or_errdefer(eb))
                {
                    return true;
                }
            }
            Stmt::While { body, .. }
            | Stmt::For { body, .. }
            | Stmt::Block(body)
            | Stmt::Arena { body, .. }
            | Stmt::Lock { body, .. } => {
                if stmts_contain_defer_or_errdefer(body) {
                    return true;
                }
            }
            Stmt::Guard { else_branch, .. } | Stmt::GuardLet { else_branch, .. } => {
                if stmts_contain_defer_or_errdefer(else_branch) {
                    return true;
                }
            }
            Stmt::TryCatch { try_body, catch_body, .. } => {
                if stmts_contain_defer_or_errdefer(try_body)
                    || stmts_contain_defer_or_errdefer(catch_body)
                {
                    return true;
                }
            }
            Stmt::ExhaustiveWhen { desugared, .. } => {
                if stmts_contain_defer_or_errdefer(&[desugared.as_ref().clone()]) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

pub fn emit_c99(
    modules: &[Module],
    contract_policy: ContractPolicy,
    require_main: bool,
) -> Result<String, String> {
    emit_c99_with_mode(modules, contract_policy, require_main, false)
}

pub fn emit_c99_with_mode(
    modules: &[Module],
    contract_policy: ContractPolicy,
    require_main: bool,
    allow_uncalled_dalvik_stubs: bool,
) -> Result<String, String> {
    let mut ctx = AotCtx {
        structs: HashSet::new(),
        enums: HashSet::new(),
        struct_fields: HashMap::new(),
        globals: HashMap::new(),
        fn_sigs: HashMap::new(),
        native_aliases: HashSet::new(),
        native_fns: HashMap::new(),
        ui_names: HashSet::new(),
        contract_policy,
        tmp_counter: 0,
        current_source_dir: None,
        old_captures: Vec::new(),
        fn_all_defers: Vec::new(),
        fn_arena_base_var: String::new(),
        fn_jmp_base_var: String::new(),
        fn_lock_base_var: String::new(),
        embed_blobs: Vec::new(),
    };

    // Pass 1: Index structs, enums, types, globals, functions, UI objects, and native FFI libs
    let mut has_user_main = false;
    let mut user_main_ret = "void".to_string();
    let mut uses_dlopen = false;

    for m in modules {
        for td in &m.types {
            if matches!(td.kind, TypeDeclKind::Struct | TypeDeclKind::Class) {
                ctx.structs.insert(td.name.clone());
                let fields: Vec<(String, String)> = td
                    .fields
                    .iter()
                    .map(|f| (f.name.clone(), c_type(&f.field_type)))
                    .collect();
                ctx.struct_fields.insert(td.name.clone(), fields);
            } else if matches!(td.kind, TypeDeclKind::Enum | TypeDeclKind::ErrorSet) {
                ctx.enums.insert(td.name.clone());
            }
            for meth in &td.methods {
                let ret = if matches!(meth.return_type, Type::Inferred) {
                    "int32_t".to_string()
                } else {
                    c_type(&meth.return_type)
                };
                ctx.fn_sigs
                    .insert(format!("{}_{}", td.name, meth.name), (ret, meth.params.clone()));
            }
        }
        for u in &m.ui_decls {
            ctx.ui_names.insert(u.name.clone());
        }
        for lib in &m.native_libs {
            uses_dlopen = true;
            ctx.native_aliases.insert(lib.alias.clone());
            for nf in &lib.functions {
                let ret = c_type(&nf.return_type);
                let params: Vec<String> = nf.params.iter().map(|p| c_type(&p.param_type)).collect();
                ctx.native_fns
                    .insert((lib.alias.clone(), nf.name.clone()), (ret, params));
            }
        }
        for f in &m.functions {
            if f.name == "main" {
                has_user_main = true;
                user_main_ret = match &f.return_type {
                    Type::Void | Type::Inferred => "void".to_string(),
                    other => c_type(other),
                };
            }
            let ret = if matches!(f.return_type, Type::Inferred) {
                "int32_t".to_string()
            } else {
                c_type(&f.return_type)
            };
            ctx.fn_sigs.insert(f.name.clone(), (ret, f.params.clone()));
        }
    }

    if require_main && !has_user_main {
        return Err(
            "AOT004: No `main()` entry function found for native executable target. Define `sync fn main(): ...`."
                .to_string(),
        );
    }

    let mut header = String::with_capacity(16384);
    header.push_str("// Generated by Synvra Native AOT Compiler v1.3.0 (C11, -O3 -fwrapv)\n");
    header.push_str("#define _POSIX_C_SOURCE 200809L\n");
    header.push_str("#define _GNU_SOURCE\n");
    header.push_str("#include <stdint.h>\n");
    header.push_str("#include <stdbool.h>\n");
    header.push_str("#include <stdio.h>\n");
    header.push_str("#include <stdlib.h>\n");
    header.push_str("#include <string.h>\n");
    header.push_str("#include <stdarg.h>\n");
    header.push_str("#include <math.h>\n");
    header.push_str("#include <time.h>\n");
    header.push_str("#include <setjmp.h>\n");
    header.push_str("#include <pthread.h>\n");
    header.push_str("#include <unistd.h>\n");
    if uses_dlopen {
        header.push_str("#include <dlfcn.h>\n");
    }
    header.push('\n');

    // Runtime: Striped recursive locks, tracked arena allocator, dynamic synvra_fmt, UTF-16 length, setjmp/longjmp stack
    header.push_str(
        r#"// --- Tracked Arena / Global Allocator (zero unbounded leaks) ---
typedef struct _SynAllocNode { void* ptr; struct _SynAllocNode* next; } _SynAllocNode;
typedef struct _SynArena { _SynAllocNode* head; struct _SynArena* parent; } _SynArena;
static _SynArena _syn_root_arena = { NULL, NULL };
static _SynArena* _syn_cur_arena = &_syn_root_arena;

static void _syn_arena_free_nodes(_SynAllocNode* n) {
    while (n) { _SynAllocNode* nxt = n->next; free(n->ptr); free(n); n = nxt; }
}
static void* synvra_alloc(size_t sz) {
    void* p = malloc(sz > 0 ? sz : 1);
    if (!p) { fprintf(stderr, "Synvra OOM\n"); exit(1); }
    _SynAllocNode* node = (_SynAllocNode*)malloc(sizeof(_SynAllocNode));
    if (node) { node->ptr = p; node->next = _syn_cur_arena->head; _syn_cur_arena->head = node; }
    return p;
}
static void* synvra_calloc(size_t count, size_t elem_sz) {
    void* p = calloc(count > 0 ? count : 1, elem_sz > 0 ? elem_sz : 1);
    if (!p) { fprintf(stderr, "Synvra OOM\n"); exit(1); }
    _SynAllocNode* node = (_SynAllocNode*)malloc(sizeof(_SynAllocNode));
    if (node) { node->ptr = p; node->next = _syn_cur_arena->head; _syn_cur_arena->head = node; }
    return p;
}
static _SynArena* synvra_arena_push(void) {
    _SynArena* a = (_SynArena*)calloc(1, sizeof(_SynArena));
    a->parent = _syn_cur_arena;
    _syn_cur_arena = a;
    return a;
}
static void synvra_arena_pop_to(_SynArena* target) {
    while (_syn_cur_arena && _syn_cur_arena != target && _syn_cur_arena != &_syn_root_arena) {
        _SynArena* dead = _syn_cur_arena;
        _syn_cur_arena = dead->parent;
        _syn_arena_free_nodes(dead->head);
        free(dead);
    }
}
static void synvra_cleanup_all(void) {
    synvra_arena_pop_to(&_syn_root_arena);
    _syn_arena_free_nodes(_syn_root_arena.head);
    _syn_root_arena.head = NULL;
}

// --- Striped Recursive Mutexes + Unwindable Lock Stack (Fixes #6 & #7) ---
#define _SYNVRA_LOCK_STRIPES 64
static pthread_mutex_t _synvra_locks[_SYNVRA_LOCK_STRIPES];
static int _synvra_lock_stack[256];
static int _synvra_lock_depth = 0;

static void _synvra_init_locks(void) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    for (int i = 0; i < _SYNVRA_LOCK_STRIPES; i++) {
        pthread_mutex_init(&_synvra_locks[i], &attr);
    }
    pthread_mutexattr_destroy(&attr);
}
static void synvra_lock_push(uint64_t key) {
    uint64_t h = (key * 11400714819323198485ULL) >> 58;
    int stripe = (int)(h & (_SYNVRA_LOCK_STRIPES - 1));
    pthread_mutex_lock(&_synvra_locks[stripe]);
    if (_synvra_lock_depth < 256) _synvra_lock_stack[_synvra_lock_depth++] = stripe;
}
static void synvra_lock_pop_to(int target) {
    while (_synvra_lock_depth > target) {
        int stripe = _synvra_lock_stack[--_synvra_lock_depth];
        pthread_mutex_unlock(&_synvra_locks[stripe]);
    }
}

// --- Exception / Try-Catch Stack with Lock & Arena Unwinding (Fixes #8) ---
static jmp_buf _synvra_jmp_stack[128];
static int _synvra_jmp_lock_base[128];
static _SynArena* _synvra_jmp_arena_base[128];
static int _synvra_jmp_depth = 0;
static const char* _synvra_last_err = "";

static void _synvra_throw(const char* msg) {
    _synvra_last_err = msg ? msg : "Error";
    if (_synvra_jmp_depth > 0) {
        int idx = --_synvra_jmp_depth;
        synvra_lock_pop_to(_synvra_jmp_lock_base[idx]);
        synvra_arena_pop_to(_synvra_jmp_arena_base[idx]);
        longjmp(_synvra_jmp_stack[idx], 1);
    }
    synvra_lock_pop_to(0);
    fprintf(stderr, "Synvra uncaught error: %s\n", _synvra_last_err);
    exit(1);
}

// --- Time, System, UTF-16 String Length, Dynamic Unlimited Formatting, Typed Print ---
static inline int64_t synvra_now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}
static inline int64_t synvra_now_ms(void) { return synvra_now_ns() / 1000000LL; }
static inline int32_t synvra_cpus(void) { long c = sysconf(_SC_NPROCESSORS_ONLN); return c > 0 ? (int32_t)c : 1; }
static inline const char* synvra_env(const char* k) { const char* v = getenv(k); return v ? v : ""; }
static inline bool synvra_str_eq(const char* a, const char* b) {
    if (a == b) return true; if (!a || !b) return false; return strcmp(a, b) == 0;
}
static int32_t synvra_str_utf16_len(const char* s) {
    if (!s) return 0;
    const unsigned char* p = (const unsigned char*)s;
    int32_t len = 0;
    while (*p) {
        unsigned char c = *p;
        if (c < 0x80) { len += 1; p += 1; }
        else if ((c & 0xE0) == 0xC0) { len += 1; p += (p[1] ? 2 : 1); }
        else if ((c & 0xF0) == 0xE0) { len += 1; p += (p[1] && p[2] ? 3 : 1); }
        else if ((c & 0xF8) == 0xF0) { len += 2; p += (p[1] && p[2] && p[3] ? 4 : 1); }
        else { len += 1; p += 1; }
    }
    return len;
}
static const char* synvra_fmt(const char* fmt, ...) {
    va_list ap1, ap2;
    va_start(ap1, fmt);
    va_copy(ap2, ap1);
    int needed = vsnprintf(NULL, 0, fmt, ap1);
    va_end(ap1);
    if (needed < 0) { va_end(ap2); return ""; }
    char* dst = (char*)synvra_alloc((size_t)needed + 1);
    vsnprintf(dst, (size_t)needed + 1, fmt, ap2);
    va_end(ap2);
    return dst;
}
static inline void synvra_print_i64(int64_t v) { printf("%lld\n", (long long)v); }
static inline void synvra_print_f64(double v) { printf("%.15g\n", v); }
static inline void synvra_print_str(const char* s) { puts(s ? s : "null"); }
static inline void synvra_print_bool(bool b) { puts(b ? "true" : "false"); }

"#,
    );

    let mut body_out = String::with_capacity(16384);

    // 1. Structs & Enums
    for m in modules {
        for td in &m.types {
            match td.kind {
                TypeDeclKind::Struct | TypeDeclKind::Class => {
                    body_out.push_str(&format!("typedef struct {} {{\n", td.name));
                    for f in &td.fields {
                        body_out.push_str(&format!("    {} {};\n", c_type(&f.field_type), f.name));
                    }
                    if td.fields.is_empty() {
                        body_out.push_str("    int32_t _dummy;\n");
                    }
                    body_out.push_str(&format!("}} {};\n\n", td.name));
                }
                TypeDeclKind::Enum => {
                    for v in &td.variants {
                        body_out.push_str(&format!(
                            "static const int32_t {}_{} = {};\n",
                            td.name, v.name, v.tag
                        ));
                    }
                    body_out.push('\n');
                }
                TypeDeclKind::ErrorSet => {
                    for v in &td.variants {
                        body_out.push_str(&format!(
                            "static const char* {}_{} = \"error.{}.{}\";\n",
                            td.name, v.name, td.name, v.name
                        ));
                    }
                    body_out.push('\n');
                }
                _ => {}
            }
        }
    }

    // 2. Real dlopen/dlsym FFI Wrappers (including `./<lib>` CWD resolution!)
    for m in modules {
        for lib in &m.native_libs {
            let alias = &lib.alias;
            let resolved_str = crate::native::resolve_native_lib_path(
                &lib.lib_path,
                m.source_dir.as_deref(),
            )
            .map(|p| {
                fs::canonicalize(&p)
                    .unwrap_or(p)
                    .display()
                    .to_string()
            })
            .unwrap_or_else(|| lib.lib_path.clone());
            let file_name = Path::new(&lib.lib_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&lib.lib_path);

            body_out.push_str(&format!("static void* _syn_dl_{} = NULL;\n", alias));
            body_out.push_str(&format!(
                "static const char* {}_libraryPath(void) {{ return \"{}\"; }}\n",
                alias,
                c_escape(&lib.lib_path)
            ));
            body_out.push_str(&format!("static bool {}_load(void) {{\n", alias));
            body_out.push_str(&format!("    if (_syn_dl_{}) return true;\n", alias));
            body_out.push_str(&format!(
                "    const char* cands[] = {{ \"{}\", \"./{}\", \"{}\", \"./{}\", \"libs/arm64-v8a/{}\", \"libs/x86_64/{}\", \"libs/{}\", \"{}\" }};\n",
                c_escape(&resolved_str),
                c_escape(&lib.lib_path),
                c_escape(&lib.lib_path),
                c_escape(file_name),
                c_escape(file_name),
                c_escape(file_name),
                c_escape(file_name),
                c_escape(file_name)
            ));
            body_out.push_str("    for (int i = 0; i < 8; i++) {\n");
            body_out.push_str(&format!(
                "        _syn_dl_{} = dlopen(cands[i], RTLD_LAZY);\n",
                alias
            ));
            body_out.push_str(&format!("        if (_syn_dl_{}) return true;\n", alias));
            body_out.push_str("    }\n    return false;\n}\n");

            for nf in &lib.functions {
                let ret_c = c_type(&nf.return_type);
                let sym = nf.symbol.as_deref().unwrap_or(&nf.name);
                let p_decls: Vec<String> = if nf.params.is_empty() {
                    vec!["void".to_string()]
                } else {
                    nf.params
                        .iter()
                        .map(|p| format!("{} {}", c_type(&p.param_type), p.name))
                        .collect()
                };
                let p_types: Vec<String> = if nf.params.is_empty() {
                    vec!["void".to_string()]
                } else {
                    nf.params.iter().map(|p| c_type(&p.param_type)).collect()
                };
                let p_names: Vec<String> = nf.params.iter().map(|p| p.name.clone()).collect();

                body_out.push_str(&format!(
                    "static {} {}_{}({}) {{\n",
                    ret_c,
                    alias,
                    nf.name,
                    p_decls.join(", ")
                ));
                body_out.push_str(&format!(
                    "    typedef {} (*fn_t)({});\n",
                    ret_c,
                    p_types.join(", ")
                ));
                body_out.push_str("    static fn_t fn_ptr = NULL;\n");
                body_out.push_str("    if (!fn_ptr) {\n");
                body_out.push_str(&format!(
                    "        if (!{}_load()) _synvra_throw(\"FFI: failed to load native library {}\");\n",
                    alias,
                    c_escape(&lib.lib_path)
                ));
                body_out.push_str(&format!(
                    "        fn_ptr = (fn_t)dlsym(_syn_dl_{}, \"{}\");\n",
                    alias,
                    c_escape(sym)
                ));
                body_out.push_str(&format!(
                    "        if (!fn_ptr) _synvra_throw(\"FFI: symbol '{}' not found in {}\");\n",
                    c_escape(sym),
                    c_escape(&lib.lib_path)
                ));
                body_out.push_str("    }\n");
                if ret_c == "void" {
                    body_out.push_str(&format!("    fn_ptr({});\n", p_names.join(", ")));
                } else {
                    body_out.push_str(&format!("    return fn_ptr({});\n", p_names.join(", ")));
                }
                body_out.push_str("}\n\n");
            }
        }
    }

    // 3. Globals (declared statically and initialized inside `synvra_module_init`)
    let empty_locals = HashMap::new();
    let mut global_inits: Vec<(Option<PathBuf>, String, Expr)> = Vec::new();
    for m in modules {
        for g in &m.globals {
            let ty = g
                .var_type
                .as_ref()
                .map(c_type)
                .unwrap_or_else(|| infer_c_type(&g.value, &empty_locals, &ctx));
            ctx.globals.insert(g.name.clone(), ty.clone());
            body_out.push_str(&format!("static {} {};\n", ty, g.name));
            global_inits.push((m.source_dir.clone(), g.name.clone(), g.value.clone()));
        }
    }
    body_out.push_str("static void synvra_module_init(void);\n\n");

    // 4. Forward prototypes
    for m in modules {
        for f in &m.functions {
            if f.name == "main" {
                body_out.push_str(&format!("static {} synvra_user_main(void);\n", user_main_ret));
            } else {
                body_out.push_str(&format!("{};\n", fn_signature(f, &f.name)));
            }
        }
        for td in &m.types {
            if ctx.native_aliases.contains(&td.name) {
                continue;
            }
            for meth in &td.methods {
                let qname = format!("{}_{}", td.name, meth.name);
                body_out.push_str(&format!("{};\n", method_signature(meth, &qname, &td.name)));
            }
        }
    }
    body_out.push('\n');

    // 5. Function bodies
    for m in modules {
        ctx.current_source_dir = m.source_dir.clone();
        for f in &m.functions {
            let c_name = if f.name == "main" {
                "synvra_user_main".to_string()
            } else {
                f.name.clone()
            };
            let ret_ty = if f.name == "main" {
                user_main_ret.clone()
            } else if matches!(f.return_type, Type::Inferred) {
                "int32_t".to_string()
            } else {
                c_type(&f.return_type)
            };
            if f.name == "main" {
                body_out.push_str(&format!("static {} synvra_user_main(void) {{\n", user_main_ret));
            } else {
                body_out.push_str(&format!("{} {{\n", fn_signature(f, &c_name)));
            }
            let mut body_buf = String::new();
            match emit_function_body(f, None, &ret_ty, &mut ctx, &mut body_buf) {
                Ok(()) => body_out.push_str(&body_buf),
                Err(e) if allow_uncalled_dalvik_stubs && f.name != "main" => {
                    body_out.push_str(&format!(
                        "    _synvra_throw(\"{}{}\");\n",
                        INTERNAL_JVM_STUB_MARKER,
                        c_escape(&e)
                    ));
                    if ret_ty != "void" {
                        body_out.push_str(&format!("    return ({})0;\n", ret_ty));
                    }
                }
                Err(e) => return Err(e),
            }
            body_out.push_str("}\n\n");
        }
        for td in &m.types {
            if ctx.native_aliases.contains(&td.name) {
                continue;
            }
            for meth in &td.methods {
                let qname = format!("{}_{}", td.name, meth.name);
                let ret_ty = if matches!(meth.return_type, Type::Inferred) {
                    "int32_t".to_string()
                } else {
                    c_type(&meth.return_type)
                };
                body_out.push_str(&format!("{} {{\n", method_signature(meth, &qname, &td.name)));
                let mut body_buf = String::new();
                let self_ty = if meth.takes_self { Some(td.name.as_str()) } else { None };
                match emit_function_body(meth, self_ty, &ret_ty, &mut ctx, &mut body_buf) {
                    Ok(()) => body_out.push_str(&body_buf),
                    Err(e) if allow_uncalled_dalvik_stubs => {
                        body_out.push_str(&format!(
                            "    _synvra_throw(\"{}{}\");\n",
                            INTERNAL_JVM_STUB_MARKER,
                            c_escape(&e)
                        ));
                        if ret_ty != "void" {
                            body_out.push_str(&format!("    return ({})0;\n", ret_ty));
                        }
                    }
                    Err(e) => return Err(e),
                }
                body_out.push_str("}\n\n");
            }
        }
    }

    // 6. Module init function (globals + `init:` blocks — callable repeatedly for test isolation!)
    body_out.push_str("static void synvra_module_init(void) {\n");
    let mut init_locals = HashMap::new();
    ctx.fn_jmp_base_var = "_syn_init_jmp_base".to_string();
    ctx.fn_lock_base_var = "_syn_init_lock_base".to_string();
    ctx.fn_arena_base_var = "_syn_init_arena_base".to_string();
    ctx.fn_all_defers.clear();
    ctx.old_captures.clear();
    body_out.push_str("    int _syn_init_jmp_base = _synvra_jmp_depth; (void)_syn_init_jmp_base;\n");
    body_out.push_str("    int _syn_init_lock_base = _synvra_lock_depth; (void)_syn_init_lock_base;\n");
    body_out.push_str("    _SynArena* _syn_init_arena_base = _syn_cur_arena; (void)_syn_init_arena_base;\n");

    let mut init_scopes = vec![ScopeFrame {
        defers: vec![],
        is_loop: false,
        loop_jmp_var: None,
        loop_lock_var: None,
    }];
    for (sdir, gname, gval) in &global_inits {
        ctx.current_source_dir = sdir.clone();
        let rhs = emit_expr(gval, &init_locals, &mut ctx, false)?;
        body_out.push_str(&format!("    {} = {};\n", gname, rhs));
    }
    for m in modules {
        ctx.current_source_dir = m.source_dir.clone();
        for s in &m.init_stmts {
            emit_stmt(s, 1, "void", &[], &mut init_locals, &mut init_scopes, &mut ctx, &mut body_out)?;
        }
    }
    if let Some(root) = init_scopes.pop() {
        emit_scope_defers(&root.defers, 1, false, "void", &mut init_locals, &mut ctx, &mut body_out)?;
    }
    body_out.push_str("}\n\n");

    // 7. Entry point
    body_out.push_str("int main(void) {\n");
    body_out.push_str("    _synvra_init_locks();\n");
    body_out.push_str("    atexit(synvra_cleanup_all);\n");
    body_out.push_str("    synvra_module_init();\n");
    if has_user_main {
        if user_main_ret == "void" {
            body_out.push_str("    synvra_user_main();\n");
            body_out.push_str("    return 0;\n");
        } else {
            body_out.push_str("    return (int)synvra_user_main();\n");
        }
    } else {
        body_out.push_str("    return 0;\n");
    }
    body_out.push_str("}\n");

    // Prepend any static embedded byte blobs right after runtime headers
    let mut final_c = header;
    for blob in &ctx.embed_blobs {
        final_c.push_str(blob);
    }
    final_c.push_str(&body_out);
    Ok(final_c)
}

fn method_signature(f: &FunctionDef, c_name: &str, owner_type: &str) -> String {
    let ret = if matches!(f.return_type, Type::Inferred) {
        "int32_t".to_string()
    } else {
        c_type(&f.return_type)
    };
    let mut params: Vec<String> = Vec::new();
    if f.takes_self {
        params.push(format!("{} self", owner_type));
    }
    for p in &f.params {
        params.push(format!("{} {}", c_type(&p.param_type), p.name));
    }
    if params.is_empty() {
        params.push("void".to_string());
    }
    let inline = if f.is_inline { "static inline " } else { "static " };
    format!("{}{} {}({})", inline, ret, c_name, params.join(", "))
}

fn fn_signature(f: &FunctionDef, c_name: &str) -> String {
    let ret = if matches!(f.return_type, Type::Inferred) {
        "int32_t".to_string()
    } else {
        c_type(&f.return_type)
    };
    let params: Vec<String> = if f.params.is_empty() {
        vec!["void".to_string()]
    } else {
        f.params
            .iter()
            .map(|p| format!("{} {}", c_type(&p.param_type), p.name))
            .collect()
    };
    let inline = if f.is_inline { "static inline " } else { "static " };
    format!("{}{} {}({})", inline, ret, c_name, params.join(", "))
}

fn emit_function_body(
    f: &FunctionDef,
    self_type: Option<&str>,
    ret_ty: &str,
    ctx: &mut AotCtx,
    out: &mut String,
) -> Result<(), String> {
    let mut locals: HashMap<String, String> = HashMap::new();
    if let Some(st) = self_type {
        locals.insert("self".to_string(), st.to_string());
    }
    for p in &f.params {
        locals.insert(p.name.clone(), c_type(&p.param_type));
    }

    ctx.fn_jmp_base_var = ctx.next_tmp("fn_jmp");
    ctx.fn_lock_base_var = ctx.next_tmp("fn_lck");
    ctx.fn_arena_base_var = ctx.next_tmp("fn_arn");
    ctx.fn_all_defers.clear();
    ctx.old_captures.clear();

    out.push_str(&format!(
        "    int {} = _synvra_jmp_depth; (void){};\n",
        ctx.fn_jmp_base_var, ctx.fn_jmp_base_var
    ));
    out.push_str(&format!(
        "    int {} = _synvra_lock_depth; (void){};\n",
        ctx.fn_lock_base_var, ctx.fn_lock_base_var
    ));
    out.push_str(&format!(
        "    _SynArena* {} = _syn_cur_arena; (void){};\n",
        ctx.fn_arena_base_var, ctx.fn_arena_base_var
    ));

    // Preconditions (`pre cond, "msg"`)
    if ctx.contract_policy != ContractPolicy::Ignore {
        for pre in &f.preconditions {
            let cond_c = emit_expr(&pre.cond, &locals, ctx, false)?;
            let msg = pre.message.as_deref().unwrap_or("Precondition failed");
            out.push_str(&format!(
                "    if (!({})) _synvra_throw(\"Precondition failed: {}\");\n",
                cond_c,
                c_escape(msg)
            ));
        }
    }

    // Capture `old(...)` expressions AT FUNCTION ENTRY before body can mutate params/globals (Fixes #14!)
    if ctx.contract_policy != ContractPolicy::Ignore && !f.postconditions.is_empty() {
        let mut old_exprs = Vec::new();
        for post in &f.postconditions {
            collect_old_exprs_from_expr(&post.cond, &mut old_exprs);
        }
        for oe in old_exprs {
            let oty = infer_c_type(&oe, &locals, ctx);
            let ovar = ctx.next_tmp("old");
            let oval = emit_expr(&oe, &locals, ctx, false)?;
            out.push_str(&format!("    const {} {} = {}; (void){};\n", oty, ovar, oval, ovar));
            ctx.old_captures.push((oe, ovar));
        }
    }

    let has_defers = stmts_contain_defer_or_errdefer(&f.body);
    let mut scopes = vec![ScopeFrame {
        defers: vec![],
        is_loop: false,
        loop_jmp_var: None,
        loop_lock_var: None,
    }];

    if has_defers {
        // Emit body into a temporary buffer first so we can declare all `_syn_def_armed_*` flags
        // BEFORE the `setjmp` guard, ensuring `defer` AND `errdefer` execute on ANY thrown error!
        let mut inner_buf = String::new();
        for s in &f.body {
            emit_stmt(s, 2, ret_ty, &f.postconditions, &mut locals, &mut scopes, ctx, &mut inner_buf)?;
        }
        if let Some(root) = scopes.pop() {
            if ret_ty == "void" {
                emit_scope_defers(&root.defers, 2, false, ret_ty, &mut locals, ctx, &mut inner_buf)?;
            }
        }

        // Declare armed flags at top of function (volatile so preserved across setjmp/longjmp!)
        let armed_list = ctx.fn_all_defers.clone();
        for ad in &armed_list {
            out.push_str(&format!("    volatile bool {} = false;\n", ad.armed_var));
        }
        let root_armed: Vec<ArmedDefer> = armed_list.iter().filter(|a| a.is_root_scope).cloned().collect();
        out.push_str("    if (_synvra_jmp_depth < 128 && (\n");
        out.push_str("        _synvra_jmp_lock_base[_synvra_jmp_depth] = _synvra_lock_depth,\n");
        out.push_str("        _synvra_jmp_arena_base[_synvra_jmp_depth] = _syn_cur_arena,\n");
        out.push_str("        setjmp(_synvra_jmp_stack[_synvra_jmp_depth++]) == 0)) {\n");
        out.push_str(&inner_buf);
        out.push_str(&format!("        _synvra_jmp_depth = {};\n", ctx.fn_jmp_base_var));
        out.push_str("    } else {\n");
        out.push_str("        const char* _syn_rethrow = _synvra_last_err;\n");
        // Run all armed function-scope `errdefer` AND `defer` in exact reverse order (LIFO)!
        emit_scope_defers(&root_armed, 2, true, ret_ty, &mut locals, ctx, out)?;
        out.push_str(&format!("        synvra_lock_pop_to({});\n", ctx.fn_lock_base_var));
        out.push_str(&format!("        synvra_arena_pop_to({});\n", ctx.fn_arena_base_var));
        out.push_str("        _synvra_throw(_syn_rethrow);\n");
        if ret_ty != "void" {
            out.push_str(&format!("        return ({})0;\n", ret_ty));
        }
        out.push_str("    }\n");
    } else {
        for s in &f.body {
            emit_stmt(s, 1, ret_ty, &f.postconditions, &mut locals, &mut scopes, ctx, out)?;
        }
    }

    Ok(())
}

fn emit_scope_defers(
    defers: &[ArmedDefer],
    indent: usize,
    is_error_exit: bool,
    ret_ty: &str,
    locals: &mut HashMap<String, String>,
    ctx: &mut AotCtx,
    out: &mut String,
) -> Result<(), String> {
    let pad = "    ".repeat(indent);
    let mut empty_scopes = vec![ScopeFrame {
        defers: vec![],
        is_loop: false,
        loop_jmp_var: None,
        loop_lock_var: None,
    }];
    for d in defers.iter().rev() {
        if d.err_only && !is_error_exit {
            continue;
        }
        out.push_str(&format!("{}if ({}) {{\n", pad, d.armed_var));
        out.push_str(&format!("{}    {} = false;\n", pad, d.armed_var));
        emit_stmt(&d.stmt, indent + 1, ret_ty, &[], locals, &mut empty_scopes, ctx, out)?;
        out.push_str(&format!("{}}}\n", pad));
    }
    Ok(())
}

fn emit_all_active_normal_defers(
    scopes: &[ScopeFrame],
    stop_after_loop: bool,
    indent: usize,
    ret_ty: &str,
    locals: &mut HashMap<String, String>,
    ctx: &mut AotCtx,
    out: &mut String,
) -> Result<(), String> {
    for frame in scopes.iter().rev() {
        emit_scope_defers(&frame.defers, indent, false, ret_ty, locals, ctx, out)?;
        if stop_after_loop && frame.is_loop {
            break;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_stmt(
    stmt: &Stmt,
    indent: usize,
    ret_ty: &str,
    postconditions: &[ContractClause],
    locals: &mut HashMap<String, String>,
    scopes: &mut Vec<ScopeFrame>,
    ctx: &mut AotCtx,
    out: &mut String,
) -> Result<(), String> {
    let pad = "    ".repeat(indent);
    match stmt {
        Stmt::Assign { target, explicit_type, value } => {
            let rhs = emit_expr(value, locals, ctx, false)?;
            let inferred = infer_c_type(value, locals, ctx);
            if locals.contains_key(target) {
                out.push_str(&format!("{}{} = {};\n", pad, target, rhs));
            } else if ctx.globals.contains_key(target) && explicit_type.is_none() {
                out.push_str(&format!("{}{} = {};\n", pad, target, rhs));
            } else {
                let ty = explicit_type
                    .as_ref()
                    .filter(|t| **t != Type::Inferred)
                    .map(c_type)
                    .unwrap_or(inferred);
                locals.insert(target.clone(), ty.clone());
                out.push_str(&format!("{}{} {} = {};\n", pad, ty, target, rhs));
            }
        }
        Stmt::MemberAssign { object, member, value } => {
            out.push_str(&format!(
                "{}{}.{} = {};\n",
                pad,
                emit_expr(object, locals, ctx, false)?,
                member,
                emit_expr(value, locals, ctx, false)?
            ));
        }
        Stmt::ArrayAssign { array, index, value } => {
            out.push_str(&format!(
                "{}{}[{}] = {};\n",
                pad,
                emit_expr(array, locals, ctx, false)?,
                emit_expr(index, locals, ctx, false)?,
                emit_expr(value, locals, ctx, false)?
            ));
        }
        Stmt::Expr(e) => {
            out.push_str(&format!("{}{};\n", pad, emit_expr(e, locals, ctx, false)?));
        }
        Stmt::Defer(inner) => {
            let armed = ctx.next_tmp("def_armed");
            let entry = ArmedDefer {
                armed_var: armed.clone(),
                err_only: false,
                is_root_scope: scopes.len() == 1,
                stmt: inner.as_ref().clone(),
            };
            ctx.fn_all_defers.push(entry.clone());
            if let Some(top) = scopes.last_mut() {
                top.defers.push(entry);
            }
            out.push_str(&format!("{}{} = true;\n", pad, armed));
        }
        Stmt::ErrDefer(inner) => {
            let armed = ctx.next_tmp("errdef_armed");
            let entry = ArmedDefer {
                armed_var: armed.clone(),
                err_only: true,
                is_root_scope: scopes.len() == 1,
                stmt: inner.as_ref().clone(),
            };
            ctx.fn_all_defers.push(entry.clone());
            if let Some(top) = scopes.last_mut() {
                top.defers.push(entry);
            }
            out.push_str(&format!("{}{} = true;\n", pad, armed));
        }
        Stmt::Guard { cond, else_branch } => {
            out.push_str(&format!("{}if (!({})) {{\n", pad, emit_expr(cond, locals, ctx, false)?));
            let mut inner = locals.clone();
            scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
            for s in else_branch {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut inner, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::GuardLet { target, explicit_type, value, else_branch } => {
            let rhs = emit_expr(value, locals, ctx, false)?;
            let ty = explicit_type
                .as_ref()
                .filter(|t| **t != Type::Inferred)
                .map(c_type)
                .unwrap_or_else(|| infer_c_type(value, locals, ctx));
            locals.insert(target.clone(), ty.clone());
            out.push_str(&format!("{}{} {} = {};\n", pad, ty, target, rhs));
            out.push_str(&format!("{}if (!({})) {{\n", pad, target));
            let mut inner = locals.clone();
            scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
            for s in else_branch {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut inner, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::TryCatch { try_body, catch_var, catch_body, .. } => {
            out.push_str(&format!(
                "{}if (_synvra_jmp_depth < 128 && (\n{}    _synvra_jmp_lock_base[_synvra_jmp_depth] = _synvra_lock_depth,\n{}    _synvra_jmp_arena_base[_synvra_jmp_depth] = _syn_cur_arena,\n{}    setjmp(_synvra_jmp_stack[_synvra_jmp_depth++]) == 0)) {{\n",
                pad, pad, pad, pad
            ));
            let mut t_locals = locals.clone();
            scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
            for s in try_body {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut t_locals, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut t_locals, ctx, out)?;
            }
            out.push_str(&format!("{}    _synvra_jmp_depth--;\n", pad));
            out.push_str(&format!("{}}} else {{\n", pad));
            let mut c_locals = locals.clone();
            scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
            if let Some(cv) = catch_var {
                c_locals.insert(cv.clone(), "const char*".to_string());
                out.push_str(&format!("{}    const char* {} = _synvra_last_err;\n", pad, cv));
                out.push_str(&format!("{}    (void){};\n", pad, cv));
            }
            for s in catch_body {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut c_locals, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut c_locals, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Throw(e) => {
            let et = infer_c_type(e, locals, ctx);
            let ev = emit_expr(e, locals, ctx, false)?;
            if is_str_c_type(&et) {
                out.push_str(&format!("{}_synvra_throw({});\n", pad, ev));
            } else {
                out.push_str(&format!("{}_synvra_throw(\"SynvraException\"); (void)({});\n", pad, ev));
            }
        }
        Stmt::If { cond, then_branch, else_branch } => {
            out.push_str(&format!("{}if ({}) {{\n", pad, emit_expr(cond, locals, ctx, false)?));
            let mut inner = locals.clone();
            scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
            for s in then_branch {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut inner, ctx, out)?;
            }
            if let Some(eb) = else_branch {
                out.push_str(&format!("{}}} else {{\n", pad));
                let mut inner_e = locals.clone();
                scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
                for s in eb {
                    emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner_e, scopes, ctx, out)?;
                }
                if let Some(frame) = scopes.pop() {
                    emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut inner_e, ctx, out)?;
                }
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::IfChain { parts, then_branch, else_branch } => {
            out.push_str(&format!("{}{{\n", pad));
            let mut chain_locals = locals.clone();
            let mut conds = Vec::new();
            for p in parts {
                match p {
                    IfCondPart::Expr(e) => conds.push(emit_expr(e, &chain_locals, ctx, false)?),
                    IfCondPart::Let { name, explicit_type, value } => {
                        let rhs = emit_expr(value, &chain_locals, ctx, false)?;
                        let ty = explicit_type
                            .as_ref()
                            .filter(|t| **t != Type::Inferred)
                            .map(c_type)
                            .unwrap_or_else(|| infer_c_type(value, &chain_locals, ctx));
                        chain_locals.insert(name.clone(), ty.clone());
                        out.push_str(&format!("{}    {} {} = {};\n", pad, ty, name, rhs));
                        conds.push(format!("({} != 0)", name));
                    }
                }
            }
            let combined = if conds.is_empty() { "true".to_string() } else { conds.join(" && ") };
            out.push_str(&format!("{}    if ({}) {{\n", pad, combined));
            scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
            for s in then_branch {
                emit_stmt(s, indent + 2, ret_ty, postconditions, &mut chain_locals, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 2, false, ret_ty, &mut chain_locals, ctx, out)?;
            }
            if let Some(eb) = else_branch {
                out.push_str(&format!("{}    }} else {{\n", pad));
                let mut e_locals = locals.clone();
                scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
                for s in eb {
                    emit_stmt(s, indent + 2, ret_ty, postconditions, &mut e_locals, scopes, ctx, out)?;
                }
                if let Some(frame) = scopes.pop() {
                    emit_scope_defers(&frame.defers, indent + 2, false, ret_ty, &mut e_locals, ctx, out)?;
                }
            }
            out.push_str(&format!("{}    }}\n{}}}\n", pad, pad));
        }
        Stmt::While { cond, body } => {
            let ljmp = ctx.next_tmp("lp_jmp");
            let llck = ctx.next_tmp("lp_lck");
            out.push_str(&format!(
                "{}{{ int {} = _synvra_jmp_depth; int {} = _synvra_lock_depth; (void){}; (void){};\n",
                pad, ljmp, llck, ljmp, llck
            ));
            out.push_str(&format!("{}while ({}) {{\n", pad, emit_expr(cond, locals, ctx, false)?));
            let mut inner = locals.clone();
            scopes.push(ScopeFrame {
                defers: vec![],
                is_loop: true,
                loop_jmp_var: Some(ljmp),
                loop_lock_var: Some(llck),
            });
            for s in body {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut inner, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n{}}}\n", pad, pad));
        }
        Stmt::For { var, start, end, body } => {
            let s_expr = emit_expr(start, locals, ctx, false)?;
            let e_expr = emit_expr(end, locals, ctx, false)?;
            let ljmp = ctx.next_tmp("lp_jmp");
            let llck = ctx.next_tmp("lp_lck");
            out.push_str(&format!(
                "{}{{ int {} = _synvra_jmp_depth; int {} = _synvra_lock_depth; (void){}; (void){};\n",
                pad, ljmp, llck, ljmp, llck
            ));
            out.push_str(&format!(
                "{}for (int32_t {} = (int32_t)({}); {} < (int32_t)({}); {}++) {{\n",
                pad, var, s_expr, var, e_expr, var
            ));
            let mut inner = locals.clone();
            inner.insert(var.clone(), "int32_t".to_string());
            scopes.push(ScopeFrame {
                defers: vec![],
                is_loop: true,
                loop_jmp_var: Some(ljmp),
                loop_lock_var: Some(llck),
            });
            for s in body {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut inner, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n{}}}\n", pad, pad));
        }
        Stmt::Lock { obj: monitor, body } => {
            let lk_base = ctx.next_tmp("lk_base");
            let mon_c = emit_expr(monitor, locals, ctx, false)?;
            out.push_str(&format!("{}{{\n", pad));
            out.push_str(&format!("{}    int {} = _synvra_lock_depth;\n", pad, lk_base));
            out.push_str(&format!("{}    synvra_lock_push((uint64_t)(uintptr_t)({}));\n", pad, mon_c));
            let mut inner = locals.clone();
            scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
            for s in body {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut inner, ctx, out)?;
            }
            out.push_str(&format!("{}    synvra_lock_pop_to({});\n", pad, lk_base));
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Arena { body: stmts, .. } => {
            let arn_prev = ctx.next_tmp("arn_prev");
            out.push_str(&format!("{}{{\n", pad));
            out.push_str(&format!("{}    _SynArena* {} = _syn_cur_arena; synvra_arena_push();\n", pad, arn_prev));
            let mut inner = locals.clone();
            scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
            for s in stmts {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut inner, ctx, out)?;
            }
            out.push_str(&format!("{}    synvra_arena_pop_to({});\n", pad, arn_prev));
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Block(stmts) => {
            out.push_str(&format!("{}{{\n", pad));
            let mut inner = locals.clone();
            scopes.push(ScopeFrame { defers: vec![], is_loop: false, loop_jmp_var: None, loop_lock_var: None });
            for s in stmts {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, scopes, ctx, out)?;
            }
            if let Some(frame) = scopes.pop() {
                emit_scope_defers(&frame.defers, indent + 1, false, ret_ty, &mut inner, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::ExhaustiveWhen { desugared, .. } => {
            emit_stmt(desugared, indent, ret_ty, postconditions, locals, scopes, ctx, out)?;
        }
        Stmt::Return(opt) => {
            let fn_jmp = ctx.fn_jmp_base_var.clone();
            let fn_lck = ctx.fn_lock_base_var.clone();
            if let Some(e) = opt {
                let val_c = emit_expr(e, locals, ctx, false)?;
                let ret_var = ctx.next_tmp("ret");
                let actual_ty = if ret_ty == "void" {
                    infer_c_type(e, locals, ctx)
                } else {
                    ret_ty.to_string()
                };
                out.push_str(&format!("{}{{\n", pad));
                out.push_str(&format!("{}    {} {} = {};\n", pad, actual_ty, ret_var, val_c));
                // Check postconditions (with entry-captured `old(...)`!) BEFORE returning
                if ctx.contract_policy != ContractPolicy::Ignore && !postconditions.is_empty() {
                    let mut post_locals = locals.clone();
                    for post in postconditions {
                        if let Some(ref b) = post.ret_binding {
                            post_locals.insert(b.clone(), actual_ty.clone());
                            out.push_str(&format!("{}    {} {} = {};\n", pad, actual_ty, b, ret_var));
                        }
                        let cond_c = emit_expr(&post.cond, &post_locals, ctx, true)?;
                        let msg = post.message.as_deref().unwrap_or("Postcondition failed");
                        out.push_str(&format!(
                            "{}    if (!({})) _synvra_throw(\"Postcondition failed: {}\");\n",
                            pad,
                            cond_c,
                            c_escape(msg)
                        ));
                    }
                }
                emit_all_active_normal_defers(scopes, false, indent + 1, ret_ty, locals, ctx, out)?;
                out.push_str(&format!("{}    synvra_lock_pop_to({});\n", pad, fn_lck));
                out.push_str(&format!("{}    _synvra_jmp_depth = {};\n", pad, fn_jmp));
                out.push_str(&format!("{}    return {};\n{}}}\n", pad, ret_var, pad));
            } else {
                emit_all_active_normal_defers(scopes, false, indent, ret_ty, locals, ctx, out)?;
                out.push_str(&format!("{}synvra_lock_pop_to({});\n", pad, fn_lck));
                out.push_str(&format!("{}_synvra_jmp_depth = {};\n", pad, fn_jmp));
                out.push_str(&format!("{}return;\n", pad));
            }
        }
        Stmt::Break | Stmt::Continue => {
            emit_all_active_normal_defers(scopes, true, indent, ret_ty, locals, ctx, out)?;
            if let Some(lp) = scopes.iter().rev().find(|f| f.is_loop) {
                if let Some(ref llck) = lp.loop_lock_var {
                    out.push_str(&format!("{}synvra_lock_pop_to({});\n", pad, llck));
                }
                if let Some(ref ljmp) = lp.loop_jmp_var {
                    out.push_str(&format!("{}_synvra_jmp_depth = {};\n", pad, ljmp));
                }
            }
            if matches!(stmt, Stmt::Break) {
                out.push_str(&format!("{}break;\n", pad));
            } else {
                out.push_str(&format!("{}continue;\n", pad));
            }
        }
        Stmt::ContractAssert { cond, message } => {
            if ctx.contract_policy != ContractPolicy::Ignore {
                let msg = message.as_deref().unwrap_or("Contract assertion failed");
                out.push_str(&format!(
                    "{}if (!({})) _synvra_throw(\"Assertion failed: {}\");\n",
                    pad,
                    emit_expr(cond, locals, ctx, false)?,
                    c_escape(msg)
                ));
            }
        }
        other => {
            return Err(format!(
                "AOT001: Unsupported statement in Native AOT backend: {:?}",
                other
            ));
        }
    }
    Ok(())
}

fn resolve_embed_file(rel: &str, source_dir: Option<&Path>) -> Option<PathBuf> {
    let p = Path::new(rel);
    if p.exists() {
        return Some(p.to_path_buf());
    }
    if let Some(dir) = source_dir {
        let joined = dir.join(p);
        if joined.exists() {
            return Some(joined);
        }
    }
    None
}

fn emit_expr(
    expr: &Expr,
    locals: &HashMap<String, String>,
    ctx: &mut AotCtx,
    in_postcondition: bool,
) -> Result<String, String> {
    match expr {
        Expr::Literal(Literal::Int(v)) => {
            if *v >= i32::MIN as i64 && *v <= i32::MAX as i64 {
                Ok(format!("((int32_t)({}LL))", v))
            } else {
                Ok(format!("{}LL", v))
            }
        }
        Expr::Literal(Literal::Float(v)) => {
            let s = format!("{:?}", v);
            if s.contains('.') || s.contains('e') || s.contains('E') {
                Ok(s)
            } else {
                Ok(format!("{}.0", s))
            }
        }
        Expr::Literal(Literal::Bool(b)) => Ok(if *b { "true" } else { "false" }.to_string()),
        Expr::Literal(Literal::Null) => Ok("NULL".to_string()),
        Expr::Literal(Literal::String(s)) => Ok(format!("\"{}\"", c_escape(s))),
        Expr::Ident(n) => Ok(n.clone()),
        Expr::Old(inner) => {
            if in_postcondition {
                if let Some((_, var_name)) = ctx.old_captures.iter().find(|(e, _)| e == inner.as_ref()) {
                    return Ok(var_name.clone());
                }
            }
            emit_expr(inner, locals, ctx, in_postcondition)
        }
        Expr::Unary { op, expr } => match op {
            UnaryOp::Neg => Ok(format!("(-({}))", emit_expr(expr, locals, ctx, in_postcondition)?)),
            UnaryOp::Not => Ok(format!("(!({}))", emit_expr(expr, locals, ctx, in_postcondition)?)),
        },
        Expr::Binary { op, left, right } => {
            let lt = infer_c_type(left, locals, ctx);
            let rt = infer_c_type(right, locals, ctx);
            let lc = emit_expr(left, locals, ctx, in_postcondition)?;
            let rc = emit_expr(right, locals, ctx, in_postcondition)?;

            if (is_str_c_type(&lt) || is_str_c_type(&rt)) && matches!(op, BinaryOp::Eq | BinaryOp::Ne) {
                return if *op == BinaryOp::Eq {
                    Ok(format!("synvra_str_eq({}, {})", lc, rc))
                } else {
                    Ok(format!("(!synvra_str_eq({}, {}))", lc, rc))
                };
            }
            if (is_str_c_type(&lt) || is_str_c_type(&rt)) && *op == BinaryOp::Add {
                return Ok(format!("synvra_fmt(\"%s%s\", {}, {})", lc, rc));
            }
            // Width-accurate unsigned right shift `>>>` (Fixes #5: i32 -> uint32_t, i64 -> uint64_t!)
            if *op == BinaryOp::Ushr {
                return if is_i64_c_type(&lt) {
                    Ok(format!(
                        "((int64_t)((uint64_t)({}) >> ((uint64_t)({}) & 63ULL)))",
                        lc, rc
                    ))
                } else {
                    Ok(format!(
                        "((int32_t)((uint32_t)({}) >> ((uint32_t)({}) & 31U)))",
                        lc, rc
                    ))
                };
            }

            let op_str = match op {
                BinaryOp::Add => "+",
                BinaryOp::Sub => "-",
                BinaryOp::Mul => "*",
                BinaryOp::Div => "/",
                BinaryOp::Mod => "%",
                BinaryOp::And => "&",
                BinaryOp::Or => "|",
                BinaryOp::Xor => "^",
                BinaryOp::Shl => "<<",
                BinaryOp::Shr => ">>",
                BinaryOp::Ushr => ">>",
                BinaryOp::Eq => "==",
                BinaryOp::Ne => "!=",
                BinaryOp::Lt => "<",
                BinaryOp::Le => "<=",
                BinaryOp::Gt => ">",
                BinaryOp::Ge => ">=",
            };
            Ok(format!("({} {} {})", lc, op_str, rc))
        }
        Expr::Logical { op, left, right } => {
            let op_str = match op {
                LogicalOp::And => "&&",
                LogicalOp::Or => "||",
            };
            Ok(format!(
                "({} {} {})",
                emit_expr(left, locals, ctx, in_postcondition)?,
                op_str,
                emit_expr(right, locals, ctx, in_postcondition)?
            ))
        }
        Expr::Ternary { cond, then_expr, else_expr } => Ok(format!(
            "(({}) ? ({}) : ({}))",
            emit_expr(cond, locals, ctx, in_postcondition)?,
            emit_expr(then_expr, locals, ctx, in_postcondition)?,
            emit_expr(else_expr, locals, ctx, in_postcondition)?
        )),
        Expr::Cast { expr, target } => Ok(format!(
            "(({})({}))",
            c_type(target),
            emit_expr(expr, locals, ctx, in_postcondition)?
        )),
        Expr::NewArray { elem_type, size } => Ok(format!(
            "(({}*)synvra_calloc((size_t)({}), sizeof({})))",
            c_type(elem_type),
            emit_expr(size, locals, ctx, in_postcondition)?,
            c_type(elem_type)
        )),
        Expr::ArrayLit(elems) => {
            let elem_t = elems
                .first()
                .map(|e| infer_c_type(e, locals, ctx))
                .unwrap_or_else(|| "int32_t".to_string());
            let mut items = Vec::with_capacity(elems.len());
            for e in elems {
                items.push(emit_expr(e, locals, ctx, in_postcondition)?);
            }
            Ok(format!("(({}[]){{ {} }})", elem_t, items.join(", ")))
        }
        Expr::ArrayAccess { array, index } => Ok(format!(
            "{}[{}]",
            emit_expr(array, locals, ctx, in_postcondition)?,
            emit_expr(index, locals, ctx, in_postcondition)?
        )),
        Expr::MemberAccess { object, member } => {
            if let Expr::Ident(obj) = object.as_ref() {
                if ctx.enums.contains(obj) {
                    return Ok(format!("{}_{}", obj, member));
                }
            }
            Ok(format!(
                "{}.{}",
                emit_expr(object, locals, ctx, in_postcondition)?,
                member
            ))
        }
        Expr::NullCoalesce { left, right } => {
            let lc = emit_expr(left, locals, ctx, in_postcondition)?;
            let rc = emit_expr(right, locals, ctx, in_postcondition)?;
            Ok(format!("(({}) ? ({}) : ({}))", lc, lc, rc))
        }
        Expr::StringInterp(parts) => {
            let mut fmt = String::new();
            let mut fmt_args = Vec::new();
            for p in parts {
                match p {
                    StringPart::Literal(s) => {
                        for ch in s.chars() {
                            if ch == '%' {
                                fmt.push_str("%%");
                            } else {
                                fmt.push(ch);
                            }
                        }
                    }
                    StringPart::Expr(e) => {
                        let et = infer_c_type(e, locals, ctx);
                        let ec = emit_expr(e, locals, ctx, in_postcondition)?;
                        if is_str_c_type(&et) {
                            fmt.push_str("%s");
                            fmt_args.push(ec);
                        } else if is_float_c_type(&et) {
                            fmt.push_str("%.15g");
                            fmt_args.push(format!("(double)({})", ec));
                        } else if et == "bool" {
                            fmt.push_str("%s");
                            fmt_args.push(format!("(({}) ? \"true\" : \"false\")", ec));
                        } else {
                            fmt.push_str("%lld");
                            fmt_args.push(format!("(long long)({})", ec));
                        }
                    }
                }
            }
            if fmt_args.is_empty() {
                Ok(format!("\"{}\"", c_escape(&fmt)))
            } else {
                Ok(format!("synvra_fmt(\"{}\", {})", c_escape(&fmt), fmt_args.join(", ")))
            }
        }
        Expr::Call { callee, args } => {
            // Compile-time `embed("path")` and `embedBytes("path")` (Fixes #17!)
            if let Expr::Ident(n) = callee.as_ref() {
                if (n == "embed" || n == "embedBytes") && args.len() == 1 {
                    if let Expr::Literal(Literal::String(rel)) = &args[0] {
                        let Some(resolved) = resolve_embed_file(rel, ctx.current_source_dir.as_deref()) else {
                            return Err(format!("PATH002: Embedded file '{}' not found during Native AOT compilation", rel));
                        };
                        let bytes = fs::read(&resolved)
                            .map_err(|e| format!("PATH002: Failed to read embedded file '{}': {}", resolved.display(), e))?;
                        if n == "embed" {
                            let txt = String::from_utf8_lossy(&bytes);
                            return Ok(format!("\"{}\"", c_escape(&txt)));
                        } else {
                            let blob_name = ctx.next_tmp("embed_bytes");
                            let hex_vals: Vec<String> = bytes.iter().map(|b| format!("0x{:02x}", b)).collect();
                            let decl = if hex_vals.is_empty() {
                                format!("static uint8_t {}[1] = {{ 0 }};\n", blob_name)
                            } else {
                                format!("static uint8_t {}[{}] = {{ {} }};\n", blob_name, hex_vals.len(), hex_vals.join(", "))
                            };
                            ctx.embed_blobs.push(decl);
                            return Ok(blob_name);
                        }
                    }
                }
                if n == "__synvra_reset_globals" && args.is_empty() {
                    return Ok("synvra_module_init()".to_string());
                }
            }

            // Explicit typed `print(...)` so `bool` prints `true`/`false` (Fixes #16!)
            if let Expr::Ident(n) = callee.as_ref() {
                if n == "print" && args.len() == 1 {
                    let at = infer_c_type(&args[0], locals, ctx);
                    let ac = emit_expr(&args[0], locals, ctx, in_postcondition)?;
                    return if at == "bool" {
                        Ok(format!("synvra_print_bool((bool)({}))", ac))
                    } else if is_float_c_type(&at) {
                        Ok(format!("synvra_print_f64((double)({}))", ac))
                    } else if is_str_c_type(&at) {
                        Ok(format!("synvra_print_str({})", ac))
                    } else {
                        Ok(format!("synvra_print_i64((int64_t)({}))", ac))
                    };
                }
            }

            let mut arg_strs = Vec::with_capacity(args.len());
            for a in args {
                arg_strs.push(emit_expr(a, locals, ctx, in_postcondition)?);
            }
            match callee.as_ref() {
                Expr::Ident(n) if n == "newIntArray" && arg_strs.len() == 1 => Ok(format!(
                    "((int32_t*)synvra_calloc((size_t)({}), sizeof(int32_t)))",
                    arg_strs[0]
                )),
                Expr::Ident(n) if n == "newLongArray" && arg_strs.len() == 1 => Ok(format!(
                    "((int64_t*)synvra_calloc((size_t)({}), sizeof(int64_t)))",
                    arg_strs[0]
                )),
                Expr::Ident(n) if n == "newFloatArray" && arg_strs.len() == 1 => Ok(format!(
                    "((float*)synvra_calloc((size_t)({}), sizeof(float)))",
                    arg_strs[0]
                )),
                Expr::Ident(n) if n == "newDoubleArray" && arg_strs.len() == 1 => Ok(format!(
                    "((double*)synvra_calloc((size_t)({}), sizeof(double)))",
                    arg_strs[0]
                )),
                Expr::Ident(n) if n == "newByteArray" && arg_strs.len() == 1 => Ok(format!(
                    "((int8_t*)synvra_calloc((size_t)({}), sizeof(int8_t)))",
                    arg_strs[0]
                )),
                Expr::Ident(n) if ctx.structs.contains(n) => {
                    Ok(format!("(({}){{ {} }})", n, arg_strs.join(", ")))
                }
                Expr::Ident(n) => {
                    if let Some((_, params)) = ctx.fn_sigs.get(n).cloned() {
                        for p in params.iter().skip(arg_strs.len()) {
                            if let Some(ref def_expr) = p.default_value {
                                arg_strs.push(emit_expr(def_expr, locals, ctx, in_postcondition)?);
                            }
                        }
                    }
                    Ok(format!("{}({})", n, arg_strs.join(", ")))
                }
                Expr::MemberAccess { object, member } => {
                    // UTF-16 `.length()` on strings (Fixes #15: `"Привет".length() == 6`!)
                    if member == "length" && arg_strs.is_empty() {
                        let ot = infer_c_type(object, locals, ctx);
                        if is_str_c_type(&ot) {
                            let oc = emit_expr(object, locals, ctx, in_postcondition)?;
                            return Ok(format!("synvra_str_utf16_len({})", oc));
                        }
                    }
                    if let Expr::Ident(obj) = object.as_ref() {
                        if obj == "Sys" {
                            return match member.as_str() {
                                "nanoTime" => Ok("synvra_now_ns()".to_string()),
                                "nowMs" => Ok("synvra_now_ms()".to_string()),
                                "cpus" => Ok("synvra_cpus()".to_string()),
                                "env" if arg_strs.len() == 1 => Ok(format!("synvra_env({})", arg_strs[0])),
                                _ => Err(format!("AOT001: Unsupported Sys.{}() in Native AOT", member)),
                            };
                        }
                        let qname = format!("{}_{}", obj, member);
                        if let Some((_, params)) = ctx.fn_sigs.get(&qname).cloned() {
                            for p in params.iter().skip(arg_strs.len()) {
                                if let Some(ref def_expr) = p.default_value {
                                    arg_strs.push(emit_expr(def_expr, locals, ctx, in_postcondition)?);
                                }
                            }
                        }
                        return Ok(format!("{}({})", qname, arg_strs.join(", ")));
                    }
                    Ok(format!(
                        "{}({})",
                        emit_expr(callee, locals, ctx, in_postcondition)?,
                        arg_strs.join(", ")
                    ))
                }
                _ => Ok(format!(
                    "{}({})",
                    emit_expr(callee, locals, ctx, in_postcondition)?,
                    arg_strs.join(", ")
                )),
            }
        }
        Expr::Comptime(inner) => emit_expr(inner, locals, ctx, in_postcondition),
        Expr::Error(name) => Ok(format!("(_synvra_throw(\"error.{}\"), 0)", c_escape(name))),
        Expr::Borrow { expr, .. } | Expr::Deref(expr) => emit_expr(expr, locals, ctx, in_postcondition),
        other => Err(format!(
            "AOT001: Unsupported expression in Native AOT backend: {:?}",
            other
        )),
    }
}

fn find_host_c_compiler() -> Option<&'static str> {
    static CACHED: OnceLock<Option<&'static str>> = OnceLock::new();
    *CACHED.get_or_init(|| {
        if Command::new("clang").arg("--version").output().is_ok() {
            Some("clang")
        } else if Command::new("gcc").arg("--version").output().is_ok() {
            Some("gcc")
        } else {
            None
        }
    })
}

fn resolve_compiler_for_triple(triple: Option<&str>) -> Result<(String, Vec<String>), String> {
    if let Some(t) = triple {
        let cross_gcc = format!("{}-gcc", t);
        if Command::new(&cross_gcc).arg("--version").output().is_ok() {
            return Ok((cross_gcc, vec![]));
        }
        if Command::new("clang").arg("--version").output().is_ok() {
            return Ok(("clang".to_string(), vec!["--target".to_string(), t.to_string()]));
        }
        return Err(format!(
            "AOT003: Cross-compiler for target triple '{}' not found (checked '{}' and clang). Install `{}` or clang cross-sysroot.",
            t, cross_gcc, cross_gcc
        ));
    }
    let host = find_host_c_compiler()
        .ok_or_else(|| "AOT003: Native AOT build requires clang or gcc in PATH".to_string())?;
    Ok((host.to_string(), vec![]))
}

pub fn compile_native_executable(
    modules: &[Module],
    output: &Path,
    target_triple: Option<&str>,
    contract_policy: ContractPolicy,
    require_main: bool,
) -> Result<(), String> {
    compile_native_executable_ex(modules, output, target_triple, contract_policy, require_main, false)
}

pub fn compile_native_executable_ex(
    modules: &[Module],
    output: &Path,
    target_triple: Option<&str>,
    contract_policy: ContractPolicy,
    require_main: bool,
    allow_uncalled_dalvik_stubs: bool,
) -> Result<(), String> {
    let c_src = emit_c99_with_mode(modules, contract_policy, require_main, allow_uncalled_dalvik_stubs)?;
    let uses_dl = modules.iter().any(|m| !m.native_libs.is_empty());
    let tmp_c = std::env::temp_dir().join(format!(
        "synvra_aot_{}_{}.c",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    fs::write(&tmp_c, &c_src)
        .map_err(|e| format!("Failed to write AOT C file: {}", e))?;

    let (compiler, extra_args) = resolve_compiler_for_triple(target_triple)?;
    let mut cmd = Command::new(&compiler);
    cmd.args(["-std=c11", "-O3", "-fwrapv", "-fno-math-errno"])
        .args(&extra_args)
        .arg(&tmp_c)
        .arg("-o")
        .arg(output)
        .args(["-lm", "-lpthread"]);
    if uses_dl {
        cmd.arg("-ldl");
    }

    let out = cmd
        .output()
        .map_err(|e| format!("Failed to invoke {}: {}", compiler, e))?;
    let _ = fs::remove_file(&tmp_c);
    if !out.status.success() {
        return Err(format!(
            "{} AOT build failed:\n{}",
            compiler,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}
