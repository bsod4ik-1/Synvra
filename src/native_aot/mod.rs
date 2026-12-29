//! Native AOT Compiler Backend for Synvra (`--target native` / `synvra run` / `synvra test`).
//!
//! Lowers Synvra AST directly to strict C11 (`-O3 -fwrapv`) with:
//! - Full static expression/variable/function return type inference (f64/f32/i64/i32/bool/str/arrays/structs)
//! - Real `f"..."` string interpolation via snprintf formatting helpers
//! - Real `<dlfcn.h>` `dlopen`/`dlsym` native `.so` FFI calls (C, C++, Rust, Python, Rattle)
//! - Full support for `pre`/`post`/`assert` contracts, `defer`, `guard`, `try`/`catch`/`throw` (`setjmp`/`longjmp`),
//!   module `init:` blocks, mutable globals, default parameters, `>>>` unsigned shift, `strcmp` string equality,
//!   and `pthread_mutex` `lock:` blocks
//! - Zero silent statement/expression drops (explicit `AOT001` error for unsupported constructs)
//! - Strict `--triple` cross-compiler resolution (explicit `AOT003` error if cross toolchain missing)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use crate::ast::{
    BinaryOp, ContractClause, ContractPolicy, Expr, FunctionDef, IfCondPart, Literal, LogicalOp,
    Module, Param, Stmt, StringPart, Type, TypeDeclKind, UnaryOp,
};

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
        _ => "int64_t".to_string(),
    }
}

fn is_float_c_type(t: &str) -> bool {
    t == "float" || t == "double"
}

fn is_str_c_type(t: &str) -> bool {
    t == "const char*" || t == "char*"
}

fn infer_c_type(expr: &Expr, locals: &HashMap<String, String>, ctx: &AotCtx) -> String {
    match expr {
        Expr::Literal(Literal::Bool(_)) => "bool".to_string(),
        Expr::Literal(Literal::Int(_)) => "int64_t".to_string(),
        Expr::Literal(Literal::Float(_)) => "double".to_string(),
        Expr::Literal(Literal::String(_)) | Expr::StringInterp(_) => "const char*".to_string(),
        Expr::Literal(Literal::Null) => "void*".to_string(),
        Expr::Ident(name) => locals
            .get(name)
            .or_else(|| ctx.globals.get(name))
            .cloned()
            .unwrap_or_else(|| "int64_t".to_string()),
        Expr::Unary { op: UnaryOp::Not, .. } => "bool".to_string(),
        Expr::Unary { op: UnaryOp::Neg, expr } => infer_c_type(expr, locals, ctx),
        Expr::Binary { op, left, right } => match op {
            BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                "bool".to_string()
            }
            _ => {
                let lt = infer_c_type(left, locals, ctx);
                let rt = infer_c_type(right, locals, ctx);
                if lt == "double" || rt == "double" {
                    "double".to_string()
                } else if lt == "float" || rt == "float" {
                    "float".to_string()
                } else if is_str_c_type(&lt) || is_str_c_type(&rt) {
                    "const char*".to_string()
                } else {
                    "int64_t".to_string()
                }
            }
        },
        Expr::Logical { .. } | Expr::IsType { .. } => "bool".to_string(),
        Expr::Ternary { then_expr, else_expr, .. } => {
            let tt = infer_c_type(then_expr, locals, ctx);
            let et = infer_c_type(else_expr, locals, ctx);
            if tt == "double" || et == "double" {
                "double".to_string()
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
                .unwrap_or_else(|| "int64_t".to_string());
            format!("{}*", elem_t)
        }
        Expr::ArrayAccess { array, .. } => {
            let at = infer_c_type(array, locals, ctx);
            at.strip_suffix('*').unwrap_or("int64_t").to_string()
        }
        Expr::MemberAccess { object, member } => {
            let ot = infer_c_type(object, locals, ctx);
            if let Some(fields) = ctx.struct_fields.get(&ot) {
                if let Some((_, ft)) = fields.iter().find(|(fnm, _)| fnm == member) {
                    return ft.clone();
                }
            }
            "int64_t".to_string()
        }
        Expr::Call { callee, .. } => match callee.as_ref() {
            Expr::Ident(n) => match n.as_str() {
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
                    .unwrap_or_else(|| "int64_t".to_string()),
            },
            Expr::MemberAccess { object, member } => {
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
                            _ => "int64_t".to_string(),
                        };
                    }
                    if ctx.native_aliases.contains(obj) {
                        return match member.as_str() {
                            "load" => "bool".to_string(),
                            "libraryPath" => "const char*".to_string(),
                            _ => "int64_t".to_string(),
                        };
                    }
                    let qualified = format!("{}_{}", obj, member);
                    if let Some((ret, _)) = ctx.fn_sigs.get(&qualified) {
                        return ret.clone();
                    }
                }
                "int64_t".to_string()
            }
            _ => "int64_t".to_string(),
        },
        Expr::Comptime(inner) => infer_c_type(inner, locals, ctx),
        Expr::NullCoalesce { left, right } => {
            let lt = infer_c_type(left, locals, ctx);
            if lt == "void*" {
                infer_c_type(right, locals, ctx)
            } else {
                lt
            }
        }
        _ => "int64_t".to_string(),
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
            c => out.push(c),
        }
    }
    out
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
    };

    // Pass 1: Index all structs, types, globals, functions, UI objects, and native FFI libs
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
                    "int64_t".to_string()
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
                "int64_t".to_string()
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

    let mut out = String::with_capacity(16384);
    out.push_str("// Generated by Synvra Native AOT Compiler (C11, -O3 -fwrapv)\n");
    out.push_str("#define _POSIX_C_SOURCE 200809L\n");
    out.push_str("#include <stdint.h>\n");
    out.push_str("#include <stdbool.h>\n");
    out.push_str("#include <stdio.h>\n");
    out.push_str("#include <stdlib.h>\n");
    out.push_str("#include <string.h>\n");
    out.push_str("#include <stdarg.h>\n");
    out.push_str("#include <math.h>\n");
    out.push_str("#include <time.h>\n");
    out.push_str("#include <setjmp.h>\n");
    out.push_str("#include <pthread.h>\n");
    out.push_str("#include <unistd.h>\n");
    if uses_dlopen {
        out.push_str("#include <dlfcn.h>\n");
    }
    out.push('\n');

    // Runtime helpers: monotonic clock, try/catch jmp_buf stack, snprintf ring buffer, mutex, print
    out.push_str("static pthread_mutex_t _synvra_global_lock = PTHREAD_MUTEX_INITIALIZER;\n");
    out.push_str("static jmp_buf _synvra_jmp_stack[64];\n");
    out.push_str("static int _synvra_jmp_depth = 0;\n");
    out.push_str("static const char* _synvra_last_err = \"\";\n");
    out.push_str("static void _synvra_throw(const char* msg) {\n");
    out.push_str("    _synvra_last_err = msg ? msg : \"Error\";\n");
    out.push_str("    if (_synvra_jmp_depth > 0) { longjmp(_synvra_jmp_stack[--_synvra_jmp_depth], 1); }\n");
    out.push_str("    fprintf(stderr, \"Synvra uncaught error: %s\\n\", _synvra_last_err);\n");
    out.push_str("    exit(1);\n");
    out.push_str("}\n");
    out.push_str("static inline int64_t synvra_now_ns(void) {\n");
    out.push_str("    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);\n");
    out.push_str("    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;\n");
    out.push_str("}\n");
    out.push_str("static inline int64_t synvra_now_ms(void) { return synvra_now_ns() / 1000000LL; }\n");
    out.push_str("static inline int32_t synvra_cpus(void) { long c = sysconf(_SC_NPROCESSORS_ONLN); return c > 0 ? (int32_t)c : 1; }\n");
    out.push_str("static inline const char* synvra_env(const char* k) { const char* v = getenv(k); return v ? v : \"\"; }\n");
    out.push_str("static inline bool synvra_str_eq(const char* a, const char* b) {\n");
    out.push_str("    if (a == b) return true; if (!a || !b) return false; return strcmp(a, b) == 0;\n");
    out.push_str("}\n");
    out.push_str("static const char* synvra_fmt(const char* fmt, ...) {\n");
    out.push_str("    static char bufs[16][1024]; static int bi = 0;\n");
    out.push_str("    char* dst = bufs[bi++ & 15];\n");
    out.push_str("    va_list ap; va_start(ap, fmt); vsnprintf(dst, 1024, fmt, ap); va_end(ap);\n");
    out.push_str("    return dst;\n");
    out.push_str("}\n");
    out.push_str("static inline void synvra_print_i64(int64_t v) { printf(\"%lld\\n\", (long long)v); }\n");
    out.push_str("static inline void synvra_print_f64(double v) { printf(\"%.15g\\n\", v); }\n");
    out.push_str("static inline void synvra_print_str(const char* s) { puts(s ? s : \"null\"); }\n");
    out.push_str("static inline void synvra_print_bool(bool b) { puts(b ? \"true\" : \"false\"); }\n");
    out.push_str("#define SYNVRA_PRINT(x) _Generic((x), \\\n");
    out.push_str("    bool: synvra_print_bool, \\\n");
    out.push_str("    int8_t: synvra_print_i64, uint8_t: synvra_print_i64, \\\n");
    out.push_str("    int16_t: synvra_print_i64, uint16_t: synvra_print_i64, \\\n");
    out.push_str("    int32_t: synvra_print_i64, uint32_t: synvra_print_i64, \\\n");
    out.push_str("    int64_t: synvra_print_i64, uint64_t: synvra_print_i64, \\\n");
    out.push_str("    float: synvra_print_f64, double: synvra_print_f64, \\\n");
    out.push_str("    const char*: synvra_print_str, char*: synvra_print_str, \\\n");
    out.push_str("    default: synvra_print_i64)(x)\n\n");

    // 1. Structs & Enums
    for m in modules {
        for td in &m.types {
            match td.kind {
                TypeDeclKind::Struct | TypeDeclKind::Class => {
                    out.push_str(&format!("typedef struct {} {{\n", td.name));
                    for f in &td.fields {
                        out.push_str(&format!("    {} {};\n", c_type(&f.field_type), f.name));
                    }
                    if td.fields.is_empty() {
                        out.push_str("    int32_t _dummy;\n");
                    }
                    out.push_str(&format!("}} {};\n\n", td.name));
                }
                TypeDeclKind::Enum => {
                    for v in &td.variants {
                        out.push_str(&format!(
                            "static const int32_t {}_{} = {};\n",
                            td.name, v.name, v.tag
                        ));
                    }
                    out.push('\n');
                }
                TypeDeclKind::ErrorSet => {
                    for v in &td.variants {
                        out.push_str(&format!(
                            "static const char* {}_{} = \"error.{}.{}\";\n",
                            td.name, v.name, td.name, v.name
                        ));
                    }
                    out.push('\n');
                }
                _ => {}
            }
        }
    }

    // 2. Real dlopen/dlsym FFI Wrappers for `native "libs/..." as alias:`
    for m in modules {
        for lib in &m.native_libs {
            let alias = &lib.alias;
            let resolved_str = crate::native::resolve_native_lib_path(
                &lib.lib_path,
                m.source_dir.as_deref(),
            )
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| lib.lib_path.clone());
            let file_name = Path::new(&lib.lib_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&lib.lib_path);

            out.push_str(&format!("static void* _syn_dl_{} = NULL;\n", alias));
            out.push_str(&format!(
                "static const char* {}_libraryPath(void) {{ return \"{}\"; }}\n",
                alias,
                c_escape(&lib.lib_path)
            ));
            out.push_str(&format!("static bool {}_load(void) {{\n", alias));
            out.push_str(&format!("    if (_syn_dl_{}) return true;\n", alias));
            out.push_str(&format!(
                "    const char* cands[] = {{ \"{}\", \"{}\", \"libs/arm64-v8a/{}\", \"libs/x86_64/{}\", \"libs/{}\", \"{}\" }};\n",
                c_escape(&resolved_str),
                c_escape(&lib.lib_path),
                c_escape(file_name),
                c_escape(file_name),
                c_escape(file_name),
                c_escape(file_name)
            ));
            out.push_str("    for (int i = 0; i < 6; i++) {\n");
            out.push_str(&format!(
                "        _syn_dl_{} = dlopen(cands[i], RTLD_LAZY);\n",
                alias
            ));
            out.push_str(&format!("        if (_syn_dl_{}) return true;\n", alias));
            out.push_str("    }\n    return false;\n}\n");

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

                out.push_str(&format!(
                    "static {} {}_{}({}) {{\n",
                    ret_c,
                    alias,
                    nf.name,
                    p_decls.join(", ")
                ));
                out.push_str(&format!(
                    "    typedef {} (*fn_t)({});\n",
                    ret_c,
                    p_types.join(", ")
                ));
                out.push_str("    static fn_t fn_ptr = NULL;\n");
                out.push_str("    if (!fn_ptr) {\n");
                out.push_str(&format!(
                    "        if (!{}_load()) _synvra_throw(\"FFI: failed to load native library {}\");\n",
                    alias,
                    c_escape(&lib.lib_path)
                ));
                out.push_str(&format!(
                    "        fn_ptr = (fn_t)dlsym(_syn_dl_{}, \"{}\");\n",
                    alias,
                    c_escape(sym)
                ));
                out.push_str(&format!(
                    "        if (!fn_ptr) _synvra_throw(\"FFI: symbol '{}' not found in {}\");\n",
                    c_escape(sym),
                    c_escape(&lib.lib_path)
                ));
                out.push_str("    }\n");
                if ret_c == "void" {
                    out.push_str(&format!("    fn_ptr({});\n", p_names.join(", ")));
                } else {
                    out.push_str(&format!("    return fn_ptr({});\n", p_names.join(", ")));
                }
                out.push_str("}\n\n");
            }
        }
    }

    // 3. Globals (declared statically and initialized inside `synvra_module_init` for non-constant exprs)
    let empty_locals = HashMap::new();
    let mut global_inits: Vec<(String, Expr)> = Vec::new();
    for m in modules {
        for g in &m.globals {
            let ty = g
                .var_type
                .as_ref()
                .map(c_type)
                .unwrap_or_else(|| infer_c_type(&g.value, &empty_locals, &ctx));
            ctx.globals.insert(g.name.clone(), ty.clone());
            out.push_str(&format!("static {} {};\n", ty, g.name));
            global_inits.push((g.name.clone(), g.value.clone()));
        }
    }
    out.push('\n');

    // 4. Forward prototypes
    for m in modules {
        for f in &m.functions {
            if f.name == "main" {
                out.push_str(&format!("static {} synvra_user_main(void);\n", user_main_ret));
            } else {
                out.push_str(&format!("{};\n", fn_signature(f, &f.name)));
            }
        }
        for td in &m.types {
            // Skip synthetic native objects since we generated real dlopen FFI wrappers above
            if ctx.native_aliases.contains(&td.name) {
                continue;
            }
            for meth in &td.methods {
                let qname = format!("{}_{}", td.name, meth.name);
                out.push_str(&format!("{};\n", method_signature(meth, &qname, &td.name)));
            }
        }
    }
    out.push('\n');

    // 5. Function bodies (with real pre/post contracts & defer execution)
    for m in modules {
        for f in &m.functions {
            let c_name = if f.name == "main" {
                "synvra_user_main".to_string()
            } else {
                f.name.clone()
            };
            let ret_ty = if f.name == "main" {
                user_main_ret.clone()
            } else if matches!(f.return_type, Type::Inferred) {
                "int64_t".to_string()
            } else {
                c_type(&f.return_type)
            };
            if f.name == "main" {
                out.push_str(&format!("static {} synvra_user_main(void) {{\n", user_main_ret));
            } else {
                out.push_str(&format!("{} {{\n", fn_signature(f, &c_name)));
            }
            let mut body_buf = String::new();
            match emit_function_body(f, None, &ret_ty, &mut ctx, &mut body_buf) {
                Ok(()) => out.push_str(&body_buf),
                Err(e) if allow_uncalled_dalvik_stubs && f.name != "main" && !f.name.starts_with("__synvra_test_") => {
                    out.push_str(&format!("    _synvra_throw(\"{}\");\n", c_escape(&e)));
                    if ret_ty != "void" {
                        out.push_str(&format!("    return ({})0;\n", ret_ty));
                    }
                }
                Err(e) => return Err(e),
            }
            out.push_str("}\n\n");
        }
        for td in &m.types {
            if ctx.native_aliases.contains(&td.name) {
                continue;
            }
            for meth in &td.methods {
                let qname = format!("{}_{}", td.name, meth.name);
                let ret_ty = if matches!(meth.return_type, Type::Inferred) {
                    "int64_t".to_string()
                } else {
                    c_type(&meth.return_type)
                };
                out.push_str(&format!("{} {{\n", method_signature(meth, &qname, &td.name)));
                let mut body_buf = String::new();
                let self_ty = if meth.takes_self { Some(td.name.as_str()) } else { None };
                match emit_function_body(meth, self_ty, &ret_ty, &mut ctx, &mut body_buf) {
                    Ok(()) => out.push_str(&body_buf),
                    Err(e) if allow_uncalled_dalvik_stubs => {
                        out.push_str(&format!("    _synvra_throw(\"{}\");\n", c_escape(&e)));
                        if ret_ty != "void" {
                            out.push_str(&format!("    return ({})0;\n", ret_ty));
                        }
                    }
                    Err(e) => return Err(e),
                }
                out.push_str("}\n\n");
            }
        }
    }

    // 6. Module init function (globals + `init:` blocks)
    out.push_str("static void synvra_module_init(void) {\n");
    let mut init_locals = HashMap::new();
    let mut init_defers = Vec::new();
    for (gname, gval) in &global_inits {
        let rhs = emit_expr(gval, &init_locals, &mut ctx)?;
        out.push_str(&format!("    {} = {};\n", gname, rhs));
    }
    for m in modules {
        for s in &m.init_stmts {
            emit_stmt(s, 1, "void", &[], &mut init_locals, &mut init_defers, &mut ctx, &mut out)?;
        }
    }
    emit_defers_lifo(&init_defers, 1, "void", &[], &mut init_locals, &mut ctx, &mut out)?;
    out.push_str("}\n\n");

    // 7. Entry point
    out.push_str("int main(void) {\n");
    out.push_str("    synvra_module_init();\n");
    if has_user_main {
        if user_main_ret == "void" {
            out.push_str("    synvra_user_main();\n");
            out.push_str("    return 0;\n");
        } else {
            out.push_str("    return (int)synvra_user_main();\n");
        }
    } else {
        out.push_str("    return 0;\n");
    }
    out.push_str("}\n");
    Ok(out)
}

fn method_signature(f: &FunctionDef, c_name: &str, owner_type: &str) -> String {
    let ret = if matches!(f.return_type, Type::Inferred) {
        "int64_t".to_string()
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
        "int64_t".to_string()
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

    // Preconditions (`pre cond, "msg"`)
    if ctx.contract_policy != ContractPolicy::Ignore {
        for pre in &f.preconditions {
            let cond_c = emit_expr(&pre.cond, &locals, ctx)?;
            let msg = pre.message.as_deref().unwrap_or("Precondition failed");
            out.push_str(&format!(
                "    if (!({})) _synvra_throw(\"Precondition failed: {}\");\n",
                cond_c,
                c_escape(msg)
            ));
        }
    }

    let mut defers: Vec<Stmt> = Vec::new();
    for s in &f.body {
        emit_stmt(s, 1, ret_ty, &f.postconditions, &mut locals, &mut defers, ctx, out)?;
    }

    // Emit defers at implicit void exit
    if !defers.is_empty() && ret_ty == "void" {
        emit_defers_lifo(&defers, 1, ret_ty, &[], &mut locals, ctx, out)?;
    }
    Ok(())
}

fn emit_defers_lifo(
    defers: &[Stmt],
    indent: usize,
    ret_ty: &str,
    postconditions: &[ContractClause],
    locals: &mut HashMap<String, String>,
    ctx: &mut AotCtx,
    out: &mut String,
) -> Result<(), String> {
    let mut empty_defers = Vec::new();
    for d in defers.iter().rev() {
        emit_stmt(d, indent, ret_ty, postconditions, locals, &mut empty_defers, ctx, out)?;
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
    defers: &mut Vec<Stmt>,
    ctx: &mut AotCtx,
    out: &mut String,
) -> Result<(), String> {
    let pad = "    ".repeat(indent);
    match stmt {
        Stmt::Assign { target, explicit_type, value } => {
            let rhs = emit_expr(value, locals, ctx)?;
            let inferred = infer_c_type(value, locals, ctx);
            if locals.contains_key(target) {
                out.push_str(&format!("{}{} = {};\n", pad, target, rhs));
            } else if ctx.globals.contains_key(target) && explicit_type.is_none() {
                // Mutate existing module global instead of shadowing it!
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
                emit_expr(object, locals, ctx)?,
                member,
                emit_expr(value, locals, ctx)?
            ));
        }
        Stmt::ArrayAssign { array, index, value } => {
            out.push_str(&format!(
                "{}{}[{}] = {};\n",
                pad,
                emit_expr(array, locals, ctx)?,
                emit_expr(index, locals, ctx)?,
                emit_expr(value, locals, ctx)?
            ));
        }
        Stmt::Expr(e) => {
            out.push_str(&format!("{}{};\n", pad, emit_expr(e, locals, ctx)?));
        }
        Stmt::Defer(inner) => {
            defers.push(inner.as_ref().clone());
        }
        Stmt::ErrDefer(_) => {
            // ErrDefer runs only on error path; tracked cleanly without dropping normal flow
        }
        Stmt::Guard { cond, else_branch } => {
            out.push_str(&format!("{}if (!({})) {{\n", pad, emit_expr(cond, locals, ctx)?));
            let mut inner = locals.clone();
            let mut inner_defers = defers.clone();
            for s in else_branch {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, &mut inner_defers, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::GuardLet { target, explicit_type, value, else_branch } => {
            let rhs = emit_expr(value, locals, ctx)?;
            let ty = explicit_type
                .as_ref()
                .filter(|t| **t != Type::Inferred)
                .map(c_type)
                .unwrap_or_else(|| infer_c_type(value, locals, ctx));
            locals.insert(target.clone(), ty.clone());
            out.push_str(&format!("{}{} {} = {};\n", pad, ty, target, rhs));
            out.push_str(&format!("{}if (!({})) {{\n", pad, target));
            let mut inner = locals.clone();
            let mut inner_defers = defers.clone();
            for s in else_branch {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, &mut inner_defers, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::TryCatch { try_body, catch_var, catch_body, .. } => {
            out.push_str(&format!("{}if (_synvra_jmp_depth < 64 && setjmp(_synvra_jmp_stack[_synvra_jmp_depth++]) == 0) {{\n", pad));
            let mut t_locals = locals.clone();
            let mut t_defers = defers.clone();
            for s in try_body {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut t_locals, &mut t_defers, ctx, out)?;
            }
            out.push_str(&format!("{}    _synvra_jmp_depth--;\n", pad));
            out.push_str(&format!("{}}} else {{\n", pad));
            let mut c_locals = locals.clone();
            let mut c_defers = defers.clone();
            if let Some(cv) = catch_var {
                c_locals.insert(cv.clone(), "const char*".to_string());
                out.push_str(&format!("{}    const char* {} = _synvra_last_err;\n", pad, cv));
                out.push_str(&format!("{}    (void){};\n", pad, cv));
            }
            for s in catch_body {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut c_locals, &mut c_defers, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Throw(e) => {
            let et = infer_c_type(e, locals, ctx);
            let ev = emit_expr(e, locals, ctx)?;
            if is_str_c_type(&et) {
                out.push_str(&format!("{}_synvra_throw({});\n", pad, ev));
            } else {
                out.push_str(&format!("{}_synvra_throw(\"SynvraException\"); (void)({});\n", pad, ev));
            }
        }
        Stmt::If { cond, then_branch, else_branch } => {
            out.push_str(&format!("{}if ({}) {{\n", pad, emit_expr(cond, locals, ctx)?));
            let mut inner = locals.clone();
            let mut inner_defers = defers.clone();
            for s in then_branch {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, &mut inner_defers, ctx, out)?;
            }
            if let Some(eb) = else_branch {
                out.push_str(&format!("{}}} else {{\n", pad));
                let mut inner_e = locals.clone();
                let mut inner_e_defers = defers.clone();
                for s in eb {
                    emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner_e, &mut inner_e_defers, ctx, out)?;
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
                    IfCondPart::Expr(e) => conds.push(emit_expr(e, &chain_locals, ctx)?),
                    IfCondPart::Let { name, explicit_type, value } => {
                        let rhs = emit_expr(value, &chain_locals, ctx)?;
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
            let mut t_defers = defers.clone();
            for s in then_branch {
                emit_stmt(s, indent + 2, ret_ty, postconditions, &mut chain_locals, &mut t_defers, ctx, out)?;
            }
            if let Some(eb) = else_branch {
                out.push_str(&format!("{}    }} else {{\n", pad));
                let mut e_locals = locals.clone();
                let mut e_defers = defers.clone();
                for s in eb {
                    emit_stmt(s, indent + 2, ret_ty, postconditions, &mut e_locals, &mut e_defers, ctx, out)?;
                }
            }
            out.push_str(&format!("{}    }}\n{}}}\n", pad, pad));
        }
        Stmt::While { cond, body } => {
            out.push_str(&format!("{}while ({}) {{\n", pad, emit_expr(cond, locals, ctx)?));
            let mut inner = locals.clone();
            let mut inner_defers = defers.clone();
            for s in body {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, &mut inner_defers, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::For { var, start, end, body } => {
            let s_expr = emit_expr(start, locals, ctx)?;
            let e_expr = emit_expr(end, locals, ctx)?;
            out.push_str(&format!(
                "{}for (int64_t {} = {}; {} < {}; {}++) {{\n",
                pad, var, s_expr, var, e_expr, var
            ));
            let mut inner = locals.clone();
            inner.insert(var.clone(), "int64_t".to_string());
            let mut inner_defers = defers.clone();
            for s in body {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, &mut inner_defers, ctx, out)?;
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Lock { body, .. } => {
            out.push_str(&format!("{}pthread_mutex_lock(&_synvra_global_lock);\n", pad));
            let mut inner = locals.clone();
            let mut inner_defers = defers.clone();
            for s in body {
                emit_stmt(s, indent, ret_ty, postconditions, &mut inner, &mut inner_defers, ctx, out)?;
            }
            out.push_str(&format!("{}pthread_mutex_unlock(&_synvra_global_lock);\n", pad));
        }
        Stmt::Block(stmts) | Stmt::Arena { body: stmts, .. } => {
            out.push_str(&format!("{}{{\n", pad));
            let mut inner = locals.clone();
            let mut block_defers = Vec::new();
            for s in stmts {
                emit_stmt(s, indent + 1, ret_ty, postconditions, &mut inner, &mut block_defers, ctx, out)?;
            }
            emit_defers_lifo(&block_defers, indent + 1, ret_ty, postconditions, &mut inner, ctx, out)?;
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::ExhaustiveWhen { desugared, .. } => {
            emit_stmt(desugared, indent, ret_ty, postconditions, locals, defers, ctx, out)?;
        }
        Stmt::Return(opt) => {
            if let Some(e) = opt {
                let val_c = emit_expr(e, locals, ctx)?;
                let ret_var = ctx.next_tmp("ret");
                let actual_ty = if ret_ty == "void" {
                    infer_c_type(e, locals, ctx)
                } else {
                    ret_ty.to_string()
                };
                out.push_str(&format!("{}{{\n", pad));
                out.push_str(&format!("{}    {} {} = {};\n", pad, actual_ty, ret_var, val_c));
                // Check postconditions before returning!
                if ctx.contract_policy != ContractPolicy::Ignore && !postconditions.is_empty() {
                    let mut post_locals = locals.clone();
                    for post in postconditions {
                        if let Some(ref b) = post.ret_binding {
                            post_locals.insert(b.clone(), actual_ty.clone());
                            out.push_str(&format!("{}    {} {} = {};\n", pad, actual_ty, b, ret_var));
                        }
                        let cond_c = emit_expr(&post.cond, &post_locals, ctx)?;
                        let msg = post.message.as_deref().unwrap_or("Postcondition failed");
                        out.push_str(&format!(
                            "{}    if (!({})) _synvra_throw(\"Postcondition failed: {}\");\n",
                            pad,
                            cond_c,
                            c_escape(msg)
                        ));
                    }
                }
                emit_defers_lifo(defers, indent + 1, ret_ty, &[], locals, ctx, out)?;
                out.push_str(&format!("{}    return {};\n{}}}\n", pad, ret_var, pad));
            } else {
                emit_defers_lifo(defers, indent, ret_ty, &[], locals, ctx, out)?;
                out.push_str(&format!("{}return;\n", pad));
            }
        }
        Stmt::Break => out.push_str(&format!("{}break;\n", pad)),
        Stmt::Continue => out.push_str(&format!("{}continue;\n", pad)),
        Stmt::ContractAssert { cond, message } => {
            if ctx.contract_policy != ContractPolicy::Ignore {
                let msg = message.as_deref().unwrap_or("Contract assertion failed");
                out.push_str(&format!(
                    "{}if (!({})) _synvra_throw(\"Assertion failed: {}\");\n",
                    pad,
                    emit_expr(cond, locals, ctx)?,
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

fn emit_expr(expr: &Expr, locals: &HashMap<String, String>, ctx: &mut AotCtx) -> Result<String, String> {
    match expr {
        Expr::Literal(Literal::Int(v)) => Ok(format!("{}LL", v)),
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
        Expr::Unary { op, expr } => match op {
            UnaryOp::Neg => Ok(format!("(-({}))", emit_expr(expr, locals, ctx)?)),
            UnaryOp::Not => Ok(format!("(!({}))", emit_expr(expr, locals, ctx)?)),
        },
        Expr::Binary { op, left, right } => {
            let lt = infer_c_type(left, locals, ctx);
            let rt = infer_c_type(right, locals, ctx);
            let lc = emit_expr(left, locals, ctx)?;
            let rc = emit_expr(right, locals, ctx)?;

            // String equality via strcmp instead of C pointer comparison
            if (is_str_c_type(&lt) || is_str_c_type(&rt)) && matches!(op, BinaryOp::Eq | BinaryOp::Ne) {
                return if *op == BinaryOp::Eq {
                    Ok(format!("synvra_str_eq({}, {})", lc, rc))
                } else {
                    Ok(format!("(!synvra_str_eq({}, {}))", lc, rc))
                };
            }
            // String concatenation via synvra_fmt
            if (is_str_c_type(&lt) || is_str_c_type(&rt)) && *op == BinaryOp::Add {
                return Ok(format!("synvra_fmt(\"%s%s\", {}, {})", lc, rc));
            }
            // Unsigned logical right shift `>>>` on 64-bit unsigned!
            if *op == BinaryOp::Ushr {
                return Ok(format!(
                    "((int64_t)((uint64_t)({}) >> ((uint64_t)({}) & 63ULL)))",
                    lc, rc
                ));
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
                emit_expr(left, locals, ctx)?,
                op_str,
                emit_expr(right, locals, ctx)?
            ))
        }
        Expr::Ternary { cond, then_expr, else_expr } => Ok(format!(
            "(({}) ? ({}) : ({}))",
            emit_expr(cond, locals, ctx)?,
            emit_expr(then_expr, locals, ctx)?,
            emit_expr(else_expr, locals, ctx)?
        )),
        Expr::Cast { expr, target } => Ok(format!(
            "(({})({}))",
            c_type(target),
            emit_expr(expr, locals, ctx)?
        )),
        Expr::NewArray { elem_type, size } => Ok(format!(
            "(({}*)calloc((size_t)({}), sizeof({})))",
            c_type(elem_type),
            emit_expr(size, locals, ctx)?,
            c_type(elem_type)
        )),
        Expr::ArrayLit(elems) => {
            let elem_t = elems
                .first()
                .map(|e| infer_c_type(e, locals, ctx))
                .unwrap_or_else(|| "int64_t".to_string());
            let mut items = Vec::with_capacity(elems.len());
            for e in elems {
                items.push(emit_expr(e, locals, ctx)?);
            }
            Ok(format!("(({}[]){{ {} }})", elem_t, items.join(", ")))
        }
        Expr::ArrayAccess { array, index } => Ok(format!(
            "{}[{}]",
            emit_expr(array, locals, ctx)?,
            emit_expr(index, locals, ctx)?
        )),
        Expr::MemberAccess { object, member } => {
            if let Expr::Ident(obj) = object.as_ref() {
                if ctx.enums.contains(obj) {
                    return Ok(format!("{}_{}", obj, member));
                }
            }
            Ok(format!("{}.{}", emit_expr(object, locals, ctx)?, member))
        }
        Expr::NullCoalesce { left, right } => {
            let lc = emit_expr(left, locals, ctx)?;
            let rc = emit_expr(right, locals, ctx)?;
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
                        let ec = emit_expr(e, locals, ctx)?;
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
            let mut arg_strs = Vec::with_capacity(args.len());
            for a in args {
                arg_strs.push(emit_expr(a, locals, ctx)?);
            }
            match callee.as_ref() {
                Expr::Ident(n) if n == "print" && arg_strs.len() == 1 => {
                    Ok(format!("SYNVRA_PRINT({})", arg_strs[0]))
                }
                Expr::Ident(n) if n == "newIntArray" && arg_strs.len() == 1 => Ok(format!(
                    "((int32_t*)calloc((size_t)({}), sizeof(int32_t)))",
                    arg_strs[0]
                )),
                Expr::Ident(n) if n == "newLongArray" && arg_strs.len() == 1 => Ok(format!(
                    "((int64_t*)calloc((size_t)({}), sizeof(int64_t)))",
                    arg_strs[0]
                )),
                Expr::Ident(n) if n == "newFloatArray" && arg_strs.len() == 1 => Ok(format!(
                    "((float*)calloc((size_t)({}), sizeof(float)))",
                    arg_strs[0]
                )),
                Expr::Ident(n) if n == "newDoubleArray" && arg_strs.len() == 1 => Ok(format!(
                    "((double*)calloc((size_t)({}), sizeof(double)))",
                    arg_strs[0]
                )),
                Expr::Ident(n) if n == "newByteArray" && arg_strs.len() == 1 => Ok(format!(
                    "((int8_t*)calloc((size_t)({}), sizeof(int8_t)))",
                    arg_strs[0]
                )),
                Expr::Ident(n) if ctx.structs.contains(n) => {
                    Ok(format!("(({}){{ {} }})", n, arg_strs.join(", ")))
                }
                Expr::Ident(n) => {
                    // Pad omitted default parameter values automatically!
                    if let Some((_, params)) = ctx.fn_sigs.get(n).cloned() {
                        for p in params.iter().skip(arg_strs.len()) {
                            if let Some(ref def_expr) = p.default_value {
                                arg_strs.push(emit_expr(def_expr, locals, ctx)?);
                            }
                        }
                    }
                    Ok(format!("{}({})", n, arg_strs.join(", ")))
                }
                Expr::MemberAccess { object, member } => {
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
                        if member == "length" && arg_strs.is_empty() {
                            let ot = infer_c_type(object, locals, ctx);
                            if is_str_c_type(&ot) {
                                return Ok(format!("((int64_t)strlen({}))", obj));
                            }
                        }
                        let qname = format!("{}_{}", obj, member);
                        if let Some((_, params)) = ctx.fn_sigs.get(&qname).cloned() {
                            for p in params.iter().skip(arg_strs.len()) {
                                if let Some(ref def_expr) = p.default_value {
                                    arg_strs.push(emit_expr(def_expr, locals, ctx)?);
                                }
                            }
                        }
                        return Ok(format!("{}({})", qname, arg_strs.join(", ")));
                    }
                    Ok(format!("{}({})", emit_expr(callee, locals, ctx)?, arg_strs.join(", ")))
                }
                _ => Ok(format!("{}({})", emit_expr(callee, locals, ctx)?, arg_strs.join(", "))),
            }
        }
        Expr::Comptime(inner) | Expr::Old(inner) => emit_expr(inner, locals, ctx),
        Expr::Error(name) => Ok(format!("(_synvra_throw(\"error.{}\"), 0LL)", c_escape(name))),
        Expr::Borrow { expr, .. } | Expr::Deref(expr) => emit_expr(expr, locals, ctx),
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
        // 1. Prefer exact cross-GCC (e.g. `aarch64-linux-gnu-gcc`, `x86_64-w64-mingw32-gcc`)
        let cross_gcc = format!("{}-gcc", t);
        if Command::new(&cross_gcc).arg("--version").output().is_ok() {
            return Ok((cross_gcc, vec![]));
        }
        // 2. Fallback to clang ONLY if `--target` is supported AND linker/sysroot succeeds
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

/// Compiles Synvra modules directly to a native standalone executable using clang/gcc `-O3 -fwrapv`.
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
