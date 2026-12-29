//! Dead Code Elimination (DCE) / Deep Tree-Shaking for Synvra dependencies.
//!
//! When compiling an application or plugin with external library modules (`is_library = true`),
//! this pass removes all unreachable functions, types, and modules from the build so that
//! only symbols transitively referenced by the root project appear in the final DEX.

use std::collections::HashSet;

use crate::ast::*;

pub fn tree_shake_modules(modules: &[Module]) -> Vec<Module> {
    // If no module is marked as a library dependency, nothing to tree-shake.
    if !modules.iter().any(|m| m.is_library) {
        return modules.to_vec();
    }

    let mut reachable_symbols: HashSet<String> = HashSet::new();

    // 1. Collect all root symbols from non-library modules and any explicit hooks
    for m in modules {
        if !m.is_library {
            // Roots: all non-library functions, globals, init statements, types, and hooks
            for func in &m.functions {
                collect_from_function(func, &mut reachable_symbols);
            }
            for g in &m.globals {
                collect_from_expr(&g.value, &mut reachable_symbols);
                if let Some(t) = &g.var_type {
                    collect_from_type(t, &mut reachable_symbols);
                }
            }
            for stmt in &m.init_stmts {
                collect_from_stmt(stmt, &mut reachable_symbols);
            }
            for td in &m.types {
                collect_from_type_decl(td, &mut reachable_symbols);
            }
        }

        // Hooks in ANY module are external entry points (invoked by Android / Telegram runtime)
        for h in &m.hooks {
            collect_from_function(&h.function, &mut reachable_symbols);
        }
        for td in &m.types {
            for h in &td.hooks {
                collect_from_function(&h.function, &mut reachable_symbols);
            }
        }
    }

    // 2. Transitive reachability fixed-point loop on library modules
    let mut reachable_lib_funcs: HashSet<(usize, usize)> = HashSet::new(); // (module_idx, func_idx)
    let mut reachable_lib_types: HashSet<(usize, usize)> = HashSet::new(); // (module_idx, type_idx)
    let mut reachable_lib_methods: HashSet<(usize, usize, usize)> = HashSet::new(); // (module_idx, type_idx, method_idx)

    let mut changed = true;
    while changed {
        changed = false;

        for (m_idx, m) in modules.iter().enumerate() {
            if !m.is_library {
                continue;
            }

            // Check module-level functions
            for (f_idx, func) in m.functions.iter().enumerate() {
                if reachable_lib_funcs.contains(&(m_idx, f_idx)) {
                    continue;
                }
                let is_reachable = reachable_symbols.contains(&func.name)
                    || reachable_symbols.contains(&format!("{}.{}", m.name, func.name))
                    || reachable_symbols.contains(&format!("{}/{}", m.name, func.name));

                if is_reachable {
                    reachable_lib_funcs.insert((m_idx, f_idx));
                    let old_size = reachable_symbols.len();
                    collect_from_function(func, &mut reachable_symbols);
                    if reachable_symbols.len() != old_size {
                        changed = true;
                    }
                }
            }

            // Check types in library
            for (td_idx, td) in m.types.iter().enumerate() {
                let type_is_newly_reachable = !reachable_lib_types.contains(&(m_idx, td_idx))
                    && (reachable_symbols.contains(&td.name)
                        || reachable_symbols.contains(&format!("{}.{}", m.name, td.name))
                        || reachable_symbols.contains(&format!("{}/{}", m.name, td.name)));

                if type_is_newly_reachable {
                    reachable_lib_types.insert((m_idx, td_idx));
                    let old_size = reachable_symbols.len();
                    // When a type is reachable, its fields, constructors, and static init are reachable
                    for f in &td.fields {
                        collect_from_type(&f.field_type, &mut reachable_symbols);
                        if let Some(def) = &f.default_value {
                            collect_from_expr(def, &mut reachable_symbols);
                        }
                    }
                    for ctor in &td.constructors {
                        for p in &ctor.params {
                            collect_from_type(&p.param_type, &mut reachable_symbols);
                        }
                        for s in &ctor.body {
                            collect_from_stmt(s, &mut reachable_symbols);
                        }
                    }
                    for s in &td.static_init_stmts {
                        collect_from_stmt(s, &mut reachable_symbols);
                    }
                    if reachable_symbols.len() != old_size {
                        changed = true;
                    }
                }

                // If type is reachable, check its methods
                if reachable_lib_types.contains(&(m_idx, td_idx)) {
                    for (meth_idx, meth) in td.methods.iter().enumerate() {
                        if reachable_lib_methods.contains(&(m_idx, td_idx, meth_idx)) {
                            continue;
                        }
                        let is_meth_reachable = reachable_symbols.contains(&meth.name)
                            || reachable_symbols.contains(&format!("{}.{}", td.name, meth.name));

                        if is_meth_reachable {
                            reachable_lib_methods.insert((m_idx, td_idx, meth_idx));
                            let old_size = reachable_symbols.len();
                            collect_from_function(meth, &mut reachable_symbols);
                            if reachable_symbols.len() != old_size {
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Construct pruned modules
    let mut pruned_modules = Vec::new();
    for (m_idx, m) in modules.iter().enumerate() {
        if !m.is_library {
            pruned_modules.push(m.clone());
            continue;
        }

        // Library module: filter functions and types
        let filtered_functions: Vec<FunctionDef> = m
            .functions
            .iter()
            .enumerate()
            .filter(|(f_idx, _)| reachable_lib_funcs.contains(&(m_idx, *f_idx)))
            .map(|(_, f)| f.clone())
            .collect();

        let mut filtered_types: Vec<TypeDecl> = Vec::new();
        for (td_idx, td) in m.types.iter().enumerate() {
            if !reachable_lib_types.contains(&(m_idx, td_idx)) {
                continue;
            }
            let mut td_clone = td.clone();
            td_clone.methods = td
                .methods
                .iter()
                .enumerate()
                .filter(|(meth_idx, _)| reachable_lib_methods.contains(&(m_idx, td_idx, *meth_idx)))
                .map(|(_, m)| m.clone())
                .collect();
            filtered_types.push(td_clone);
        }

        // If the library module has no reachable functions, types, globals, or hooks, drop it entirely
        let is_empty = filtered_functions.is_empty()
            && filtered_types.is_empty()
            && m.hooks.is_empty()
            && m.globals.is_empty()
            && m.init_stmts.is_empty();

        if !is_empty {
            let mut pruned_m = m.clone();
            pruned_m.functions = filtered_functions;
            pruned_m.types = filtered_types;
            pruned_modules.push(pruned_m);
        }
    }

    pruned_modules
}

fn collect_from_function(func: &FunctionDef, out: &mut HashSet<String>) {
    out.insert(func.name.clone());
    collect_from_type(&func.return_type, out);
    for p in &func.params {
        collect_from_type(&p.param_type, out);
        if let Some(def) = &p.default_value {
            collect_from_expr(def, out);
        }
    }
    for pre in &func.preconditions {
        collect_from_expr(&pre.cond, out);
    }
    for post in &func.postconditions {
        collect_from_expr(&post.cond, out);
    }
    for s in &func.body {
        collect_from_stmt(s, out);
    }
}

fn collect_from_type_decl(td: &TypeDecl, out: &mut HashSet<String>) {
    out.insert(td.name.clone());
    for f in &td.fields {
        collect_from_type(&f.field_type, out);
        if let Some(def) = &f.default_value {
            collect_from_expr(def, out);
        }
    }
    for ctor in &td.constructors {
        for p in &ctor.params {
            collect_from_type(&p.param_type, out);
        }
        for s in &ctor.body {
            collect_from_stmt(s, out);
        }
    }
    for s in &td.static_init_stmts {
        collect_from_stmt(s, out);
    }
    for meth in &td.methods {
        collect_from_function(meth, out);
    }
    for h in &td.hooks {
        collect_from_function(&h.function, out);
    }
}

fn collect_from_type(t: &Type, out: &mut HashSet<String>) {
    match t {
        Type::Custom(name) => {
            out.insert(name.clone());
            if let Some(short) = name.rsplit('.').next() {
                out.insert(short.to_string());
            }
        }
        Type::Generic(name, args) => {
            out.insert(name.clone());
            out.insert(mangle_generic_name(name, args));
            if let Some(short) = name.rsplit('.').next() {
                out.insert(short.to_string());
            }
            for a in args {
                collect_from_type(a, out);
            }
        }
        Type::Class(desc) => {
            // e.g. "Lcom/swaga/BlurConfig;" -> "BlurConfig" and "com/swaga/BlurConfig"
            let trimmed = desc.trim_start_matches('L').trim_end_matches(';');
            out.insert(trimmed.to_string());
            if let Some(short) = trimmed.rsplit('/').next() {
                out.insert(short.to_string());
            }
        }
        Type::Array(inner) | Type::Ref(inner, _) | Type::ErrorUnion(inner) => {
            collect_from_type(inner, out);
        }
        Type::TypedErrorUnion(inner, err_set) => {
            collect_from_type(inner, out);
            out.insert(err_set.clone());
        }
        _ => {}
    }
}

fn collect_from_stmt(stmt: &Stmt, out: &mut HashSet<String>) {
    match stmt {
        Stmt::Assign { explicit_type, value, .. } => {
            if let Some(t) = explicit_type {
                collect_from_type(t, out);
            }
            collect_from_expr(value, out);
        }
        Stmt::MemberAssign { object, member, value } => {
            collect_from_expr(object, out);
            out.insert(member.clone());
            collect_from_expr(value, out);
        }
        Stmt::ArrayAssign { array, index, value } => {
            collect_from_expr(array, out);
            collect_from_expr(index, out);
            collect_from_expr(value, out);
        }
        Stmt::Expr(e) | Stmt::Throw(e) => {
            collect_from_expr(e, out);
        }
        Stmt::Defer(s) | Stmt::ErrDefer(s) => {
            collect_from_stmt(s, out);
        }
        Stmt::Guard { cond, else_branch } => {
            collect_from_expr(cond, out);
            for s in else_branch {
                collect_from_stmt(s, out);
            }
        }
        Stmt::GuardLet { explicit_type, value, else_branch, .. } => {
            if let Some(t) = explicit_type {
                collect_from_type(t, out);
            }
            collect_from_expr(value, out);
            for s in else_branch {
                collect_from_stmt(s, out);
            }
        }
        Stmt::With { target, body } => {
            collect_from_expr(target, out);
            for s in body {
                collect_from_stmt(s, out);
            }
        }
        Stmt::Destructure { value, .. } => {
            collect_from_expr(value, out);
        }
        Stmt::If { cond, then_branch, else_branch } => {
            collect_from_expr(cond, out);
            for s in then_branch {
                collect_from_stmt(s, out);
            }
            if let Some(els) = else_branch {
                for s in els {
                    collect_from_stmt(s, out);
                }
            }
        }
        Stmt::While { cond, body } => {
            collect_from_expr(cond, out);
            for s in body {
                collect_from_stmt(s, out);
            }
        }
        Stmt::For { start, end, body, .. } => {
            collect_from_expr(start, out);
            collect_from_expr(end, out);
            for s in body {
                collect_from_stmt(s, out);
            }
        }
        Stmt::ForEach { iterable, body, .. } => {
            collect_from_expr(iterable, out);
            for s in body {
                collect_from_stmt(s, out);
            }
        }
        Stmt::Lock { obj, body } => {
            collect_from_expr(obj, out);
            for s in body {
                collect_from_stmt(s, out);
            }
        }
        Stmt::TryCatch { try_body, catch_type, catch_body, .. } => {
            if let Some(ct) = catch_type {
                out.insert(ct.clone());
            }
            for s in try_body {
                collect_from_stmt(s, out);
            }
            for s in catch_body {
                collect_from_stmt(s, out);
            }
        }
        Stmt::ContractAssert { cond, .. } => {
            collect_from_expr(cond, out);
        }
        Stmt::Block(stmts) => {
            for s in stmts {
                collect_from_stmt(s, out);
            }
        }
        Stmt::Return(Some(e)) => {
            collect_from_expr(e, out);
        }
        Stmt::Return(None) | Stmt::Break | Stmt::Continue => {}
        Stmt::Arena { body, .. } => {
            for s in body {
                collect_from_stmt(s, out);
            }
        }
        Stmt::IfChain { parts, then_branch, else_branch } => {
            for p in parts {
                match p {
                    IfCondPart::Expr(e) => collect_from_expr(e, out),
                    IfCondPart::Let { explicit_type, value, .. } => {
                        if let Some(t) = explicit_type {
                            collect_from_type(t, out);
                        }
                        collect_from_expr(value, out);
                    }
                }
            }
            for s in then_branch {
                collect_from_stmt(s, out);
            }
            if let Some(els) = else_branch {
                for s in els {
                    collect_from_stmt(s, out);
                }
            }
        }
        Stmt::ComptimeFor { target_type, body, .. } => {
            out.insert(target_type.clone());
            for s in body {
                collect_from_stmt(s, out);
            }
        }
        Stmt::ExhaustiveWhen { subject, desugared, .. } => {
            collect_from_expr(subject, out);
            collect_from_stmt(desugared, out);
        }
        Stmt::Asm(_) => {}
    }
}

fn collect_from_expr(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Ident(name) => {
            out.insert(name.clone());
            if let Some((base, _)) = name.split_once("__") {
                out.insert(base.to_string());
            }
        }
        Expr::MemberAccess { object, member }
        | Expr::SafeMemberAccess { object, member } => {
            collect_from_expr(object, out);
            out.insert(member.clone());
        }
        Expr::SafeCall { object, member, args } => {
            collect_from_expr(object, out);
            out.insert(member.clone());
            for a in args {
                collect_from_expr(a, out);
            }
        }
        Expr::Call { callee, args } => {
            collect_from_expr(callee, out);
            for a in args {
                collect_from_expr(a, out);
            }
        }
        Expr::Unary { expr, .. }
        | Expr::Borrow { expr, .. }
        | Expr::Deref(expr)
        | Expr::Old(expr)
        | Expr::Comptime(expr)
        | Expr::Await(expr) => {
            collect_from_expr(expr, out);
        }
        Expr::Logical { left, right, .. }
        | Expr::Binary { left, right, .. }
        | Expr::NullCoalesce { left, right } => {
            collect_from_expr(left, out);
            collect_from_expr(right, out);
        }
        Expr::ArrayLit(items) => {
            for it in items {
                collect_from_expr(it, out);
            }
        }
        Expr::ArrayAccess { array, index } => {
            collect_from_expr(array, out);
            collect_from_expr(index, out);
        }
        Expr::Cast { expr, target }
        | Expr::SafeCast { expr, target }
        | Expr::IsType { expr, target, .. } => {
            collect_from_expr(expr, out);
            collect_from_type(target, out);
        }
        Expr::Ternary { cond, then_expr, else_expr } => {
            collect_from_expr(cond, out);
            collect_from_expr(then_expr, out);
            collect_from_expr(else_expr, out);
        }
        Expr::NewArray { elem_type, size } => {
            collect_from_type(elem_type, out);
            collect_from_expr(size, out);
        }
        Expr::ClassLiteral(target) => {
            collect_from_type(target, out);
        }
        Expr::StringInterp(parts) => {
            for p in parts {
                if let StringPart::Expr(e) = p {
                    collect_from_expr(e, out);
                }
            }
        }
        Expr::TryPropagate(inner) | Expr::ComptimeFieldAccess { object: inner, .. } => {
            collect_from_expr(inner, out);
        }
        Expr::CatchError { expr, fallback, .. } => {
            collect_from_expr(expr, out);
            collect_from_expr(fallback, out);
        }
        Expr::Literal(_) | Expr::Error(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::Lexer;
    use crate::parser::Parser;
    use crate::codegen::Codegen;
    use crate::dex::reader::DexIndex;

    #[test]
    fn test_tree_shaking_library_dce() {
        let app_code = r#"
fn run_app() -> i32:
    return math_helper()
"#;

        let lib_code = r#"
fn math_helper() -> i32:
    return 42

fn unused_huge_lib_function() -> i32:
    return 9999

struct UnusedDataStruct:
    field: i32
"#;

        let app_tokens = Lexer::new(app_code).tokenize().unwrap();
        let mut app_mod = Parser::new(app_tokens).parse_module("App").unwrap();
        app_mod.is_library = false;

        let lib_tokens = Lexer::new(lib_code).tokenize().unwrap();
        let mut lib_mod = Parser::new(lib_tokens).parse_module("MathLib").unwrap();
        lib_mod.is_library = true;

        let modules = vec![app_mod, lib_mod];
        let shaken = tree_shake_modules(&modules);

        // App module unchanged
        assert_eq!(shaken[0].name, "App");
        assert_eq!(shaken[0].functions.len(), 1);

        // MathLib pruned: only `math_helper` kept, `unused_huge_lib_function` and `UnusedDataStruct` removed!
        assert_eq!(shaken[1].name, "MathLib");
        assert_eq!(shaken[1].functions.len(), 1);
        assert_eq!(shaken[1].functions[0].name, "math_helper");
        assert_eq!(shaken[1].types.len(), 0);

        // Now compile to DEX and ensure unused symbols never enter the DEX binary
        let codegen = Codegen::new("App");
        let dex_builder = codegen.compile_modules(&modules).unwrap();
        let dex_bytes = dex_builder.build().unwrap();

        let reader = DexIndex::from_bytes(dex_bytes).unwrap();
        assert!(reader.has_string("math_helper"));
        assert!(!reader.has_string("unused_huge_lib_function"));
        assert!(!reader.has_class("UnusedDataStruct"));
    }
}

