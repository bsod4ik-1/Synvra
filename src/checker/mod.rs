//! Type Checker and BorrowChecker for Synvra.
//! Enforces ownership, borrowing (& and &mut), and verifies zero-GC value types.

use std::collections::{HashMap, HashSet};
use crate::ast::*;

#[derive(Clone, Debug, PartialEq)]
#[allow(dead_code)]
pub enum OwnershipState {
    Uninitialized,
    Owned,
    Moved(String), // moved to another variable
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct VarInfo {
    pub name: String,
    pub var_type: Type,
    pub ownership: OwnershipState,
    pub active_borrows: usize, // count of immutable borrows
    pub is_mutably_borrowed: bool,
    pub is_no_gc: bool,
    pub is_linear: bool,
}

pub struct Scope {
    pub variables: HashMap<String, VarInfo>,
    pub borrows_acquired: Vec<(String, bool)>,
}

impl Scope {
    pub fn new() -> Self {
        Self {
            variables: HashMap::new(),
            borrows_acquired: Vec::new(),
        }
    }
}

#[derive(Clone, Default)]
pub struct SharedModuleSymbols {
    pub types: HashMap<String, TypeDecl>,
    pub fn_affinities: HashMap<String, ThreadAffinity>,
    pub fn_deleted: HashMap<String, String>,
    pub fn_deprecated: HashMap<String, String>,
    pub fn_return_types: HashMap<String, Type>,
    pub fn_param_overloads: HashMap<String, Vec<Vec<(String, Type)>>>,
    pub method_consumes_self: HashMap<(String, String), bool>,
    pub fn_consume_params: HashMap<String, Vec<bool>>,
}

impl SharedModuleSymbols {
    /// Builds cross-module symbol tables ONCE in O(N) time across any number of modules
    /// (zero O(N^2) loops and zero arbitrary file-count cutoffs!).
    pub fn from_modules(modules: &[Module]) -> Self {
        let mut s = Self::default();
        for m in modules {
            s.register_module(m);
        }
        s
    }

    pub fn register_module(&mut self, module: &Module) {
        for td in &module.types {
            self.types.insert(td.name.clone(), td.clone());
            for m in &td.methods {
                self.record_fn_meta(Some(&td.name), m);
            }
        }
        for func in &module.functions {
            self.record_fn_meta(Some(&module.name), func);
        }
        for nlib in &module.native_libs {
            for nf in &nlib.functions {
                let q = format!("{}.{}", nlib.alias, nf.name);
                if nf.return_type != Type::Inferred {
                    self.fn_return_types.insert(q.clone(), nf.return_type.clone());
                }
                let ptypes: Vec<(String, Type)> = nf
                    .params
                    .iter()
                    .map(|p| (p.name.clone(), p.param_type.clone()))
                    .collect();
                self.fn_param_overloads.entry(q).or_default().push(ptypes);
            }
        }
    }

    fn record_fn_meta(&mut self, prefix: Option<&str>, func: &FunctionDef) {
        let keys: Vec<String> = match prefix {
            Some(p) => vec![format!("{}.{}", p, func.name), func.name.clone()],
            None => vec![func.name.clone()],
        };
        let ptypes: Vec<(String, Type)> = func
            .params
            .iter()
            .map(|p| (p.name.clone(), p.param_type.clone()))
            .collect();
        for k in &keys {
            if let Some(aff) = func.thread_affinity {
                self.fn_affinities.insert(k.clone(), aff);
            }
            if let Some(ref msg) = func.deleted_reason {
                self.fn_deleted.insert(k.clone(), msg.clone());
            }
            if let Some(ref msg) = func.deprecated_reason {
                self.fn_deprecated.insert(k.clone(), msg.clone());
            }
            let cflags: Vec<bool> = func.params.iter().map(|p| p.is_consume).collect();
            if cflags.iter().any(|&b| b) {
                self.fn_consume_params.insert(k.clone(), cflags);
            }
            if func.return_type != Type::Inferred {
                self.fn_return_types.insert(k.clone(), func.return_type.clone());
            }
            self.fn_param_overloads
                .entry(k.clone())
                .or_default()
                .push(ptypes.clone());
        }
        if let Some(p) = prefix {
            if func.consumes_self {
                self.method_consumes_self
                    .insert((p.to_string(), func.name.clone()), true);
            }
        }
    }
}

fn normalize_type(ty: &Type) -> &Type {
    match ty {
        Type::Ref(inner, _) | Type::ErrorUnion(inner) | Type::TypedErrorUnion(inner, _) => {
            normalize_type(inner)
        }
        other => other,
    }
}

fn is_numeric_type(ty: &Type) -> bool {
    matches!(
        ty,
        Type::I8
            | Type::U8
            | Type::I16
            | Type::U16
            | Type::I32
            | Type::I64
            | Type::F32
            | Type::F64
    )
}

fn is_str_type(ty: &Type) -> bool {
    matches!(ty, Type::Str)
        || matches!(ty, Type::Custom(s) if s == "String" || s == "str" || s == "CharSequence")
        || matches!(ty, Type::Class(d) if d == "Ljava/lang/String;" || d == "Ljava/lang/CharSequence;")
}

pub fn is_type_incompatible(expected: &Type, actual: &Type) -> bool {
    // Error union functions (`-> !T` or `-> T ! ErrorSet`) validly return `error.Name` sentinels (`Ljava/lang/String;`)
    if matches!(expected, Type::ErrorUnion(_) | Type::TypedErrorUnion(_, _))
        && matches!(actual, Type::Class(d) if d == "Ljava/lang/String;")
    {
        return false;
    }
    let e = normalize_type(expected);
    let a = normalize_type(actual);
    if is_numeric_type(e) && matches!(a, Type::Void | Type::Custom(_) | Type::Class(_)) {
        return true;
    }
    if matches!(e, Type::Inferred)
        || matches!(a, Type::Inferred)
        || matches!(e, Type::Class(d) if d == "Ljava/lang/Object;")
        || matches!(a, Type::Class(d) if d == "Ljava/lang/Object;")
        || matches!(e, Type::Custom(s) if s == "Object" || s == "Any")
        || matches!(a, Type::Custom(s) if s == "Object" || s == "Any")
    {
        return false;
    }
    if matches!(e, Type::Void) && !matches!(a, Type::Void) {
        return true;
    }
    if is_numeric_type(e) && (is_str_type(a) || matches!(a, Type::Bool | Type::Array(_))) {
        return true;
    }
    if is_str_type(e) && (is_numeric_type(a) || matches!(a, Type::Bool | Type::Array(_))) {
        return true;
    }
    if matches!(e, Type::Bool) && (is_numeric_type(a) || is_str_type(a) || matches!(a, Type::Array(_))) {
        return true;
    }
    if matches!(e, Type::Array(_)) && (is_numeric_type(a) || is_str_type(a) || matches!(a, Type::Bool)) {
        return true;
    }
    false
}

pub struct BorrowChecker<'a> {
    shared: Option<&'a SharedModuleSymbols>,
    scopes: Vec<Scope>,
    types: HashMap<String, TypeDecl>,
    const_bindings: HashSet<String>,
    non_volatile_globals: HashSet<String>,
    fn_affinities: HashMap<String, ThreadAffinity>,
    fn_deleted: HashMap<String, String>,
    fn_deprecated: HashMap<String, String>,
    fn_return_types: HashMap<String, Type>,
    fn_param_overloads: HashMap<String, Vec<Vec<(String, Type)>>>,
    method_consumes_self: HashMap<(String, String), bool>,
    fn_consume_params: HashMap<String, Vec<bool>>,
    current_return_type: Type,
    current_fn_name: String,
    current_thread_affinity: Option<ThreadAffinity>,
    in_async_fn: bool,
    in_initializer: bool,
    loop_depth: usize,
    lock_depth: usize,
    allow_unused_imports: bool,
    errors: Vec<String>,
}

impl BorrowChecker<'static> {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::with_unused_imports_allowed(false)
    }

    pub fn with_unused_imports_allowed(allow_unused_imports: bool) -> Self {
        Self {
            shared: None,
            scopes: vec![Scope::new()],
            types: HashMap::new(),
            const_bindings: HashSet::new(),
            non_volatile_globals: HashSet::new(),
            fn_affinities: HashMap::new(),
            fn_deleted: HashMap::new(),
            fn_deprecated: HashMap::new(),
            fn_return_types: HashMap::new(),
            fn_param_overloads: HashMap::new(),
            method_consumes_self: HashMap::new(),
            fn_consume_params: HashMap::new(),
            current_return_type: Type::Void,
            current_fn_name: String::new(),
            current_thread_affinity: None,
            in_async_fn: true,
            in_initializer: false,
            loop_depth: 0,
            lock_depth: 0,
            allow_unused_imports,
            errors: Vec::new(),
        }
    }
}

impl<'a> BorrowChecker<'a> {
    pub fn with_shared_symbols(shared: &'a SharedModuleSymbols, allow_unused_imports: bool) -> Self {
        Self {
            shared: Some(shared),
            scopes: vec![Scope::new()],
            types: HashMap::new(),
            const_bindings: HashSet::new(),
            non_volatile_globals: HashSet::new(),
            fn_affinities: HashMap::new(),
            fn_deleted: HashMap::new(),
            fn_deprecated: HashMap::new(),
            fn_return_types: HashMap::new(),
            fn_param_overloads: HashMap::new(),
            method_consumes_self: HashMap::new(),
            fn_consume_params: HashMap::new(),
            current_return_type: Type::Void,
            current_fn_name: String::new(),
            current_thread_affinity: None,
            in_async_fn: true,
            in_initializer: false,
            loop_depth: 0,
            lock_depth: 0,
            allow_unused_imports,
            errors: Vec::new(),
        }
    }

    fn lookup_type(&self, name: &str) -> Option<&TypeDecl> {
        self.types
            .get(name)
            .or_else(|| self.shared.and_then(|s| s.types.get(name)))
    }

    fn lookup_affinity(&self, key: &str) -> Option<ThreadAffinity> {
        self.fn_affinities
            .get(key)
            .copied()
            .or_else(|| self.shared.and_then(|s| s.fn_affinities.get(key).copied()))
    }

    fn lookup_deleted(&self, key: &str) -> Option<&str> {
        self.fn_deleted
            .get(key)
            .map(|s| s.as_str())
            .or_else(|| self.shared.and_then(|s| s.fn_deleted.get(key).map(|v| v.as_str())))
    }

    fn lookup_deprecated(&self, key: &str) -> Option<&str> {
        self.fn_deprecated
            .get(key)
            .map(|s| s.as_str())
            .or_else(|| self.shared.and_then(|s| s.fn_deprecated.get(key).map(|v| v.as_str())))
    }

    fn lookup_return_type(&self, key: &str) -> Option<&Type> {
        self.fn_return_types
            .get(key)
            .or_else(|| self.shared.and_then(|s| s.fn_return_types.get(key)))
    }

    fn lookup_param_overloads(&self, key: &str) -> Option<&[Vec<(String, Type)>]> {
        self.fn_param_overloads
            .get(key)
            .map(|v| v.as_slice())
            .or_else(|| self.shared.and_then(|s| s.fn_param_overloads.get(key).map(|v| v.as_slice())))
    }

    fn lookup_consume_params(&self, key: &str) -> Option<&[bool]> {
        self.fn_consume_params
            .get(key)
            .map(|v| v.as_slice())
            .or_else(|| self.shared.and_then(|s| s.fn_consume_params.get(key).map(|v| v.as_slice())))
    }

    fn lookup_consumes_self(&self, tname: &str, method: &str) -> bool {
        let k = (tname.to_string(), method.to_string());
        self.method_consumes_self
            .get(&k)
            .copied()
            .or_else(|| self.shared.and_then(|s| s.method_consumes_self.get(&k).copied()))
            .unwrap_or(false)
    }

    fn is_type_no_gc(&self, ty: &Type) -> bool {
        match ty {
            Type::Custom(name) => self.lookup_type(name).map_or(false, |t| t.is_no_gc || t.is_value || t.is_linear),
            _ => false,
        }
    }

    fn is_type_linear(&self, ty: &Type) -> bool {
        match ty {
            Type::Custom(name) => self.lookup_type(name).map_or(false, |t| t.is_linear),
            _ => false,
        }
    }

    fn is_type_sendable(&self, ty: &Type) -> bool {
        match ty {
            Type::Void
            | Type::Bool
            | Type::I8
            | Type::U8
            | Type::I16
            | Type::U16
            | Type::I32
            | Type::I64
            | Type::F32
            | Type::F64
            | Type::Str => true,
            Type::Custom(name) => self
                .lookup_type(name)
                .map_or(false, |t| t.is_sendable || t.is_value || t.kind == TypeDeclKind::Enum || t.kind == TypeDeclKind::ErrorSet),
            _ => false,
        }
    }

    fn record_fn_meta(&mut self, prefix: Option<&str>, func: &FunctionDef) {
        let keys: Vec<String> = match prefix {
            Some(p) => vec![format!("{}.{}", p, func.name), func.name.clone()],
            None => vec![func.name.clone()],
        };
        let ptypes: Vec<(String, Type)> = func
            .params
            .iter()
            .map(|p| (p.name.clone(), p.param_type.clone()))
            .collect();
        for k in &keys {
            if let Some(aff) = func.thread_affinity {
                self.fn_affinities.insert(k.clone(), aff);
            }
            if let Some(ref msg) = func.deleted_reason {
                self.fn_deleted.insert(k.clone(), msg.clone());
            }
            if let Some(ref msg) = func.deprecated_reason {
                self.fn_deprecated.insert(k.clone(), msg.clone());
            }
            let cflags: Vec<bool> = func.params.iter().map(|p| p.is_consume).collect();
            if cflags.iter().any(|&b| b) {
                self.fn_consume_params.insert(k.clone(), cflags);
            }
            if func.return_type != Type::Inferred {
                self.fn_return_types.insert(k.clone(), func.return_type.clone());
            }
            self.fn_param_overloads
                .entry(k.clone())
                .or_default()
                .push(ptypes.clone());
        }
        if let Some(p) = prefix {
            if func.consumes_self {
                self.method_consumes_self
                    .insert((p.to_string(), func.name.clone()), true);
            }
        }
    }

    /// Registers types and function/method signatures from another module so cross-module
    /// checks (typed errors, exhaustive enums, linear ownership, `@delete`, concurrency) work seamlessly.
    #[allow(dead_code)]
    pub fn register_module_symbols(&mut self, module: &Module) {
        for td in &module.types {
            self.types.insert(td.name.clone(), td.clone());
            for m in &td.methods {
                self.record_fn_meta(Some(&td.name), m);
            }
        }
        for func in &module.functions {
            self.record_fn_meta(Some(&module.name), func);
        }
    }

    pub fn check_module(&mut self, module: &Module) -> Result<(), Vec<String>> {
        self.check_imports(module);

        for td in &module.types {
            self.types.insert(td.name.clone(), td.clone());
        }
        for func in &module.functions {
            self.record_fn_meta(None, func);
        }
        for td in &module.types {
            for m in &td.methods {
                self.record_fn_meta(Some(&td.name), m);
            }
            if td.is_sendable {
                for f in &td.fields {
                    if !f.is_const && !f.is_volatile && !self.is_type_sendable(&f.field_type) {
                        self.errors.push(format!(
                            "Concurrency: @sendable type '{}' cannot contain non-sendable mutable field '{}'",
                            td.name, f.name
                        ));
                    }
                }
            }
        }

        // Top-level module scope for globals & static `init:` block
        self.enter_scope();
        let prev_async = self.in_async_fn;
        self.in_async_fn = false;

        for g in &module.globals {
            self.check_expr(&g.value);
            let inferred = self.infer_expr_type(&g.value);
            if let Some(ref exp) = g.var_type {
                if is_type_incompatible(exp, &inferred) {
                    self.errors.push(format!(
                        "TYPE008: Cannot initialize global '{}' of type {:?} with incompatible type {:?}",
                        g.name, exp, inferred
                    ));
                }
            }
            let ty = g.var_type.clone().unwrap_or(inferred);
            let is_no_gc = self.is_type_no_gc(&ty);
            self.declare_var(&g.name, ty, is_no_gc);
            if g.is_const {
                self.const_bindings.insert(g.name.clone());
            } else if !g.is_volatile {
                self.non_volatile_globals.insert(g.name.clone());
            }
        }

        self.in_initializer = true;
        for stmt in &module.init_stmts {
            self.check_stmt(stmt);
        }
        self.in_initializer = false;
        self.in_async_fn = prev_async;

        for td in &module.types {
            self.check_type_decl(td);
        }

        for func in &module.functions {
            self.check_function(func, false);
        }

        for hook in &module.hooks {
            self.check_function(&hook.function, false);
        }

        // Check `test "name":` blocks with full static type & borrow analysis (Fixes #6!)
        for test in &module.tests {
            let synth = FunctionDef {
                name: format!("test \"{}\"", test.name),
                receiver: None,
                params: vec![],
                return_type: Type::Void,
                preconditions: vec![],
                postconditions: vec![],
                body: test.body.clone(),
                is_async: false,
                is_static: true,
                is_inline: false,
                takes_self: false,
                consumes_self: false,
                thread_affinity: None,
                deleted_reason: None,
                deprecated_reason: None,
            };
            self.check_function(&synth, false);
        }

        self.exit_scope();

        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(self.errors.clone())
        }
    }

    fn check_imports(&mut self, module: &Module) {
        let mut seen_exact: HashSet<(String, Option<String>)> = HashSet::new();
        let mut seen_bindings: HashMap<String, &ImportSpec> = HashMap::new();

        for imp in &module.imports {
            if !seen_exact.insert((imp.path.clone(), imp.alias.clone())) {
                self.errors.push(format!(
                    "Duplicate import '{}' at line {}, col {}",
                    imp.path, imp.line, imp.col
                ));
                continue;
            }
            let binding = imp.binding();
            if binding != "_" {
                if let Some(prev) = seen_bindings.get(binding) {
                    self.errors.push(format!(
                        "Conflicting import name '{}': '{}' (line {}, col {}) collides with '{}' (line {}, col {})",
                        binding, imp.path, imp.line, imp.col, prev.path, prev.line, prev.col
                    ));
                } else {
                    seen_bindings.insert(binding.to_string(), imp);
                }
            }
        }

        if self.allow_unused_imports {
            return;
        }

        let used = collect_used_symbols(module);
        for imp in &module.imports {
            let binding = imp.binding();
            if binding == "_" {
                continue;
            }
            let clean_path = imp.path.trim_start_matches('.');
            if clean_path == "std" || clean_path.starts_with("std.") {
                continue;
            }
            if !used.contains(binding) && !used.contains(&imp.path) && !used.contains(clean_path) {
                self.errors.push(format!(
                    "Unused import '{}' at line {}, col {}",
                    imp.path, imp.line, imp.col
                ));
            }
        }
    }

    fn check_type_decl(&mut self, td: &TypeDecl) {
        self.enter_scope();
        let prev_async = self.in_async_fn;
        let prev_consts = self.const_bindings.clone();
        self.in_async_fn = false;

        for f in &td.fields {
            if let Some(def) = &f.default_value {
                self.check_expr(def);
            }
            let ty = if f.field_type != Type::Inferred {
                f.field_type.clone()
            } else if let Some(def) = &f.default_value {
                self.infer_expr_type(def)
            } else {
                Type::Inferred
            };
            let is_no_gc = self.is_type_no_gc(&ty);
            self.declare_var(&f.name, ty, is_no_gc);
            if f.is_const {
                self.const_bindings.insert(f.name.clone());
            }
        }

        self.in_initializer = true;
        for stmt in &td.static_init_stmts {
            self.check_stmt(stmt);
        }
        self.in_initializer = false;

        for ctor in &td.constructors {
            self.enter_scope();
            self.declare_var("self", Type::Custom(td.name.clone()), td.is_no_gc);
            for p in &ctor.params {
                if let Some(def_val) = &p.default_value {
                    self.check_expr(def_val);
                }
                let is_no_gc = self.is_type_no_gc(&p.param_type);
                self.declare_var(&p.name, p.param_type.clone(), is_no_gc);
            }
            self.in_initializer = true;
            for s in &ctor.body {
                self.check_stmt(s);
            }
            self.in_initializer = false;
            self.exit_scope();
        }

        for method in &td.methods {
            self.check_function(method, td.is_no_gc);
        }

        for hook in &td.hooks {
            self.check_function(&hook.function, false);
        }

        self.const_bindings = prev_consts;
        self.in_async_fn = prev_async;
        self.exit_scope();
    }

    fn enter_scope(&mut self) {
        self.scopes.push(Scope::new());
    }

    fn exit_scope(&mut self) {
        if let Some(scope) = self.scopes.pop() {
            for (name, is_mut) in scope.borrows_acquired {
                self.release_borrow(&name, is_mut);
            }
            for (vname, var) in scope.variables {
                if var.is_linear && var.ownership == OwnershipState::Owned {
                    self.errors.push(format!(
                        "BorrowChecker: Linear/noncopyable resource '{}' ({:?}) was not consumed before scope exit",
                        vname, var.var_type
                    ));
                }
            }
        }
    }

    fn consume_var(&mut self, name: &str, reason: &str) {
        let mut err = None;
        if let Some(var) = self.find_var_mut(name) {
            if var.is_no_gc || var.is_linear {
                match &var.ownership {
                    OwnershipState::Moved(to) => {
                        err = Some(format!(
                            "BorrowChecker: Cannot use '{}' because it was already moved/consumed by '{}'",
                            name, to
                        ));
                    }
                    OwnershipState::Owned => {
                        if var.active_borrows > 0 || var.is_mutably_borrowed {
                            err = Some(format!(
                                "BorrowChecker: Cannot move/consume borrowed variable '{}'",
                                name
                            ));
                        } else {
                            var.ownership = OwnershipState::Moved(reason.to_string());
                        }
                    }
                    OwnershipState::Uninitialized => {
                        err = Some(format!("BorrowChecker: Use of uninitialized variable '{}'", name));
                    }
                }
            }
        }
        if let Some(e) = err {
            self.errors.push(e);
        }
    }

    fn snapshot_ownership(&self) -> Vec<HashMap<String, OwnershipState>> {
        self.scopes
            .iter()
            .map(|s| {
                s.variables
                    .iter()
                    .map(|(k, v)| (k.clone(), v.ownership.clone()))
                    .collect()
            })
            .collect()
    }

    fn restore_ownership(&mut self, snap: &[HashMap<String, OwnershipState>]) {
        for (scope, saved) in self.scopes.iter_mut().zip(snap.iter()) {
            for (k, st) in saved {
                if let Some(v) = scope.variables.get_mut(k) {
                    v.ownership = st.clone();
                }
            }
        }
    }

    fn release_borrow(&mut self, name: &str, is_mut: bool) {
        if let Some(var) = self.find_var_mut(name) {
            if is_mut {
                var.is_mutably_borrowed = false;
            } else if var.active_borrows > 0 {
                var.active_borrows -= 1;
            }
        }
    }

    fn check_function(&mut self, func: &FunctionDef, self_is_no_gc: bool) {
        self.enter_scope();
        let prev_async = self.in_async_fn;
        let prev_loop = self.loop_depth;
        let prev_lock = self.lock_depth;
        let prev_ret = std::mem::replace(&mut self.current_return_type, func.return_type.clone());
        let prev_fn = std::mem::replace(&mut self.current_fn_name, func.name.clone());
        let prev_aff = std::mem::replace(&mut self.current_thread_affinity, func.thread_affinity);
        self.in_async_fn = func.is_async;
        self.loop_depth = 0;
        self.lock_depth = 0;

        // Register implicit `self` and parameters (plus default argument expressions)
        if func.takes_self {
            self.declare_var_full("self", Type::Custom("Self".to_string()), self_is_no_gc, false);
        }
        for p in &func.params {
            if let Some(def_val) = &p.default_value {
                self.check_expr(def_val);
            }
            let is_no_gc = self.is_type_no_gc(&p.param_type);
            let is_linear = self.is_type_linear(&p.param_type);
            self.declare_var_full(&p.name, p.param_type.clone(), is_no_gc, is_linear);
        }

        for pre in &func.preconditions {
            self.enter_scope();
            self.check_expr(&pre.cond);
            self.exit_scope();
        }

        for stmt in &func.body {
            self.check_stmt(stmt);
        }

        for post in &func.postconditions {
            self.enter_scope();
            if let Some(ret_name) = &post.ret_binding {
                let is_no_gc = self.is_type_no_gc(&func.return_type);
                self.declare_var_full(ret_name, func.return_type.clone(), is_no_gc, false);
            }
            self.check_expr(&post.cond);
            self.exit_scope();
        }

        self.in_async_fn = prev_async;
        self.loop_depth = prev_loop;
        self.lock_depth = prev_lock;
        self.current_return_type = prev_ret;
        self.current_fn_name = prev_fn;
        self.current_thread_affinity = prev_aff;
        self.exit_scope();
    }

    fn declare_var(&mut self, name: &str, var_type: Type, is_no_gc: bool) {
        let is_linear = self.is_type_linear(&var_type);
        self.declare_var_full(name, var_type, is_no_gc, is_linear);
    }

    fn declare_var_full(&mut self, name: &str, var_type: Type, is_no_gc: bool, is_linear: bool) {
        let scope = self.scopes.last_mut().unwrap();
        scope.variables.insert(
            name.to_string(),
            VarInfo {
                name: name.to_string(),
                var_type,
                ownership: OwnershipState::Owned,
                active_borrows: 0,
                is_mutably_borrowed: false,
                is_no_gc,
                is_linear,
            },
        );
    }

    fn find_var(&self, name: &str) -> Option<&VarInfo> {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.variables.get(name) {
                return Some(v);
            }
        }
        None
    }

    fn find_var_mut(&mut self, name: &str) -> Option<&mut VarInfo> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(v) = scope.variables.get_mut(name) {
                return Some(v);
            }
        }
        None
    }

    fn check_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Assign { target, explicit_type, value } => {
                if explicit_type.is_none() && !self.in_initializer && self.const_bindings.contains(target) {
                    self.errors.push(format!(
                        "Cannot reassign immutable const '{}'",
                        target
                    ));
                }
                if explicit_type.is_none()
                    && self.current_thread_affinity == Some(ThreadAffinity::Worker)
                    && self.lock_depth == 0
                    && self.non_volatile_globals.contains(target)
                {
                    self.errors.push(format!(
                        "Concurrency: @worker function mutates non-volatile shared global '{}' outside a lock",
                        target
                    ));
                }
                let inferred_type = self.infer_expr_type(value);
                let existing_type = self.find_var(target).map(|v| v.var_type.clone());
                let ctx_fn = if self.current_fn_name.is_empty() {
                    String::new()
                } else {
                    format!(" in '{}'", self.current_fn_name)
                };
                if let Some(exp) = explicit_type {
                    if is_type_incompatible(exp, &inferred_type) {
                        self.errors.push(format!(
                            "TYPE008: Cannot assign incompatible type {:?} to variable '{}' of type {:?}{}",
                            inferred_type, target, exp, ctx_fn
                        ));
                    }
                } else if let Some(ref existing_ty) = existing_type {
                    if is_type_incompatible(existing_ty, &inferred_type) {
                        self.errors.push(format!(
                            "TYPE008: Cannot assign incompatible type {:?} to variable '{}' of type {:?}{}",
                            inferred_type, target, existing_ty, ctx_fn
                        ));
                    }
                }
                // Preserve an existing variable's declared static type across untyped reassignments!
                let final_type = if let Some(exp) = explicit_type {
                    exp.clone()
                } else if let Some(ex) = existing_type.filter(|t| *t != Type::Inferred) {
                    ex
                } else {
                    inferred_type
                };

                // Check if right-hand side is a move of a No-GC or linear value
                if let Expr::Ident(source_var) = value {
                    let mut move_error = None;
                    if let Some(src) = self.find_var_mut(source_var) {
                        if src.is_no_gc || src.is_linear {
                            match &src.ownership {
                                OwnershipState::Moved(to) => {
                                    move_error = Some(format!(
                                        "Use of moved variable '{}' (already moved to '{}')",
                                        source_var, to
                                    ));
                                }
                                OwnershipState::Owned => {
                                    if src.active_borrows > 0 || src.is_mutably_borrowed {
                                        move_error = Some(format!(
                                            "Cannot move borrowed variable '{}'",
                                            source_var
                                        ));
                                    } else {
                                        src.ownership = OwnershipState::Moved(target.clone());
                                    }
                                }
                                OwnershipState::Uninitialized => {
                                    move_error = Some(format!(
                                        "Use of uninitialized variable '{}'",
                                        source_var
                                    ));
                                }
                            }
                        }
                    }
                    if let Some(err) = move_error {
                        self.errors.push(err);
                    }
                } else {
                    self.check_expr(value);
                }

                let is_no_gc = self.is_type_no_gc(&final_type);
                let is_linear = self.is_type_linear(&final_type);
                self.declare_var_full(target, final_type, is_no_gc, is_linear);
            }
            Stmt::MemberAssign { object, member: _, value } => {
                self.check_expr(object);
                self.check_expr(value);
            }
            Stmt::ArrayAssign { array, index, value } => {
                self.check_expr(array);
                self.check_expr(index);
                self.check_expr(value);
            }
            Stmt::Expr(expr) => {
                self.check_expr(expr);
            }
            Stmt::Defer(inner) => {
                self.check_stmt(inner);
            }
            Stmt::ErrDefer(inner) => {
                self.check_stmt(inner);
            }
            Stmt::Guard { cond, else_branch } => {
                self.check_expr(cond);
                self.enter_scope();
                for s in else_branch {
                    self.check_stmt(s);
                }
                self.exit_scope();
            }
            Stmt::GuardLet { target, explicit_type, value, else_branch } => {
                self.check_expr(value);
                self.enter_scope();
                for s in else_branch {
                    self.check_stmt(s);
                }
                self.exit_scope();
                let inferred = self.infer_expr_type(value);
                let final_type = explicit_type.clone().unwrap_or(inferred);
                let is_no_gc = self.is_type_no_gc(&final_type);
                self.declare_var(target, final_type, is_no_gc);
            }
            Stmt::Throw(expr) => {
                self.check_expr(expr);
            }
            Stmt::With { target, body } => {
                self.check_expr(target);
                self.enter_scope();
                for s in body {
                    self.check_stmt(s);
                }
                self.exit_scope();
            }
            Stmt::Destructure { names, value } => {
                self.check_expr(value);
                for n in names {
                    self.declare_var(n, Type::Inferred, false);
                }
            }
            Stmt::If { cond, then_branch, else_branch } => {
                self.check_expr(cond);
                let before = self.snapshot_ownership();
                self.enter_scope();
                for s in then_branch {
                    self.check_stmt(s);
                }
                let after_then = self.snapshot_ownership();
                self.exit_scope();

                if let Some(else_stmts) = else_branch {
                    self.restore_ownership(&before);
                    self.enter_scope();
                    for s in else_stmts {
                        self.check_stmt(s);
                    }
                    let after_else = self.snapshot_ownership();
                    self.exit_scope();
                    // Merge:
                    // - For `linear` types, consumed only if BOTH branches consumed it (else exit_scope catches leak on unconsumed path).
                    // - For non-linear `no_gc` owned values, moved if EITHER branch moved it (prevents use-after-conditional-move!).
                    for (idx, scope) in self.scopes.iter_mut().enumerate() {
                        if let (Some(tmap), Some(emap)) = (after_then.get(idx), after_else.get(idx)) {
                            for (k, v) in scope.variables.iter_mut() {
                                let t_moved = matches!(tmap.get(k), Some(OwnershipState::Moved(_)));
                                let e_moved = matches!(emap.get(k), Some(OwnershipState::Moved(_)));
                                if v.is_linear {
                                    if let (Some(OwnershipState::Moved(m)), true) = (tmap.get(k), e_moved) {
                                        v.ownership = OwnershipState::Moved(m.clone());
                                    }
                                } else if t_moved || e_moved {
                                    let reason = match (tmap.get(k), emap.get(k)) {
                                        (Some(OwnershipState::Moved(m)), _) => format!("{} (conditional branch)", m),
                                        (_, Some(OwnershipState::Moved(m))) => format!("{} (conditional branch)", m),
                                        _ => "conditional branch".to_string(),
                                    };
                                    v.ownership = OwnershipState::Moved(reason);
                                }
                            }
                        }
                    }
                } else {
                    self.restore_ownership(&before);
                    // Propagate conditional moves of non-linear `no_gc` values out of `if` without `else`
                    for (idx, scope) in self.scopes.iter_mut().enumerate() {
                        if let Some(tmap) = after_then.get(idx) {
                            for (k, v) in scope.variables.iter_mut() {
                                if !v.is_linear {
                                    if let Some(OwnershipState::Moved(m)) = tmap.get(k) {
                                        v.ownership = OwnershipState::Moved(format!("{} (conditional if)", m));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Stmt::IfChain { parts, then_branch, else_branch } => {
                let before = self.snapshot_ownership();
                self.enter_scope();
                for p in parts {
                    match p {
                        IfCondPart::Expr(e) => self.check_expr(e),
                        IfCondPart::Let { name, explicit_type, value } => {
                            self.check_expr(value);
                            let inferred = self.infer_expr_type(value);
                            let ty = explicit_type.clone().unwrap_or(inferred);
                            let is_no_gc = self.is_type_no_gc(&ty);
                            self.declare_var(name, ty, is_no_gc);
                        }
                    }
                }
                for s in then_branch {
                    self.check_stmt(s);
                }
                self.exit_scope();

                if let Some(else_stmts) = else_branch {
                    self.restore_ownership(&before);
                    self.enter_scope();
                    for s in else_stmts {
                        self.check_stmt(s);
                    }
                    self.exit_scope();
                } else {
                    self.restore_ownership(&before);
                }
            }
            Stmt::While { cond, body } => {
                self.check_expr(cond);
                self.loop_depth += 1;
                self.enter_scope();
                for s in body {
                    self.check_stmt(s);
                }
                self.exit_scope();
                self.loop_depth -= 1;
            }
            Stmt::For { var, start, end, body } => {
                self.check_expr(start);
                self.check_expr(end);
                self.loop_depth += 1;
                self.enter_scope();
                self.declare_var(var, Type::I32, false);
                for s in body {
                    self.check_stmt(s);
                }
                self.exit_scope();
                self.loop_depth -= 1;
            }
            Stmt::ForEach { var, iterable, body } => {
                self.check_expr(iterable);
                let elem_ty = match self.infer_expr_type(iterable) {
                    Type::Array(inner) => *inner,
                    _ => Type::Inferred,
                };
                self.loop_depth += 1;
                self.enter_scope();
                self.declare_var(var, elem_ty, false);
                for s in body {
                    self.check_stmt(s);
                }
                self.exit_scope();
                self.loop_depth -= 1;
            }
            Stmt::Lock { obj, body } => {
                self.check_expr(obj);
                self.lock_depth += 1;
                self.enter_scope();
                for s in body {
                    self.check_stmt(s);
                }
                self.exit_scope();
                self.lock_depth -= 1;
            }
            Stmt::Break => {
                if self.loop_depth == 0 {
                    self.errors.push("BorrowChecker: 'break' outside of a loop".to_string());
                }
            }
            Stmt::Continue => {
                if self.loop_depth == 0 {
                    self.errors.push("BorrowChecker: 'continue' outside of a loop".to_string());
                }
            }
            Stmt::TryCatch { try_body, catch_var, catch_body, .. } => {
                self.enter_scope();
                for s in try_body {
                    self.check_stmt(s);
                }
                self.exit_scope();

                self.enter_scope();
                if let Some(v) = catch_var {
                    self.declare_var(v, Type::Class("Ljava/lang/Throwable;".to_string()), false);
                }
                for s in catch_body {
                    self.check_stmt(s);
                }
                self.exit_scope();
            }
            Stmt::ContractAssert { cond, .. } => {
                self.enter_scope();
                self.check_expr(cond);
                self.exit_scope();
            }
            Stmt::Return(opt_expr) => {
                if let Some(expr) = opt_expr {
                    if let Expr::Ident(vname) = expr {
                        if self.find_var(vname).map_or(false, |v| v.is_linear) {
                            self.consume_var(vname, "return");
                        } else {
                            self.check_expr(expr);
                        }
                    } else {
                        self.check_expr(expr);
                    }
                    // TYPE001: Return type compatibility verification (e.g. reject `return "text"` in `-> i32`)
                    let ret_ty = self.current_return_type.clone();
                    let val_ty = self.infer_expr_type(expr);
                    if is_type_incompatible(&ret_ty, &val_ty) {
                        self.errors.push(format!(
                            "TYPE001: Incompatible return type — function declares {:?} but returned {:?}",
                            ret_ty, val_ty
                        ));
                    }
                    // Typed error set validation for `-> T ! ErrorSet`
                    if let Type::TypedErrorUnion(_, err_set_name) = self.current_return_type.clone() {
                        if let Some(err_td) = self.lookup_type(&err_set_name).cloned() {
                            if err_td.kind == TypeDeclKind::ErrorSet {
                                match expr {
                                    Expr::Error(vname) => {
                                        if !err_td.variants.iter().any(|v| v.name == *vname) {
                                            self.errors.push(format!(
                                                "TypedError: Unknown error variant '{}' for error set '{}'",
                                                vname, err_set_name
                                            ));
                                        }
                                    }
                                    Expr::MemberAccess { object, member } => {
                                        if let Expr::Ident(obj_name) = &**object {
                                            if let Some(other_td) = self.lookup_type(obj_name) {
                                                if other_td.kind == TypeDeclKind::ErrorSet {
                                                    if obj_name != &err_set_name {
                                                        self.errors.push(format!(
                                                            "TypedError: Returned '{}.{}' from function declaring '! {}'",
                                                            obj_name, member, err_set_name
                                                        ));
                                                    } else if !err_td.variants.iter().any(|v| v.name == *member) {
                                                        self.errors.push(format!(
                                                            "TypedError: Unknown error variant '{}' in error set '{}'",
                                                            member, err_set_name
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            Stmt::Block(stmts) => {
                self.enter_scope();
                for s in stmts {
                    self.check_stmt(s);
                }
                self.exit_scope();
            }
            Stmt::Arena { body, .. } => {
                self.enter_scope();
                for s in body {
                    self.check_stmt(s);
                }
                self.exit_scope();
            }
            Stmt::ComptimeFor { var, body, .. } => {
                self.enter_scope();
                self.declare_var(var, Type::Str, false);
                for s in body {
                    self.check_stmt(s);
                }
                self.exit_scope();
            }
            Stmt::ExhaustiveWhen {
                subject,
                covered_variants,
                has_else,
                desugared,
            } => {
                if !has_else {
                    let subj_ty = self.infer_expr_type(subject);
                    if let Type::Custom(tname) = subj_ty {
                        if let Some(td) = self.lookup_type(&tname).cloned() {
                            if matches!(td.kind, TypeDeclKind::Enum | TypeDeclKind::ErrorSet) {
                                let missing: Vec<String> = td
                                    .variants
                                    .iter()
                                    .filter(|v| !covered_variants.iter().any(|c| c == &v.name))
                                    .map(|v| v.name.clone())
                                    .collect();
                                if !missing.is_empty() {
                                    self.errors.push(format!(
                                        "Non-exhaustive when/match on '{}': missing variant(s) [{}]",
                                        tname,
                                        missing.join(", ")
                                    ));
                                }
                            }
                        }
                    }
                }
                self.check_stmt(desugared);
            }
            Stmt::Asm(_) => {}
        }
    }

    fn check_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::Ident(name) => {
                if let Some(var) = self.find_var(name) {
                    if let OwnershipState::Moved(to) = &var.ownership {
                        self.errors.push(format!(
                            "BorrowChecker: Cannot use '{}' because it was moved to '{}'",
                            name, to
                        ));
                    }
                }
            }
            Expr::Borrow { is_mut, expr } => {
                if let Expr::Ident(name) = &**expr {
                    let mut borrow_err = None;
                    let mut acquired = None;
                    if let Some(var) = self.find_var_mut(name) {
                        if let OwnershipState::Moved(to) = &var.ownership {
                            borrow_err = Some(format!(
                                "BorrowChecker: Cannot borrow '{}' because it was moved to '{}'",
                                name, to
                            ));
                        } else if *is_mut {
                            if var.is_mutably_borrowed {
                                borrow_err = Some(format!(
                                    "BorrowChecker: Cannot borrow '{}' as mutable more than once",
                                    name
                                ));
                            } else if var.active_borrows > 0 {
                                borrow_err = Some(format!(
                                    "BorrowChecker: Cannot borrow '{}' as mutable while immutably borrowed",
                                    name
                                ));
                            } else {
                                var.is_mutably_borrowed = true;
                                acquired = Some((name.clone(), true));
                            }
                        } else if var.is_mutably_borrowed {
                            borrow_err = Some(format!(
                                "BorrowChecker: Cannot borrow '{}' as immutable while mutably borrowed",
                                name
                            ));
                        } else {
                            var.active_borrows += 1;
                            acquired = Some((name.clone(), false));
                        }
                    }
                    if let Some(borrow_rec) = acquired {
                        self.scopes.last_mut().unwrap().borrows_acquired.push(borrow_rec);
                    }
                    if let Some(err) = borrow_err {
                        self.errors.push(err);
                    }
                }
            }
            Expr::Unary { expr, .. } => {
                self.check_expr(expr);
            }
            Expr::Logical { left, right, .. } | Expr::Binary { left, right, .. } => {
                self.check_expr(left);
                self.check_expr(right);
            }
            Expr::Call { callee, args } => {
                // Check `@delete`, `@deprecated`, thread affinity, and `consume self`
                let call_key = match &**callee {
                    Expr::Ident(n) => Some(n.clone()),
                    Expr::MemberAccess { object, member } => {
                        if let Expr::Ident(obj_name) = &**object {
                            // Check if obj_name is a linear variable calling a `consume self` method
                            if let Some(var) = self.find_var(obj_name).cloned() {
                                if let Type::Custom(tname) = &var.var_type {
                                    if self.lookup_consumes_self(tname, member) {
                                        self.consume_var(obj_name, &format!("{}.{}()", obj_name, member));
                                    }
                                    Some(format!("{}.{}", tname, member))
                                } else {
                                    Some(format!("{}.{}", obj_name, member))
                                }
                            } else {
                                Some(format!("{}.{}", obj_name, member))
                            }
                        } else {
                            Some(member.clone())
                        }
                    }
                    _ => None,
                };
                if let Some(ref key) = call_key {
                    if let Some(reason) = self.lookup_deleted(key).map(|s| s.to_string()) {
                        self.errors.push(format!(
                            "Call to deleted function '{}': {}",
                            key, reason
                        ));
                    }
                    if let Some(reason) = self.lookup_deprecated(key).map(|s| s.to_string()) {
                        eprintln!("[synvra warning] Call to deprecated function '{}': {}", key, reason);
                    }
                    if let Some(target_aff) = self.lookup_affinity(key) {
                        if self.current_thread_affinity == Some(ThreadAffinity::Worker)
                            && target_aff == ThreadAffinity::MainThread
                        {
                            self.errors.push(format!(
                                "Concurrency: @worker function cannot directly call @main_thread function '{}'",
                                key
                            ));
                        } else if self.current_thread_affinity == Some(ThreadAffinity::MainThread)
                            && target_aff == ThreadAffinity::Worker
                            && self.lock_depth == 0
                            && !self.in_async_fn
                        {
                            self.errors.push(format!(
                                "Concurrency: @main_thread sync function cannot directly call @worker function '{}' outside lock or async",
                                key
                            ));
                        }
                    }
                    // TYPE009: Check argument types against known function/method signatures
                    if let Some(overloads) = self.lookup_param_overloads(key).map(|v| v.to_vec()) {
                        let arg_types: Vec<Type> = args.iter().map(|a| self.infer_expr_type(a)).collect();
                        let any_compatible = overloads.iter().any(|params| {
                            args.len() <= params.len()
                                && arg_types
                                    .iter()
                                    .zip(params.iter())
                                    .all(|(at, (_, pt))| !is_type_incompatible(pt, at))
                        });
                        if !any_compatible {
                            if let Some(params) = overloads.first() {
                                for (idx, (at, (pname, pt))) in
                                    arg_types.iter().zip(params.iter()).enumerate()
                                {
                                    if is_type_incompatible(pt, at) {
                                        self.errors.push(format!(
                                            "TYPE009: Incompatible argument #{} ('{}') in call to '{}': expected {:?}, got {:?}",
                                            idx + 1, pname, key, pt, at
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                let consume_flags = call_key
                    .as_ref()
                    .and_then(|k| self.lookup_consume_params(k).map(|v| v.to_vec()));

                // Only check callee ident if it wasn't just consumed by `consume self`
                let skip_callee_check = matches!(&**callee, Expr::MemberAccess { object, member } if {
                    if let Expr::Ident(obj_name) = &**object {
                        if let Some(var) = self.find_var(obj_name) {
                            if let Type::Custom(tname) = &var.var_type {
                                self.lookup_consumes_self(tname, member)
                            } else { false }
                        } else { false }
                    } else { false }
                });
                if !skip_callee_check {
                    self.check_expr(callee);
                }

                self.enter_scope();
                for (idx, arg) in args.iter().enumerate() {
                    let is_consume_param = consume_flags
                        .as_ref()
                        .and_then(|v| v.get(idx).copied())
                        .unwrap_or(false);
                    if let Expr::Ident(arg_name) = arg {
                        let arg_is_linear = self.find_var(arg_name).map_or(false, |v| v.is_linear);
                        if is_consume_param || arg_is_linear {
                            self.consume_var(arg_name, call_key.as_deref().unwrap_or("call"));
                            continue;
                        }
                    }
                    self.check_expr(arg);
                }
                self.exit_scope();
            }
            Expr::MemberAccess { object, .. } | Expr::SafeMemberAccess { object, .. } => {
                self.check_expr(object);
            }
            Expr::SafeCall { object, args, .. } => {
                self.check_expr(object);
                self.enter_scope();
                for arg in args {
                    self.check_expr(arg);
                }
                self.exit_scope();
            }
            Expr::StringInterp(parts) => {
                for p in parts {
                    if let StringPart::Expr(e) = p {
                        self.check_expr(e);
                    }
                }
            }
            Expr::ArrayLit(elems) => {
                for el in elems {
                    self.check_expr(el);
                }
            }
            Expr::ArrayAccess { array, index } => {
                self.check_expr(array);
                self.check_expr(index);
            }
            Expr::Await(inner) => {
                if !self.in_async_fn {
                    self.errors.push(
                        "Cannot use 'await' inside a 'sync fn'".to_string(),
                    );
                }
                self.check_expr(inner);
            }
            Expr::NewArray { size, .. } => {
                self.check_expr(size);
            }
            Expr::Ternary { cond, then_expr, else_expr } => {
                self.check_expr(cond);
                let before = self.snapshot_ownership();
                self.enter_scope();
                self.check_expr(then_expr);
                let after_then = self.snapshot_ownership();
                self.exit_scope();

                self.restore_ownership(&before);
                self.enter_scope();
                self.check_expr(else_expr);
                let after_else = self.snapshot_ownership();
                self.exit_scope();

                for (idx, scope) in self.scopes.iter_mut().enumerate() {
                    if let (Some(tmap), Some(emap)) = (after_then.get(idx), after_else.get(idx)) {
                        for (k, v) in scope.variables.iter_mut() {
                            if let (Some(OwnershipState::Moved(m)), Some(OwnershipState::Moved(_))) =
                                (tmap.get(k), emap.get(k))
                            {
                                v.ownership = OwnershipState::Moved(m.clone());
                            }
                        }
                    }
                }
            }
            Expr::NullCoalesce { left, right } => {
                self.check_expr(left);
                self.enter_scope();
                self.check_expr(right);
                self.exit_scope();
            }
            Expr::Cast { expr: inner, .. }
            | Expr::SafeCast { expr: inner, .. }
            | Expr::IsType { expr: inner, .. } => {
                self.check_expr(inner);
            }
            Expr::Deref(inner)
            | Expr::Old(inner)
            | Expr::Comptime(inner) => {
                self.check_expr(inner);
            }
            Expr::TryPropagate(inner) => {
                if !matches!(
                    self.current_return_type,
                    Type::ErrorUnion(_) | Type::TypedErrorUnion(_, _)
                ) {
                    self.errors.push(
                        "TypedError: 'try' error propagation can only be used inside a function returning '!T' or 'T ! E'"
                            .to_string(),
                    );
                }
                self.check_expr(inner);
            }
            Expr::CatchError { expr: inner, err_var, fallback } => {
                self.check_expr(inner);
                self.enter_scope();
                if let Some(ev) = err_var {
                    self.declare_var(ev, Type::Str, false);
                }
                self.check_expr(fallback);
                self.exit_scope();
            }
            Expr::ComptimeFieldAccess { object, .. } => {
                self.check_expr(object);
            }
            _ => {}
        }
    }

    pub fn infer_expr_type(&self, expr: &Expr) -> Type {
        match expr {
            Expr::Literal(lit) => match lit {
                Literal::Int(v) => {
                    if *v >= i32::MIN as i64 && *v <= i32::MAX as i64 {
                        Type::I32
                    } else {
                        Type::I64
                    }
                }
                Literal::Float(_) => Type::F32,
                Literal::String(_) => Type::Str,
                Literal::Bool(_) => Type::Bool,
                Literal::Null => Type::Class("Ljava/lang/Object;".to_string()),
            },
            Expr::Ident(name) => {
                if let Some(var) = self.find_var(name) {
                    var.var_type.clone()
                } else {
                    Type::Inferred
                }
            }
            Expr::Unary { op, expr } => match op {
                UnaryOp::Neg => self.infer_expr_type(expr),
                UnaryOp::Not => Type::Bool,
            },
            Expr::Logical { .. } | Expr::IsType { .. } => Type::Bool,
            Expr::Binary { left, op, right } => match op {
                BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                    Type::Bool
                }
                BinaryOp::Add => {
                    let lt = self.infer_expr_type(left);
                    let rt = self.infer_expr_type(right);
                    if lt == Type::Str || rt == Type::Str {
                        Type::Str
                    } else if lt == Type::F32 || rt == Type::F32 {
                        Type::F32
                    } else {
                        lt
                    }
                }
                BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
                    let lt = self.infer_expr_type(left);
                    let rt = self.infer_expr_type(right);
                    if lt == Type::F32 || rt == Type::F32 {
                        Type::F32
                    } else {
                        lt
                    }
                }
                _ => self.infer_expr_type(left),
            },
            Expr::ArrayLit(elems) => {
                let elem_ty = elems.first().map(|e| self.infer_expr_type(e)).unwrap_or(Type::I32);
                Type::Array(Box::new(elem_ty))
            }
            Expr::NewArray { elem_type, .. } => Type::Array(Box::new(elem_type.clone())),
            Expr::ClassLiteral(_) => Type::Class("Ljava/lang/Class;".to_string()),
            Expr::ArrayAccess { array, .. } => match self.infer_expr_type(array) {
                Type::Array(inner) => *inner,
                _ => Type::Inferred,
            },
            Expr::Cast { target, .. } | Expr::SafeCast { target, .. } => target.clone(),
            Expr::NullCoalesce { left, right } => {
                let lt = self.infer_expr_type(left);
                if lt == Type::Inferred {
                    self.infer_expr_type(right)
                } else {
                    lt
                }
            }
            Expr::Ternary { then_expr, else_expr, .. } => {
                let tt = self.infer_expr_type(then_expr);
                if tt == Type::Inferred {
                    self.infer_expr_type(else_expr)
                } else {
                    tt
                }
            }
            Expr::Borrow { is_mut, expr } => {
                let inner = self.infer_expr_type(expr);
                Type::Ref(Box::new(inner), *is_mut)
            }
            Expr::Deref(inner) => match self.infer_expr_type(inner) {
                Type::Ref(inner_type, _) => *inner_type,
                other => other,
            },
            Expr::StringInterp(_) => Type::Str,
            Expr::Call { callee, .. } => {
                if let Expr::Ident(name) = &**callee {
                    if matches!(name.as_str(), "print" | "println") {
                        return Type::Void;
                    }
                    if self.lookup_type(name).is_some() {
                        return Type::Custom(name.clone());
                    }
                    if let Some(rt) = self.lookup_return_type(name) {
                        return rt.clone();
                    }
                }
                if let Expr::MemberAccess { object, member } = &**callee {
                    if let Expr::Ident(mod_name) = &**object {
                        let qual = format!("{}.{}", mod_name, member);
                        if self.lookup_type(&qual).is_some() {
                            return Type::Custom(qual);
                        }
                        if let Some(rt) = self.lookup_return_type(&qual) {
                            return rt.clone();
                        }
                    }
                    if let Type::Custom(tname) = self.infer_expr_type(object) {
                        if let Some(rt) = self.lookup_return_type(&format!("{}.{}", tname, member)) {
                            return rt.clone();
                        }
                    }
                }
                Type::Inferred
            }
            Expr::Await(inner) | Expr::Old(inner) | Expr::Comptime(inner) => self.infer_expr_type(inner),
            Expr::TryPropagate(inner) => match self.infer_expr_type(inner) {
                Type::ErrorUnion(t) | Type::TypedErrorUnion(t, _) => *t,
                other => other,
            },
            Expr::CatchError { fallback, .. } => self.infer_expr_type(fallback),
            Expr::ComptimeFieldAccess { .. } => Type::Inferred,
            Expr::Error(_) => Type::Class("Ljava/lang/String;".to_string()),
            _ => Type::Inferred,
        }
    }
}

fn collect_used_symbols(module: &Module) -> HashSet<String> {
    let mut used = HashSet::new();
    for g in &module.globals {
        if let Some(ty) = &g.var_type {
            collect_type_symbols(ty, &mut used);
        }
        collect_expr_symbols(&g.value, &mut used);
    }
    for s in &module.init_stmts {
        collect_stmt_symbols(s, &mut used);
    }
    for td in &module.types {
        for f in &td.fields {
            collect_type_symbols(&f.field_type, &mut used);
            if let Some(def) = &f.default_value {
                collect_expr_symbols(def, &mut used);
            }
        }
        for s in &td.static_init_stmts {
            collect_stmt_symbols(s, &mut used);
        }
        for c in &td.constructors {
            for p in &c.params {
                collect_type_symbols(&p.param_type, &mut used);
                if let Some(d) = &p.default_value {
                    collect_expr_symbols(d, &mut used);
                }
            }
            for s in &c.body {
                collect_stmt_symbols(s, &mut used);
            }
        }
        for m in &td.methods {
            collect_fn_symbols(m, &mut used);
        }
        for h in &td.hooks {
            record_name_and_head(&h.target_class, &mut used);
            collect_fn_symbols(&h.function, &mut used);
        }
    }
    for f in &module.functions {
        collect_fn_symbols(f, &mut used);
    }
    for h in &module.hooks {
        record_name_and_head(&h.target_class, &mut used);
        collect_fn_symbols(&h.function, &mut used);
    }
    used
}

fn collect_fn_symbols(func: &FunctionDef, used: &mut HashSet<String>) {
    for p in &func.params {
        collect_type_symbols(&p.param_type, used);
        if let Some(def) = &p.default_value {
            collect_expr_symbols(def, used);
        }
    }
    collect_type_symbols(&func.return_type, used);
    for pre in &func.preconditions {
        collect_expr_symbols(&pre.cond, used);
    }
    for post in &func.postconditions {
        collect_expr_symbols(&post.cond, used);
    }
    for s in &func.body {
        collect_stmt_symbols(s, used);
    }
}

fn record_name_and_head(raw: &str, used: &mut HashSet<String>) {
    used.insert(raw.to_string());
    if let Some((head, _)) = raw.split_once('.') {
        used.insert(head.to_string());
    }
}

fn collect_type_symbols(ty: &Type, used: &mut HashSet<String>) {
    match ty {
        Type::Custom(name) => record_name_and_head(name, used),
        Type::Generic(name, args) => {
            record_name_and_head(name, used);
            for a in args {
                collect_type_symbols(a, used);
            }
        }
        Type::Array(inner) | Type::Ref(inner, _) | Type::ErrorUnion(inner) => {
            collect_type_symbols(inner, used)
        }
        Type::TypedErrorUnion(inner, err_set) => {
            collect_type_symbols(inner, used);
            record_name_and_head(err_set, used);
        }
        _ => {}
    }
}

pub(crate) fn collect_stmt_symbols(stmt: &Stmt, used: &mut HashSet<String>) {
    match stmt {
        Stmt::Assign { explicit_type, value, .. } => {
            if let Some(ty) = explicit_type {
                collect_type_symbols(ty, used);
            }
            collect_expr_symbols(value, used);
        }
        Stmt::MemberAssign { object, value, .. } => {
            collect_expr_symbols(object, used);
            collect_expr_symbols(value, used);
        }
        Stmt::ArrayAssign { array, index, value } => {
            collect_expr_symbols(array, used);
            collect_expr_symbols(index, used);
            collect_expr_symbols(value, used);
        }
        Stmt::Expr(e) | Stmt::ContractAssert { cond: e, .. } => collect_expr_symbols(e, used),
        Stmt::Defer(inner) | Stmt::ErrDefer(inner) => collect_stmt_symbols(inner, used),
        Stmt::Guard { cond, else_branch } => {
            collect_expr_symbols(cond, used);
            for s in else_branch {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::GuardLet { target: _, explicit_type, value, else_branch } => {
            if let Some(ty) = explicit_type {
                collect_type_symbols(ty, used);
            }
            collect_expr_symbols(value, used);
            for s in else_branch {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::Throw(e) => collect_expr_symbols(e, used),
        Stmt::With { target, body } => {
            collect_expr_symbols(target, used);
            for s in body {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::Destructure { value, .. } => {
            collect_expr_symbols(value, used);
        }
        Stmt::If { cond, then_branch, else_branch } => {
            collect_expr_symbols(cond, used);
            for s in then_branch {
                collect_stmt_symbols(s, used);
            }
            if let Some(eb) = else_branch {
                for s in eb {
                    collect_stmt_symbols(s, used);
                }
            }
        }
        Stmt::While { cond, body } => {
            collect_expr_symbols(cond, used);
            for s in body {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::For { start, end, body, .. } => {
            collect_expr_symbols(start, used);
            collect_expr_symbols(end, used);
            for s in body {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::ForEach { iterable, body, .. } => {
            collect_expr_symbols(iterable, used);
            for s in body {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::Lock { obj, body } => {
            collect_expr_symbols(obj, used);
            for s in body {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::TryCatch { try_body, catch_type, catch_body, .. } => {
            if let Some(ct) = catch_type {
                record_name_and_head(ct, used);
            }
            for s in try_body {
                collect_stmt_symbols(s, used);
            }
            for s in catch_body {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::Return(Some(e)) => collect_expr_symbols(e, used),
        Stmt::Return(None) | Stmt::Break | Stmt::Continue => {}
        Stmt::Block(stmts) => {
            for s in stmts {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::Arena { body, .. } => {
            for s in body {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::IfChain { parts, then_branch, else_branch } => {
            for p in parts {
                match p {
                    IfCondPart::Expr(e) => collect_expr_symbols(e, used),
                    IfCondPart::Let { explicit_type, value, .. } => {
                        if let Some(ty) = explicit_type {
                            collect_type_symbols(ty, used);
                        }
                        collect_expr_symbols(value, used);
                    }
                }
            }
            for s in then_branch {
                collect_stmt_symbols(s, used);
            }
            if let Some(eb) = else_branch {
                for s in eb {
                    collect_stmt_symbols(s, used);
                }
            }
        }
        Stmt::ComptimeFor { target_type, body, .. } => {
            record_name_and_head(target_type, used);
            for s in body {
                collect_stmt_symbols(s, used);
            }
        }
        Stmt::ExhaustiveWhen { subject, desugared, .. } => {
            collect_expr_symbols(subject, used);
            collect_stmt_symbols(desugared, used);
        }
        Stmt::Asm(_) => {}
    }
}

fn collect_dotted_expr_symbol(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Ident(n) => Some(n.clone()),
        Expr::MemberAccess { object, member } => {
            Some(format!("{}.{}", collect_dotted_expr_symbol(object)?, member))
        }
        _ => None,
    }
}

fn collect_expr_symbols(expr: &Expr, used: &mut HashSet<String>) {
    match expr {
        Expr::Literal(_) => {}
        Expr::StringInterp(parts) => {
            for p in parts {
                if let StringPart::Expr(e) = p {
                    collect_expr_symbols(e, used);
                }
            }
        }
        Expr::Ident(name) => {
            used.insert(name.clone());
            if let Some((base, _)) = name.split_once("__") {
                used.insert(base.to_string());
            }
        }
        Expr::Unary { expr, .. }
        | Expr::Borrow { expr, .. }
        | Expr::Deref(expr)
        | Expr::Old(expr)
        | Expr::Comptime(expr)
        | Expr::Await(expr) => collect_expr_symbols(expr, used),
        Expr::Logical { left, right, .. }
        | Expr::Binary { left, right, .. }
        | Expr::NullCoalesce { left, right }
        | Expr::ArrayAccess { array: left, index: right } => {
            collect_expr_symbols(left, used);
            collect_expr_symbols(right, used);
        }
        Expr::Call { callee, args } => {
            collect_expr_symbols(callee, used);
            for a in args {
                collect_expr_symbols(a, used);
            }
        }
        Expr::MemberAccess { object, .. } => {
            if let Some(dotted) = collect_dotted_expr_symbol(expr) {
                used.insert(dotted);
            }
            collect_expr_symbols(object, used);
        }
        Expr::SafeMemberAccess { object, .. } => {
            collect_expr_symbols(object, used);
        }
        Expr::SafeCall { object, args, .. } => {
            collect_expr_symbols(object, used);
            for a in args {
                collect_expr_symbols(a, used);
            }
        }
        Expr::ArrayLit(elems) => {
            for e in elems {
                collect_expr_symbols(e, used);
            }
        }
        Expr::Cast { expr, target }
        | Expr::SafeCast { expr, target }
        | Expr::IsType { expr, target, .. } => {
            collect_expr_symbols(expr, used);
            collect_type_symbols(target, used);
        }
        Expr::Ternary { cond, then_expr, else_expr } => {
            collect_expr_symbols(cond, used);
            collect_expr_symbols(then_expr, used);
            collect_expr_symbols(else_expr, used);
        }
        Expr::NewArray { elem_type, size } => {
            collect_type_symbols(elem_type, used);
            collect_expr_symbols(size, used);
        }
        Expr::ClassLiteral(ty) => collect_type_symbols(ty, used),
        Expr::TryPropagate(inner) | Expr::ComptimeFieldAccess { object: inner, .. } => {
            collect_expr_symbols(inner, used)
        }
        Expr::CatchError { expr, fallback, .. } => {
            collect_expr_symbols(expr, used);
            collect_expr_symbols(fallback, used);
        }
        Expr::Error(_) => {}
    }
}
