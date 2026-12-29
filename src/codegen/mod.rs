//! Direct AST to DEX Bytecode Compiler.
//! Compiles Synvra AST directly into DEX bytecode with no intermediate IR:
//! - Unified `CodeAsm` emission for branches, `try/catch`, and `packed-switch` payloads
//! - Stackless no-GC async state machines (`async fn` / `await`)
//! - Lazy `android.jar` SDK resolution & invasive private/hidden Java access via `SynvraBridge`

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use crate::ast::*;
use crate::dex::class_def::{
    ClassDef, FieldDef, ACC_CONSTRUCTOR, ACC_FINAL, ACC_PRIVATE, ACC_PUBLIC, ACC_STATIC,
    ACC_VOLATILE,
};
use crate::dex::code_item::{CodeAsm, CodeItem};
use crate::dex::dex_file::DexBuilder;
use crate::dex::opcodes::Insn;
use crate::runtime::hook::inject_hook_runtime;
use crate::sdk::{to_internal_name, SdkIndex};

pub mod dce;
use dce::tree_shake_modules;

const PARAM_REG_BASE: u8 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InvokeKind {
    Static,
    Virtual,
    Interface,
    Direct,
}

#[derive(Clone, Debug)]
struct ModuleMethodSig {
    ret_desc: String,
    param_descs: Vec<String>,
    is_static: bool,
}

#[derive(Clone, Debug)]
struct ExtensionMethodInfo {
    pub host_class_desc: String,
    pub method_name: String,
    pub ret_desc: String,
    pub param_descs: Vec<String>,
    pub receiver_desc: String,
}

struct AsyncStateCtx {
    state_reg: u8,
    dispatch_label: usize,
    state_labels: Vec<usize>,
    next_state: usize,
}

struct ClassUnit<'a> {
    src_file: String,
    internal: String,
    desc: String,
    module_idx: usize,
    is_object: bool,
    include_module_items: bool,
    type_decl: Option<&'a TypeDecl>,
    local_aliases: HashMap<String, String>,
}

pub struct Codegen {
    pub builder: DexBuilder,
    pub class_name: String,
    var_count: u8,
    temp_reg: u8,
    max_reg: u8,
    reg_overflow: Option<String>,
    var_map: HashMap<String, u8>,
    var_types: HashMap<String, Type>,
    reg_types: HashMap<u8, String>,
    /// All compiled `struct` / `class` / `object` declarations keyed by internal DEX name.
    type_decls: HashMap<String, TypeDecl>,
    /// Known constructor signatures per Synvra type: `internal_name -> Vec<param_descs>`.
    all_class_ctors: HashMap<String, Vec<Vec<String>>>,
    /// Instance fields of the currently compiled `ClassUnit`: `field_name -> (owner_desc, field_desc)`.
    current_instance_fields: HashMap<String, (String, String)>,
    func_sigs: HashMap<String, (String, Vec<String>)>,
    /// All module methods across the compilation unit: `(owner_desc, method_name) -> overloads`.
    all_module_methods: HashMap<(String, String), Vec<ModuleMethodSig>>,
    /// Global static fields belonging to the currently compiled unit: `name -> (owner_desc, field_desc)`.
    current_globals: HashMap<String, (String, String)>,
    /// Global static fields across all modules/classes: `(owner_desc, field_name) -> field_desc`.
    all_module_globals: HashMap<(String, String), String>,
    /// Compile-time constant values across all modules/classes: `(owner_desc, field_name) -> Literal`.
    all_module_constants: HashMap<(String, String), Literal>,
    /// Global constants belonging to currently compiled unit: `name -> Literal`.
    current_constants: HashMap<String, Literal>,
    /// Active contextual `with` receivers: stack of `(receiver_reg, receiver_desc)`.
    with_stack: Vec<(u8, String)>,
    /// Known Synvra module/type class lookup (short name and dotted name -> internal DEX name).
    module_classes: HashMap<String, String>,
    imports: HashMap<String, String>,
    defer_stack: Vec<Stmt>,
    loop_stack: Vec<(usize, usize, usize, usize)>,
    lock_stack: Vec<u8>,
    current_postconditions: Vec<ContractClause>,
    current_return_type: Type,
    current_func_name: String,
    contract_policy: ContractPolicy,
    ins_size: u16,
    max_outs_size: u16,
    sdk: Option<SdkIndex>,
    uses_bridge: bool,
    await_tmp_counter: usize,
    ret_var_prim: Option<u8>,
    ret_var_ref: Option<u8>,
    pending_singleton_desc: Option<String>,
    extension_methods: Vec<ExtensionMethodInfo>,
    native_methods: HashSet<(String, String)>,
    errdefer_counter: usize,
    old_captured_regs: HashMap<String, u8>,
    current_type_invariants: Vec<Expr>,
    inline_funcs: HashMap<(String, String, usize), FunctionDef>,
    inlining_stack: HashSet<String>,
    /// Source directory of the currently compiled module (for `comptime embed("...")`).
    current_source_dir: Option<std::path::PathBuf>,
    /// AST return types for functions/methods: `(owner_desc, method_name) -> Type` (for `try` unwrapping).
    all_method_ret_types: HashMap<(String, String), Type>,
    /// Deleted functions/methods (`@delete("reason")`): `(owner_desc, name) -> reason`.
    deleted_methods: HashMap<(String, String), String>,
    /// Deprecated functions/methods (`@deprecated("reason")`): `(owner_desc, name) -> reason`.
    deprecated_methods: HashMap<(String, String), String>,
    /// Declared properties (`prop`): `(owner_desc, prop_name) -> PropertyDecl`.
    all_properties: HashMap<(String, String), PropertyDecl>,
    /// Properties of the currently compiled unit: `prop_name -> (owner_desc, PropertyDecl)`.
    current_properties: HashMap<String, (String, PropertyDecl)>,
    /// Active `errdefer` cleanups in the current lexical scope (executed on error returns / `try` propagation).
    errdefer_stack: Vec<Stmt>,
}

fn desugar_errdefers(stmts: Vec<Stmt>, counter: &mut usize) -> Vec<Stmt> {
    let mut result = Vec::new();
    let mut iter = stmts.into_iter();
    while let Some(stmt) = iter.next() {
        match stmt {
            Stmt::ErrDefer(cleanup) => {
                let remaining: Vec<Stmt> = iter.collect();
                let mut desugared_remaining = Vec::with_capacity(remaining.len() + 1);
                desugared_remaining.push(Stmt::ErrDefer(cleanup.clone()));
                desugared_remaining.extend(desugar_errdefers(remaining, counter));
                *counter += 1;
                let exc_name = format!("__errdefer_exc_{}", *counter);
                let mut catch_body = vec![*cleanup];
                catch_body.push(Stmt::Throw(Expr::Ident(exc_name.clone())));
                result.push(Stmt::TryCatch {
                    try_body: desugared_remaining,
                    catch_var: Some(exc_name),
                    catch_type: None,
                    catch_body,
                });
                return result;
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let new_then = desugar_errdefers(then_branch, counter);
                let new_else = else_branch.map(|eb| desugar_errdefers(eb, counter));
                result.push(Stmt::If {
                    cond,
                    then_branch: new_then,
                    else_branch: new_else,
                });
            }
            Stmt::While { cond, body } => {
                result.push(Stmt::While {
                    cond,
                    body: desugar_errdefers(body, counter),
                });
            }
            Stmt::For {
                var,
                start,
                end,
                body,
            } => {
                result.push(Stmt::For {
                    var,
                    start,
                    end,
                    body: desugar_errdefers(body, counter),
                });
            }
            Stmt::ForEach {
                var,
                iterable,
                body,
            } => {
                result.push(Stmt::ForEach {
                    var,
                    iterable,
                    body: desugar_errdefers(body, counter),
                });
            }
            Stmt::Lock { obj, body } => {
                result.push(Stmt::Lock {
                    obj,
                    body: desugar_errdefers(body, counter),
                });
            }
            Stmt::Block(stmts) => {
                result.push(Stmt::Block(desugar_errdefers(stmts, counter)));
            }
            Stmt::TryCatch {
                try_body,
                catch_var,
                catch_type,
                catch_body,
            } => {
                result.push(Stmt::TryCatch {
                    try_body: desugar_errdefers(try_body, counter),
                    catch_var,
                    catch_type,
                    catch_body: desugar_errdefers(catch_body, counter),
                });
            }
            Stmt::Guard { cond, else_branch } => {
                result.push(Stmt::Guard {
                    cond,
                    else_branch: desugar_errdefers(else_branch, counter),
                });
            }
            Stmt::GuardLet {
                target,
                explicit_type,
                value,
                else_branch,
            } => {
                result.push(Stmt::GuardLet {
                    target,
                    explicit_type,
                    value,
                    else_branch: desugar_errdefers(else_branch, counter),
                });
            }
            Stmt::With { target, body } => {
                result.push(Stmt::With {
                    target,
                    body: desugar_errdefers(body, counter),
                });
            }
            Stmt::Arena { name, body } => {
                result.push(Stmt::Arena {
                    name,
                    body: desugar_errdefers(body, counter),
                });
            }
            Stmt::IfChain {
                parts,
                then_branch,
                else_branch,
            } => {
                result.push(Stmt::IfChain {
                    parts,
                    then_branch: desugar_errdefers(then_branch, counter),
                    else_branch: else_branch.map(|eb| desugar_errdefers(eb, counter)),
                });
            }
            Stmt::ComptimeFor {
                var,
                target_type,
                body,
            } => {
                result.push(Stmt::ComptimeFor {
                    var,
                    target_type,
                    body: desugar_errdefers(body, counter),
                });
            }
            Stmt::ExhaustiveWhen {
                subject,
                covered_variants,
                has_else,
                desugared,
            } => {
                let mut inner = desugar_errdefers(vec![*desugared], counter);
                let new_d = if inner.len() == 1 {
                    inner.remove(0)
                } else {
                    Stmt::Block(inner)
                };
                result.push(Stmt::ExhaustiveWhen {
                    subject,
                    covered_variants,
                    has_else,
                    desugared: Box::new(new_d),
                });
            }
            other => result.push(other),
        }
    }
    result
}

impl Codegen {
    #[allow(dead_code)]
    pub fn new(class_name: &str) -> Self {
        Self::with_sdk_and_contracts(class_name, SdkIndex::load_default(), ContractPolicy::Enforce)
    }

    #[allow(dead_code)]
    pub fn with_contracts(class_name: &str, contract_policy: ContractPolicy) -> Self {
        Self::with_sdk_and_contracts(class_name, SdkIndex::load_default(), contract_policy)
    }

    #[allow(dead_code)]
    pub fn with_sdk(class_name: &str, sdk: Option<SdkIndex>) -> Self {
        Self::with_sdk_and_contracts(class_name, sdk, ContractPolicy::Enforce)
    }

    pub fn with_sdk_and_contracts(
        class_name: &str,
        sdk: Option<SdkIndex>,
        contract_policy: ContractPolicy,
    ) -> Self {
        Self {
            builder: DexBuilder::new(),
            class_name: format!("L{};", class_name),
            var_count: 0,
            temp_reg: 0,
            max_reg: 0,
            reg_overflow: None,
            var_map: HashMap::new(),
            var_types: HashMap::new(),
            reg_types: HashMap::new(),
            type_decls: HashMap::new(),
            all_class_ctors: HashMap::new(),
            current_instance_fields: HashMap::new(),
            func_sigs: HashMap::new(),
            all_module_methods: HashMap::new(),
            current_globals: HashMap::new(),
            all_module_globals: HashMap::new(),
            all_module_constants: HashMap::new(),
            current_constants: HashMap::new(),
            with_stack: Vec::new(),
            module_classes: HashMap::new(),
            imports: HashMap::new(),
            defer_stack: Vec::new(),
            loop_stack: Vec::new(),
            lock_stack: Vec::new(),
            current_postconditions: Vec::new(),
            current_return_type: Type::Void,
            current_func_name: String::new(),
            contract_policy,
            ins_size: 0,
            max_outs_size: 0,
            sdk,
            uses_bridge: false,
            await_tmp_counter: 0,
            ret_var_prim: None,
            ret_var_ref: None,
            pending_singleton_desc: None,
            extension_methods: Vec::new(),
            native_methods: HashSet::new(),
            errdefer_counter: 0,
            old_captured_regs: HashMap::new(),
            current_type_invariants: Vec::new(),
            inline_funcs: HashMap::new(),
            inlining_stack: HashSet::new(),
            current_source_dir: None,
            all_method_ret_types: HashMap::new(),
            deleted_methods: HashMap::new(),
            deprecated_methods: HashMap::new(),
            all_properties: HashMap::new(),
            current_properties: HashMap::new(),
            errdefer_stack: Vec::new(),
        }
    }

    fn record_reg_overflow(&mut self, needed: u16) {
        if self.reg_overflow.is_none() {
            self.reg_overflow = Some(format!(
                "DEX001: Register limit exceeded in '{}' (needed >= {} local/temp registers; safe limit is {}). Split this function into smaller helpers.",
                self.current_func_name, needed, PARAM_REG_BASE
            ));
        }
    }

    fn alloc_var(&mut self) -> u8 {
        if self.var_count >= PARAM_REG_BASE - 1 {
            self.record_reg_overflow(self.var_count as u16 + 1);
            return PARAM_REG_BASE - 2;
        }
        let r = self.var_count;
        self.var_count += 1;
        if self.temp_reg < self.var_count {
            self.temp_reg = self.var_count;
        }
        if self.var_count > self.max_reg {
            self.max_reg = self.var_count;
        }
        r
    }

    fn alloc_var_desc(&mut self, desc: &str) -> u8 {
        let size = desc_reg_size(desc) as u8;
        if (self.var_count as u16) + (size as u16) >= PARAM_REG_BASE as u16 {
            self.record_reg_overflow((self.var_count as u16) + (size as u16));
            return PARAM_REG_BASE - 2;
        }
        let r = self.var_count;
        self.var_count += size;
        if self.temp_reg < self.var_count {
            self.temp_reg = self.var_count;
        }
        if self.var_count > self.max_reg {
            self.max_reg = self.var_count;
        }
        self.set_reg_desc(r, desc);
        if size > 1 {
            for i in 1..size {
                self.set_reg_desc(r + i, desc);
            }
        }
        r
    }

    fn alloc_reg(&mut self) -> u8 {
        if self.temp_reg >= PARAM_REG_BASE - 1 {
            self.record_reg_overflow(self.temp_reg as u16 + 1);
            return PARAM_REG_BASE - 2;
        }
        let r = self.temp_reg;
        self.temp_reg += 1;
        if self.temp_reg > self.max_reg {
            self.max_reg = self.temp_reg;
        }
        r
    }

    fn alloc_reg_desc(&mut self, desc: &str) -> u8 {
        let size = desc_reg_size(desc) as u8;
        if (self.temp_reg as u16) + (size as u16) >= PARAM_REG_BASE as u16 {
            self.record_reg_overflow((self.temp_reg as u16) + (size as u16));
            return PARAM_REG_BASE - 2;
        }
        let r = self.temp_reg;
        self.temp_reg += size;
        if self.temp_reg > self.max_reg {
            self.max_reg = self.temp_reg;
        }
        self.set_reg_desc(r, desc);
        if size > 1 {
            for i in 1..size {
                self.set_reg_desc(r + i, desc);
            }
        }
        r
    }

    fn reset_temps(&mut self) {
        self.temp_reg = self.var_count;
    }

    fn set_reg_desc(&mut self, reg: u8, desc: &str) {
        self.reg_types.insert(reg, desc.to_string());
    }

    fn reg_desc(&self, reg: u8) -> String {
        self.reg_types
            .get(&reg)
            .cloned()
            .unwrap_or_else(|| "I".to_string())
    }

    fn has_known_class(&mut self, internal: &str) -> bool {
        self.type_decls.contains_key(internal)
            || self.module_classes.values().any(|v| v == internal)
            || self.sdk.as_mut().map_or(false, |s| s.has_class(internal))
    }

    fn resolve_import_internal(&mut self, path: &str) -> String {
        let clean_path = path.trim_start_matches('.');
        if let Some(mapped) = self.module_classes.get(path).or_else(|| self.module_classes.get(clean_path)) {
            return mapped.clone();
        }
        let direct = to_internal_name(clean_path);
        if self.has_known_class(&direct) {
            return direct;
        }
        if clean_path.contains('.') {
            let parts: Vec<&str> = clean_path.split('.').collect();
            for split in (1..parts.len()).rev() {
                let prefix_dot = parts[..split].join(".");
                if let Some(base) = self.module_classes.get(&prefix_dot) {
                    let candidate = format!("{}${}", base, parts[split..].join("$"));
                    if self.has_known_class(&candidate) {
                        return candidate;
                    }
                }
                let candidate = format!("{}${}", parts[..split].join("/"), parts[split..].join("$"));
                if self.has_known_class(&candidate) {
                    return candidate;
                }
            }
        }
        direct
    }

    fn register_imports(
        &mut self,
        imports: &[ImportSpec],
        local_aliases: &HashMap<String, String>,
    ) {
        self.imports.clear();
        for (short, full) in [
            ("Object", "java/lang/Object"),
            ("String", "java/lang/String"),
            ("StringBuilder", "java/lang/StringBuilder"),
            ("System", "java/lang/System"),
            ("Thread", "java/lang/Thread"),
            ("ThreadLocal", "java/lang/ThreadLocal"),
            ("Class", "java/lang/Class"),
            ("ClassLoader", "java/lang/ClassLoader"),
            ("Math", "java/lang/Math"),
            ("Integer", "java/lang/Integer"),
            ("Float", "java/lang/Float"),
            ("Double", "java/lang/Double"),
            ("Long", "java/lang/Long"),
            ("Byte", "java/lang/Byte"),
            ("Short", "java/lang/Short"),
            ("Character", "java/lang/Character"),
            ("Boolean", "java/lang/Boolean"),
            ("Number", "java/lang/Number"),
            ("Void", "java/lang/Void"),
            ("Throwable", "java/lang/Throwable"),
            ("Exception", "java/lang/Exception"),
            ("RuntimeException", "java/lang/RuntimeException"),
            ("AssertionError", "java/lang/AssertionError"),
            ("IllegalArgumentException", "java/lang/IllegalArgumentException"),
            ("IllegalStateException", "java/lang/IllegalStateException"),
            ("NullPointerException", "java/lang/NullPointerException"),
            ("IndexOutOfBoundsException", "java/lang/IndexOutOfBoundsException"),
            ("Log", "android/util/Log"),
            ("Build", "android/os/Build"),
            ("SynvraBridge", "synvra/hook/SynvraBridge"),
            ("MethodHookParam", "synvra/hook/MethodHookParam"),
            ("HookEntry", "synvra/hook/HookEntry"),
            ("SynvraXposedHook", "synvra/hook/SynvraXposedHook"),
        ] {
            self.imports.insert(short.to_string(), full.to_string());
        }
        for (k, v) in &self.module_classes {
            self.imports.insert(k.clone(), v.clone());
        }
        for (k, v) in local_aliases {
            self.imports.insert(k.clone(), v.clone());
        }
        for imp in imports {
            let internal = self.resolve_import_internal(&imp.path);
            let binding = imp.binding();
            if binding != "_" {
                self.imports.insert(binding.to_string(), internal.clone());
            }
            self.imports.insert(imp.path.clone(), internal.clone());
            let clean = imp.path.trim_start_matches('.');
            if clean != imp.path {
                self.imports.insert(clean.to_string(), internal.clone());
            }
            // Bring nested types (`Mod$Type`) of an imported Synvra module into scope
            // without shadowing local module definitions.
            let nested_prefix = format!("{}$", internal);
            let nested_types: Vec<(String, String)> = self
                .type_decls
                .keys()
                .filter_map(|k| {
                    k.strip_prefix(&nested_prefix)
                        .filter(|leaf| !leaf.contains('$'))
                        .map(|leaf| (leaf.to_string(), k.clone()))
                })
                .collect();
            for (leaf, full_internal) in nested_types {
                self.imports.entry(leaf).or_insert(full_internal);
            }
        }
    }

    fn compute_module_internal_name(
        &self,
        module: &Module,
        is_single: bool,
    ) -> String {
        let default_internal = self
            .class_name
            .strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or("Main");
        if !module.is_library && is_single && module.package.is_none() && module.module_class.is_none() {
            return default_internal.to_string();
        }
        let raw_cls = module
            .module_class
            .as_deref()
            .unwrap_or(if !module.is_library && is_single { default_internal } else { &module.name });
        let cls_part = raw_cls.replace('.', "/");
        if let Some(pkg) = &module.package {
            if !cls_part.contains('/') {
                return format!("{}/{}", pkg.replace('.', "/"), cls_part);
            }
        }
        cls_part
    }

    fn resolve_field_desc(&mut self, f: &FieldDecl) -> String {
        if f.field_type != Type::Inferred {
            self.resolve_type_desc(&f.field_type)
        } else if let Some(def) = &f.default_value {
            self.infer_expr_desc(def)
        } else {
            "Ljava/lang/Object;".to_string()
        }
    }

    fn find_class_ctor(&self, internal_name: &str, arg_count: usize) -> Option<Vec<String>> {
        self.all_class_ctors
            .get(internal_name)?
            .iter()
            .find(|ps| ps.len() == arg_count)
            .cloned()
    }

    fn build_unit_constructors(&mut self, unit: &ClassUnit) -> Vec<ConstructorDecl> {
        let Some(td) = unit.type_decl else {
            return Vec::new();
        };
        if td.kind == TypeDeclKind::Object {
            return Vec::new();
        }
        let instance_fields: Vec<&FieldDecl> = td.fields.iter().filter(|f| !f.is_static).collect();
        if !td.constructors.is_empty() {
            return td
                .constructors
                .iter()
                .map(|c| {
                    let mut body = Vec::new();
                    for f in &instance_fields {
                        if let Some(def) = &f.default_value {
                            body.push(Stmt::MemberAssign {
                                object: Expr::Ident("self".to_string()),
                                member: f.name.clone(),
                                value: def.clone(),
                            });
                        }
                    }
                    body.extend(c.body.iter().cloned());
                    for inv in &td.invariants {
                        body.push(Stmt::ContractAssert {
                            cond: inv.clone(),
                            message: Some("Type invariant violation".to_string()),
                        });
                    }
                    ConstructorDecl {
                        params: c.params.clone(),
                        body,
                    }
                })
                .collect();
        }

        if td.kind == TypeDeclKind::Struct || !instance_fields.is_empty() {
            let mut params = Vec::with_capacity(instance_fields.len());
            let mut body = Vec::with_capacity(instance_fields.len());
            for f in &instance_fields {
                let param_type = if f.field_type != Type::Inferred {
                    f.field_type.clone()
                } else {
                    let fdesc = self.resolve_field_desc(f);
                    desc_to_type(&fdesc)
                };
                params.push(Param {
                    name: f.name.clone(),
                    param_type,
                    default_value: f.default_value.clone(),
                    is_consume: false,
                });
                body.push(Stmt::MemberAssign {
                    object: Expr::Ident("self".to_string()),
                    member: f.name.clone(),
                    value: Expr::Ident(f.name.clone()),
                });
            }
            for inv in &td.invariants {
                body.push(Stmt::ContractAssert {
                    cond: inv.clone(),
                    message: Some("Type invariant violation".to_string()),
                });
            }
            return vec![ConstructorDecl { params, body }];
        }

        Vec::new()
    }

    #[allow(dead_code)]
    pub fn compile_module(self, module: &Module) -> Result<DexBuilder, String> {
        self.compile_modules(std::slice::from_ref(module))
    }

    pub fn compile_modules(mut self, modules: &[Module]) -> Result<DexBuilder, String> {
        let mut with_std = modules.to_vec();
        crate::stdlib::inject_std_modules(&mut with_std)?;
        let mono_storage = monomorphize_modules(&with_std);
        let shaken_storage = tree_shake_modules(&mono_storage);
        let modules = &shaken_storage[..];
        if modules.is_empty() {
            return Ok(self.builder);
        }

        // Load any inline `stub "..."` hints from modules if present on disk.
        for m in modules {
            for hint in &m.stub_hints {
                let p = Path::new(hint);
                if p.exists() {
                    let sdk = self.sdk.get_or_insert_with(SdkIndex::new_empty);
                    let _ = sdk.add_stub_path(p);
                }
            }
        }

        let non_lib_count = modules.iter().filter(|m| !m.is_library).count();
        let is_single = non_lib_count <= 1;
        let mut module_descs: Vec<(String, String)> = Vec::with_capacity(modules.len());
        let mut units: Vec<ClassUnit> = Vec::new();

        // Pass 0: discover all modules and `struct`/`class`/`object` ClassUnits.
        for (module_idx, m) in modules.iter().enumerate() {
            let mod_internal = self.compute_module_internal_name(m, is_single);
            let mod_desc = format!("L{};", mod_internal);
            let mod_short = mod_internal.rsplit('/').next().unwrap_or(&mod_internal).to_string();
            let src_file = format!("{}.syn", m.name);

            self.module_classes.insert(mod_short.clone(), mod_internal.clone());
            self.module_classes.insert(m.name.clone(), mod_internal.clone());
            if let Some(mc) = &m.module_class {
                self.module_classes.insert(mc.clone(), mod_internal.clone());
            }
            if let Some(pkg) = &m.package {
                self.module_classes.insert(
                    format!("{}.{}", pkg, m.module_class.as_deref().unwrap_or(&m.name)),
                    mod_internal.clone(),
                );
            }
            module_descs.push((mod_internal.clone(), mod_desc.clone()));

            let mut local_aliases: HashMap<String, String> = HashMap::new();
            let mut td_assignments: Vec<(usize, String, bool)> = Vec::with_capacity(m.types.len());
            let mut primary_td_idx: Option<usize> = None;

            for (td_idx, td) in m.types.iter().enumerate() {
                let matches_module = td.name == mod_short
                    || m.module_class.as_deref() == Some(td.name.as_str())
                    || (m.module_class.is_some() && td.name == m.name);
                if matches_module && primary_td_idx.is_none() {
                    primary_td_idx = Some(td_idx);
                    self.module_classes.insert(td.name.clone(), mod_internal.clone());
                    local_aliases.insert(td.name.clone(), mod_internal.clone());
                    self.type_decls.insert(mod_internal.clone(), td.clone());
                    td_assignments.push((td_idx, mod_internal.clone(), true));
                } else {
                    let td_internal = if m.module_class.is_some() {
                        let nested = format!("{}${}", mod_internal, td.name);
                        self.module_classes.insert(format!("{}.{}", mod_short, td.name), nested.clone());
                        if let Some(pkg) = &m.package {
                            self.module_classes.insert(
                                format!("{}.{}.{}", pkg, mod_short, td.name),
                                nested.clone(),
                            );
                        }
                        nested
                    } else if let Some(pkg) = &m.package {
                        let full = format!("{}/{}", pkg.replace('.', "/"), td.name);
                        self.module_classes.insert(td.name.clone(), full.clone());
                        self.module_classes.insert(format!("{}.{}", pkg, td.name), full.clone());
                        full
                    } else {
                        self.module_classes.insert(td.name.clone(), td.name.clone());
                        td.name.clone()
                    };
                    self.module_classes.insert(td_internal.clone(), td_internal.clone());
                    local_aliases.insert(td.name.clone(), td_internal.clone());
                    self.type_decls.insert(td_internal.clone(), td.clone());
                    td_assignments.push((td_idx, td_internal, false));
                }
            }

            if let Some(ptd_idx) = primary_td_idx {
                let td = &m.types[ptd_idx];
                units.push(ClassUnit {
                    src_file: src_file.clone(),
                    internal: mod_internal.clone(),
                    desc: mod_desc.clone(),
                    module_idx,
                    is_object: td.kind == TypeDeclKind::Object,
                    include_module_items: true,
                    type_decl: Some(td),
                    local_aliases: local_aliases.clone(),
                });
            } else {
                let skip_empty_lib_mod = m.is_library
                    && m.functions.is_empty()
                    && m.globals.is_empty()
                    && m.init_stmts.is_empty()
                    && m.hooks.is_empty();
                if !skip_empty_lib_mod {
                    units.push(ClassUnit {
                        src_file: src_file.clone(),
                        internal: mod_internal.clone(),
                        desc: mod_desc.clone(),
                        module_idx,
                        is_object: false,
                        include_module_items: true,
                        type_decl: None,
                        local_aliases: local_aliases.clone(),
                    });
                }
            }

            for (td_idx, td_internal, is_primary) in td_assignments {
                if is_primary {
                    continue;
                }
                let td = &m.types[td_idx];
                let td_desc = format!("L{};", td_internal);
                if let Some(nlib) = m.native_libs.iter().find(|n| n.alias == td.name) {
                    for nf in &nlib.functions {
                        self.native_methods.insert((td_desc.clone(), nf.name.clone()));
                    }
                }
                units.push(ClassUnit {
                    src_file: src_file.clone(),
                    internal: td_internal.clone(),
                    desc: td_desc,
                    module_idx,
                    is_object: td.kind == TypeDeclKind::Object,
                    include_module_items: false,
                    type_decl: Some(td),
                    local_aliases: local_aliases.clone(),
                });
            }
        }

        // Pass 1: collect all globals, static/instance fields, constructors, and method signatures.
        for unit in &units {
            let m = &modules[unit.module_idx];
            self.class_name = unit.desc.clone();
            self.register_imports(&m.imports, &unit.local_aliases);

            if unit.include_module_items {
                for g in &m.globals {
                    let fdesc = match &g.var_type {
                        Some(t) if *t != Type::Inferred => self.resolve_type_desc(t),
                        _ => self.infer_expr_desc(&g.value),
                    };
                    self.all_module_globals
                        .insert((unit.desc.clone(), g.name.clone()), fdesc);
                    if g.is_const {
                        if let Some(lit) = self.eval_comptime_expr(&g.value) {
                            self.all_module_constants
                                .insert((unit.desc.clone(), g.name.clone()), lit);
                        }
                    }
                }
                for func in &m.functions {
                    self.record_module_method_sig(&unit.desc, func);
                }
            }

            if let Some(td) = unit.type_decl {
                let mut has_instance_field = false;
                for f in &td.fields {
                    let fdesc = self.resolve_field_desc(f);
                    if f.is_static || unit.is_object {
                        self.all_module_globals
                            .insert((unit.desc.clone(), f.name.clone()), fdesc);
                        if f.is_const {
                            if let Some(def) = &f.default_value {
                                if let Some(lit) = self.eval_comptime_expr(def) {
                                    self.all_module_constants
                                        .insert((unit.desc.clone(), f.name.clone()), lit);
                                }
                            }
                        }
                    }
                    if f.name == "INSTANCE" {
                        has_instance_field = true;
                    }
                }
                if unit.is_object && !has_instance_field {
                    self.all_module_globals
                        .insert((unit.desc.clone(), "INSTANCE".to_string()), unit.desc.clone());
                }
                if td.kind == TypeDeclKind::Enum {
                    for v in &td.variants {
                        self.all_module_globals
                            .insert((unit.desc.clone(), v.name.clone()), "I".to_string());
                        self.all_module_constants
                            .insert((unit.desc.clone(), v.name.clone()), Literal::Int(v.tag as i64));
                    }
                } else if td.kind == TypeDeclKind::ErrorSet {
                    for v in &td.variants {
                        let sentinel = format!("error.{}.{}", td.name, v.name);
                        self.all_module_globals
                            .insert((unit.desc.clone(), v.name.clone()), "Ljava/lang/String;".to_string());
                        self.all_module_constants
                            .insert((unit.desc.clone(), v.name.clone()), Literal::String(sentinel));
                    }
                }
                for prop in &td.properties {
                    self.all_properties
                        .insert((unit.desc.clone(), prop.name.clone()), prop.clone());
                }

                let ctors = self.build_unit_constructors(unit);
                let mut ctor_sigs = Vec::new();
                if ctors.is_empty() && !unit.is_object {
                    ctor_sigs.push(Vec::new());
                } else {
                    for c in &ctors {
                        let pdescs: Vec<String> =
                            c.params.iter().map(|p| self.resolve_type_desc(&p.param_type)).collect();
                        ctor_sigs.push(pdescs.clone());
                        if let Some(default_start) = Self::trailing_default_start(&c.params) {
                            for arity in default_start..c.params.len() {
                                ctor_sigs.push(pdescs[..arity].to_vec());
                            }
                        }
                    }
                }
                if !ctor_sigs.is_empty() {
                    self.all_class_ctors.insert(unit.internal.clone(), ctor_sigs);
                }

                for method in &td.methods {
                    self.record_module_method_sig(&unit.desc, method);
                    if Self::is_unboxed_value_struct(td) && !method.is_static {
                        let unboxed_fn = Self::make_value_unboxed_method(td, method);
                        self.record_module_method_sig(&unit.desc, &unboxed_fn);
                    }
                }
            } else {
                self.all_class_ctors
                    .insert(unit.internal.clone(), vec![Vec::new()]);
            }
        }

        // Pass 2: compile each ClassUnit into its own ClassDef.
        let mut all_hooks: Vec<(String, HookDef)> = Vec::new();
        for unit in &units {
            let m = &modules[unit.module_idx];
            let (_parent_internal, parent_mod_desc) = &module_descs[unit.module_idx];
            self.class_name = unit.desc.clone();
            self.current_source_dir = m.source_dir.clone();
            self.register_imports(&m.imports, &unit.local_aliases);

            // Populate current_globals: enclosing module globals first, then unit static fields.
            self.current_globals.clear();
            self.current_constants.clear();
            self.current_properties.clear();
            for g in &m.globals {
                if let Some(fdesc) = self
                    .all_module_globals
                    .get(&(parent_mod_desc.clone(), g.name.clone()))
                    .cloned()
                {
                    self.current_globals
                        .insert(g.name.clone(), (parent_mod_desc.clone(), fdesc));
                }
                if g.is_const {
                    if let Some(lit) = self.all_module_constants.get(&(parent_mod_desc.clone(), g.name.clone())) {
                        self.current_constants.insert(g.name.clone(), lit.clone());
                    }
                }
            }
            self.current_type_invariants = unit
                .type_decl
                .map(|t| t.invariants.clone())
                .unwrap_or_default();
            if let Some(td) = unit.type_decl {
                for f in &td.fields {
                    if f.is_static || unit.is_object {
                        if let Some(fdesc) = self
                            .all_module_globals
                            .get(&(unit.desc.clone(), f.name.clone()))
                            .cloned()
                        {
                            self.current_globals
                                .insert(f.name.clone(), (unit.desc.clone(), fdesc));
                        }
                        if f.is_const {
                            if let Some(lit) = self.all_module_constants.get(&(unit.desc.clone(), f.name.clone())) {
                                self.current_constants.insert(f.name.clone(), lit.clone());
                            }
                        }
                    }
                }
                if td.kind == TypeDeclKind::Enum {
                    for v in &td.variants {
                        self.current_globals
                            .insert(v.name.clone(), (unit.desc.clone(), "I".to_string()));
                    }
                } else if td.kind == TypeDeclKind::ErrorSet {
                    for v in &td.variants {
                        self.current_globals
                            .insert(v.name.clone(), (unit.desc.clone(), "Ljava/lang/String;".to_string()));
                    }
                }
                for prop in &td.properties {
                    self.current_properties
                        .insert(prop.name.clone(), (unit.desc.clone(), prop.clone()));
                }
            }

            // Populate current_instance_fields for implicit `self` field reads/writes inside methods.
            self.current_instance_fields.clear();
            if let Some(td) = unit.type_decl {
                if !unit.is_object {
                    for f in &td.fields {
                        if !f.is_static {
                            let fdesc = self.resolve_field_desc(f);
                            self.current_instance_fields
                                .insert(f.name.clone(), (unit.desc.clone(), fdesc));
                        }
                    }
                }
            }

            // Populate func_sigs: enclosing module functions first, then unit methods.
            self.func_sigs.clear();
            for func in &m.functions {
                if let Some(full) = self
                    .all_module_methods
                    .get(&(parent_mod_desc.clone(), func.name.clone()))
                    .and_then(|v| v.first())
                {
                    self.func_sigs.insert(
                        func.name.clone(),
                        (full.ret_desc.clone(), full.param_descs.clone()),
                    );
                }
            }
            if let Some(td) = unit.type_decl {
                for method in &td.methods {
                    if let Some(full) = self
                        .all_module_methods
                        .get(&(unit.desc.clone(), method.name.clone()))
                        .and_then(|v| v.first())
                    {
                        self.func_sigs.insert(
                            method.name.clone(),
                            (full.ret_desc.clone(), full.param_descs.clone()),
                        );
                    }
                }
            }

            let mut class_def = ClassDef::new(&unit.desc);
            class_def.source_file = Some(unit.src_file.clone());

            let mut has_explicit_instance_field = false;
            if unit.include_module_items {
                for g in &m.globals {
                    let fdesc = self.all_module_globals[&(unit.desc.clone(), g.name.clone())].clone();
                    let flags = ACC_PUBLIC
                        | ACC_STATIC
                        | if g.is_volatile { ACC_VOLATILE } else { 0 }
                        | if g.is_const { ACC_FINAL } else { 0 };
                    class_def.static_fields.push(FieldDef {
                        name: g.name.clone(),
                        field_type: fdesc,
                        access_flags: flags,
                    });
                }
            }

            if let Some(td) = unit.type_decl {
                for f in &td.fields {
                    let fdesc = self.resolve_field_desc(f);
                    let mut flags = ACC_PUBLIC
                        | if f.is_volatile { ACC_VOLATILE } else { 0 }
                        | if f.is_const { ACC_FINAL } else { 0 };
                    if f.is_static || unit.is_object {
                        flags |= ACC_STATIC;
                        class_def.static_fields.push(FieldDef {
                            name: f.name.clone(),
                            field_type: fdesc,
                            access_flags: flags,
                        });
                    } else {
                        class_def.instance_fields.push(FieldDef {
                            name: f.name.clone(),
                            field_type: fdesc,
                            access_flags: flags,
                        });
                    }
                    if f.name == "INSTANCE" {
                        has_explicit_instance_field = true;
                    }
                }
                if unit.is_object && !has_explicit_instance_field {
                    class_def.static_fields.push(FieldDef {
                        name: "INSTANCE".to_string(),
                        field_type: unit.desc.clone(),
                        access_flags: ACC_PUBLIC | ACC_STATIC | ACC_FINAL,
                    });
                }
                if td.kind == TypeDeclKind::Enum {
                    for v in &td.variants {
                        class_def.static_fields.push(FieldDef {
                            name: v.name.clone(),
                            field_type: "I".to_string(),
                            access_flags: ACC_PUBLIC | ACC_STATIC | ACC_FINAL,
                        });
                    }
                } else if td.kind == TypeDeclKind::ErrorSet {
                    for v in &td.variants {
                        class_def.static_fields.push(FieldDef {
                            name: v.name.clone(),
                            field_type: "Ljava/lang/String;".to_string(),
                            access_flags: ACC_PUBLIC | ACC_STATIC | ACC_FINAL,
                        });
                    }
                }
            }

            // Constructors `<init>`
            let ctors = self.build_unit_constructors(unit);
            if ctors.is_empty() {
                let mut default_init = CodeItem::new(1, 1, 1);
                default_init.emit(Insn::InvokeDirect {
                    class_desc: "Ljava/lang/Object;".to_string(),
                    name: "<init>".to_string(),
                    return_type: "V".to_string(),
                    params: vec![],
                    args: vec![0],
                });
                default_init.emit(Insn::ReturnVoid);
                let init_flags = if unit.is_object {
                    ACC_PRIVATE | ACC_CONSTRUCTOR
                } else {
                    ACC_PUBLIC | ACC_CONSTRUCTOR
                };
                class_def.add_direct_method("<init>", "V", &[], init_flags, default_init);
            } else {
                for c in &ctors {
                    let param_descs: Vec<String> =
                        c.params.iter().map(|p| self.resolve_type_desc(&p.param_type)).collect();
                    let ctor_fn = FunctionDef {
                        name: "<init>".to_string(),
                        receiver: None,
                        params: c.params.clone(),
                        return_type: Type::Void,
                        preconditions: vec![],
                        postconditions: vec![],
                        body: c.body.clone(),
                        is_async: false,
                        is_static: false,
                        is_inline: false,
                        takes_self: true,
                        consumes_self: false,
                        thread_affinity: None,
                        deleted_reason: None,
                        deprecated_reason: None,
                    };
                    let code = self.compile_function(&ctor_fn)?;
                    class_def.add_direct_method(
                        "<init>",
                        "V",
                        &param_descs,
                        ACC_PUBLIC | ACC_CONSTRUCTOR,
                        code,
                    );
                    if let Some(default_start) = Self::trailing_default_start(&c.params) {
                        for arity in default_start..c.params.len() {
                            let fwd_code =
                                self.compile_default_forwarder(&ctor_fn, arity, "V", &param_descs)?;
                            class_def.add_direct_method(
                                "<init>",
                                "V",
                                &param_descs[..arity],
                                ACC_PUBLIC | ACC_CONSTRUCTOR,
                                fwd_code,
                            );
                        }
                    }
                }
            }

            // Static initializer `<clinit>()V`
            let mut clinit_body = Vec::new();
            if unit.include_module_items {
                for g in &m.globals {
                    clinit_body.push(Stmt::Assign {
                        target: g.name.clone(),
                        explicit_type: None,
                        value: g.value.clone(),
                    });
                }
                clinit_body.extend(m.init_stmts.iter().cloned());
            }
            if let Some(td) = unit.type_decl {
                for f in &td.fields {
                    if f.is_static || unit.is_object {
                        if let Some(def) = &f.default_value {
                            clinit_body.push(Stmt::Assign {
                                target: f.name.clone(),
                                explicit_type: None,
                                value: def.clone(),
                            });
                        }
                    }
                }
                clinit_body.extend(td.static_init_stmts.iter().cloned());
                if td.kind == TypeDeclKind::Enum {
                    for v in &td.variants {
                        clinit_body.push(Stmt::Assign {
                            target: v.name.clone(),
                            explicit_type: None,
                            value: Expr::Literal(Literal::Int(v.tag as i64)),
                        });
                    }
                } else if td.kind == TypeDeclKind::ErrorSet {
                    for v in &td.variants {
                        clinit_body.push(Stmt::Assign {
                            target: v.name.clone(),
                            explicit_type: None,
                            value: Expr::Literal(Literal::String(format!("error.{}.{}", td.name, v.name))),
                        });
                    }
                }
            }
            let emit_singleton = unit.is_object && !has_explicit_instance_field;
            if emit_singleton || !clinit_body.is_empty() {
                let clinit_fn = FunctionDef {
                    name: "<clinit>".to_string(),
                    receiver: None,
                    params: vec![],
                    return_type: Type::Void,
                    preconditions: vec![],
                    postconditions: vec![],
                    body: clinit_body,
                    is_async: false,
                    is_static: true,
                    is_inline: false,
                    takes_self: false,
                    consumes_self: false,
                    thread_affinity: None,
                    deleted_reason: None,
                    deprecated_reason: None,
                };
                if emit_singleton {
                    self.pending_singleton_desc = Some(unit.desc.clone());
                }
                let code = self.compile_function(&clinit_fn)?;
                self.pending_singleton_desc = None;
                class_def.add_direct_method(
                    "<clinit>",
                    "V",
                    &[],
                    ACC_STATIC | ACC_CONSTRUCTOR,
                    code,
                );
            }

            // Methods and functions belonging to this unit
            let mut unit_funcs: Vec<&FunctionDef> = Vec::new();
            if unit.include_module_items {
                unit_funcs.extend(m.functions.iter());
            }
            if let Some(td) = unit.type_decl {
                unit_funcs.extend(td.methods.iter());
            }
            for func in unit_funcs {
                self.emit_method_with_defaults(&mut class_def, &unit.desc, func)?;
            }
            if let Some(td) = unit.type_decl {
                if Self::is_unboxed_value_struct(td) {
                    for method in &td.methods {
                        if !method.is_static {
                            let unboxed_fn = Self::make_value_unboxed_method(td, method);
                            self.emit_method_with_defaults(&mut class_def, &unit.desc, &unboxed_fn)?;
                        }
                    }
                }
            }

            // Hooks belonging to this unit
            let mut unit_hooks: Vec<&HookDef> = Vec::new();
            if unit.include_module_items {
                unit_hooks.extend(m.hooks.iter());
            }
            if let Some(td) = unit.type_decl {
                unit_hooks.extend(td.hooks.iter());
            }
            for hook in unit_hooks {
                let effective_hook = self.prepare_smart_hook(hook)?;
                let code = self.compile_function(&effective_hook.function)?;
                let ret_desc = self.resolve_type_desc(&effective_hook.function.return_type);
                let param_descs: Vec<String> = effective_hook
                    .function
                    .params
                    .iter()
                    .map(|p| {
                        if p.param_type == Type::Inferred {
                            "Lsynvra/hook/MethodHookParam;".to_string()
                        } else {
                            self.resolve_type_desc(&p.param_type)
                        }
                    })
                    .collect();

                class_def.add_direct_method(
                    &effective_hook.function.name,
                    &ret_desc,
                    &param_descs,
                    ACC_PUBLIC | ACC_STATIC,
                    code,
                );
                all_hooks.push((unit.desc.clone(), effective_hook));
            }

            self.builder.add_class(class_def);
        }

        if !all_hooks.is_empty() || self.uses_bridge {
            inject_hook_runtime(&mut self.builder, &all_hooks);
        }

        Ok(self.builder)
    }

    fn prepare_smart_hook(&mut self, hook: &HookDef) -> Result<HookDef, String> {
        let mut out = hook.clone();

        // 1. Resolve short or imported target class name & expand known inner-class aliases
        if !out.target_class.contains('|') {
            let resolved_internal = self.resolve_class_internal(&out.target_class);
            let dotted = resolved_internal.replace('/', ".");
            if dotted == "org.telegram.ui.ActionBar.MessageDrawable" || out.target_class == "MessageDrawable" {
                out.target_class = "org.telegram.ui.ActionBar.MessageDrawable|org.telegram.ui.ActionBar.Theme$MessageDrawable".to_string();
            } else if dotted.contains('.') {
                out.target_class = dotted;
            }
        }

        // 1b. Compile-time hook target verification against loaded SDK/stubs (when target class is present in SDK)
        if out.target_method != "*" && out.target_method != "<init>" {
            let candidates: Vec<&str> = out.target_class.split('|').collect();
            if let Some(sdk) = self.sdk.as_mut() {
                let present_classes: Vec<&str> = candidates
                    .iter()
                    .copied()
                    .filter(|c| sdk.has_class(&c.replace('.', "/")))
                    .collect();
                if !present_classes.is_empty() {
                    let any_has_method = present_classes.iter().any(|c| {
                        !sdk.find_methods_by_name(&c.replace('.', "/"), &out.target_method)
                            .is_empty()
                    });
                    if !any_has_method {
                        return Err(format!(
                            "Hook target method '{}.{}' not found in loaded SDK/stubs",
                            out.target_class, out.target_method
                        ));
                    }
                }
            }
        }

        // 2. Unpack extra typed parameters declared after `param: MethodHookParam`
        let extra_params: Vec<Param> = if out.function.params.len() > 1 {
            out.function.params[1..].to_vec()
        } else {
            Vec::new()
        };

        let extra_descs: Vec<String> = extra_params
            .iter()
            .map(|p| self.resolve_type_desc(&p.param_type))
            .collect();

        if !extra_params.is_empty() {
            let param_var = out.function.params[0].name.clone();
            let mut unpack_stmts = Vec::with_capacity(extra_params.len() + out.function.body.len());
            for (idx, ep) in extra_params.iter().enumerate() {
                let arg_call = Expr::Call {
                    callee: Box::new(Expr::MemberAccess {
                        object: Box::new(Expr::Ident(param_var.clone())),
                        member: "arg".to_string(),
                    }),
                    args: vec![Expr::Literal(Literal::Int(idx as i64))],
                };
                let edesc = &extra_descs[idx];
                let unpack_expr = if is_ref_desc(edesc) {
                    Expr::SafeCast {
                        expr: Box::new(arg_call),
                        target: ep.param_type.clone(),
                    }
                } else {
                    Expr::Cast {
                        expr: Box::new(arg_call),
                        target: ep.param_type.clone(),
                    }
                };
                unpack_stmts.push(Stmt::Assign {
                    target: ep.name.clone(),
                    explicit_type: Some(ep.param_type.clone()),
                    value: unpack_expr,
                });
            }
            unpack_stmts.extend(out.function.body);
            out.function.body = unpack_stmts;
            out.function.params.truncate(1);
        }

        // 3. Auto-infer `target_signature` from SDK stubs or extra typed parameters when omitted
        if out.target_signature.is_none() {
            let first_cls = out
                .target_class
                .split('|')
                .next()
                .unwrap_or(&out.target_class)
                .to_string();
            if !extra_descs.is_empty() {
                if out.target_method != "*" {
                    if let Some((_, _, sig)) = self
                        .sdk
                        .as_mut()
                        .and_then(|sdk| sdk.resolve_method(&first_cls, &out.target_method, &extra_descs))
                    {
                        out.target_signature =
                            Some(format!("({}){}", sig.params.join(""), sig.return_type));
                    } else {
                        out.target_signature = Some(format!("({})V", extra_descs.join("")));
                    }
                } else {
                    out.target_signature = Some(format!("({})V", extra_descs.join("")));
                }
            } else if out.target_method != "*" {
                let candidates = self
                    .sdk
                    .as_mut()
                    .map(|sdk| sdk.find_methods_by_name(&first_cls, &out.target_method))
                    .unwrap_or_default();
                if candidates.len() == 1 {
                    let sig = &candidates[0];
                    out.target_signature =
                        Some(format!("({}){}", sig.params.join(""), sig.return_type));
                }
            }
        }

        Ok(out)
    }

    fn record_module_method_sig(&mut self, owner_desc: &str, func: &FunctionDef) {
        self.all_method_ret_types.insert(
            (owner_desc.to_string(), func.name.clone()),
            func.return_type.clone(),
        );
        if let Some(ref reason) = func.deleted_reason {
            self.deleted_methods.insert(
                (owner_desc.to_string(), func.name.clone()),
                reason.clone(),
            );
        }
        if let Some(ref reason) = func.deprecated_reason {
            self.deprecated_methods.insert(
                (owner_desc.to_string(), func.name.clone()),
                reason.clone(),
            );
        }
        if func.is_inline && func.is_static {
            self.inline_funcs.insert(
                (owner_desc.to_string(), func.name.clone(), func.params.len()),
                func.clone(),
            );
        }
        let ret_desc = self.resolve_type_desc(&func.return_type);
        let param_descs: Vec<String> =
            if func.name == "main" && func.params.is_empty() && !func.takes_self {
                vec!["[Ljava/lang/String;".to_string()]
            } else {
                func.params
                    .iter()
                    .map(|p| self.resolve_type_desc(&p.param_type))
                    .collect()
            };
        let entry = self
            .all_module_methods
            .entry((owner_desc.to_string(), func.name.clone()))
            .or_default();
        entry.push(ModuleMethodSig {
            ret_desc: ret_desc.clone(),
            param_descs: param_descs.clone(),
            is_static: func.is_static,
        });

        if let Some(default_start) = Self::trailing_default_start(&func.params) {
            for arity in default_start..func.params.len() {
                entry.push(ModuleMethodSig {
                    ret_desc: ret_desc.clone(),
                    param_descs: param_descs[..arity].to_vec(),
                    is_static: func.is_static,
                });
            }
        }

        if let Some(rec) = &func.receiver {
            let receiver_desc = self.resolve_type_desc(rec);
            self.extension_methods.push(ExtensionMethodInfo {
                host_class_desc: owner_desc.to_string(),
                method_name: func.name.clone(),
                ret_desc: ret_desc.clone(),
                param_descs: param_descs.clone(),
                receiver_desc,
            });
        }
    }

    fn find_extension_method(
        &mut self,
        obj_desc: &str,
        member: &str,
        arg_count: usize,
    ) -> Option<ExtensionMethodInfo> {
        let expected_total_params = arg_count + 1;
        let mut candidates: Vec<ExtensionMethodInfo> = self
            .extension_methods
            .iter()
            .filter(|ext| ext.method_name == member && ext.param_descs.len() == expected_total_params)
            .cloned()
            .collect();

        if candidates.is_empty() {
            return None;
        }

        if let Some(exact) = candidates.iter().find(|ext| ext.receiver_desc == obj_desc) {
            return Some(exact.clone());
        }

        let obj_clean = obj_desc.trim_start_matches('L').trim_end_matches(';');
        let obj_leaf = obj_clean.rsplit('/').next().unwrap_or(obj_clean);
        for cand in &candidates {
            let rec_clean = cand.receiver_desc.trim_start_matches('L').trim_end_matches(';');
            let rec_leaf = rec_clean.rsplit('/').next().unwrap_or(rec_clean);
            if obj_clean == rec_clean || obj_leaf == rec_leaf || rec_clean == "java/lang/Object" {
                return Some(cand.clone());
            }
            if let Some(sdk) = self.sdk.as_mut() {
                if sdk.is_subclass(obj_clean, rec_clean) {
                    return Some(cand.clone());
                }
            }
        }

        if candidates.len() == 1 {
            return Some(candidates.remove(0));
        }

        None
    }

    fn emit_method_with_defaults(
        &mut self,
        class_def: &mut ClassDef,
        owner_desc: &str,
        func: &FunctionDef,
    ) -> Result<(), String> {
        let (ret_desc, param_descs) = self
            .all_module_methods
            .get(&(owner_desc.to_string(), func.name.clone()))
            .and_then(|v| v.first())
            .map(|sig| (sig.ret_desc.clone(), sig.param_descs.clone()))
            .unwrap_or_else(|| {
                let rd = self.resolve_type_desc(&func.return_type);
                let pd = func
                    .params
                    .iter()
                    .map(|p| self.resolve_type_desc(&p.param_type))
                    .collect();
                (rd, pd)
            });

        if self
            .native_methods
            .contains(&(owner_desc.to_string(), func.name.clone()))
        {
            class_def.add_native_direct_method(
                &func.name,
                &ret_desc,
                &param_descs,
                ACC_PUBLIC | ACC_STATIC,
            );
            return Ok(());
        }

        let code = self.compile_function(func)?;

        if func.is_static {
            class_def.add_direct_method(
                &func.name,
                &ret_desc,
                &param_descs,
                ACC_PUBLIC | ACC_STATIC,
                code,
            );
        } else {
            class_def.add_virtual_method(
                &func.name,
                &ret_desc,
                &param_descs,
                ACC_PUBLIC,
                code,
            );
        }

        if let Some(default_start) = Self::trailing_default_start(&func.params) {
            for arity in default_start..func.params.len() {
                let fwd_code =
                    self.compile_default_forwarder(func, arity, &ret_desc, &param_descs)?;
                if func.is_static {
                    class_def.add_direct_method(
                        &func.name,
                        &ret_desc,
                        &param_descs[..arity],
                        ACC_PUBLIC | ACC_STATIC,
                        fwd_code,
                    );
                } else {
                    class_def.add_virtual_method(
                        &func.name,
                        &ret_desc,
                        &param_descs[..arity],
                        ACC_PUBLIC,
                        fwd_code,
                    );
                }
            }
        }
        Ok(())
    }

    fn trailing_default_start(params: &[Param]) -> Option<usize> {
        let mut idx = params.len();
        while idx > 0 && params[idx - 1].default_value.is_some() {
            idx -= 1;
        }
        if idx < params.len() {
            Some(idx)
        } else {
            None
        }
    }

    fn compile_default_forwarder(
        &mut self,
        func: &FunctionDef,
        arity: usize,
        ret_desc: &str,
        full_param_descs: &[String],
    ) -> Result<CodeItem, String> {
        self.var_count = 0;
        self.temp_reg = 0;
        self.max_reg = 0;
        self.reg_overflow = None;
        self.var_map.clear();
        self.var_types.clear();
        self.reg_types.clear();
        self.defer_stack.clear();
        self.errdefer_stack.clear();
        self.loop_stack.clear();
        self.lock_stack.clear();
        self.current_postconditions.clear();
        self.current_return_type = func.return_type.clone();
        self.current_func_name = func.name.clone();
        self.max_outs_size = 0;
        self.await_tmp_counter = 0;
        self.ret_var_prim = None;
        self.ret_var_ref = None;

        let self_offset: u8 = if func.takes_self { 1 } else { 0 };
        let mut ins_size: u16 = self_offset as u16;
        for desc in &full_param_descs[..arity] {
            ins_size += desc_reg_size(desc);
        }
        self.ins_size = ins_size;

        let mut asm = CodeAsm::new(0, ins_size, 0);
        asm.enable_register_optimization();
        let mut call_args = Vec::with_capacity(self_offset as usize + func.params.len());

        let mut current_param_reg: u16 = PARAM_REG_BASE as u16;
        if func.takes_self {
            let self_reg = current_param_reg as u8;
            current_param_reg += 1;
            self.var_map.insert("self".to_string(), self_reg);
            self.var_types
                .insert("self".to_string(), Type::Custom("Self".to_string()));
            let cls = self.class_name.clone();
            self.set_reg_desc(self_reg, &cls);
            call_args.push(self_reg);
        }

        for (i, p) in func.params[..arity].iter().enumerate() {
            let desc = &full_param_descs[i];
            let sz = desc_reg_size(desc);
            if current_param_reg + sz > 255 {
                return Err(format!(
                    "DEX002: Parameter register limit exceeded in '{}' (needed {} param slots; max {}). Group parameters into a struct.",
                    func.name,
                    (current_param_reg - PARAM_REG_BASE as u16) + sz,
                    255 - PARAM_REG_BASE as u16
                ));
            }
            let reg = current_param_reg as u8;
            current_param_reg += sz;
            self.var_map.insert(p.name.clone(), reg);
            self.var_types.insert(p.name.clone(), p.param_type.clone());
            self.set_reg_desc(reg, desc);
            call_args.push(reg);
        }

        for (offset, p) in func.params[arity..].iter().enumerate() {
            let i = arity + offset;
            let def_expr = p.default_value.as_ref().unwrap();
            let raw = self.compile_expr(def_expr, &mut asm)?;
            let desc = &full_param_descs[i];
            let coerced = self.coerce_reg(raw, desc, &mut asm);
            let slot = self.alloc_var_desc(desc);
            if is_wide_desc(desc) {
                asm.emit(Insn::MoveWide {
                    dst: slot,
                    src: coerced,
                });
            } else if is_ref_desc(desc) {
                asm.emit(Insn::MoveObject {
                    dst: slot,
                    src: coerced,
                });
            } else {
                asm.emit(Insn::Move {
                    dst: slot,
                    src: coerced,
                });
            }
            self.set_reg_desc(slot, desc);
            self.var_map.insert(p.name.clone(), slot);
            self.var_types.insert(p.name.clone(), p.param_type.clone());
            self.reset_temps();
            call_args.push(slot);
        }

        let kind = if func.name == "<init>" {
            InvokeKind::Direct
        } else if func.takes_self {
            InvokeKind::Virtual
        } else {
            InvokeKind::Static
        };
        let cls = self.class_name.clone();
        let res = self.emit_invoke_and_move(
            kind,
            &cls,
            &func.name,
            ret_desc,
            full_param_descs,
            call_args,
            &mut asm,
        )?;

        if ret_desc == "V" {
            asm.emit(Insn::ReturnVoid);
        } else if is_wide_desc(ret_desc) {
            asm.emit(Insn::ReturnWide { reg: res });
        } else if is_ref_desc(ret_desc) {
            asm.emit(Insn::ReturnObject { reg: res });
        } else {
            asm.emit(Insn::Return { reg: res });
        }

        let num_locals = self.max_reg;
        let total_registers = (num_locals as u16 + self.ins_size).max(1);
        if let Some(err) = self.reg_overflow.take() {
            return Err(err);
        }
        if total_registers > 248 {
            return Err(format!(
                "DEX001: Total register count {} exceeds safe Dalvik u8 register limit (248) in '{}'",
                total_registers, self.current_func_name
            ));
        }
        asm.remap_registers(|r| {
            if r >= PARAM_REG_BASE {
                num_locals.saturating_add(r - PARAM_REG_BASE)
            } else {
                r
            }
        });
        asm.set_counts(total_registers, self.ins_size, self.max_outs_size);
        asm.enable_register_optimization();
        Ok(asm.finish())
    }

    fn compile_function(&mut self, func: &FunctionDef) -> Result<CodeItem, String> {
        self.var_count = 0;
        self.temp_reg = 0;
        self.max_reg = 0;
        self.reg_overflow = None;
        self.var_map.clear();
        self.var_types.clear();
        self.reg_types.clear();
        self.defer_stack.clear();
        self.errdefer_stack.clear();
        self.loop_stack.clear();
        self.lock_stack.clear();
        self.current_postconditions = func.postconditions.clone();
        self.current_return_type = func.return_type.clone();
        self.current_func_name = func.name.clone();
        self.max_outs_size = 0;
        self.await_tmp_counter = 0;
        self.ret_var_prim = None;
        self.ret_var_ref = None;

        let is_main_zero_param = func.name == "main" && func.params.is_empty() && !func.takes_self;
        let self_offset: u8 = if func.takes_self && func.receiver.is_none() { 1 } else { 0 };
        let num_params = if is_main_zero_param {
            1
        } else {
            let mut count = self_offset as u16;
            for p in &func.params {
                let desc = if p.param_type == Type::Inferred {
                    "Lsynvra/hook/MethodHookParam;".to_string()
                } else {
                    self.resolve_type_desc(&p.param_type)
                };
                count += desc_reg_size(&desc);
            }
            count
        };
        self.ins_size = num_params;

        let is_async_sm = func.is_async && stmts_contain_await(&func.body);
        let body_stmts = if is_async_sm {
            self.flatten_await_stmts(&func.body)?
        } else {
            func.body.clone()
        };
        let body_stmts = desugar_errdefers(body_stmts, &mut self.errdefer_counter);

        let mut asm = CodeAsm::new(0, num_params, 0);
        let mut async_ctx: Option<AsyncStateCtx> = None;
        let mut default_ret_lbl: Option<usize> = None;

        if func.takes_self && func.receiver.is_none() {
            let self_reg = PARAM_REG_BASE;
            self.var_map.insert("self".to_string(), self_reg);
            self.var_types
                .insert("self".to_string(), Type::Custom("Self".to_string()));
            let cls = self.class_name.clone();
            self.set_reg_desc(self_reg, &cls);
            if func.name == "<init>" {
                self.max_outs_size = self.max_outs_size.max(1);
                asm.emit(Insn::InvokeDirect {
                    class_desc: "Ljava/lang/Object;".to_string(),
                    name: "<init>".to_string(),
                    return_type: "V".to_string(),
                    params: vec![],
                    args: vec![self_reg],
                });
            }
        }

        // Map parameters to virtual param indices before preconditions (checked in u16 — NEVER wraps u8!)
        let mut current_param_reg: u16 = PARAM_REG_BASE as u16 + self_offset as u16;
        for p in func.params.iter() {
            let desc = if p.param_type == Type::Inferred {
                "Lsynvra/hook/MethodHookParam;".to_string()
            } else {
                self.resolve_type_desc(&p.param_type)
            };
            let sz = desc_reg_size(&desc);
            if current_param_reg + sz > 255 {
                return Err(format!(
                    "DEX002: Parameter register limit exceeded in '{}' (needed {} param register slots; max {}). Group parameters into a struct.",
                    func.name,
                    (current_param_reg - PARAM_REG_BASE as u16) + sz,
                    255 - PARAM_REG_BASE as u16
                ));
            }
            let reg = current_param_reg as u8;
            current_param_reg += sz;
            self.var_map.insert(p.name.clone(), reg);
            self.var_types.insert(p.name.clone(), p.param_type.clone());
            self.set_reg_desc(reg, &desc);
        }

        // Preconditions execute at function entry before state-machine dispatch.
        // Guard returns safely before mutating state; Observe short-circuits dependent pre clauses!
        self.emit_preconditions(&func.preconditions, &func.name, &func.return_type, &mut asm)?;
        self.reset_temps();

        self.old_captured_regs.clear();
        for clause in &func.postconditions {
            self.capture_old_exprs(&clause.cond, &mut asm)?;
        }
        self.reset_temps();

        if is_async_sm {
            let state_reg = self.alloc_var();
            self.set_reg_desc(state_reg, "I");

            // Pre-allocate local variable slots and zero-initialize them before entering
            // `packed-switch`, ensuring ART's verifier sees valid merged register types across states.
            let mut local_names = BTreeSet::new();
            collect_assigned_vars(&body_stmts, &mut local_names);
            for name in local_names {
                if !self.var_map.contains_key(&name)
                    && !self.current_globals.contains_key(&name)
                    && !func.params.iter().any(|p| p.name == name)
                {
                    let r = self.alloc_var();
                    self.var_map.insert(name, r);
                }
            }
            for r in 0..self.var_count {
                asm.emit(Insn::Const4 { reg: r, val: 0 });
            }

            let num_awaits = count_awaits(&body_stmts);
            let dispatch_label = asm.new_label();
            let state_labels: Vec<usize> = (0..=num_awaits).map(|_| asm.new_label()).collect();
            let l_default = asm.new_label();
            default_ret_lbl = Some(l_default);

            asm.bind_label(dispatch_label);
            asm.packed_switch(state_reg, 0, state_labels.clone());
            asm.jump(l_default);
            asm.bind_label(state_labels[0]);

            async_ctx = Some(AsyncStateCtx {
                state_reg,
                dispatch_label,
                state_labels,
                next_state: 1,
            });
        }

        if let Some(singleton_desc) = self.pending_singleton_desc.take() {
            let r = self.alloc_reg();
            self.set_reg_desc(r, &singleton_desc);
            asm.emit(Insn::NewInstance {
                reg: r,
                type_desc: singleton_desc.clone(),
            });
            self.max_outs_size = self.max_outs_size.max(1);
            asm.emit(Insn::InvokeDirect {
                class_desc: singleton_desc.clone(),
                name: "<init>".to_string(),
                return_type: "V".to_string(),
                params: vec![],
                args: vec![r],
            });
            asm.emit(make_sput(r, &singleton_desc, "INSTANCE", &singleton_desc));
            self.reset_temps();
        }

        for stmt in &body_stmts {
            self.compile_stmt(stmt, &mut asm, &mut async_ctx)?;
            self.reset_temps();
        }

        if !asm.ends_with_terminator() {
            if func.return_type == Type::Void {
                self.emit_postconditions(None, &func.name, &mut asm)?;
            }
            self.emit_deferred(&mut asm, &mut async_ctx)?;
            self.emit_active_lock_exits(&mut asm);
            self.emit_default_return(&func.return_type, &mut asm);
        }

        if let Some(l_default) = default_ret_lbl {
            asm.bind_label(l_default);
            self.emit_default_return(&func.return_type, &mut asm);
        }

        let num_locals = self.max_reg;
        let total_registers = (num_locals as u16 + self.ins_size).max(1);
        if let Some(err) = self.reg_overflow.take() {
            return Err(err);
        }
        if total_registers > 248 {
            return Err(format!(
                "DEX001: Total register count {} exceeds safe Dalvik u8 register limit (248) in '{}'",
                total_registers, self.current_func_name
            ));
        }
        asm.remap_registers(|r| {
            if r >= PARAM_REG_BASE {
                num_locals.saturating_add(r - PARAM_REG_BASE)
            } else {
                r
            }
        });
        asm.set_counts(total_registers, self.ins_size, self.max_outs_size);
        asm.enable_register_optimization();
        Ok(asm.finish())
    }

    fn resolve_class_internal(&mut self, name: &str) -> String {
        if name == "Self" {
            return self
                .class_name
                .strip_prefix('L')
                .and_then(|s| s.strip_suffix(';'))
                .unwrap_or("Main")
                .to_string();
        }
        if let Some(mapped) = self.imports.get(name) {
            return mapped.clone();
        }
        if let Some((head, tail)) = name.split_once('.') {
            if let Some(base) = self.imports.get(head).cloned() {
                let pkg_candidate = format!("{}/{}", base, tail.replace('.', "/"));
                if self.has_known_class(&pkg_candidate) {
                    return pkg_candidate;
                }
                if tail.contains('.') {
                    let tail_parts: Vec<&str> = tail.split('.').collect();
                    for split in (1..tail_parts.len()).rev() {
                        let candidate = format!(
                            "{}/{}${}",
                            base,
                            tail_parts[..split].join("/"),
                            tail_parts[split..].join("$")
                        );
                        if self.has_known_class(&candidate) {
                            return candidate;
                        }
                    }
                }
                let inner_candidate = format!("{}${}", base, tail.replace('.', "$"));
                if self.has_known_class(&inner_candidate) {
                    return inner_candidate;
                }
                let is_pkg = self.sdk.as_mut().map_or(false, |s| s.has_package_prefix(&base))
                    || !base
                        .rsplit('/')
                        .next()
                        .unwrap_or("")
                        .chars()
                        .next()
                        .map_or(false, |c| c.is_ascii_uppercase());
                return if is_pkg { pkg_candidate } else { inner_candidate };
            }
        }
        let jl = format!("java/lang/{}", name);
        if self.has_known_class(&jl) {
            return jl;
        }
        let internal = to_internal_name(name);
        if self.has_known_class(&internal) {
            return internal;
        }
        // Fallback: progressively try `$` inner-class splits from right to left (`a/b/Outer.Inner`)
        if name.contains('.') {
            let parts: Vec<&str> = name.split('.').collect();
            for split in (1..parts.len()).rev() {
                let candidate = format!("{}${}", parts[..split].join("/"), parts[split..].join("$"));
                if self.has_known_class(&candidate) {
                    return candidate;
                }
            }
        }
        internal
    }

    fn is_unboxed_value_struct(td: &TypeDecl) -> bool {
        if td.kind != TypeDeclKind::Struct || !td.is_value {
            return false;
        }
        if td.fields.len() == 1 {
            return true;
        }
        if td.fields.len() == 2 {
            let is_32bit = |t: &Type| matches!(t, Type::I32 | Type::F32 | Type::I8 | Type::U8 | Type::I16 | Type::U16 | Type::Bool);
            return is_32bit(&td.fields[0].field_type) && is_32bit(&td.fields[1].field_type);
        }
        false
    }

    fn is_packed_pair_value_struct(td: &TypeDecl) -> bool {
        td.kind == TypeDeclKind::Struct
            && td.is_value
            && td.fields.len() == 2
            && Self::is_unboxed_value_struct(td)
    }

    fn make_value_unboxed_method(td: &TypeDecl, method: &FunctionDef) -> FunctionDef {
        let self_ty = if Self::is_packed_pair_value_struct(td) {
            Type::Custom(td.name.clone())
        } else {
            td.fields[0].field_type.clone()
        };
        let mut params = Vec::with_capacity(1 + method.params.len());
        params.push(Param {
            name: "self".to_string(),
            param_type: self_ty,
            default_value: None,
            is_consume: method.consumes_self,
        });
        params.extend(method.params.iter().cloned());
        FunctionDef {
            name: format!("{}$v", method.name),
            receiver: None,
            params,
            return_type: method.return_type.clone(),
            preconditions: method.preconditions.clone(),
            postconditions: method.postconditions.clone(),
            body: method.body.clone(),
            is_async: method.is_async,
            is_static: true,
            is_inline: method.is_inline,
            takes_self: false,
            consumes_self: false,
            thread_affinity: method.thread_affinity,
            deleted_reason: method.deleted_reason.clone(),
            deprecated_reason: method.deprecated_reason.clone(),
        }
    }

    fn resolve_type_desc(&mut self, ty: &Type) -> String {
        match ty {
            Type::ErrorUnion(_) | Type::TypedErrorUnion(_, _) => "Ljava/lang/Object;".to_string(),
            Type::Generic(base, args) => {
                let mangled = mangle_generic_name(base, args);
                self.resolve_type_desc(&Type::Custom(mangled))
            }
            Type::Custom(name) => {
                let internal = self.resolve_class_internal(name);
                if let Some(td) = self.type_decls.get(&internal).cloned() {
                    if td.kind == TypeDeclKind::Enum {
                        return "I".to_string();
                    }
                    if td.kind == TypeDeclKind::ErrorSet {
                        return "Ljava/lang/String;".to_string();
                    }
                    if td.kind == TypeDeclKind::Struct && td.is_value {
                        if td.fields.len() == 1 {
                            return self.resolve_field_desc(&td.fields[0]);
                        }
                        if Self::is_packed_pair_value_struct(&td) {
                            return "J".to_string();
                        }
                    }
                }
                format!("L{};", internal)
            }
            Type::Array(inner) => format!("[{}", self.resolve_type_desc(inner)),
            Type::Ref(inner, _) => self.resolve_type_desc(inner),
            other => type_to_desc(other),
        }
    }

    fn infer_member_access_desc(&mut self, obj_desc: &str, member: &str) -> String {
        if let Some(prop) = self.all_properties.get(&(obj_desc.to_string(), member.to_string())).cloned() {
            return self.resolve_type_desc(&prop.prop_type);
        }
        let internal = obj_desc
            .strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or("");
        if let Some(td) = self.type_decls.get(internal).cloned() {
            if let Some(f) = td.fields.iter().find(|f| f.name == *member) {
                return self.resolve_field_desc(f);
            }
        }
        if let Some(ext) = self.find_extension_method(obj_desc, member, 0) {
            return ext.ret_desc;
        }
        if obj_desc == "Lsynvra/hook/MethodHookParam;" {
            if let Some(fd) = method_hook_param_field_desc(member) {
                return fd.to_string();
            }
        }
        if obj_desc == "Lsynvra/hook/HookEntry;" {
            if let Some(fd) = hook_entry_field_desc(member) {
                return fd.to_string();
            }
        }
        if let Some((_, field)) = self
            .sdk
            .as_mut()
            .and_then(|sdk| sdk.resolve_field(obj_desc, member))
        {
            return field.descriptor;
        }
        "Ljava/lang/Object;".to_string()
    }

    fn infer_instance_call_desc(
        &mut self,
        obj_desc: &str,
        member: &str,
        args: &[Expr],
        default_unknown: &str,
    ) -> String {
        if obj_desc == "Lsynvra/hook/MethodHookParam;" {
            if let Some((ret, _)) = method_hook_param_method_sig(member) {
                return ret.to_string();
            }
        }
        if let Some(m) = self.find_module_method(obj_desc, member, args.len()) {
            return m.ret_desc;
        }
        let arg_descs: Vec<String> = args.iter().map(|a| self.infer_expr_desc(a)).collect();
        if let Some((_, _, sig)) = self
            .sdk
            .as_mut()
            .and_then(|sdk| sdk.resolve_method(obj_desc, member, &arg_descs))
        {
            return sig.return_type;
        }
        if let Some(ext) = self.find_extension_method(obj_desc, member, args.len()) {
            return ext.ret_desc;
        }
        default_unknown.to_string()
    }

    fn infer_expr_desc(&mut self, expr: &Expr) -> String {
        match expr {
            Expr::Literal(Literal::Int(_)) => "I".to_string(),
            Expr::Literal(Literal::Float(_)) => "F".to_string(),
            Expr::Literal(Literal::String(_)) | Expr::StringInterp(_) => {
                "Ljava/lang/String;".to_string()
            }
            Expr::Literal(Literal::Bool(_)) => "Z".to_string(),
            Expr::Literal(Literal::Null) => "Ljava/lang/Object;".to_string(),
            Expr::Logical { .. } | Expr::IsType { .. } => "Z".to_string(),
            Expr::ClassLiteral(_) => "Ljava/lang/Class;".to_string(),
            Expr::NewArray { elem_type, .. } => format!("[{}", self.resolve_type_desc(elem_type)),
            Expr::Cast { target, .. } => self.resolve_type_desc(target),
            Expr::SafeCast { target, .. } => {
                let d = self.resolve_type_desc(target);
                if is_ref_desc(&d) {
                    d
                } else {
                    boxed_wrapper_desc(&d).to_string()
                }
            }
            Expr::Ident(name) => {
                if let Some(lit) = self.current_constants.get(name) {
                    return match lit {
                        Literal::Int(_) => "I".to_string(),
                        Literal::Float(_) => "F".to_string(),
                        Literal::String(_) => "Ljava/lang/String;".to_string(),
                        Literal::Bool(_) => "Z".to_string(),
                        Literal::Null => "Ljava/lang/Object;".to_string(),
                    };
                }
                if let Some(ty) = self.var_types.get(name).cloned() {
                    if ty != Type::Inferred {
                        return self.resolve_type_desc(&ty);
                    }
                }
                if let Some(&r) = self.var_map.get(name) {
                    return self.reg_desc(r);
                }
                if let Some((_, prop)) = self.current_properties.get(name).cloned() {
                    return self.resolve_type_desc(&prop.prop_type);
                }
                if self.var_map.contains_key("self") {
                    if let Some((_, fdesc)) = self.current_instance_fields.get(name) {
                        return fdesc.clone();
                    }
                }
                if let Some((_, fdesc)) = self.current_globals.get(name) {
                    return fdesc.clone();
                }
                "Ljava/lang/Object;".to_string()
            }
            Expr::Unary { op, expr } => match op {
                UnaryOp::Not => "Z".to_string(),
                UnaryOp::Neg => self.infer_expr_desc(expr),
            },
            Expr::Binary { op, left, right } => match op {
                BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                    "Z".to_string()
                }
                BinaryOp::Add => {
                    let ld = self.infer_expr_desc(left);
                    let rd = self.infer_expr_desc(right);
                    if ld == "Ljava/lang/String;" || rd == "Ljava/lang/String;" {
                        "Ljava/lang/String;".to_string()
                    } else if ld == "D" || rd == "D" {
                        "D".to_string()
                    } else if ld == "F" || rd == "F" {
                        "F".to_string()
                    } else if ld == "J" || rd == "J" {
                        "J".to_string()
                    } else {
                        "I".to_string()
                    }
                }
                BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
                    let ld = self.infer_expr_desc(left);
                    let rd = self.infer_expr_desc(right);
                    if ld == "D" || rd == "D" {
                        "D".to_string()
                    } else if ld == "F" || rd == "F" {
                        "F".to_string()
                    } else if ld == "J" || rd == "J" {
                        "J".to_string()
                    } else {
                        "I".to_string()
                    }
                }
                BinaryOp::And | BinaryOp::Or | BinaryOp::Xor | BinaryOp::Shl | BinaryOp::Shr | BinaryOp::Ushr => {
                    let ld = self.infer_expr_desc(left);
                    let rd = self.infer_expr_desc(right);
                    if ld == "J" || (!matches!(op, BinaryOp::Shl | BinaryOp::Shr | BinaryOp::Ushr) && rd == "J") {
                        "J".to_string()
                    } else {
                        "I".to_string()
                    }
                }
            },
            Expr::ArrayLit(elems) => {
                if elems.is_empty() {
                    "[Ljava/lang/Object;".to_string()
                } else {
                    let first = self.infer_expr_desc(&elems[0]);
                    if elems.iter().all(|e| self.infer_expr_desc(e) == "I") {
                        "[I".to_string()
                    } else if elems.iter().all(|e| matches!(self.infer_expr_desc(e).as_str(), "I" | "F")) {
                        "[F".to_string()
                    } else if is_ref_desc(&first)
                        && elems.iter().all(|e| self.infer_expr_desc(e) == first)
                    {
                        format!("[{}", first)
                    } else {
                        "[Ljava/lang/Object;".to_string()
                    }
                }
            }
            Expr::ArrayAccess { array, .. } => self
                .infer_expr_desc(array)
                .strip_prefix('[')
                .unwrap_or("Ljava/lang/Object;")
                .to_string(),
            Expr::Ternary {
                then_expr,
                else_expr,
                ..
            } => {
                let td = self.infer_expr_desc(then_expr);
                let ed = self.infer_expr_desc(else_expr);
                merge_value_descs(&td, &ed, matches!(**then_expr, Expr::Literal(Literal::Null)), matches!(**else_expr, Expr::Literal(Literal::Null)))
            }
            Expr::NullCoalesce { left, right } => {
                let ld = self.infer_expr_desc(left);
                let rd = self.infer_expr_desc(right);
                if is_ref_desc(&ld) && !is_ref_desc(&rd) && is_unboxable_wrapper(&ld, &rd) {
                    rd
                } else {
                    merge_value_descs(&ld, &rd, matches!(**left, Expr::Literal(Literal::Null)), matches!(**right, Expr::Literal(Literal::Null)))
                }
            }
            Expr::Call { callee, args } => match &**callee {
                Expr::Ident(fn_name) => {
                    match fn_name.as_str() {
                        "newIntArray" => return "[I".to_string(),
                        "newFloatArray" => return "[F".to_string(),
                        "newObjectArray" => return "[Ljava/lang/Object;".to_string(),
                        "encrypt" | "obfuscate" => return "Ljava/lang/String;".to_string(),
                        _ => {}
                    }
                    if let Some(m) =
                        self.find_module_method(&self.class_name.clone(), fn_name, args.len())
                    {
                        return m.ret_desc;
                    }
                    if let Some(cls) = self.imports.get(fn_name).cloned() {
                        if let Some(td) = self.type_decls.get(&cls).cloned() {
                            if Self::is_unboxed_value_struct(&td) {
                                return self.resolve_type_desc(&Type::Custom(fn_name.clone()));
                            }
                        }
                        let is_ctor = self.all_class_ctors.contains_key(&cls)
                            || self.sdk.as_mut().map_or(false, |s| s.has_class(&cls))
                            || cls.contains('/');
                        if is_ctor {
                            return format!("L{};", cls);
                        }
                    }
                    "Ljava/lang/Object;".to_string()
                }
                Expr::MemberAccess { object, member } => {
                    let arg_descs: Vec<String> =
                        args.iter().map(|a| self.infer_expr_desc(a)).collect();
                    if let Some(cls_internal) = self.resolve_class_path(object) {
                        let cls_desc = format!("L{};", cls_internal);
                        if cls_internal == "synvra/hook/SynvraBridge" {
                            if let Some((ret, _)) = bridge_method_sig(member, args.len()) {
                                return ret.to_string();
                            }
                        }
                        if let Some(m) = self.find_module_method(&cls_desc, member, args.len()) {
                            return m.ret_desc;
                        }
                        let nested_ctor = format!("{}${}", cls_internal, member);
                        if self.has_known_class(&nested_ctor) {
                            return format!("L{};", nested_ctor);
                        }
                        let pkg_ctor = format!("{}/{}", cls_internal, member);
                        if self.has_known_class(&pkg_ctor) {
                            return format!("L{};", pkg_ctor);
                        }
                        if let Some((_, _, sig)) = self
                            .sdk
                            .as_mut()
                            .and_then(|sdk| sdk.resolve_method(&cls_internal, member, &arg_descs))
                        {
                            return sig.return_type;
                        }
                        if cls_internal == "android/util/Log" {
                            return "I".to_string();
                        }
                    } else {
                        if let Some(val_cls_desc) = self.resolve_value_struct_desc(object) {
                            let unboxed_name = format!("{}$v", member);
                            if let Some(m) = self.find_module_method(&val_cls_desc, &unboxed_name, args.len() + 1) {
                                return m.ret_desc;
                            }
                        }
                        let obj_desc = self.infer_expr_desc(object);
                        return self.infer_instance_call_desc(
                            &obj_desc,
                            member,
                            args,
                            "Ljava/lang/Object;",
                        );
                    }
                    "Ljava/lang/Object;".to_string()
                }
                _ => "Ljava/lang/Object;".to_string(),
            },
            Expr::SafeCall {
                object,
                member,
                args,
            } => {
                if self.resolve_class_path(object).is_some() {
                    return self.infer_expr_desc(&Expr::Call {
                        callee: Box::new(Expr::MemberAccess {
                            object: object.clone(),
                            member: member.clone(),
                        }),
                        args: args.to_vec(),
                    });
                }
                let obj_desc = self.infer_expr_desc(object);
                let raw = self.infer_instance_call_desc(&obj_desc, member, args, "V");
                if raw == "V" || !is_ref_desc(&obj_desc) || is_ref_desc(&raw) {
                    raw
                } else {
                    boxed_wrapper_desc(&raw).to_string()
                }
            }
            Expr::Borrow { expr, .. } | Expr::Deref(expr) | Expr::Await(expr) => {
                self.infer_expr_desc(expr)
            }
            Expr::MemberAccess { object, member } => {
                if let Some(cls_internal) = self.resolve_class_path(object) {
                    let cls_desc = format!("L{};", cls_internal);
                    if let Some(lit) = self.all_module_constants.get(&(cls_desc.clone(), member.clone())) {
                        return match lit {
                            Literal::Int(_) => "I".to_string(),
                            Literal::Float(_) => "F".to_string(),
                            Literal::String(_) => "Ljava/lang/String;".to_string(),
                            Literal::Bool(_) => "Z".to_string(),
                            Literal::Null => "Ljava/lang/Object;".to_string(),
                        };
                    }
                    if cls_internal == "synvra/hook/SynvraBridge" {
                        if let Some(fd) = bridge_static_field_desc(member) {
                            return fd.to_string();
                        }
                    }
                    if let Some(prop) = self.all_properties.get(&(cls_desc.clone(), member.clone())).cloned() {
                        return self.resolve_type_desc(&prop.prop_type);
                    }
                    if let Some(fd) = self.all_module_globals.get(&(cls_desc, member.clone())) {
                        return fd.clone();
                    }
                    if let Some((_, field)) = self
                        .sdk
                        .as_mut()
                        .and_then(|sdk| sdk.resolve_field(&cls_internal, member))
                    {
                        return field.descriptor;
                    }
                } else {
                    if let Some(Type::Custom(tname)) = self.infer_value_struct_type(object) {
                        let internal = self.resolve_class_internal(&tname);
                        if let Some(td) = self.type_decls.get(&internal).cloned() {
                            if let Some(f) = td.fields.iter().find(|f| f.name == *member) {
                                return self.resolve_field_desc(f);
                            }
                        }
                    }
                    let obj_desc = self.infer_expr_desc(object);
                    return self.infer_member_access_desc(&obj_desc, member);
                }
                "Ljava/lang/Object;".to_string()
            }
            Expr::SafeMemberAccess { object, member } => {
                let obj_desc = self.infer_expr_desc(object);
                let raw = self.infer_member_access_desc(&obj_desc, member);
                if !is_ref_desc(&obj_desc) || is_ref_desc(&raw) {
                    raw
                } else {
                    boxed_wrapper_desc(&raw).to_string()
                }
            }
            Expr::Old(inner) => self.infer_expr_desc(inner),
            Expr::Comptime(inner) => {
                if let Expr::Call { callee, .. } = &**inner {
                    if let Expr::Ident(fn_name) = &**callee {
                        match fn_name.as_str() {
                            "encrypt" | "obfuscate" | "embed" | "typeName" => {
                                return "Ljava/lang/String;".to_string();
                            }
                            "embedBytes" => return "[B".to_string(),
                            "fieldsOf" => return "[Ljava/lang/String;".to_string(),
                            "fieldCount" => return "I".to_string(),
                            "hasField" => return "Z".to_string(),
                            _ => {}
                        }
                    }
                }
                if let Some(lit) = self.eval_comptime_expr(inner) {
                    return match lit {
                        Literal::Int(_) => "I".to_string(),
                        Literal::Float(_) => "F".to_string(),
                        Literal::String(_) => "Ljava/lang/String;".to_string(),
                        Literal::Bool(_) => "Z".to_string(),
                        Literal::Null => "Ljava/lang/Object;".to_string(),
                    };
                }
                self.infer_expr_desc(inner)
            }
            Expr::TryPropagate(inner) => self.infer_try_unwrapped_desc(inner),
            Expr::CatchError { fallback, .. } => self.infer_expr_desc(fallback),
            Expr::ComptimeFieldAccess { .. } => "Ljava/lang/Object;".to_string(),
            Expr::Error(_) => "Ljava/lang/String;".to_string(),
        }
    }

    fn find_module_method(
        &self,
        owner_desc: &str,
        name: &str,
        arg_count: usize,
    ) -> Option<ModuleMethodSig> {
        let overloads = self
            .all_module_methods
            .get(&(owner_desc.to_string(), name.to_string()))?;
        overloads
            .iter()
            .find(|m| m.param_descs.len() == arg_count)
            .cloned()
    }

    fn coerce_reg(&mut self, reg: u8, target_desc: &str, asm: &mut CodeAsm) -> u8 {
        let src_desc = self.reg_desc(reg);
        if src_desc == target_desc {
            return reg;
        }
        if matches!(src_desc.as_str(), "I" | "S" | "B" | "C") && target_desc == "J" {
            let dst = self.alloc_reg_desc("J");
            asm.emit(Insn::IntToLong { dst, src: reg });
            self.set_reg_desc(dst, "J");
            return dst;
        }
        if matches!(src_desc.as_str(), "I" | "S" | "B" | "C") && target_desc == "F" {
            let dst = self.alloc_reg();
            asm.emit(Insn::IntToFloat { dst, src: reg });
            self.set_reg_desc(dst, "F");
            return dst;
        }
        if matches!(src_desc.as_str(), "I" | "S" | "B" | "C") && target_desc == "D" {
            let dst = self.alloc_reg_desc("D");
            asm.emit(Insn::IntToDouble { dst, src: reg });
            self.set_reg_desc(dst, "D");
            return dst;
        }
        if src_desc == "J" && matches!(target_desc, "I" | "S" | "B" | "C" | "Z") {
            let dst = self.alloc_reg();
            asm.emit(Insn::LongToInt { dst, src: reg });
            self.set_reg_desc(dst, target_desc);
            return dst;
        }
        if src_desc == "J" && target_desc == "F" {
            let dst = self.alloc_reg();
            asm.emit(Insn::LongToFloat { dst, src: reg });
            self.set_reg_desc(dst, "F");
            return dst;
        }
        if src_desc == "J" && target_desc == "D" {
            let dst = self.alloc_reg_desc("D");
            asm.emit(Insn::LongToDouble { dst, src: reg });
            self.set_reg_desc(dst, "D");
            return dst;
        }
        if src_desc == "F" && matches!(target_desc, "I" | "S" | "B" | "C") {
            let dst = self.alloc_reg();
            asm.emit(Insn::FloatToInt { dst, src: reg });
            self.set_reg_desc(dst, target_desc);
            return dst;
        }
        if src_desc == "F" && target_desc == "J" {
            let dst = self.alloc_reg_desc("J");
            asm.emit(Insn::FloatToLong { dst, src: reg });
            self.set_reg_desc(dst, "J");
            return dst;
        }
        if src_desc == "F" && target_desc == "D" {
            let dst = self.alloc_reg_desc("D");
            asm.emit(Insn::FloatToDouble { dst, src: reg });
            self.set_reg_desc(dst, "D");
            return dst;
        }
        if src_desc == "D" && matches!(target_desc, "I" | "S" | "B" | "C") {
            let dst = self.alloc_reg();
            asm.emit(Insn::DoubleToInt { dst, src: reg });
            self.set_reg_desc(dst, target_desc);
            return dst;
        }
        if src_desc == "D" && target_desc == "J" {
            let dst = self.alloc_reg_desc("J");
            asm.emit(Insn::DoubleToLong { dst, src: reg });
            self.set_reg_desc(dst, "J");
            return dst;
        }
        if src_desc == "D" && target_desc == "F" {
            let dst = self.alloc_reg();
            asm.emit(Insn::DoubleToFloat { dst, src: reg });
            self.set_reg_desc(dst, "F");
            return dst;
        }
        if matches!(target_desc, "Ljava/lang/Object;" | "Ljava/lang/Number;") && !is_ref_desc(&src_desc) {
            return self.ensure_boxed(reg, &src_desc, asm);
        }
        if !is_ref_desc(target_desc) && is_ref_desc(&src_desc) && target_desc != "V" {
            let unbox_src = self.alloc_reg();
            asm.emit(Insn::MoveObject {
                dst: unbox_src,
                src: reg,
            });
            let dst = self.alloc_reg();
            self.max_outs_size = self.max_outs_size.max(1);
            match target_desc {
                "Z" => {
                    if src_desc != "Ljava/lang/Boolean;" {
                        asm.emit(Insn::CheckCast {
                            reg: unbox_src,
                            type_desc: "Ljava/lang/Boolean;".to_string(),
                        });
                    }
                    asm.emit(Insn::InvokeVirtual {
                        class_desc: "Ljava/lang/Boolean;".to_string(),
                        name: "booleanValue".to_string(),
                        return_type: "Z".to_string(),
                        params: vec![],
                        args: vec![unbox_src],
                    });
                    asm.emit(Insn::MoveResult { dst });
                    self.set_reg_desc(dst, "Z");
                    return dst;
                }
                "F" | "I" | "B" | "S" => {
                    if !matches!(
                        src_desc.as_str(),
                        "Ljava/lang/Number;"
                            | "Ljava/lang/Integer;"
                            | "Ljava/lang/Float;"
                            | "Ljava/lang/Double;"
                            | "Ljava/lang/Long;"
                            | "Ljava/lang/Short;"
                            | "Ljava/lang/Byte;"
                    ) {
                        asm.emit(Insn::CheckCast {
                            reg: unbox_src,
                            type_desc: "Ljava/lang/Number;".to_string(),
                        });
                    }
                    let (mname, mret) = if target_desc == "F" {
                        ("floatValue", "F")
                    } else {
                        ("intValue", "I")
                    };
                    asm.emit(Insn::InvokeVirtual {
                        class_desc: "Ljava/lang/Number;".to_string(),
                        name: mname.to_string(),
                        return_type: mret.to_string(),
                        params: vec![],
                        args: vec![unbox_src],
                    });
                    asm.emit(Insn::MoveResult { dst });
                    self.set_reg_desc(dst, target_desc);
                    return dst;
                }
                "J" | "D" => {
                    if !matches!(
                        src_desc.as_str(),
                        "Ljava/lang/Number;"
                            | "Ljava/lang/Integer;"
                            | "Ljava/lang/Float;"
                            | "Ljava/lang/Double;"
                            | "Ljava/lang/Long;"
                            | "Ljava/lang/Short;"
                            | "Ljava/lang/Byte;"
                    ) {
                        asm.emit(Insn::CheckCast {
                            reg: unbox_src,
                            type_desc: "Ljava/lang/Number;".to_string(),
                        });
                    }
                    let dst = self.alloc_reg_desc(target_desc);
                    let mname = if target_desc == "D" { "doubleValue" } else { "longValue" };
                    asm.emit(Insn::InvokeVirtual {
                        class_desc: "Ljava/lang/Number;".to_string(),
                        name: mname.to_string(),
                        return_type: target_desc.to_string(),
                        params: vec![],
                        args: vec![unbox_src],
                    });
                    asm.emit(Insn::MoveResultWide { dst });
                    self.set_reg_desc(dst, target_desc);
                    return dst;
                }
                _ => {}
            }
        }
        if is_ref_desc(target_desc)
            && target_desc != "Ljava/lang/Object;"
            && src_desc == "Ljava/lang/Object;"
        {
            let dst = self.alloc_reg();
            asm.emit(Insn::MoveObject { dst, src: reg });
            asm.emit(Insn::CheckCast {
                reg: dst,
                type_desc: target_desc.to_string(),
            });
            self.set_reg_desc(dst, target_desc);
            return dst;
        }
        reg
    }

    fn coerce_regs_to_params(
        &mut self,
        arg_regs: &mut [u8],
        arg_descs: &mut [String],
        expected_params: &[String],
        asm: &mut CodeAsm,
    ) {
        for (i, exp) in expected_params.iter().enumerate() {
            if i >= arg_regs.len() {
                break;
            }
            let coerced = self.coerce_reg(arg_regs[i], exp, asm);
            if coerced != arg_regs[i] {
                arg_regs[i] = coerced;
                arg_descs[i] = self.reg_desc(coerced);
            }
        }
    }

    fn emit_active_lock_exits(&self, asm: &mut CodeAsm) {
        for &lock_reg in self.lock_stack.iter().rev() {
            asm.emit(Insn::MonitorExit { reg: lock_reg });
        }
    }

    fn emit_contract_check(
        &mut self,
        kind: &str,
        func_name: &str,
        cond: &Expr,
        message: Option<&str>,
        short_circuit_done: Option<usize>,
        guard_ret_ty: Option<&Type>,
        asm: &mut CodeAsm,
    ) -> Result<(), String> {
        if self.contract_policy == ContractPolicy::Ignore {
            return Ok(());
        }
        let lbl_ok = asm.new_label();
        self.compile_branch(cond, lbl_ok, true, asm)?;

        let detail = match message {
            Some(msg) => format!("{}(): {}", func_name, msg),
            None => format!("{}(): {} contract failed", func_name, kind),
        };

        match self.contract_policy {
            ContractPolicy::Ignore => {}
            ContractPolicy::Quick => {
                let exc = self.alloc_reg();
                let msg_reg = self.alloc_reg();
                self.max_outs_size = self.max_outs_size.max(2);
                asm.emit(Insn::NewInstance {
                    reg: exc,
                    type_desc: "Ljava/lang/AssertionError;".to_string(),
                });
                asm.emit(Insn::ConstString {
                    reg: msg_reg,
                    string: format!("[{}] {}", kind, detail),
                });
                asm.emit(Insn::InvokeDirect {
                    class_desc: "Ljava/lang/AssertionError;".to_string(),
                    name: "<init>".to_string(),
                    return_type: "V".to_string(),
                    params: vec!["Ljava/lang/Object;".to_string()],
                    args: vec![exc, msg_reg],
                });
                asm.emit(Insn::Throw { reg: exc });
            }
            ContractPolicy::Enforce | ContractPolicy::Observe | ContractPolicy::Guard => {
                self.uses_bridge = true;
                let fatal = self.contract_policy == ContractPolicy::Enforce;
                let k_reg = self.alloc_reg();
                let d_reg = self.alloc_reg();
                let f_reg = self.alloc_reg();
                asm.emit(Insn::ConstString {
                    reg: k_reg,
                    string: kind.to_string(),
                });
                asm.emit(Insn::ConstString {
                    reg: d_reg,
                    string: detail,
                });
                asm.emit(Insn::Const4 {
                    reg: f_reg,
                    val: if fatal { 1 } else { 0 },
                });
                self.max_outs_size = self.max_outs_size.max(3);
                asm.emit(Insn::InvokeStatic {
                    class_desc: "Lsynvra/hook/SynvraBridge;".to_string(),
                    name: "onContractViolation".to_string(),
                    return_type: "V".to_string(),
                    params: vec![
                        "Ljava/lang/String;".to_string(),
                        "Ljava/lang/String;".to_string(),
                        "Z".to_string(),
                    ],
                    args: vec![k_reg, d_reg, f_reg],
                });

                if self.contract_policy == ContractPolicy::Guard {
                    if let Some(ret_ty) = guard_ret_ty {
                        self.emit_default_return(ret_ty, asm);
                    }
                } else if self.contract_policy == ContractPolicy::Observe {
                    if let Some(done_lbl) = short_circuit_done {
                        asm.jump(done_lbl);
                    }
                }
            }
        }

        asm.bind_label(lbl_ok);
        self.reset_temps();
        Ok(())
    }

    fn emit_preconditions(
        &mut self,
        clauses: &[ContractClause],
        func_name: &str,
        return_type: &Type,
        asm: &mut CodeAsm,
    ) -> Result<(), String> {
        if clauses.is_empty() || self.contract_policy == ContractPolicy::Ignore {
            return Ok(());
        }
        let lbl_pre_done = asm.new_label();
        let kind = if self.contract_policy == ContractPolicy::Guard {
            "pre(guard)"
        } else {
            "pre"
        };
        for c in clauses {
            self.emit_contract_check(
                kind,
                func_name,
                &c.cond,
                c.message.as_deref(),
                Some(lbl_pre_done),
                Some(return_type),
                asm,
            )?;
        }
        asm.bind_label(lbl_pre_done);
        Ok(())
    }

    fn emit_postconditions(
        &mut self,
        ret_slot: Option<(u8, &str)>,
        func_name: &str,
        asm: &mut CodeAsm,
    ) -> Result<(), String> {
        if self.current_postconditions.is_empty() || self.contract_policy == ContractPolicy::Ignore {
            return Ok(());
        }
        let clauses = self.current_postconditions.clone();
        let lbl_post_done = asm.new_label();
        for c in &clauses {
            let mut prev_binding = None;
            let mut prev_desc = None;
            if let (Some(ret_name), Some((r_reg, r_desc))) = (&c.ret_binding, ret_slot) {
                prev_binding = self.var_map.insert(ret_name.clone(), r_reg);
                prev_desc = self.reg_types.insert(r_reg, r_desc.to_string());
            }
            let res = self.emit_contract_check(
                "post",
                func_name,
                &c.cond,
                c.message.as_deref(),
                Some(lbl_post_done),
                None,
                asm,
            );
            if let Some(ret_name) = &c.ret_binding {
                if let Some(old) = prev_binding {
                    self.var_map.insert(ret_name.clone(), old);
                } else {
                    self.var_map.remove(ret_name);
                }
                if let Some((_, _)) = ret_slot {
                    if let Some(old_d) = prev_desc {
                        // restore same reg desc
                        let r = ret_slot.unwrap().0;
                        self.reg_types.insert(r, old_d);
                    }
                }
            }
            res?;
        }
        for inv in &self.current_type_invariants.clone() {
            self.emit_contract_check(
                "invariant",
                func_name,
                inv,
                Some("Type invariant violation"),
                Some(lbl_post_done),
                None,
                asm,
            )?;
        }
        asm.bind_label(lbl_post_done);
        Ok(())
    }

    fn capture_old_exprs(&mut self, expr: &Expr, asm: &mut CodeAsm) -> Result<(), String> {
        match expr {
            Expr::Old(inner) => {
                let key = format!("{:?}", inner);
                if !self.old_captured_regs.contains_key(&key) {
                    let r = self.compile_expr(inner, asm)?;
                    let desc = self.reg_desc(r);
                    let saved_var = self.alloc_var_desc(&desc);
                    self.set_reg_desc(saved_var, &desc);
                    if is_wide_desc(&desc) {
                        asm.emit(Insn::MoveWide { dst: saved_var, src: r });
                    } else if is_ref_desc(&desc) {
                        asm.emit(Insn::MoveObject { dst: saved_var, src: r });
                    } else {
                        asm.emit(Insn::Move { dst: saved_var, src: r });
                    }
                    self.old_captured_regs.insert(key, saved_var);
                }
            }
            Expr::Binary { left, right, .. }
            | Expr::Logical { left, right, .. }
            | Expr::NullCoalesce { left, right } => {
                self.capture_old_exprs(left, asm)?;
                self.capture_old_exprs(right, asm)?;
            }
            Expr::Unary { expr, .. }
            | Expr::Borrow { expr, .. }
            | Expr::Deref(expr)
            | Expr::Cast { expr, .. }
            | Expr::SafeCast { expr, .. }
            | Expr::IsType { expr, .. } => {
                self.capture_old_exprs(expr, asm)?;
            }
            Expr::Call { callee, args } => {
                self.capture_old_exprs(callee, asm)?;
                for a in args {
                    self.capture_old_exprs(a, asm)?;
                }
            }
            Expr::MemberAccess { object, .. } | Expr::SafeMemberAccess { object, .. } => {
                self.capture_old_exprs(object, asm)?;
            }
            Expr::Ternary { cond, then_expr, else_expr } => {
                self.capture_old_exprs(cond, asm)?;
                self.capture_old_exprs(then_expr, asm)?;
                self.capture_old_exprs(else_expr, asm)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn emit_default_return(&mut self, ret_ty: &Type, asm: &mut CodeAsm) {
        let desc = self.resolve_type_desc(ret_ty);
        if desc == "V" {
            asm.emit(Insn::ReturnVoid);
        } else if is_wide_desc(&desc) {
            let r = self.alloc_reg_desc(&desc);
            asm.emit(Insn::ConstWide16 { reg: r, val: 0 });
            asm.emit(Insn::ReturnWide { reg: r });
        } else {
            let r = self.alloc_reg();
            asm.emit(Insn::Const4 { reg: r, val: 0 });
            if is_ref_desc(&desc) {
                asm.emit(Insn::ReturnObject { reg: r });
            } else {
                asm.emit(Insn::Return { reg: r });
            }
        }
    }

    fn emit_deferred(
        &mut self,
        asm: &mut CodeAsm,
        async_ctx: &mut Option<AsyncStateCtx>,
    ) -> Result<(), String> {
        self.emit_deferred_from(0, asm, async_ctx)
    }

    fn emit_deferred_from(
        &mut self,
        from_depth: usize,
        asm: &mut CodeAsm,
        async_ctx: &mut Option<AsyncStateCtx>,
    ) -> Result<(), String> {
        if from_depth >= self.defer_stack.len() {
            return Ok(());
        }
        let defers = self.defer_stack[from_depth..].to_vec();
        for stmt in defers.iter().rev() {
            self.compile_stmt(stmt, asm, async_ctx)?;
            self.reset_temps();
        }
        Ok(())
    }

    fn emit_errdeferred(
        &mut self,
        asm: &mut CodeAsm,
        async_ctx: &mut Option<AsyncStateCtx>,
    ) -> Result<(), String> {
        if self.errdefer_stack.is_empty() {
            return Ok(());
        }
        let cleanups = self.errdefer_stack.clone();
        for stmt in cleanups.iter().rev() {
            self.compile_stmt(stmt, asm, async_ctx)?;
            self.reset_temps();
        }
        Ok(())
    }

    fn is_error_return_expr(&mut self, expr: &Expr) -> bool {
        match expr {
            Expr::Error(_) => true,
            Expr::MemberAccess { object, .. } => {
                if let Some(cls_internal) = self.resolve_class_path(object) {
                    if let Some(td) = self.type_decls.get(&cls_internal) {
                        return td.kind == TypeDeclKind::ErrorSet;
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn compile_scoped_block(
        &mut self,
        stmts: &[Stmt],
        asm: &mut CodeAsm,
        async_ctx: &mut Option<AsyncStateCtx>,
    ) -> Result<(), String> {
        let saved_defer_depth = self.defer_stack.len();
        let saved_errdefer_depth = self.errdefer_stack.len();
        let res = (|| -> Result<(), String> {
            for s in stmts {
                self.compile_stmt(s, asm, async_ctx)?;
                self.reset_temps();
            }
            if !asm.ends_with_terminator() {
                self.emit_deferred_from(saved_defer_depth, asm, async_ctx)?;
            }
            Ok(())
        })();
        self.defer_stack.truncate(saved_defer_depth);
        self.errdefer_stack.truncate(saved_errdefer_depth);
        res
    }

    /// Lifts nested `Expr::Await` subexpressions into sequential `__await_tmp_N` assignments.
    fn flatten_await_stmts(&mut self, stmts: &[Stmt]) -> Result<Vec<Stmt>, String> {
        let mut out = Vec::new();
        for s in stmts {
            self.flatten_stmt_into(s, &mut out)?;
        }
        Ok(out)
    }

    fn flatten_stmt_into(&mut self, stmt: &Stmt, out: &mut Vec<Stmt>) -> Result<(), String> {
        match stmt {
            Stmt::Assign {
                target,
                explicit_type,
                value,
            } => {
                if let Expr::Await(inner) = value {
                    let lifted_inner = self.lift_nested_awaits(inner, out);
                    out.push(Stmt::Assign {
                        target: target.clone(),
                        explicit_type: explicit_type.clone(),
                        value: Expr::Await(Box::new(lifted_inner)),
                    });
                } else {
                    let lifted = self.lift_nested_awaits(value, out);
                    out.push(Stmt::Assign {
                        target: target.clone(),
                        explicit_type: explicit_type.clone(),
                        value: lifted,
                    });
                }
            }
            Stmt::MemberAssign {
                object,
                member,
                value,
            } => {
                let obj = self.lift_nested_awaits(object, out);
                let val = self.lift_nested_awaits(value, out);
                out.push(Stmt::MemberAssign {
                    object: obj,
                    member: member.clone(),
                    value: val,
                });
            }
            Stmt::ArrayAssign {
                array,
                index,
                value,
            } => {
                let arr = self.lift_nested_awaits(array, out);
                let idx = self.lift_nested_awaits(index, out);
                let val = self.lift_nested_awaits(value, out);
                out.push(Stmt::ArrayAssign {
                    array: arr,
                    index: idx,
                    value: val,
                });
            }
            Stmt::Expr(expr) => {
                if let Expr::Await(inner) = expr {
                    let lifted = self.lift_nested_awaits(inner, out);
                    out.push(Stmt::Expr(Expr::Await(Box::new(lifted))));
                } else {
                    let lifted = self.lift_nested_awaits(expr, out);
                    out.push(Stmt::Expr(lifted));
                }
            }
            Stmt::Return(Some(expr)) => {
                let lifted = self.lift_nested_awaits(expr, out);
                out.push(Stmt::Return(Some(lifted)));
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let lifted_cond = self.lift_nested_awaits(cond, out);
                out.push(Stmt::If {
                    cond: lifted_cond,
                    then_branch: self.flatten_await_stmts(then_branch)?,
                    else_branch: match else_branch {
                        Some(b) => Some(self.flatten_await_stmts(b)?),
                        None => None,
                    },
                });
            }
            Stmt::While { cond, body } => {
                out.push(Stmt::While {
                    cond: cond.clone(),
                    body: self.flatten_await_stmts(body)?,
                });
            }
            Stmt::For {
                var,
                start,
                end,
                body,
            } => {
                let s = self.lift_nested_awaits(start, out);
                let e = self.lift_nested_awaits(end, out);
                out.push(Stmt::For {
                    var: var.clone(),
                    start: s,
                    end: e,
                    body: self.flatten_await_stmts(body)?,
                });
            }
            Stmt::ForEach {
                var,
                iterable,
                body,
            } => {
                let it = self.lift_nested_awaits(iterable, out);
                out.push(Stmt::ForEach {
                    var: var.clone(),
                    iterable: it,
                    body: self.flatten_await_stmts(body)?,
                });
            }
            Stmt::Lock { obj, body } => {
                if stmts_contain_await(body) {
                    return Err("Cannot suspend with 'await' inside a 'lock' block".to_string());
                }
                let o = self.lift_nested_awaits(obj, out);
                out.push(Stmt::Lock {
                    obj: o,
                    body: body.clone(),
                });
            }
            Stmt::TryCatch {
                try_body,
                catch_body,
                ..
            } => {
                if stmts_contain_await(try_body) || stmts_contain_await(catch_body) {
                    return Err("Cannot suspend with 'await' inside a 'try/catch' block".to_string());
                }
                out.push(stmt.clone());
            }
            Stmt::Block(stmts) => {
                out.push(Stmt::Block(self.flatten_await_stmts(stmts)?));
            }
            Stmt::Guard { cond, else_branch } => {
                let lifted_cond = self.lift_nested_awaits(cond, out);
                out.push(Stmt::Guard {
                    cond: lifted_cond,
                    else_branch: self.flatten_await_stmts(else_branch)?,
                });
            }
            Stmt::GuardLet {
                target,
                explicit_type,
                value,
                else_branch,
            } => {
                let lifted_val = self.lift_nested_awaits(value, out);
                out.push(Stmt::GuardLet {
                    target: target.clone(),
                    explicit_type: explicit_type.clone(),
                    value: lifted_val,
                    else_branch: self.flatten_await_stmts(else_branch)?,
                });
            }
            Stmt::Throw(expr) => {
                let lifted = self.lift_nested_awaits(expr, out);
                out.push(Stmt::Throw(lifted));
            }
            Stmt::With { target, body } => {
                let lifted_target = self.lift_nested_awaits(target, out);
                out.push(Stmt::With {
                    target: lifted_target,
                    body: self.flatten_await_stmts(body)?,
                });
            }
            Stmt::Destructure { names, value } => {
                let lifted_val = self.lift_nested_awaits(value, out);
                out.push(Stmt::Destructure {
                    names: names.clone(),
                    value: lifted_val,
                });
            }
            Stmt::IfChain {
                parts,
                then_branch,
                else_branch,
            } => {
                let mut new_parts = Vec::with_capacity(parts.len());
                for p in parts {
                    match p {
                        IfCondPart::Expr(e) => new_parts.push(IfCondPart::Expr(self.lift_nested_awaits(e, out))),
                        IfCondPart::Let {
                            name,
                            explicit_type,
                            value,
                        } => new_parts.push(IfCondPart::Let {
                            name: name.clone(),
                            explicit_type: explicit_type.clone(),
                            value: self.lift_nested_awaits(value, out),
                        }),
                    }
                }
                out.push(Stmt::IfChain {
                    parts: new_parts,
                    then_branch: self.flatten_await_stmts(then_branch)?,
                    else_branch: match else_branch {
                        Some(b) => Some(self.flatten_await_stmts(b)?),
                        None => None,
                    },
                });
            }
            Stmt::ExhaustiveWhen {
                subject,
                covered_variants,
                has_else,
                desugared,
            } => {
                let mut inner_out = Vec::new();
                self.flatten_stmt_into(desugared, &mut inner_out)?;
                let new_desugared = if inner_out.len() == 1 {
                    inner_out.remove(0)
                } else {
                    Stmt::Block(inner_out)
                };
                out.push(Stmt::ExhaustiveWhen {
                    subject: subject.clone(),
                    covered_variants: covered_variants.clone(),
                    has_else: *has_else,
                    desugared: Box::new(new_desugared),
                });
            }
            other => out.push(other.clone()),
        }
        Ok(())
    }

    fn lift_nested_awaits(&mut self, expr: &Expr, out: &mut Vec<Stmt>) -> Expr {
        match expr {
            Expr::Await(inner) => {
                let lifted_inner = self.lift_nested_awaits(inner, out);
                let name = format!("__await_tmp_{}", self.await_tmp_counter);
                self.await_tmp_counter += 1;
                out.push(Stmt::Assign {
                    target: name.clone(),
                    explicit_type: None,
                    value: Expr::Await(Box::new(lifted_inner)),
                });
                Expr::Ident(name)
            }
            Expr::Unary { op, expr } => Expr::Unary {
                op: op.clone(),
                expr: Box::new(self.lift_nested_awaits(expr, out)),
            },
            Expr::Logical { op, left, right } => Expr::Logical {
                op: op.clone(),
                left: Box::new(self.lift_nested_awaits(left, out)),
                // Keep RHS unlifted to preserve short-circuit evaluation.
                right: right.clone(),
            },
            Expr::Binary { op, left, right } => Expr::Binary {
                op: op.clone(),
                left: Box::new(self.lift_nested_awaits(left, out)),
                right: Box::new(self.lift_nested_awaits(right, out)),
            },
            Expr::Call { callee, args } => Expr::Call {
                callee: Box::new(self.lift_nested_awaits(callee, out)),
                args: args
                    .iter()
                    .map(|a| self.lift_nested_awaits(a, out))
                    .collect(),
            },
            Expr::MemberAccess { object, member } => Expr::MemberAccess {
                object: Box::new(self.lift_nested_awaits(object, out)),
                member: member.clone(),
            },
            Expr::SafeMemberAccess { object, member } => Expr::SafeMemberAccess {
                object: Box::new(self.lift_nested_awaits(object, out)),
                member: member.clone(),
            },
            Expr::SafeCall {
                object,
                member,
                args,
            } => Expr::SafeCall {
                object: Box::new(self.lift_nested_awaits(object, out)),
                member: member.clone(),
                args: args
                    .iter()
                    .map(|a| self.lift_nested_awaits(a, out))
                    .collect(),
            },
            Expr::StringInterp(parts) => Expr::StringInterp(
                parts
                    .iter()
                    .map(|p| match p {
                        StringPart::Literal(s) => StringPart::Literal(s.clone()),
                        StringPart::Expr(e) => {
                            StringPart::Expr(self.lift_nested_awaits(e, out))
                        }
                    })
                    .collect(),
            ),
            Expr::Borrow { is_mut, expr } => Expr::Borrow {
                is_mut: *is_mut,
                expr: Box::new(self.lift_nested_awaits(expr, out)),
            },
            Expr::Deref(inner) => Expr::Deref(Box::new(self.lift_nested_awaits(inner, out))),
            Expr::ArrayLit(elems) => Expr::ArrayLit(
                elems
                    .iter()
                    .map(|e| self.lift_nested_awaits(e, out))
                    .collect(),
            ),
            Expr::ArrayAccess { array, index } => Expr::ArrayAccess {
                array: Box::new(self.lift_nested_awaits(array, out)),
                index: Box::new(self.lift_nested_awaits(index, out)),
            },
            Expr::Cast { expr, target } => Expr::Cast {
                expr: Box::new(self.lift_nested_awaits(expr, out)),
                target: target.clone(),
            },
            Expr::SafeCast { expr, target } => Expr::SafeCast {
                expr: Box::new(self.lift_nested_awaits(expr, out)),
                target: target.clone(),
            },
            Expr::IsType {
                expr,
                target,
                negated,
            } => Expr::IsType {
                expr: Box::new(self.lift_nested_awaits(expr, out)),
                target: target.clone(),
                negated: *negated,
            },
            Expr::NullCoalesce { left, right } => Expr::NullCoalesce {
                left: Box::new(self.lift_nested_awaits(left, out)),
                right: right.clone(),
            },
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => Expr::Ternary {
                cond: Box::new(self.lift_nested_awaits(cond, out)),
                then_expr: then_expr.clone(),
                else_expr: else_expr.clone(),
            },
            Expr::NewArray { elem_type, size } => Expr::NewArray {
                elem_type: elem_type.clone(),
                size: Box::new(self.lift_nested_awaits(size, out)),
            },
            Expr::TryPropagate(inner) => {
                Expr::TryPropagate(Box::new(self.lift_nested_awaits(inner, out)))
            }
            Expr::CatchError {
                expr,
                err_var,
                fallback,
            } => Expr::CatchError {
                expr: Box::new(self.lift_nested_awaits(expr, out)),
                err_var: err_var.clone(),
                fallback: fallback.clone(),
            },
            Expr::ComptimeFieldAccess { object, field_var } => Expr::ComptimeFieldAccess {
                object: Box::new(self.lift_nested_awaits(object, out)),
                field_var: field_var.clone(),
            },
            other => other.clone(),
        }
    }

    fn emit_await_transition(
        &mut self,
        asm: &mut CodeAsm,
        async_ctx: &mut Option<AsyncStateCtx>,
    ) {
        if let Some(ctx) = async_ctx.as_mut() {
            let next_state = ctx.next_state;
            ctx.next_state += 1;
            let l_next = ctx.state_labels[next_state];
            if next_state <= 7 {
                asm.emit(Insn::Const4 {
                    reg: ctx.state_reg,
                    val: next_state as i8,
                });
            } else {
                asm.emit(Insn::Const16 {
                    reg: ctx.state_reg,
                    val: next_state as i16,
                });
            }
            asm.jump(ctx.dispatch_label);
            self.reset_temps();
            asm.bind_label(l_next);
        }
    }

    fn compile_stmt(
        &mut self,
        stmt: &Stmt,
        asm: &mut CodeAsm,
        async_ctx: &mut Option<AsyncStateCtx>,
    ) -> Result<(), String> {
        match stmt {
            Stmt::Assign {
                target,
                explicit_type,
                value,
            } => {
                // Explicit backing-field property write (`prop x: ... set(v): ...`)
                if !self.var_map.contains_key(target) && explicit_type.is_none() {
                    if let Some((owner_desc, prop)) = self.current_properties.get(target).cloned() {
                        let setter = prop.setter_name.ok_or_else(|| {
                            format!("Cannot assign to read-only property '{}'", target)
                        })?;
                        let (inner_expr, is_await) = match value {
                            Expr::Await(inner) => (&**inner, true),
                            other => (other, false),
                        };
                        let pdesc = self.resolve_type_desc(&prop.prop_type);
                        let raw_reg = self.compile_expr_expected(inner_expr, Some(&pdesc), asm)?;
                        let coerced = self.coerce_reg(raw_reg, &pdesc, asm);
                        if prop.is_static || !self.var_map.contains_key("self") {
                            self.emit_invoke_and_move(
                                InvokeKind::Static,
                                &owner_desc,
                                &setter,
                                "V",
                                &[pdesc],
                                vec![coerced],
                                asm,
                            )?;
                        } else {
                            let self_reg = self.var_map["self"];
                            self.emit_invoke_and_move(
                                InvokeKind::Virtual,
                                &owner_desc,
                                &setter,
                                "V",
                                &[pdesc],
                                vec![self_reg, coerced],
                                asm,
                            )?;
                        }
                        self.reset_temps();
                        if is_await {
                            self.emit_await_transition(asm, async_ctx);
                        }
                        return Ok(());
                    }
                }
                let instance_info = if !self.var_map.contains_key(target)
                    && explicit_type.is_none()
                    && self.var_map.contains_key("self")
                {
                    self.current_instance_fields.get(target).cloned()
                } else {
                    None
                };
                // Module/unit static field write (when not shadowed by a local or instance field)
                let global_info = if instance_info.is_none()
                    && !self.var_map.contains_key(target)
                    && (explicit_type.is_none() || self.current_func_name == "<clinit>")
                {
                    self.current_globals.get(target).cloned()
                } else {
                    None
                };

                // `with obj:` implicit property or field write when not shadowed by local/self/global
                if instance_info.is_none()
                    && global_info.is_none()
                    && !self.var_map.contains_key(target)
                    && explicit_type.is_none()
                {
                    if let Some((recv_reg, recv_desc)) = self.with_stack.last().cloned() {
                        if let Some(prop) = self
                            .all_properties
                            .get(&(recv_desc.clone(), target.clone()))
                            .cloned()
                        {
                            let setter = prop.setter_name.ok_or_else(|| {
                                format!("Cannot assign to read-only property '{}.{}'", recv_desc, target)
                            })?;
                            let (inner_expr, is_await) = match value {
                                Expr::Await(inner) => (&**inner, true),
                                other => (other, false),
                            };
                            let pdesc = self.resolve_type_desc(&prop.prop_type);
                            let raw_reg = self.compile_expr_expected(inner_expr, Some(&pdesc), asm)?;
                            let coerced = self.coerce_reg(raw_reg, &pdesc, asm);
                            if prop.is_static {
                                self.emit_invoke_and_move(
                                    InvokeKind::Static,
                                    &recv_desc,
                                    &setter,
                                    "V",
                                    &[pdesc],
                                    vec![coerced],
                                    asm,
                                )?;
                            } else {
                                self.emit_invoke_and_move(
                                    InvokeKind::Virtual,
                                    &recv_desc,
                                    &setter,
                                    "V",
                                    &[pdesc],
                                    vec![recv_reg, coerced],
                                    asm,
                                )?;
                            }
                            self.reset_temps();
                            if is_await {
                                self.emit_await_transition(asm, async_ctx);
                            }
                            return Ok(());
                        }
                        let recv_internal = recv_desc
                            .strip_prefix('L')
                            .and_then(|s| s.strip_suffix(';'))
                            .unwrap_or("");
                        if let Some(td) = self.type_decls.get(recv_internal).cloned() {
                            if let Some(f) = td.fields.iter().find(|f| f.name == *target && !f.is_static) {
                                let (inner_expr, is_await) = match value {
                                    Expr::Await(inner) => (&**inner, true),
                                    other => (other, false),
                                };
                                let fdesc = self.resolve_field_desc(f);
                                let raw_reg = self.compile_expr_expected(inner_expr, Some(&fdesc), asm)?;
                                let coerced = self.coerce_reg(raw_reg, &fdesc, asm);
                                asm.emit(make_iput(coerced, recv_reg, &recv_desc, target, &fdesc));
                                self.reset_temps();
                                if is_await {
                                    self.emit_await_transition(asm, async_ctx);
                                }
                                return Ok(());
                            }
                        }
                    }
                }

                let (inner_expr, is_await) = match value {
                    Expr::Await(inner) => (&**inner, true),
                    other => (other, false),
                };

                let expected_desc_hint: Option<String> = if let Some((_, ref fdesc)) = instance_info {
                    Some(fdesc.clone())
                } else if let Some((_, ref fdesc)) = global_info {
                    Some(fdesc.clone())
                } else if let Some(t) = explicit_type {
                    if *t != Type::Inferred {
                        Some(self.resolve_type_desc(t))
                    } else {
                        None
                    }
                } else {
                    self.var_types
                        .get(target)
                        .cloned()
                        .filter(|t| *t != Type::Inferred)
                        .map(|t| self.resolve_type_desc(&t))
                };

                let raw_reg = self.compile_expr_expected(inner_expr, expected_desc_hint.as_deref(), asm)?;
                let val_desc = self.reg_desc(raw_reg);

                if let Some((owner_desc, fdesc)) = instance_info {
                    let self_reg = self.var_map["self"];
                    let coerced = self.coerce_reg(raw_reg, &fdesc, asm);
                    asm.emit(make_iput(coerced, self_reg, &owner_desc, target, &fdesc));
                    self.reset_temps();
                    if is_await {
                        self.emit_await_transition(asm, async_ctx);
                    }
                    return Ok(());
                }

                if let Some((owner_desc, fdesc)) = global_info {
                    let coerced = self.coerce_reg(raw_reg, &fdesc, asm);
                    asm.emit(make_sput(coerced, &owner_desc, target, &fdesc));
                    self.reset_temps();
                    if is_await {
                        self.emit_await_transition(asm, async_ctx);
                    }
                    return Ok(());
                }

                let final_desc = match explicit_type {
                    Some(t) if *t != Type::Inferred => self.resolve_type_desc(t),
                    _ => match self.var_types.get(target).cloned() {
                        Some(existing) if existing != Type::Inferred => {
                            let existing_desc = self.resolve_type_desc(&existing);
                            if matches!(existing_desc.as_str(), "F" | "J" | "D") && val_desc == "I" {
                                existing_desc
                            } else if is_ref_desc(&existing_desc)
                                && existing_desc != "Ljava/lang/Object;"
                                && val_desc == "Ljava/lang/Object;"
                            {
                                existing_desc
                            } else {
                                val_desc.clone()
                            }
                        }
                        _ => val_desc.clone(),
                    },
                };

                let var_reg = if let Some(&r) = self.var_map.get(target) {
                    r
                } else {
                    let r = self.alloc_var_desc(&final_desc);
                    self.var_map.insert(target.clone(), r);
                    r
                };

                if let Some(t) = explicit_type {
                    self.var_types.insert(target.clone(), t.clone());
                } else if !self.var_types.contains_key(target) {
                    if let Expr::Ident(src_name) = inner_expr {
                        if let Some(ty) = self.var_types.get(src_name).cloned() {
                            self.var_types.insert(target.clone(), ty);
                        }
                    } else if let Some(vty) = self.infer_value_struct_type(inner_expr) {
                        self.var_types.insert(target.clone(), vty);
                    }
                }

                let val_reg = self.coerce_reg(raw_reg, &final_desc, asm);
                self.set_reg_desc(var_reg, &final_desc);

                if val_reg != var_reg {
                    if is_wide_desc(&final_desc) {
                        asm.emit(Insn::MoveWide {
                            dst: var_reg,
                            src: val_reg,
                        });
                    } else if is_ref_desc(&final_desc) {
                        asm.emit(Insn::MoveObject {
                            dst: var_reg,
                            src: val_reg,
                        });
                    } else {
                        asm.emit(Insn::Move {
                            dst: var_reg,
                            src: val_reg,
                        });
                    }
                }
                self.reset_temps();

                if is_await {
                    self.emit_await_transition(asm, async_ctx);
                }
            }
            Stmt::MemberAssign {
                object,
                member,
                value,
            } => {
                // Static field or property write on Synvra module or Java SDK class
                if let Some(cls_internal) = self.resolve_class_path(object) {
                    let cls_desc = format!("L{};", cls_internal);
                    if let Some(prop) = self.all_properties.get(&(cls_desc.clone(), member.clone())).cloned() {
                        let setter = prop.setter_name.ok_or_else(|| {
                            format!("Cannot assign to read-only property '{}.{}'", cls_internal, member)
                        })?;
                        let pdesc = self.resolve_type_desc(&prop.prop_type);
                        let raw_reg = self.compile_expr_expected(value, Some(&pdesc), asm)?;
                        let src_reg = self.coerce_reg(raw_reg, &pdesc, asm);
                        self.emit_invoke_and_move(
                            InvokeKind::Static,
                            &cls_desc,
                            &setter,
                            "V",
                            &[pdesc],
                            vec![src_reg],
                            asm,
                        )?;
                        self.reset_temps();
                        return Ok(());
                    }
                    if let Some(fdesc) = self.all_module_globals.get(&(cls_desc.clone(), member.clone())).cloned() {
                        let raw_reg = self.compile_expr(value, asm)?;
                        let src_reg = self.coerce_reg(raw_reg, &fdesc, asm);
                        asm.emit(make_sput(src_reg, &cls_desc, member, &fdesc));
                        self.reset_temps();
                        return Ok(());
                    }
                    if let Some((owner_desc, field)) = self
                        .sdk
                        .as_mut()
                        .and_then(|sdk| sdk.resolve_field(&cls_internal, member))
                    {
                        if field.is_static && !field.is_private {
                            let raw_reg = self.compile_expr(value, asm)?;
                            let src_reg = self.coerce_reg(raw_reg, &field.descriptor, asm);
                            asm.emit(make_sput(src_reg, &owner_desc, member, &field.descriptor));
                            self.reset_temps();
                            return Ok(());
                        }
                    }
                }

                let obj_reg = self.compile_expr(object, asm)?;
                let obj_desc = self.reg_desc(obj_reg);
                if let Some(prop) = self.all_properties.get(&(obj_desc.clone(), member.clone())).cloned() {
                    let setter = prop.setter_name.ok_or_else(|| {
                        format!("Cannot assign to read-only property '{}.{}'", obj_desc, member)
                    })?;
                    let pdesc = self.resolve_type_desc(&prop.prop_type);
                    let raw_reg = self.compile_expr_expected(value, Some(&pdesc), asm)?;
                    let src_reg = self.coerce_reg(raw_reg, &pdesc, asm);
                    if prop.is_static {
                        self.emit_invoke_and_move(
                            InvokeKind::Static,
                            &obj_desc,
                            &setter,
                            "V",
                            &[pdesc],
                            vec![src_reg],
                            asm,
                        )?;
                    } else {
                        self.emit_invoke_and_move(
                            InvokeKind::Virtual,
                            &obj_desc,
                            &setter,
                            "V",
                            &[pdesc],
                            vec![obj_reg, src_reg],
                            asm,
                        )?;
                    }
                    self.reset_temps();
                    return Ok(());
                }
                let val_reg = self.compile_expr(value, asm)?;
                let val_desc = self.reg_desc(val_reg);

                let type_internal = obj_desc
                    .strip_prefix('L')
                    .and_then(|s| s.strip_suffix(';'))
                    .unwrap_or("");
                if let Some(td) = self.type_decls.get(type_internal).cloned() {
                    if let Some(field) = td.fields.iter().find(|f| f.name == *member && !f.is_static) {
                        let fdesc = self.resolve_field_desc(field);
                        let src_reg = self.coerce_reg(val_reg, &fdesc, asm);
                        asm.emit(make_iput(src_reg, obj_reg, &obj_desc, member, &fdesc));
                        self.reset_temps();
                        return Ok(());
                    }
                }

                if obj_desc == "Lsynvra/hook/MethodHookParam;" {
                    if let Some(fdesc) = method_hook_param_field_desc(member) {
                        let src_reg = self.coerce_reg(val_reg, fdesc, asm);
                        asm.emit(make_iput(src_reg, obj_reg, &obj_desc, member, fdesc));
                        self.reset_temps();
                        return Ok(());
                    }
                }

                if let Some((owner_desc, field)) = self
                    .sdk
                    .as_mut()
                    .and_then(|sdk| sdk.resolve_field(&obj_desc, member))
                {
                    if !field.is_private && !field.is_static {
                        let src_reg = self.coerce_reg(val_reg, &field.descriptor, asm);
                        asm.emit(make_iput(src_reg, obj_reg, &owner_desc, member, &field.descriptor));
                        self.reset_temps();
                        return Ok(());
                    }
                }

                // Invasive write via SynvraBridge.setField for private/hidden Java fields
                self.uses_bridge = true;
                let boxed_val = self.ensure_boxed(val_reg, &val_desc, asm);
                let name_reg = self.alloc_reg();
                asm.emit(Insn::ConstString {
                    reg: name_reg,
                    string: member.clone(),
                });
                self.max_outs_size = self.max_outs_size.max(3);
                asm.emit(Insn::InvokeStatic {
                    class_desc: "Lsynvra/hook/SynvraBridge;".to_string(),
                    name: "setField".to_string(),
                    return_type: "Z".to_string(),
                    params: vec![
                        "Ljava/lang/Object;".to_string(),
                        "Ljava/lang/String;".to_string(),
                        "Ljava/lang/Object;".to_string(),
                    ],
                    args: vec![obj_reg, name_reg, boxed_val],
                });
                self.reset_temps();
            }
            Stmt::ArrayAssign {
                array,
                index,
                value,
            } => {
                let arr_reg = self.compile_expr(array, asm)?;
                let arr_desc = self.reg_desc(arr_reg);
                let idx_reg = self.compile_expr(index, asm)?;
                let raw_val = self.compile_expr(value, asm)?;
                let elem_desc = arr_desc.strip_prefix('[').unwrap_or("I");
                let val_reg = self.coerce_reg(raw_val, elem_desc, asm);

                emit_aput(asm, val_reg, arr_reg, idx_reg, elem_desc);
                self.reset_temps();
            }
            Stmt::Expr(expr) => {
                if let Expr::Await(inner) = expr {
                    self.compile_expr(inner, asm)?;
                    self.reset_temps();
                    self.emit_await_transition(asm, async_ctx);
                } else {
                    self.compile_expr(expr, asm)?;
                    self.reset_temps();
                }
            }
            Stmt::Defer(inner) => {
                self.defer_stack.push(*inner.clone());
            }
            Stmt::ErrDefer(inner) => {
                self.errdefer_stack.push(*inner.clone());
            }
            Stmt::Guard { cond, else_branch } => {
                let l_continue = asm.new_label();
                self.compile_branch(cond, l_continue, true, asm)?;
                self.reset_temps();
                self.compile_scoped_block(else_branch, asm, async_ctx)?;
                asm.bind_label(l_continue);
                let mut casts = Vec::new();
                collect_smart_casts(cond, false, &mut casts);
                for (vname, target_ty) in casts {
                    if let Some(&orig_reg) = self.var_map.get(&vname) {
                        let orig_desc = self.reg_desc(orig_reg);
                        let target_desc = self.resolve_type_desc(&target_ty);
                        if is_ref_desc(&orig_desc) && is_ref_desc(&target_desc) && orig_desc != target_desc {
                            let narrow_reg = self.alloc_var();
                            asm.emit(Insn::MoveObject {
                                dst: narrow_reg,
                                src: orig_reg,
                            });
                            asm.emit(Insn::CheckCast {
                                reg: narrow_reg,
                                type_desc: target_desc.clone(),
                            });
                            self.set_reg_desc(narrow_reg, &target_desc);
                            self.var_types.insert(vname.clone(), target_ty);
                            self.var_map.insert(vname, narrow_reg);
                        }
                    }
                }
            }
            Stmt::GuardLet {
                target,
                explicit_type,
                value,
                else_branch,
            } => {
                let val_reg = self.compile_expr(value, asm)?;
                let val_desc = if let Some(ty) = explicit_type {
                    self.resolve_type_desc(ty)
                } else {
                    self.reg_desc(val_reg)
                };
                let var_reg = if let Some(&r) = self.var_map.get(target) {
                    r
                } else {
                    let r = self.alloc_var();
                    self.var_map.insert(target.clone(), r);
                    r
                };
                self.set_reg_desc(var_reg, &val_desc);
                if let Some(ty) = explicit_type {
                    self.var_types.insert(target.clone(), ty.clone());
                }
                if var_reg != val_reg {
                    if is_ref_desc(&val_desc) {
                        asm.emit(Insn::MoveObject { dst: var_reg, src: val_reg });
                    } else {
                        asm.emit(Insn::Move { dst: var_reg, src: val_reg });
                    }
                }
                self.reset_temps();

                let l_continue = asm.new_label();
                asm.branch_if_nez(var_reg, l_continue);
                self.compile_scoped_block(else_branch, asm, async_ctx)?;
                asm.bind_label(l_continue);
            }
            Stmt::Throw(expr) => {
                let reg = self.compile_expr(expr, asm)?;
                asm.emit(Insn::Throw { reg });
                self.reset_temps();
            }
            Stmt::Block(stmts) => {
                self.compile_scoped_block(stmts, asm, async_ctx)?;
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let l_else = asm.new_label();
                self.compile_branch(cond, l_else, false, asm)?;
                self.reset_temps();

                self.compile_branch_with_smart_casts(then_branch, cond, false, asm, async_ctx)?;

                if let Some(else_stmts) = else_branch {
                    let l_end = asm.new_label();
                    if !asm.ends_with_terminator() {
                        asm.jump(l_end);
                    }
                    asm.bind_label(l_else);
                    self.compile_branch_with_smart_casts(else_stmts, cond, true, asm, async_ctx)?;
                    asm.bind_label(l_end);
                } else {
                    asm.bind_label(l_else);
                }
            }
            Stmt::While { cond, body } => {
                let l_loop = asm.new_label();
                let l_exit = asm.new_label();
                asm.bind_label(l_loop);
                self.compile_branch(cond, l_exit, false, asm)?;
                self.reset_temps();

                self.loop_stack.push((l_loop, l_exit, self.lock_stack.len(), self.defer_stack.len()));
                self.compile_scoped_block(body, asm, async_ctx)?;
                self.loop_stack.pop();
                asm.jump(l_loop);
                asm.bind_label(l_exit);
            }
            Stmt::For {
                var,
                start,
                end,
                body,
            } => {
                let start_reg = self.compile_expr(start, asm)?;
                let var_reg = if let Some(&r) = self.var_map.get(var) {
                    r
                } else {
                    let r = self.alloc_var();
                    self.var_map.insert(var.clone(), r);
                    r
                };
                self.var_types.insert(var.clone(), Type::I32);
                self.set_reg_desc(var_reg, "I");
                if var_reg != start_reg {
                    asm.emit(Insn::Move {
                        dst: var_reg,
                        src: start_reg,
                    });
                }
                self.reset_temps();

                let end_src = self.compile_expr(end, asm)?;
                let end_reg = self.alloc_var();
                self.set_reg_desc(end_reg, "I");
                if end_reg != end_src {
                    asm.emit(Insn::Move {
                        dst: end_reg,
                        src: end_src,
                    });
                }
                self.reset_temps();

                let l_cond = asm.new_label();
                let l_step = asm.new_label();
                let l_exit = asm.new_label();

                asm.bind_label(l_cond);
                asm.branch_if_ge(var_reg, end_reg, l_exit);
                self.loop_stack.push((l_step, l_exit, self.lock_stack.len(), self.defer_stack.len()));
                self.compile_scoped_block(body, asm, async_ctx)?;
                self.loop_stack.pop();

                asm.bind_label(l_step);
                asm.emit(Insn::AddIntLit8 {
                    dst: var_reg,
                    src: var_reg,
                    lit: 1,
                });
                asm.jump(l_cond);
                asm.bind_label(l_exit);
            }
            Stmt::ForEach {
                var,
                iterable,
                body,
            } => {
                let raw_iter = self.compile_expr(iterable, asm)?;
                let iter_desc = self.reg_desc(raw_iter);
                let iter_var = self.alloc_var();
                asm.emit(Insn::MoveObject {
                    dst: iter_var,
                    src: raw_iter,
                });
                self.set_reg_desc(iter_var, &iter_desc);
                self.reset_temps();

                let var_reg = if let Some(&r) = self.var_map.get(var) {
                    r
                } else {
                    let r = self.alloc_var();
                    self.var_map.insert(var.clone(), r);
                    r
                };

                let l_exit = asm.new_label();
                asm.branch_if_eqz(iter_var, l_exit);

                if let Some(elem_desc) = iter_desc.strip_prefix('[') {
                    let elem_ty = desc_to_type(elem_desc);
                    self.var_types.insert(var.clone(), elem_ty);
                    self.set_reg_desc(var_reg, elem_desc);

                    let len_var = self.alloc_var();
                    let idx_var = self.alloc_var();
                    self.set_reg_desc(len_var, "I");
                    self.set_reg_desc(idx_var, "I");
                    asm.emit(Insn::ArrayLength {
                        dst: len_var,
                        array: iter_var,
                    });
                    asm.emit(Insn::Const4 { reg: idx_var, val: 0 });
                    self.reset_temps();

                    let l_cond = asm.new_label();
                    let l_step = asm.new_label();
                    asm.bind_label(l_cond);
                    asm.branch_if_ge(idx_var, len_var, l_exit);

                    emit_aget(asm, var_reg, iter_var, idx_var, elem_desc);

                    self.loop_stack.push((l_step, l_exit, self.lock_stack.len(), self.defer_stack.len()));
                    self.compile_scoped_block(body, asm, async_ctx)?;
                    self.loop_stack.pop();

                    asm.bind_label(l_step);
                    asm.emit(Insn::AddIntLit8 {
                        dst: idx_var,
                        src: idx_var,
                        lit: 1,
                    });
                    asm.jump(l_cond);
                } else {
                    // Iterable / Collection path via `java.lang.Iterable.iterator()`
                    let elem_desc = "Ljava/lang/Object;";
                    self.var_types
                        .insert(var.clone(), Type::Class(elem_desc.to_string()));
                    self.set_reg_desc(var_reg, elem_desc);

                    let it_var = self.alloc_var();
                    self.set_reg_desc(it_var, "Ljava/util/Iterator;");
                    self.max_outs_size = self.max_outs_size.max(1);
                    if iter_desc == "Ljava/util/Iterator;" {
                        asm.emit(Insn::MoveObject {
                            dst: it_var,
                            src: iter_var,
                        });
                    } else {
                        asm.emit(Insn::InvokeInterface {
                            class_desc: "Ljava/lang/Iterable;".to_string(),
                            name: "iterator".to_string(),
                            return_type: "Ljava/util/Iterator;".to_string(),
                            params: vec![],
                            args: vec![iter_var],
                        });
                        asm.emit(Insn::MoveResultObject { dst: it_var });
                    }
                    asm.branch_if_eqz(it_var, l_exit);
                    self.reset_temps();

                    let l_cond = asm.new_label();
                    asm.bind_label(l_cond);
                    let has_reg = self.alloc_reg();
                    asm.emit(Insn::InvokeInterface {
                        class_desc: "Ljava/util/Iterator;".to_string(),
                        name: "hasNext".to_string(),
                        return_type: "Z".to_string(),
                        params: vec![],
                        args: vec![it_var],
                    });
                    asm.emit(Insn::MoveResult { dst: has_reg });
                    asm.branch_if_eqz(has_reg, l_exit);

                    asm.emit(Insn::InvokeInterface {
                        class_desc: "Ljava/util/Iterator;".to_string(),
                        name: "next".to_string(),
                        return_type: "Ljava/lang/Object;".to_string(),
                        params: vec![],
                        args: vec![it_var],
                    });
                    asm.emit(Insn::MoveResultObject { dst: var_reg });
                    self.reset_temps();

                    self.loop_stack.push((l_cond, l_exit, self.lock_stack.len(), self.defer_stack.len()));
                    self.compile_scoped_block(body, asm, async_ctx)?;
                    self.loop_stack.pop();
                    asm.jump(l_cond);
                }

                asm.bind_label(l_exit);
            }
            Stmt::Lock { obj, body } => {
                let raw_obj = self.compile_expr(obj, asm)?;
                let raw_desc = self.reg_desc(raw_obj);
                let boxed = self.ensure_boxed(raw_obj, &raw_desc, asm);
                let boxed_desc = self.reg_desc(boxed);

                let lock_reg = self.alloc_var();
                if lock_reg != boxed {
                    asm.emit(Insn::MoveObject {
                        dst: lock_reg,
                        src: boxed,
                    });
                }
                self.set_reg_desc(lock_reg, &boxed_desc);
                self.reset_temps();

                asm.emit(Insn::MonitorEnter { reg: lock_reg });
                self.lock_stack.push(lock_reg);

                let lbl_catch = asm.new_label();
                let lbl_after = asm.new_label();
                let try_start = asm.pc();

                self.compile_scoped_block(body, asm, async_ctx)?;

                let try_end = asm.pc();
                self.lock_stack.pop();
                if !asm.ends_with_terminator() {
                    asm.emit(Insn::MonitorExit { reg: lock_reg });
                    asm.jump(lbl_after);
                }

                asm.bind_label(lbl_catch);
                let exc_reg = self.alloc_reg();
                asm.emit(Insn::MoveException { dst: exc_reg });
                asm.emit(Insn::MonitorExit { reg: lock_reg });
                asm.emit(Insn::Throw { reg: exc_reg });

                asm.bind_label(lbl_after);
                if try_end > try_start {
                    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));
                }
            }
            Stmt::Break => {
                let (_, break_lbl, lock_depth, defer_depth) = self
                    .loop_stack
                    .last()
                    .copied()
                    .ok_or_else(|| "'break' used outside loop".to_string())?;
                self.emit_deferred_from(defer_depth, asm, async_ctx)?;
                for &lock_reg in self.lock_stack[lock_depth..].iter().rev() {
                    asm.emit(Insn::MonitorExit { reg: lock_reg });
                }
                asm.jump(break_lbl);
            }
            Stmt::Continue => {
                let (cont_lbl, _, lock_depth, defer_depth) = self
                    .loop_stack
                    .last()
                    .copied()
                    .ok_or_else(|| "'continue' used outside loop".to_string())?;
                self.emit_deferred_from(defer_depth, asm, async_ctx)?;
                for &lock_reg in self.lock_stack[lock_depth..].iter().rev() {
                    asm.emit(Insn::MonitorExit { reg: lock_reg });
                }
                asm.jump(cont_lbl);
            }
            Stmt::TryCatch {
                try_body,
                catch_var,
                catch_type,
                catch_body,
            } => {
                let exc_desc = match catch_type {
                    Some(name) => format!("L{};", self.resolve_class_internal(name)),
                    None => "Ljava/lang/Throwable;".to_string(),
                };
                let cvar_reg = catch_var.as_ref().map(|name| {
                    let r = if let Some(&existing) = self.var_map.get(name) {
                        existing
                    } else {
                        let r = self.alloc_var();
                        self.var_map.insert(name.clone(), r);
                        r
                    };
                    self.var_types
                        .insert(name.clone(), Type::Class(exc_desc.clone()));
                    self.set_reg_desc(r, &exc_desc);
                    r
                });

                let lbl_catch = asm.new_label();
                let lbl_after = asm.new_label();

                let try_start = asm.pc();
                self.compile_scoped_block(try_body, asm, async_ctx)?;
                let try_end = asm.pc();
                if !asm.ends_with_terminator() {
                    asm.jump(lbl_after);
                }

                asm.bind_label(lbl_catch);
                if let Some(var_r) = cvar_reg {
                    asm.emit(Insn::MoveException { dst: var_r });
                } else {
                    let tmp_exc = self.alloc_reg();
                    asm.emit(Insn::MoveException { dst: tmp_exc });
                }
                self.reset_temps();

                self.compile_scoped_block(catch_body, asm, async_ctx)?;
                asm.bind_label(lbl_after);

                if try_end > try_start {
                    if catch_type.is_some() {
                        asm.add_try(try_start, try_end, vec![(exc_desc, lbl_catch)], None);
                    } else {
                        asm.add_try(try_start, try_end, vec![], Some(lbl_catch));
                    }
                }
            }
            Stmt::ContractAssert { cond, message } => {
                let fname = self.current_func_name.clone();
                self.emit_contract_check(
                    "assert",
                    &fname,
                    cond,
                    message.as_deref(),
                    None,
                    None,
                    asm,
                )?;
            }
            Stmt::Return(opt_expr) => {
                let fname = self.current_func_name.clone();
                if let Some(expr) = opt_expr {
                    let expected_ret = self.current_return_type.clone();
                    let reg = if expected_ret != Type::Inferred && expected_ret != Type::Void {
                        let target_desc = self.resolve_type_desc(&expected_ret);
                        let raw = self.compile_expr_expected(expr, Some(&target_desc), asm)?;
                        self.coerce_reg(raw, &target_desc, asm)
                    } else {
                        self.compile_expr(expr, asm)?
                    };
                    let desc = self.reg_desc(reg);
                    let is_err_ret = self.is_error_return_expr(expr);
                    let needs_cleanup = !self.current_postconditions.is_empty()
                        || !self.defer_stack.is_empty()
                        || (is_err_ret && !self.errdefer_stack.is_empty())
                        || !self.lock_stack.is_empty();
                    let ret_reg = if !needs_cleanup {
                        reg
                    } else {
                        let is_ref = is_ref_desc(&desc);
                        let slot = match if is_ref { self.ret_var_ref } else { self.ret_var_prim } {
                            Some(s) => s,
                            None => {
                                let s = self.alloc_var_desc(&desc);
                                if is_ref {
                                    self.ret_var_ref = Some(s);
                                } else {
                                    self.ret_var_prim = Some(s);
                                }
                                s
                            }
                        };
                        if reg != slot {
                            if is_wide_desc(&desc) {
                                asm.emit(Insn::MoveWide { dst: slot, src: reg });
                            } else if is_ref {
                                asm.emit(Insn::MoveObject { dst: slot, src: reg });
                            } else {
                                asm.emit(Insn::Move { dst: slot, src: reg });
                            }
                        }
                        self.set_reg_desc(slot, &desc);
                        self.emit_postconditions(Some((slot, &desc)), &fname, asm)?;
                        if is_err_ret {
                            self.emit_errdeferred(asm, async_ctx)?;
                        }
                        self.emit_deferred(asm, async_ctx)?;
                        self.emit_active_lock_exits(asm);
                        slot
                    };
                    if is_wide_desc(&desc) {
                        asm.emit(Insn::ReturnWide { reg: ret_reg });
                    } else if is_ref_desc(&desc) {
                        asm.emit(Insn::ReturnObject { reg: ret_reg });
                    } else {
                        asm.emit(Insn::Return { reg: ret_reg });
                    }
                } else {
                    self.emit_postconditions(None, &fname, asm)?;
                    self.emit_deferred(asm, async_ctx)?;
                    self.emit_active_lock_exits(asm);
                    asm.emit(Insn::ReturnVoid);
                }
                self.reset_temps();
            }
            Stmt::With { target, body } => {
                let target_reg = self.compile_expr(target, asm)?;
                let target_desc = self.reg_desc(target_reg);
                self.with_stack.push((target_reg, target_desc));
                let res = self.compile_scoped_block(body, asm, async_ctx);
                self.with_stack.pop();
                res?;
            }
            Stmt::Destructure { names, value } => {
                let packed_td = if let Some(Type::Custom(tname)) = self.infer_value_struct_type(value) {
                    let internal = self.resolve_class_internal(&tname);
                    self.type_decls
                        .get(&internal)
                        .cloned()
                        .filter(Self::is_packed_pair_value_struct)
                } else {
                    None
                };
                let val_reg = self.compile_expr(value, asm)?;
                let val_desc = self.reg_desc(val_reg);
                if let Some(td) = packed_td {
                    if val_desc == "J" {
                        for (i, name) in names.iter().enumerate() {
                            if i < 2 {
                                let fdesc = self.resolve_field_desc(&td.fields[i]);
                                let unpacked = self.emit_unpack_value_pair_field(val_reg, i, &fdesc, asm)?;
                                let var_reg = self.alloc_var_desc(&fdesc);
                                self.var_map.insert(name.clone(), var_reg);
                                self.var_types.insert(name.clone(), td.fields[i].field_type.clone());
                                self.set_reg_desc(var_reg, &fdesc);
                                if var_reg != unpacked {
                                    asm.emit(Insn::Move { dst: var_reg, src: unpacked });
                                }
                            }
                        }
                        self.reset_temps();
                        return Ok(());
                    }
                }
                if val_desc.starts_with('[') {
                    let elem_desc = val_desc[1..].to_string();
                    for (i, name) in names.iter().enumerate() {
                        let idx_reg = self.alloc_reg();
                        self.set_reg_desc(idx_reg, "I");
                        self.emit_const_int_into(idx_reg, i as i32, asm);
                        let var_reg = self.alloc_var_desc(&elem_desc);
                        self.var_map.insert(name.clone(), var_reg);
                        self.set_reg_desc(var_reg, &elem_desc);
                        emit_aget(asm, var_reg, val_reg, idx_reg, &elem_desc);
                    }
                } else {
                    let type_internal = val_desc
                        .strip_prefix('L')
                        .and_then(|s| s.strip_suffix(';'))
                        .unwrap_or("");
                    let type_decl = self.type_decls.get(type_internal).cloned();
                    for (i, name) in names.iter().enumerate() {
                        let (field_name, fdesc) = if let Some(ref td) = type_decl {
                            if i < td.fields.len() {
                                let f = &td.fields[i];
                                (f.name.clone(), self.resolve_field_desc(f))
                            } else {
                                (name.clone(), "Ljava/lang/Object;".to_string())
                            }
                        } else {
                            (name.clone(), "Ljava/lang/Object;".to_string())
                        };
                        let var_reg = self.alloc_var_desc(&fdesc);
                        self.var_map.insert(name.clone(), var_reg);
                        self.set_reg_desc(var_reg, &fdesc);
                        asm.emit(make_iget(var_reg, val_reg, &val_desc, &field_name, &fdesc));
                    }
                }
            }
            Stmt::Arena { body, .. } => {
                self.compile_scoped_block(body, asm, async_ctx)?;
            }
            Stmt::IfChain {
                parts,
                then_branch,
                else_branch,
            } => {
                let l_else = asm.new_label();
                let mut saved_vars: Vec<(String, Option<u8>, Option<Type>)> = Vec::new();
                for part in parts {
                    match part {
                        IfCondPart::Expr(cond) => {
                            self.compile_branch(cond, l_else, false, asm)?;
                            self.reset_temps();
                        }
                        IfCondPart::Let {
                            name: target,
                            explicit_type,
                            value,
                        } => {
                            let raw_reg = self.compile_expr(value, asm)?;
                            let raw_desc = self.reg_desc(raw_reg);
                            let val_desc = match explicit_type {
                                Some(t) if *t != Type::Inferred => self.resolve_type_desc(t),
                                _ => raw_desc.clone(),
                            };
                            if is_ref_desc(&raw_desc) {
                                asm.branch_if_eqz(raw_reg, l_else);
                            }
                            let coerced = self.coerce_reg(raw_reg, &val_desc, asm);
                            let var_reg = self.alloc_var_desc(&val_desc);
                            if var_reg != coerced {
                                if is_wide_desc(&val_desc) {
                                    asm.emit(Insn::MoveWide { dst: var_reg, src: coerced });
                                } else if is_ref_desc(&val_desc) {
                                    asm.emit(Insn::MoveObject { dst: var_reg, src: coerced });
                                } else {
                                    asm.emit(Insn::Move { dst: var_reg, src: coerced });
                                }
                            }
                            self.set_reg_desc(var_reg, &val_desc);
                            if !is_ref_desc(&raw_desc) && !is_wide_desc(&val_desc) {
                                asm.branch_if_eqz(var_reg, l_else);
                            }
                            let prev_reg = self.var_map.insert(target.clone(), var_reg);
                            let new_ty = explicit_type
                                .clone()
                                .filter(|t| *t != Type::Inferred)
                                .or_else(|| self.infer_value_struct_type(value))
                                .unwrap_or_else(|| desc_to_type(&val_desc));
                            let prev_ty = self.var_types.insert(target.clone(), new_ty);
                            saved_vars.push((target.clone(), prev_reg, prev_ty));
                            self.reset_temps();
                        }
                    }
                }

                self.compile_scoped_block(then_branch, asm, async_ctx)?;

                for (name, prev_reg, prev_ty) in saved_vars.into_iter().rev() {
                    if let Some(r) = prev_reg {
                        self.var_map.insert(name.clone(), r);
                    } else {
                        self.var_map.remove(&name);
                    }
                    if let Some(t) = prev_ty {
                        self.var_types.insert(name, t);
                    } else {
                        self.var_types.remove(&name);
                    }
                }

                if let Some(else_stmts) = else_branch {
                    let l_end = asm.new_label();
                    if !asm.ends_with_terminator() {
                        asm.jump(l_end);
                    }
                    asm.bind_label(l_else);
                    self.compile_scoped_block(else_stmts, asm, async_ctx)?;
                    asm.bind_label(l_end);
                } else {
                    asm.bind_label(l_else);
                }
            }
            Stmt::ComptimeFor {
                var,
                target_type,
                body,
            } => {
                let cls_internal = self.resolve_class_internal(target_type);
                let td = self
                    .type_decls
                    .get(&cls_internal)
                    .cloned()
                    .ok_or_else(|| format!("comptime for: unknown Synvra type '{}'", target_type))?;
                let fields: Vec<FieldDecl> = td
                    .fields
                    .into_iter()
                    .filter(|f| !f.is_static && !f.name.ends_with("$backing"))
                    .collect();
                for f in fields {
                    let ftype_str = format_synvra_type_name(&f.field_type);
                    let unrolled: Vec<Stmt> = body
                        .iter()
                        .map(|s| substitute_comptime_field_var_stmt(s, var, &f.name, &ftype_str))
                        .collect();
                    self.compile_scoped_block(&unrolled, asm, async_ctx)?;
                }
            }
            Stmt::ExhaustiveWhen { desugared, .. } => {
                self.compile_stmt(desugared, asm, async_ctx)?;
            }
            Stmt::Asm(lines) => {
                for l in lines {
                    self.compile_raw_asm_line(l, asm)?;
                }
            }
        }
        Ok(())
    }

    fn compile_raw_asm_line(&mut self, line: &str, asm: &mut CodeAsm) -> Result<(), String> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(());
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let op = parts[0].to_ascii_lowercase();

        let parse_reg = |s: &str| -> Result<u8, String> {
            let s = s.trim_matches(|c| c == ',' || c == '{' || c == '}');
            if let Some(num) = s.strip_prefix('v').or_else(|| s.strip_prefix('p')) {
                num.parse::<u8>().map_err(|e| format!("Invalid register {}: {}", s, e))
            } else {
                s.parse::<u8>().map_err(|e| format!("Invalid register {}: {}", s, e))
            }
        };

        match op.as_str() {
            "nop" => { asm.emit(Insn::Nop); }
            "return-void" => { asm.emit(Insn::ReturnVoid); }
            "return" => {
                let r = parse_reg(parts.get(1).ok_or("Expected register")?)?;
                asm.emit(Insn::Return { reg: r });
            }
            "return-object" => {
                let r = parse_reg(parts.get(1).ok_or("Expected register")?)?;
                asm.emit(Insn::ReturnObject { reg: r });
            }
            "move" => {
                let dst = parse_reg(parts.get(1).ok_or("Expected dst")?)?;
                let src = parse_reg(parts.get(2).ok_or("Expected src")?)?;
                asm.emit(Insn::Move { dst, src });
            }
            "move-object" => {
                let dst = parse_reg(parts.get(1).ok_or("Expected dst")?)?;
                let src = parse_reg(parts.get(2).ok_or("Expected src")?)?;
                asm.emit(Insn::MoveObject { dst, src });
            }
            "move-result" => {
                let dst = parse_reg(parts.get(1).ok_or("Expected dst")?)?;
                asm.emit(Insn::MoveResult { dst });
            }
            "move-result-object" => {
                let dst = parse_reg(parts.get(1).ok_or("Expected dst")?)?;
                asm.emit(Insn::MoveResultObject { dst });
            }
            "const/4" => {
                let reg = parse_reg(parts.get(1).ok_or("Expected register")?)?;
                let val: i8 = parts.get(2).ok_or("Expected literal")?.trim_matches(',').parse()
                    .map_err(|e| format!("Invalid const/4 val: {}", e))?;
                asm.emit(Insn::Const4 { reg, val });
            }
            "const" => {
                let reg = parse_reg(parts.get(1).ok_or("Expected register")?)?;
                let val: i32 = parts.get(2).ok_or("Expected literal")?.trim_matches(',').parse()
                    .map_err(|e| format!("Invalid const val: {}", e))?;
                asm.emit(Insn::Const { reg, val });
            }
            "monitor-enter" => {
                let reg = parse_reg(parts.get(1).ok_or("Expected register")?)?;
                asm.emit(Insn::MonitorEnter { reg });
            }
            "monitor-exit" => {
                let reg = parse_reg(parts.get(1).ok_or("Expected register")?)?;
                asm.emit(Insn::MonitorExit { reg });
            }
            "invoke-static" => {
                let method_part = parts.last().ok_or("Expected method descriptor")?;
                if let Some((cls, rem)) = method_part.split_once("->") {
                    if let Some((mname, proto)) = rem.split_once('(') {
                        let _proto_clean = proto.trim_matches(')');
                        let (_params_str, ret_desc) = if let Some((_p, r)) = proto.split_once(')') {
                            (_p, r.to_string())
                        } else {
                            ("", "V".to_string())
                        };
                        let mut regs = Vec::new();
                        for p in &parts[1..parts.len() - 1] {
                            let clean = p.trim_matches(|c| c == '{' || c == '}' || c == ',');
                            if !clean.is_empty() {
                                if let Ok(r) = parse_reg(clean) {
                                    regs.push(r);
                                }
                            }
                        }
                        asm.emit(Insn::InvokeStatic {
                            class_desc: cls.to_string(),
                            name: mname.to_string(),
                            return_type: ret_desc,
                            params: vec![],
                            args: regs,
                        });
                    }
                }
            }
            _ => { asm.emit(Insn::Nop); }
        }
        Ok(())
    }

    fn compile_branch_with_smart_casts(
        &mut self,
        stmts: &[Stmt],
        cond: &Expr,
        want_negated: bool,
        asm: &mut CodeAsm,
        async_ctx: &mut Option<AsyncStateCtx>,
    ) -> Result<(), String> {
        let mut casts = Vec::new();
        collect_smart_casts(cond, want_negated, &mut casts);
        let mut saved: Vec<(String, u8, Option<Type>)> = Vec::new();
        if !casts.is_empty() {
            let mut reassigned = BTreeSet::new();
            collect_assigned_vars(stmts, &mut reassigned);
            for (vname, target_ty) in casts {
                if reassigned.contains(&vname) {
                    continue;
                }
                let Some(&orig_reg) = self.var_map.get(&vname) else {
                    continue;
                };
                let orig_desc = self.reg_desc(orig_reg);
                let target_desc = self.resolve_type_desc(&target_ty);
                if !is_ref_desc(&orig_desc) || !is_ref_desc(&target_desc) || orig_desc == target_desc {
                    continue;
                }
                let narrow_reg = self.alloc_var();
                asm.emit(Insn::MoveObject {
                    dst: narrow_reg,
                    src: orig_reg,
                });
                asm.emit(Insn::CheckCast {
                    reg: narrow_reg,
                    type_desc: target_desc.clone(),
                });
                self.set_reg_desc(narrow_reg, &target_desc);
                let prev_ty = self.var_types.insert(vname.clone(), target_ty);
                self.var_map.insert(vname.clone(), narrow_reg);
                saved.push((vname, orig_reg, prev_ty));
            }
        }

        let res = self.compile_scoped_block(stmts, asm, async_ctx);

        for (vname, orig_reg, prev_ty) in saved.into_iter().rev() {
            self.var_map.insert(vname.clone(), orig_reg);
            if let Some(t) = prev_ty {
                self.var_types.insert(vname, t);
            } else {
                self.var_types.remove(&vname);
            }
        }
        res
    }

    /// Boxes primitives (`I`/`Z`/`F`/etc.) into `java.lang.*` wrappers when targeting `Object`.
    fn ensure_boxed(&mut self, reg: u8, desc: &str, asm: &mut CodeAsm) -> u8 {
        if is_ref_desc(desc) {
            return reg;
        }
        let boxed = self.alloc_reg();
        let (wrapper_cls, wrapper_param) = match desc {
            "Z" => ("Ljava/lang/Boolean;", "Z"),
            "F" => ("Ljava/lang/Float;", "F"),
            "B" => ("Ljava/lang/Byte;", "B"),
            "S" => ("Ljava/lang/Short;", "S"),
            "C" => ("Ljava/lang/Character;", "C"),
            "J" => ("Ljava/lang/Long;", "J"),
            "D" => ("Ljava/lang/Double;", "D"),
            _ => ("Ljava/lang/Integer;", "I"),
        };
        let is_wide = wrapper_param == "J" || wrapper_param == "D";
        let outs = if is_wide { 2 } else { 1 };
        self.max_outs_size = self.max_outs_size.max(outs);
        let invoke_args = if is_wide {
            vec![reg, reg + 1]
        } else {
            vec![reg]
        };
        asm.emit(Insn::InvokeStatic {
            class_desc: wrapper_cls.to_string(),
            name: "valueOf".to_string(),
            return_type: wrapper_cls.to_string(),
            params: vec![wrapper_param.to_string()],
            args: invoke_args,
        });
        asm.emit(Insn::MoveResultObject { dst: boxed });
        self.set_reg_desc(boxed, wrapper_cls);
        boxed
    }

    fn resolve_class_path(&mut self, expr: &Expr) -> Option<String> {
        match expr {
            Expr::Ident(name) => {
                if self.var_map.contains_key(name)
                    || self.current_globals.contains_key(name)
                    || (self.var_map.contains_key("self")
                        && self.current_instance_fields.contains_key(name))
                {
                    return None;
                }
                if name == "Self" {
                    return Some(
                        self.class_name
                            .strip_prefix('L')
                            .and_then(|s| s.strip_suffix(';'))
                            .unwrap_or("Main")
                            .to_string(),
                    );
                }
                if let Some(mapped) = self.imports.get(name) {
                    return Some(mapped.clone());
                }
                let candidate = format!("java/lang/{}", name);
                if self.has_known_class(&candidate) {
                    return Some(candidate);
                }
                if self.has_known_class(name) {
                    return Some(name.clone());
                }
                if self
                    .sdk
                    .as_mut()
                    .map_or(false, |s| s.has_package_prefix(name))
                {
                    return Some(name.clone());
                }
                None
            }
            Expr::MemberAccess { object, member } => {
                let base = self.resolve_class_path(object)?;
                let nested = format!("{}${}", base, member);
                if self.has_known_class(&nested) {
                    return Some(nested);
                }
                let sub = format!("{}/{}", base, member);
                if self.has_known_class(&sub) {
                    return Some(sub);
                }
                if self
                    .sdk
                    .as_mut()
                    .map_or(false, |s| s.has_package_prefix(&sub))
                {
                    return Some(sub);
                }
                let last_seg = base.rsplit('/').next().unwrap_or("");
                let base_looks_like_pkg = !last_seg.is_empty()
                    && !last_seg
                        .chars()
                        .next()
                        .map_or(false, |c| c.is_ascii_uppercase());
                if base_looks_like_pkg
                    && (self.sdk.is_none()
                        || self
                            .sdk
                            .as_mut()
                            .map_or(false, |s| s.has_package_prefix(&base)))
                {
                    return Some(sub);
                }
                // When a Java class isn't indexed in loaded stubs/android.jar, recognize nested classes like `Build.VERSION`
                let member_looks_like_class = member
                    .chars()
                    .next()
                    .map_or(false, |c| c.is_ascii_uppercase());
                if !base_looks_like_pkg && member_looks_like_class && !self.has_known_class(&base) {
                    return Some(nested);
                }
                None
            }
            _ => None,
        }
    }

    fn infer_value_struct_type(&mut self, expr: &Expr) -> Option<Type> {
        match expr {
            Expr::Call { callee, .. } => match &**callee {
                Expr::Ident(name) => {
                    let cls_internal = self.resolve_class_internal(name);
                    if let Some(td) = self.type_decls.get(&cls_internal) {
                        if Self::is_unboxed_value_struct(td) {
                            return Some(Type::Custom(name.clone()));
                        }
                    }
                    let cls = self.class_name.clone();
                    if let Some(Type::Custom(ret_name)) =
                        self.all_method_ret_types.get(&(cls, name.clone())).cloned()
                    {
                        let ret_internal = self.resolve_class_internal(&ret_name);
                        if let Some(td) = self.type_decls.get(&ret_internal) {
                            if Self::is_unboxed_value_struct(td) {
                                return Some(Type::Custom(ret_name));
                            }
                        }
                    }
                    None
                }
                Expr::MemberAccess { object, member } => {
                    let owner_desc = if let Some(cls_internal) = self.resolve_class_path(object) {
                        format!("L{};", cls_internal)
                    } else if let Some(vdesc) = self.resolve_value_struct_desc(object) {
                        vdesc
                    } else {
                        self.infer_expr_desc(object)
                    };
                    if let Some(Type::Custom(ret_name)) = self
                        .all_method_ret_types
                        .get(&(owner_desc, member.clone()))
                        .cloned()
                    {
                        let ret_internal = self.resolve_class_internal(&ret_name);
                        if let Some(td) = self.type_decls.get(&ret_internal) {
                            if Self::is_unboxed_value_struct(td) {
                                return Some(Type::Custom(ret_name));
                            }
                        }
                    }
                    None
                }
                _ => None,
            },
            Expr::Ident(name) => {
                if let Some(Type::Custom(tname)) = self.var_types.get(name).cloned() {
                    let cls_internal = self.resolve_class_internal(&tname);
                    if let Some(td) = self.type_decls.get(&cls_internal) {
                        if Self::is_unboxed_value_struct(td) {
                            return Some(Type::Custom(tname));
                        }
                    }
                }
                if let Some((_, prop)) = self.current_properties.get(name).cloned() {
                    if let Type::Custom(tname) = prop.prop_type {
                        let cls_internal = self.resolve_class_internal(&tname);
                        if let Some(td) = self.type_decls.get(&cls_internal) {
                            if Self::is_unboxed_value_struct(td) {
                                return Some(Type::Custom(tname));
                            }
                        }
                    }
                }
                let self_internal = self
                    .class_name
                    .strip_prefix('L')
                    .and_then(|s| s.strip_suffix(';'))
                    .unwrap_or("")
                    .to_string();
                if let Some(td) = self.type_decls.get(&self_internal).cloned() {
                    if let Some(f) = td.fields.iter().find(|f| f.name == *name) {
                        if let Type::Custom(tname) = &f.field_type {
                            let cls_internal = self.resolve_class_internal(tname);
                            if let Some(ftd) = self.type_decls.get(&cls_internal) {
                                if Self::is_unboxed_value_struct(ftd) {
                                    return Some(Type::Custom(tname.clone()));
                                }
                            }
                        }
                    }
                }
                None
            }
            Expr::MemberAccess { object, member } => {
                let owner_desc = if let Some(cls_internal) = self.resolve_class_path(object) {
                    format!("L{};", cls_internal)
                } else {
                    self.infer_expr_desc(object)
                };
                if let Some(prop) = self
                    .all_properties
                    .get(&(owner_desc.clone(), member.clone()))
                    .cloned()
                {
                    if let Type::Custom(tname) = prop.prop_type {
                        let cls_internal = self.resolve_class_internal(&tname);
                        if let Some(td) = self.type_decls.get(&cls_internal) {
                            if Self::is_unboxed_value_struct(td) {
                                return Some(Type::Custom(tname));
                            }
                        }
                    }
                }
                let owner_internal = owner_desc
                    .strip_prefix('L')
                    .and_then(|s| s.strip_suffix(';'))
                    .unwrap_or("");
                if let Some(td) = self.type_decls.get(owner_internal).cloned() {
                    if let Some(f) = td.fields.iter().find(|f| f.name == *member) {
                        if let Type::Custom(tname) = &f.field_type {
                            let cls_internal = self.resolve_class_internal(tname);
                            if let Some(ftd) = self.type_decls.get(&cls_internal) {
                                if Self::is_unboxed_value_struct(ftd) {
                                    return Some(Type::Custom(tname.clone()));
                                }
                            }
                        }
                    }
                }
                None
            }
            Expr::Ternary {
                then_expr,
                else_expr,
                ..
            } => self
                .infer_value_struct_type(then_expr)
                .or_else(|| self.infer_value_struct_type(else_expr)),
            Expr::TryPropagate(inner) => {
                if let Expr::Call { callee, .. } = &**inner {
                    let ret_ty = match &**callee {
                        Expr::Ident(fn_name) => self
                            .all_method_ret_types
                            .get(&(self.class_name.clone(), fn_name.clone()))
                            .cloned(),
                        Expr::MemberAccess { object, member } => {
                            let owner_desc = if let Some(cls_internal) = self.resolve_class_path(object) {
                                format!("L{};", cls_internal)
                            } else if let Some(vdesc) = self.resolve_value_struct_desc(object) {
                                vdesc
                            } else {
                                self.infer_expr_desc(object)
                            };
                            self.all_method_ret_types
                                .get(&(owner_desc, member.clone()))
                                .cloned()
                        }
                        _ => None,
                    };
                    if let Some(
                        Type::TypedErrorUnion(ok_ty, _) | Type::ErrorUnion(ok_ty),
                    ) = ret_ty
                    {
                        if let Type::Custom(tname) = *ok_ty {
                            let cls_internal = self.resolve_class_internal(&tname);
                            if let Some(td) = self.type_decls.get(&cls_internal) {
                                if Self::is_unboxed_value_struct(td) {
                                    return Some(Type::Custom(tname));
                                }
                            }
                        }
                    }
                }
                None
            }
            Expr::CatchError {
                expr: inner,
                fallback,
                ..
            } => self
                .infer_value_struct_type(&Expr::TryPropagate(inner.clone()))
                .or_else(|| self.infer_value_struct_type(fallback)),
            Expr::Cast {
                target: Type::Custom(tname),
                ..
            } => {
                let cls_internal = self.resolve_class_internal(tname);
                if let Some(td) = self.type_decls.get(&cls_internal) {
                    if Self::is_unboxed_value_struct(td) {
                        return Some(Type::Custom(tname.clone()));
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn resolve_value_struct_desc(&mut self, expr: &Expr) -> Option<String> {
        if let Some(Type::Custom(tname)) = self.infer_value_struct_type(expr) {
            let cls_internal = self.resolve_class_internal(&tname);
            return Some(format!("L{};", cls_internal));
        }
        None
    }

    fn emit_pack_value_pair(
        &mut self,
        r0: u8,
        d0: &str,
        r1: u8,
        d1: &str,
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        let i0 = if d0 == "F" {
            self.emit_invoke_and_move(
                InvokeKind::Static,
                "Ljava/lang/Float;",
                "floatToRawIntBits",
                "I",
                &["F".to_string()],
                vec![r0],
                asm,
            )?
        } else {
            self.coerce_reg(r0, "I", asm)
        };
        let i1 = if d1 == "F" {
            self.emit_invoke_and_move(
                InvokeKind::Static,
                "Ljava/lang/Float;",
                "floatToRawIntBits",
                "I",
                &["F".to_string()],
                vec![r1],
                asm,
            )?
        } else {
            self.coerce_reg(r1, "I", asm)
        };
        let hi = self.alloc_reg_desc("J");
        self.set_reg_desc(hi, "J");
        asm.emit(Insn::IntToLong { dst: hi, src: i0 });
        let sh = self.emit_const_int(32, asm);
        asm.emit(Insn::ShlLong {
            dst: hi,
            src1: hi,
            src2: sh,
        });
        let lo = self.alloc_reg_desc("J");
        self.set_reg_desc(lo, "J");
        asm.emit(Insn::IntToLong { dst: lo, src: i1 });
        let mask = self.alloc_reg_desc("J");
        self.set_reg_desc(mask, "J");
        asm.emit(Insn::ConstWide {
            reg: mask,
            val: 0x0000_0000_FFFF_FFFFi64,
        });
        asm.emit(Insn::AndLong {
            dst: lo,
            src1: lo,
            src2: mask,
        });
        asm.emit(Insn::OrLong {
            dst: hi,
            src1: hi,
            src2: lo,
        });
        Ok(hi)
    }

    fn emit_unpack_value_pair_field(
        &mut self,
        packed_reg: u8,
        field_idx: usize,
        fdesc: &str,
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        let bits = if field_idx == 0 {
            let shifted = self.alloc_reg_desc("J");
            self.set_reg_desc(shifted, "J");
            let sh = self.emit_const_int(32, asm);
            asm.emit(Insn::UshrLong {
                dst: shifted,
                src1: packed_reg,
                src2: sh,
            });
            let dst_i = self.alloc_reg();
            self.set_reg_desc(dst_i, "I");
            asm.emit(Insn::LongToInt {
                dst: dst_i,
                src: shifted,
            });
            dst_i
        } else {
            let dst_i = self.alloc_reg();
            self.set_reg_desc(dst_i, "I");
            asm.emit(Insn::LongToInt {
                dst: dst_i,
                src: packed_reg,
            });
            dst_i
        };
        if fdesc == "F" {
            self.emit_invoke_and_move(
                InvokeKind::Static,
                "Ljava/lang/Float;",
                "intBitsToFloat",
                "F",
                &["I".to_string()],
                vec![bits],
                asm,
            )
        } else {
            self.set_reg_desc(bits, fdesc);
            Ok(bits)
        }
    }

    fn compile_expr_expected(
        &mut self,
        expr: &Expr,
        expected_desc: Option<&str>,
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        if let Some(exp) = expected_desc {
            match expr {
                Expr::Literal(Literal::Int(val)) => match exp {
                    "I" | "B" | "S" | "C" => {
                        let r = self.alloc_reg();
                        self.set_reg_desc(r, exp);
                        self.emit_const_int_into(r, *val as u32 as i32, asm);
                        return Ok(r);
                    }
                    "J" => {
                        let r = self.alloc_reg_desc("J");
                        if *val >= i16::MIN as i64 && *val <= i16::MAX as i64 {
                            asm.emit(Insn::ConstWide16 { reg: r, val: *val as i16 });
                        } else if *val >= i32::MIN as i64 && *val <= i32::MAX as i64 {
                            asm.emit(Insn::ConstWide32 { reg: r, val: *val as i32 });
                        } else {
                            asm.emit(Insn::ConstWide { reg: r, val: *val });
                        }
                        return Ok(r);
                    }
                    "F" => {
                        let r = self.alloc_reg();
                        self.set_reg_desc(r, "F");
                        asm.emit(Insn::Const {
                            reg: r,
                            val: (*val as f32).to_bits() as i32,
                        });
                        return Ok(r);
                    }
                    "D" => {
                        let r = self.alloc_reg_desc("D");
                        asm.emit(Insn::ConstWide {
                            reg: r,
                            val: (*val as f64).to_bits() as i64,
                        });
                        return Ok(r);
                    }
                    _ => {}
                },
                Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: inner,
                } => match inner.as_ref() {
                    Expr::Literal(Literal::Int(v)) => {
                        let neg = v.wrapping_neg();
                        match exp {
                            "I" | "B" | "S" | "C" => {
                                let r = self.alloc_reg();
                                self.set_reg_desc(r, exp);
                                self.emit_const_int_into(r, neg as i32, asm);
                                return Ok(r);
                            }
                            "J" => {
                                let r = self.alloc_reg_desc("J");
                                if neg >= i16::MIN as i64 && neg <= i16::MAX as i64 {
                                    asm.emit(Insn::ConstWide16 { reg: r, val: neg as i16 });
                                } else if neg >= i32::MIN as i64 && neg <= i32::MAX as i64 {
                                    asm.emit(Insn::ConstWide32 { reg: r, val: neg as i32 });
                                } else {
                                    asm.emit(Insn::ConstWide { reg: r, val: neg });
                                }
                                return Ok(r);
                            }
                            "F" => {
                                let r = self.alloc_reg();
                                self.set_reg_desc(r, "F");
                                asm.emit(Insn::Const {
                                    reg: r,
                                    val: (neg as f32).to_bits() as i32,
                                });
                                return Ok(r);
                            }
                            "D" => {
                                let r = self.alloc_reg_desc("D");
                                asm.emit(Insn::ConstWide {
                                    reg: r,
                                    val: (neg as f64).to_bits() as i64,
                                });
                                return Ok(r);
                            }
                            _ => {}
                        }
                    }
                    Expr::Literal(Literal::Float(v)) if exp == "D" => {
                        let r = self.alloc_reg_desc("D");
                        asm.emit(Insn::ConstWide {
                            reg: r,
                            val: (-*v).to_bits() as i64,
                        });
                        return Ok(r);
                    }
                    _ => {}
                },
                Expr::Literal(Literal::Float(val)) if exp == "D" => {
                    let r = self.alloc_reg_desc("D");
                    asm.emit(Insn::ConstWide {
                        reg: r,
                        val: val.to_bits() as i64,
                    });
                    return Ok(r);
                }
                _ => {}
            }
        }
        self.compile_expr(expr, asm)
    }

    fn compile_literal(&mut self, lit: &Literal, asm: &mut CodeAsm) -> Result<u8, String> {
        match lit {
            Literal::Int(val) => {
                if *val < i32::MIN as i64 || *val > i32::MAX as i64 {
                    let r = self.alloc_reg_desc("J");
                    if *val >= i16::MIN as i64 && *val <= i16::MAX as i64 {
                        asm.emit(Insn::ConstWide16 { reg: r, val: *val as i16 });
                    } else if *val >= i32::MIN as i64 && *val <= i32::MAX as i64 {
                        asm.emit(Insn::ConstWide32 { reg: r, val: *val as i32 });
                    } else {
                        asm.emit(Insn::ConstWide { reg: r, val: *val });
                    }
                    Ok(r)
                } else {
                    let r = self.alloc_reg();
                    self.set_reg_desc(r, "I");
                    self.emit_const_int_into(r, *val as i32, asm);
                    Ok(r)
                }
            }
            Literal::String(s) => {
                let r = self.alloc_reg();
                self.set_reg_desc(r, "Ljava/lang/String;");
                asm.emit(Insn::ConstString {
                    reg: r,
                    string: s.clone(),
                });
                Ok(r)
            }
            Literal::Bool(b) => {
                let r = self.alloc_reg();
                self.set_reg_desc(r, "Z");
                asm.emit(Insn::Const4 {
                    reg: r,
                    val: if *b { 1 } else { 0 },
                });
                Ok(r)
            }
            Literal::Null => {
                let r = self.alloc_reg();
                self.set_reg_desc(r, "Ljava/lang/Object;");
                asm.emit(Insn::Const4 { reg: r, val: 0 });
                Ok(r)
            }
            Literal::Float(val) => {
                let r = self.alloc_reg();
                self.set_reg_desc(r, "F");
                asm.emit(Insn::Const {
                    reg: r,
                    val: (*val as f32).to_bits() as i32,
                });
                Ok(r)
            }
        }
    }

    fn compile_expr(&mut self, expr: &Expr, asm: &mut CodeAsm) -> Result<u8, String> {
        match expr {
            Expr::Literal(lit) => self.compile_literal(lit, asm),
            Expr::StringInterp(parts) => self.compile_string_interp(parts, asm),
            Expr::Ident(name) => {
                if let Some(lit) = self.current_constants.get(name).cloned() {
                    return self.compile_literal(&lit, asm);
                }
                if let Some(&r) = self.var_map.get(name) {
                    Ok(r)
                } else if let Some((owner_desc, prop)) = self.current_properties.get(name).cloned() {
                    let ret_desc = self.resolve_type_desc(&prop.prop_type);
                    if prop.is_static || !self.var_map.contains_key("self") {
                        self.emit_invoke_and_move(
                            InvokeKind::Static,
                            &owner_desc,
                            &prop.getter_name,
                            &ret_desc,
                            &[],
                            vec![],
                            asm,
                        )
                    } else {
                        let self_reg = self.var_map["self"];
                        self.emit_invoke_and_move(
                            InvokeKind::Virtual,
                            &owner_desc,
                            &prop.getter_name,
                            &ret_desc,
                            &[],
                            vec![self_reg],
                            asm,
                        )
                    }
                } else if self.var_map.contains_key("self")
                    && self.current_instance_fields.contains_key(name)
                {
                    let (owner_desc, fdesc) = self.current_instance_fields[name].clone();
                    let self_reg = self.var_map["self"];
                    let self_desc = self.reg_desc(self_reg);
                    if !is_ref_desc(&self_desc) {
                        // Unboxed value-struct `$v` companion method: extract from primitive/packed `self`
                        let internal = owner_desc
                            .strip_prefix('L')
                            .and_then(|s| s.strip_suffix(';'))
                            .unwrap_or("");
                        if let Some(td) = self.type_decls.get(internal).cloned() {
                            if Self::is_packed_pair_value_struct(&td) {
                                if let Some(idx) = td.fields.iter().position(|f| f.name == *name) {
                                    return self.emit_unpack_value_pair_field(self_reg, idx, &fdesc, asm);
                                }
                            } else if td.fields.len() == 1 && td.fields[0].name == *name {
                                return Ok(self_reg);
                            }
                        }
                    }
                    let dst = self.alloc_reg_desc(&fdesc);
                    asm.emit(make_iget(dst, self_reg, &owner_desc, name, &fdesc));
                    self.set_reg_desc(dst, &fdesc);
                    Ok(dst)
                } else if let Some((owner_desc, fdesc)) = self.current_globals.get(name).cloned() {
                    let dst = self.alloc_reg_desc(&fdesc);
                    asm.emit(make_sget(dst, &owner_desc, name, &fdesc));
                    self.set_reg_desc(dst, &fdesc);
                    Ok(dst)
                } else if let Some(&(recv_reg, _)) = self.with_stack.last() {
                    self.emit_member_access_on_obj(recv_reg, name, asm)
                } else {
                    Err(format!("Undefined variable '{}'", name))
                }
            }
            Expr::Unary { op, expr: inner } => match op {
                UnaryOp::Not => self.compile_bool_value(expr, asm),
                UnaryOp::Neg => {
                    if let Expr::Literal(Literal::Int(val)) = &**inner {
                        let neg = val.wrapping_neg();
                        return self.compile_literal(&Literal::Int(neg), asm);
                    }
                    if let Expr::Literal(Literal::Float(val)) = &**inner {
                        return self.compile_literal(&Literal::Float(-val), asm);
                    }
                    let src = self.compile_expr(inner, asm)?;
                    let src_desc = self.reg_desc(src);
                    let dst_desc = match src_desc.as_str() {
                        "D" => "D",
                        "J" => "J",
                        "F" => "F",
                        _ => "I",
                    };
                    let dst = self.alloc_reg_desc(dst_desc);
                    self.set_reg_desc(dst, dst_desc);
                    asm.emit(match dst_desc {
                        "D" => Insn::NegDouble { dst, src },
                        "J" => Insn::NegLong { dst, src },
                        "F" => Insn::NegFloat { dst, src },
                        _ => Insn::NegInt { dst, src },
                    });
                    Ok(dst)
                }
            },
            Expr::Logical { .. } => self.compile_bool_value(expr, asm),
            Expr::Binary { op, left, right } => {
                // Constant fold pure integer addition before falling into compile_add_chain
                if *op == BinaryOp::Add {
                    if let (Expr::Literal(Literal::Int(lv)), Expr::Literal(Literal::Int(rv))) = (&**left, &**right) {
                        if *lv >= i32::MIN as i64 && *lv <= i32::MAX as i64
                            && *rv >= i32::MIN as i64 && *rv <= i32::MAX as i64
                        {
                            let sum = (*lv as i32).wrapping_add(*rv as i32);
                            return self.compile_literal(&Literal::Int(sum as i64), asm);
                        }
                    }
                    return self.compile_add_chain(expr, asm);
                }
                if matches!(
                    op,
                    BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge
                ) {
                    return self.compile_bool_value(expr, asm);
                }

                // Pure 32-bit integer constant folding
                if let (Expr::Literal(Literal::Int(lv)), Expr::Literal(Literal::Int(rv))) = (&**left, &**right) {
                    if *lv >= i32::MIN as i64 && *lv <= i32::MAX as i64
                        && *rv >= i32::MIN as i64 && *rv <= i32::MAX as i64
                    {
                        let a = *lv as i32;
                        let b = *rv as i32;
                        let folded = match op {
                            BinaryOp::Sub => Some(a.wrapping_sub(b)),
                            BinaryOp::Mul => Some(a.wrapping_mul(b)),
                            BinaryOp::Div if b != 0 && !(a == i32::MIN && b == -1) => Some(a.wrapping_div(b)),
                            BinaryOp::Mod if b != 0 && !(a == i32::MIN && b == -1) => Some(a.wrapping_rem(b)),
                            BinaryOp::And => Some(a & b),
                            BinaryOp::Or => Some(a | b),
                            BinaryOp::Xor => Some(a ^ b),
                            BinaryOp::Shl => Some(a.wrapping_shl(b as u32)),
                            BinaryOp::Shr => Some(a.wrapping_shr(b as u32)),
                            BinaryOp::Ushr => Some(((a as u32).wrapping_shr(b as u32)) as i32),
                            _ => None,
                        };
                        if let Some(res) = folded {
                            return self.compile_literal(&Literal::Int(res as i64), asm);
                        }
                    }
                }

                // Pure floating-point constant folding
                if let (Expr::Literal(Literal::Float(lv)), Expr::Literal(Literal::Float(rv))) = (&**left, &**right) {
                    let folded = match op {
                        BinaryOp::Sub => Some(*lv - *rv),
                        BinaryOp::Mul => Some(*lv * *rv),
                        BinaryOp::Div if *rv != 0.0 => Some(*lv / *rv),
                        _ => None,
                    };
                    if let Some(res) = folded {
                        return self.compile_literal(&Literal::Float(res), asm);
                    }
                }

                // Peephole 22b `*IntLit8`, algebraic identities, and full power-of-2 shift strength reduction
                if let Expr::Literal(Literal::Int(rv)) = &**right {
                    let l_hint = self.infer_expr_desc(left);
                    if !matches!(l_hint.as_str(), "J" | "F" | "D") {
                        let raw_left = self.compile_expr(left, asm)?;
                        let left_desc = self.reg_desc(raw_left);
                        if !matches!(left_desc.as_str(), "J" | "F" | "D") {
                            let r_left = self.coerce_reg(raw_left, "I", asm);
                            match (op, *rv) {
                                (
                                    BinaryOp::Sub
                                    | BinaryOp::Or
                                    | BinaryOp::Xor
                                    | BinaryOp::Shl
                                    | BinaryOp::Shr
                                    | BinaryOp::Ushr,
                                    0,
                                )
                                | (BinaryOp::Mul | BinaryOp::Div, 1)
                                | (BinaryOp::And, -1) => return Ok(r_left),
                                (BinaryOp::Mul | BinaryOp::And, 0) => {
                                    let dst = self.alloc_reg();
                                    self.set_reg_desc(dst, "I");
                                    asm.emit(Insn::Const4 { reg: dst, val: 0 });
                                    return Ok(dst);
                                }
                                (BinaryOp::Mul, -1) => {
                                    let dst = self.alloc_reg();
                                    self.set_reg_desc(dst, "I");
                                    asm.emit(Insn::NegInt { dst, src: r_left });
                                    return Ok(dst);
                                }
                                _ => {}
                            }
                            let lit8_insn = match op {
                                BinaryOp::Sub if *rv >= -127 && *rv <= 128 => {
                                    Some(Insn::AddIntLit8 { dst: 0, src: r_left, lit: (-*rv) as i8 })
                                }
                                BinaryOp::Mul if *rv > 1 && (*rv as u64).is_power_of_two() && *rv <= (1i64 << 30) => {
                                    let shift = (*rv as u32).trailing_zeros() as i8;
                                    Some(Insn::ShlIntLit8 { dst: 0, src: r_left, lit: shift })
                                }
                                BinaryOp::Mul if *rv >= i8::MIN as i64 && *rv <= i8::MAX as i64 => {
                                    Some(Insn::MulIntLit8 { dst: 0, src: r_left, lit: *rv as i8 })
                                }
                                BinaryOp::Div if *rv != 0 && *rv >= i8::MIN as i64 && *rv <= i8::MAX as i64 => {
                                    Some(Insn::DivIntLit8 { dst: 0, src: r_left, lit: *rv as i8 })
                                }
                                BinaryOp::Mod if *rv != 0 && *rv >= i8::MIN as i64 && *rv <= i8::MAX as i64 => {
                                    Some(Insn::RemIntLit8 { dst: 0, src: r_left, lit: *rv as i8 })
                                }
                                BinaryOp::And if *rv >= i8::MIN as i64 && *rv <= i8::MAX as i64 => {
                                    Some(Insn::AndIntLit8 { dst: 0, src: r_left, lit: *rv as i8 })
                                }
                                BinaryOp::Or if *rv >= i8::MIN as i64 && *rv <= i8::MAX as i64 => {
                                    Some(Insn::OrIntLit8 { dst: 0, src: r_left, lit: *rv as i8 })
                                }
                                BinaryOp::Xor if *rv >= i8::MIN as i64 && *rv <= i8::MAX as i64 => {
                                    Some(Insn::XorIntLit8 { dst: 0, src: r_left, lit: *rv as i8 })
                                }
                                BinaryOp::Shl if *rv >= i8::MIN as i64 && *rv <= i8::MAX as i64 => {
                                    Some(Insn::ShlIntLit8 { dst: 0, src: r_left, lit: *rv as i8 })
                                }
                                BinaryOp::Shr if *rv >= i8::MIN as i64 && *rv <= i8::MAX as i64 => {
                                    Some(Insn::ShrIntLit8 { dst: 0, src: r_left, lit: *rv as i8 })
                                }
                                BinaryOp::Ushr if *rv >= i8::MIN as i64 && *rv <= i8::MAX as i64 => {
                                    Some(Insn::UshrIntLit8 { dst: 0, src: r_left, lit: *rv as i8 })
                                }
                                _ => None,
                            };
                            if let Some(mut insn) = lit8_insn {
                                let dst = self.alloc_reg();
                                self.set_reg_desc(dst, "I");
                                match &mut insn {
                                    Insn::AddIntLit8 { dst: d, .. }
                                    | Insn::MulIntLit8 { dst: d, .. }
                                    | Insn::DivIntLit8 { dst: d, .. }
                                    | Insn::RemIntLit8 { dst: d, .. }
                                    | Insn::AndIntLit8 { dst: d, .. }
                                    | Insn::OrIntLit8 { dst: d, .. }
                                    | Insn::XorIntLit8 { dst: d, .. }
                                    | Insn::ShlIntLit8 { dst: d, .. }
                                    | Insn::ShrIntLit8 { dst: d, .. }
                                    | Insn::UshrIntLit8 { dst: d, .. } => *d = dst,
                                    _ => {}
                                }
                                asm.emit(insn);
                                return Ok(dst);
                            }
                            // Fallback with already-compiled left
                            let exp_r = if *rv > i32::MAX as i64 && *rv <= u32::MAX as i64 {
                                Some("I")
                            } else {
                                None
                            };
                            let raw_right = self.compile_expr_expected(right, exp_r, asm)?;
                            let right_desc = self.reg_desc(raw_right);
                            return self.emit_binary_op_regs(op, raw_left, &left_desc, raw_right, &right_desc, asm);
                        }
                    }
                }

                let raw_left = self.compile_expr(left, asm)?;
                let left_desc = self.reg_desc(raw_left);
                let exp_r = match (&**right, left_desc.as_str()) {
                    (Expr::Literal(Literal::Int(v)), "I")
                        if *v > i32::MAX as i64 && *v <= u32::MAX as i64 =>
                    {
                        Some("I")
                    }
                    (_, "D") => Some("D"),
                    (_, "J") if !matches!(op, BinaryOp::Shl | BinaryOp::Shr | BinaryOp::Ushr) => Some("J"),
                    _ => None,
                };
                let raw_right = self.compile_expr_expected(right, exp_r, asm)?;
                let right_desc = self.reg_desc(raw_right);
                self.emit_binary_op_regs(op, raw_left, &left_desc, raw_right, &right_desc, asm)
            }
            Expr::MemberAccess { object, member } => {
                // Static Java, module global, or SynvraBridge field access
                if let Some(cls_internal) = self.resolve_class_path(object) {
                    let cls_desc = format!("L{};", cls_internal);
                    if let Some(lit) = self.all_module_constants.get(&(cls_desc.clone(), member.clone())).cloned() {
                        return self.compile_literal(&lit, asm);
                    }
                    if cls_internal == "synvra/hook/SynvraBridge" {
                        if let Some(fdesc) = bridge_static_field_desc(member) {
                            self.uses_bridge = true;
                            let dst = self.alloc_reg_desc(fdesc);
                            asm.emit(make_sget(dst, "Lsynvra/hook/SynvraBridge;", member, fdesc));
                            self.set_reg_desc(dst, fdesc);
                            return Ok(dst);
                        }
                    }
                    let cls_desc = format!("L{};", cls_internal);
                    if let Some(prop) = self.all_properties.get(&(cls_desc.clone(), member.clone())).cloned() {
                        let ret_desc = self.resolve_type_desc(&prop.prop_type);
                        return self.emit_invoke_and_move(
                            InvokeKind::Static,
                            &cls_desc,
                            &prop.getter_name,
                            &ret_desc,
                            &[],
                            vec![],
                            asm,
                        );
                    }
                    if let Some(fdesc) = self.all_module_globals.get(&(cls_desc.clone(), member.clone())).cloned() {
                        let dst = self.alloc_reg_desc(&fdesc);
                        asm.emit(make_sget(dst, &cls_desc, member, &fdesc));
                        self.set_reg_desc(dst, &fdesc);
                        return Ok(dst);
                    }
                    if let Some((owner_desc, field)) = self
                        .sdk
                        .as_mut()
                        .and_then(|sdk| sdk.resolve_field(&cls_internal, member))
                    {
                        if field.is_static && (!field.is_private || owner_desc == self.class_name) {
                            let dst = self.alloc_reg_desc(&field.descriptor);
                            asm.emit(make_sget(dst, &owner_desc, member, &field.descriptor));
                            self.set_reg_desc(dst, &field.descriptor);
                            return Ok(dst);
                        }
                    } else if !self.has_known_class(&cls_internal) {
                        // Offline Android/Java static field fallback when class is not in android.jar/stubs
                        let fallback_desc = match member.as_str() {
                            "SDK_INT" | "MATCH_PARENT" | "WRAP_CONTENT" | "VISIBLE" | "GONE"
                            | "INVISIBLE" | "BLACK" | "WHITE" | "TRANSPARENT" | "RED" | "GREEN"
                            | "BLUE" | "VERTICAL" | "HORIZONTAL" => "I",
                            "MODEL" | "BRAND" | "DEVICE" | "RELEASE" | "MANUFACTURER" | "TAG" => {
                                "Ljava/lang/String;"
                            }
                            _ if member.ends_with("_INT")
                                || member.ends_with("_FLAG")
                                || member.ends_with("_FLAGS")
                                || member.ends_with("_MASK") =>
                            {
                                "I"
                            }
                            _ => "Ljava/lang/Object;",
                        };
                        let dst = self.alloc_reg_desc(fallback_desc);
                        asm.emit(make_sget(dst, &cls_desc, member, fallback_desc));
                        self.set_reg_desc(dst, fallback_desc);
                        return Ok(dst);
                    }
                }

                // 2-field packed-pair `value struct` field unpacking (`v.x`, `v.y`)
                if let Some(Type::Custom(tname)) = self.infer_value_struct_type(object) {
                    let internal = self.resolve_class_internal(&tname);
                    if let Some(td) = self.type_decls.get(&internal).cloned() {
                        if Self::is_packed_pair_value_struct(&td) {
                            if let Some(idx) = td.fields.iter().position(|f| f.name == *member) {
                                let obj_reg = self.compile_expr(object, asm)?;
                                if self.reg_desc(obj_reg) == "J" {
                                    let fdesc = self.resolve_field_desc(&td.fields[idx]);
                                    return self.emit_unpack_value_pair_field(obj_reg, idx, &fdesc, asm);
                                } else {
                                    return self.emit_member_access_on_obj(obj_reg, member, asm);
                                }
                            }
                        }
                    }
                }

                // Instance field access on arrays (`.length`), Synvra types, runtime classes, or Java objects
                let obj_reg = self.compile_expr(object, asm)?;
                self.emit_member_access_on_obj(obj_reg, member, asm)
            }
            Expr::SafeMemberAccess { object, member } => {
                if self.resolve_class_path(object).is_some() {
                    return self.compile_expr(
                        &Expr::MemberAccess {
                            object: object.clone(),
                            member: member.clone(),
                        },
                        asm,
                    );
                }
                let obj_reg = self.compile_expr(object, asm)?;
                let obj_desc = self.reg_desc(obj_reg);
                if !is_ref_desc(&obj_desc) {
                    return self.emit_member_access_on_obj(obj_reg, member, asm);
                }
                let raw_desc = self.infer_member_access_desc(&obj_desc, member);
                let res_desc = if is_ref_desc(&raw_desc) {
                    raw_desc
                } else {
                    boxed_wrapper_desc(&raw_desc).to_string()
                };
                let dst = self.alloc_reg();
                self.set_reg_desc(dst, &res_desc);
                let saved_temp = self.temp_reg;
                let l_null = asm.new_label();
                let l_done = asm.new_label();
                asm.branch_if_eqz(obj_reg, l_null);
                let val_reg = self.emit_member_access_on_obj(obj_reg, member, asm)?;
                let val_desc = self.reg_desc(val_reg);
                let actual_ref = if is_ref_desc(&val_desc) {
                    val_reg
                } else {
                    self.ensure_boxed(val_reg, &val_desc, asm)
                };
                let coerced = self.coerce_reg(actual_ref, &res_desc, asm);
                if coerced != dst {
                    asm.emit(Insn::MoveObject { dst, src: coerced });
                }
                asm.jump(l_done);
                asm.bind_label(l_null);
                asm.emit(Insn::Const4 { reg: dst, val: 0 });
                asm.bind_label(l_done);
                self.temp_reg = saved_temp;
                Ok(dst)
            }
            Expr::SafeCall {
                object,
                member,
                args,
            } => {
                if self.resolve_class_path(object).is_some() {
                    return self.compile_call(
                        &Expr::MemberAccess {
                            object: object.clone(),
                            member: member.clone(),
                        },
                        args,
                        asm,
                    );
                }
                let obj_reg = self.compile_expr(object, asm)?;
                let obj_desc = self.reg_desc(obj_reg);
                if !is_ref_desc(&obj_desc) {
                    return Ok(self.emit_instance_call_on_obj(obj_reg, member, args, asm)?.0);
                }
                let ret_hint = self.infer_instance_call_desc(&obj_desc, member, args, "V");
                if ret_hint == "V" {
                    let saved_temp = self.temp_reg;
                    let l_null = asm.new_label();
                    asm.branch_if_eqz(obj_reg, l_null);
                    let _ = self.emit_instance_call_on_obj(obj_reg, member, args, asm)?;
                    asm.bind_label(l_null);
                    self.temp_reg = saved_temp;
                    return Ok(0);
                }
                let res_desc = if is_ref_desc(&ret_hint) {
                    ret_hint.clone()
                } else {
                    boxed_wrapper_desc(&ret_hint).to_string()
                };
                let dst = self.alloc_reg();
                self.set_reg_desc(dst, &res_desc);
                let saved_temp = self.temp_reg;
                let l_null = asm.new_label();
                let l_done = asm.new_label();
                asm.branch_if_eqz(obj_reg, l_null);
                let (val_reg, actual_desc) =
                    self.emit_instance_call_on_obj(obj_reg, member, args, asm)?;
                let actual_ref = if actual_desc == "V" {
                    let nr = self.alloc_reg();
                    asm.emit(Insn::Const4 { reg: nr, val: 0 });
                    self.set_reg_desc(nr, "Ljava/lang/Object;");
                    nr
                } else if is_ref_desc(&actual_desc) {
                    val_reg
                } else {
                    self.ensure_boxed(val_reg, &actual_desc, asm)
                };
                let coerced = self.coerce_reg(actual_ref, &res_desc, asm);
                if coerced != dst {
                    asm.emit(Insn::MoveObject { dst, src: coerced });
                }
                asm.jump(l_done);
                asm.bind_label(l_null);
                asm.emit(Insn::Const4 { reg: dst, val: 0 });
                asm.bind_label(l_done);
                self.temp_reg = saved_temp;
                Ok(dst)
            }
            Expr::ArrayLit(elems) => self.compile_array_lit(elems, false, asm),
            Expr::NewArray { elem_type, size } => {
                let elem_desc = self.resolve_type_desc(elem_type);
                let arr_desc = format!("[{}", elem_desc);
                let size_reg = self.compile_expr(size, asm)?;
                let dst = self.alloc_reg();
                asm.emit(Insn::NewArray {
                    dst,
                    size_reg,
                    type_desc: arr_desc.clone(),
                });
                self.set_reg_desc(dst, &arr_desc);
                Ok(dst)
            }
            Expr::ClassLiteral(ty) => {
                let desc = self.resolve_type_desc(ty);
                let dst = self.alloc_reg();
                if is_ref_desc(&desc) {
                    asm.emit(Insn::ConstClass {
                        reg: dst,
                        type_desc: desc,
                    });
                } else {
                    let wrapper = boxed_wrapper_desc(&desc);
                    asm.emit(Insn::SgetObject {
                        reg: dst,
                        class_desc: wrapper.to_string(),
                        name: "TYPE".to_string(),
                        type_desc: "Ljava/lang/Class;".to_string(),
                    });
                }
                self.set_reg_desc(dst, "Ljava/lang/Class;");
                Ok(dst)
            }
            Expr::ArrayAccess { array, index } => {
                let arr_reg = self.compile_expr(array, asm)?;
                let arr_desc = self.reg_desc(arr_reg);
                let idx_reg = self.compile_expr(index, asm)?;
                let elem_desc = arr_desc.strip_prefix('[').unwrap_or("I");
                let dst = self.alloc_reg_desc(elem_desc);
                emit_aget(asm, dst, arr_reg, idx_reg, elem_desc);
                self.set_reg_desc(dst, elem_desc);
                Ok(dst)
            }
            Expr::Cast { expr, target } => self.compile_cast(expr, target, asm),
            Expr::SafeCast { expr, target } => {
                let src_raw = self.compile_expr(expr, asm)?;
                let src_desc = self.reg_desc(src_raw);
                let src_obj = self.ensure_boxed(src_raw, &src_desc, asm);
                let raw_target = self.resolve_type_desc(target);
                let target_desc = if is_ref_desc(&raw_target) {
                    raw_target
                } else {
                    boxed_wrapper_desc(&raw_target).to_string()
                };

                let is_inst = self.alloc_reg();
                asm.emit(Insn::InstanceOf {
                    dst: is_inst,
                    obj: src_obj,
                    type_desc: target_desc.clone(),
                });

                let dst = self.alloc_reg();
                self.set_reg_desc(dst, &target_desc);
                let l_not = asm.new_label();
                let l_done = asm.new_label();
                asm.branch_if_eqz(is_inst, l_not);
                asm.emit(Insn::MoveObject { dst, src: src_obj });
                if target_desc != "Ljava/lang/Object;" {
                    asm.emit(Insn::CheckCast {
                        reg: dst,
                        type_desc: target_desc.clone(),
                    });
                }
                asm.jump(l_done);

                asm.bind_label(l_not);
                asm.emit(Insn::Const4 { reg: dst, val: 0 });
                asm.bind_label(l_done);
                Ok(dst)
            }
            Expr::IsType {
                expr: inner,
                target,
                negated,
            } => {
                if *negated {
                    return self.compile_bool_value(expr, asm);
                }
                let src_raw = self.compile_expr(inner, asm)?;
                let src_desc = self.reg_desc(src_raw);
                let src_obj = self.ensure_boxed(src_raw, &src_desc, asm);
                let raw_target = self.resolve_type_desc(target);
                let target_desc = if is_ref_desc(&raw_target) {
                    raw_target
                } else {
                    boxed_wrapper_desc(&raw_target).to_string()
                };

                let dst = self.alloc_reg();
                asm.emit(Insn::InstanceOf {
                    dst,
                    obj: src_obj,
                    type_desc: target_desc,
                });
                self.set_reg_desc(dst, "Z");
                Ok(dst)
            }
            Expr::NullCoalesce { left, right } => {
                let l_reg = self.compile_expr(left, asm)?;
                let l_desc = self.reg_desc(l_reg);
                if !is_ref_desc(&l_desc) {
                    return Ok(l_reg);
                }
                let r_hint_desc = self.infer_expr_desc(right);
                let unbox_target =
                    if !is_ref_desc(&r_hint_desc) && is_unboxable_wrapper(&l_desc, &r_hint_desc) {
                        Some(r_hint_desc.clone())
                    } else {
                        None
                    };
                let res_desc = match &unbox_target {
                    Some(t) => t.clone(),
                    None => merge_value_descs(
                        &l_desc,
                        &r_hint_desc,
                        matches!(**left, Expr::Literal(Literal::Null)),
                        matches!(**right, Expr::Literal(Literal::Null)),
                    ),
                };

                let dst = self.alloc_reg_desc(&res_desc);
                self.set_reg_desc(dst, &res_desc);
                let saved_temp = self.temp_reg;
                let l_non_null = asm.new_label();
                let l_done = asm.new_label();

                asm.branch_if_nez(l_reg, l_non_null);
                let r_raw = self.compile_expr_expected(right, Some(&res_desc), asm)?;
                let r_val = self.coerce_reg(r_raw, &res_desc, asm);
                if r_val != dst {
                    if is_wide_desc(&res_desc) {
                        asm.emit(Insn::MoveWide { dst, src: r_val });
                    } else if is_ref_desc(&res_desc) {
                        asm.emit(Insn::MoveObject { dst, src: r_val });
                    } else {
                        asm.emit(Insn::Move { dst, src: r_val });
                    }
                }
                asm.jump(l_done);

                asm.bind_label(l_non_null);
                self.temp_reg = saved_temp;
                if let Some(target_prim) = &unbox_target {
                    self.emit_unbox_into(l_reg, target_prim, dst, asm);
                } else {
                    let coerced_l = self.coerce_reg(l_reg, &res_desc, asm);
                    if coerced_l != dst {
                        asm.emit(Insn::MoveObject { dst, src: coerced_l });
                    }
                }
                asm.bind_label(l_done);
                self.temp_reg = saved_temp;
                Ok(dst)
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let t_hint = self.infer_expr_desc(then_expr);
                let e_hint = self.infer_expr_desc(else_expr);
                let res_desc = merge_value_descs(
                    &t_hint,
                    &e_hint,
                    matches!(**then_expr, Expr::Literal(Literal::Null)),
                    matches!(**else_expr, Expr::Literal(Literal::Null)),
                );

                let dst = self.alloc_reg_desc(&res_desc);
                self.set_reg_desc(dst, &res_desc);
                let saved_temp = self.temp_reg;
                let l_else = asm.new_label();
                let l_done = asm.new_label();

                self.compile_branch(cond, l_else, false, asm)?;
                self.temp_reg = saved_temp;
                let t_raw = self.compile_expr_expected(then_expr, Some(&res_desc), asm)?;
                let t_val = self.coerce_reg(t_raw, &res_desc, asm);
                if t_val != dst {
                    if is_wide_desc(&res_desc) {
                        asm.emit(Insn::MoveWide { dst, src: t_val });
                    } else if is_ref_desc(&res_desc) {
                        asm.emit(Insn::MoveObject { dst, src: t_val });
                    } else {
                        asm.emit(Insn::Move { dst, src: t_val });
                    }
                }
                asm.jump(l_done);

                asm.bind_label(l_else);
                self.temp_reg = saved_temp;
                let e_raw = self.compile_expr_expected(else_expr, Some(&res_desc), asm)?;
                let e_val = self.coerce_reg(e_raw, &res_desc, asm);
                if e_val != dst {
                    if is_wide_desc(&res_desc) {
                        asm.emit(Insn::MoveWide { dst, src: e_val });
                    } else if is_ref_desc(&res_desc) {
                        asm.emit(Insn::MoveObject { dst, src: e_val });
                    } else {
                        asm.emit(Insn::Move { dst, src: e_val });
                    }
                }
                asm.bind_label(l_done);
                self.temp_reg = saved_temp;
                Ok(dst)
            }
            Expr::Call { callee, args } => self.compile_call(callee, args, asm),
            Expr::Borrow { expr, .. } | Expr::Deref(expr) => self.compile_expr(expr, asm),
            Expr::Await(inner) => self.compile_expr(inner, asm),
            Expr::Old(inner) => {
                let key = format!("{:?}", inner);
                if let Some(&saved_reg) = self.old_captured_regs.get(&key) {
                    Ok(saved_reg)
                } else {
                    self.compile_expr(inner, asm)
                }
            }
            Expr::Comptime(inner) => self.compile_comptime_expr(inner, asm),
            Expr::TryPropagate(inner) => {
                let raw_reg = self.compile_expr(inner, asm)?;
                let raw_desc = self.reg_desc(raw_reg);
                let obj_reg = self.ensure_boxed(raw_reg, &raw_desc, asm);
                let saved_temp = self.temp_reg;
                let l_ok = asm.new_label();
                self.emit_is_error_sentinel(obj_reg, l_ok, asm);
                let ret_reg = if !self.errdefer_stack.is_empty() || !self.defer_stack.is_empty() {
                    let slot = match self.ret_var_ref {
                        Some(s) => s,
                        None => {
                            let s = self.alloc_var();
                            self.ret_var_ref = Some(s);
                            s
                        }
                    };
                    if obj_reg != slot {
                        asm.emit(Insn::MoveObject {
                            dst: slot,
                            src: obj_reg,
                        });
                    }
                    self.set_reg_desc(slot, "Ljava/lang/Object;");
                    self.emit_errdeferred(asm, &mut None)?;
                    self.emit_deferred(asm, &mut None)?;
                    slot
                } else {
                    obj_reg
                };
                self.emit_active_lock_exits(asm);
                asm.emit(Insn::ReturnObject { reg: ret_reg });
                asm.bind_label(l_ok);
                self.temp_reg = saved_temp.max(self.var_count);
                let ok_desc = self.infer_try_unwrapped_desc(inner);
                if ok_desc == "V" || ok_desc == "Ljava/lang/Object;" {
                    Ok(obj_reg)
                } else {
                    Ok(self.coerce_reg(obj_reg, &ok_desc, asm))
                }
            }
            Expr::CatchError {
                expr: inner,
                err_var,
                fallback,
            } => {
                let raw_reg = self.compile_expr(inner, asm)?;
                let raw_desc = self.reg_desc(raw_reg);
                let obj_reg = self.ensure_boxed(raw_reg, &raw_desc, asm);
                let ok_hint = self.infer_try_unwrapped_desc(inner);
                let fb_hint = self.infer_expr_desc(fallback);
                let res_desc = if ok_hint != "Ljava/lang/Object;" && ok_hint != "V" {
                    merge_value_descs(
                        &ok_hint,
                        &fb_hint,
                        false,
                        matches!(**fallback, Expr::Literal(Literal::Null)),
                    )
                } else if fb_hint != "V" {
                    fb_hint.clone()
                } else {
                    "Ljava/lang/Object;".to_string()
                };
                let dst = self.alloc_reg_desc(&res_desc);
                self.set_reg_desc(dst, &res_desc);
                let saved_temp = self.temp_reg;
                let l_ok = asm.new_label();
                let l_done = asm.new_label();

                self.emit_is_error_sentinel(obj_reg, l_ok, asm);
                let prev_err_binding = if let Some(ev) = err_var {
                    let err_reg = self.alloc_reg();
                    asm.emit(Insn::MoveObject {
                        dst: err_reg,
                        src: obj_reg,
                    });
                    asm.emit(Insn::CheckCast {
                        reg: err_reg,
                        type_desc: "Ljava/lang/String;".to_string(),
                    });
                    self.set_reg_desc(err_reg, "Ljava/lang/String;");
                    let prev_r = self.var_map.insert(ev.clone(), err_reg);
                    let prev_t = self.var_types.insert(ev.clone(), Type::Str);
                    Some((ev.clone(), prev_r, prev_t))
                } else {
                    None
                };

                let fb_raw = self.compile_expr_expected(fallback, Some(&res_desc), asm)?;
                let fb_val = self.coerce_reg(fb_raw, &res_desc, asm);
                if fb_val != dst {
                    if is_wide_desc(&res_desc) {
                        asm.emit(Insn::MoveWide { dst, src: fb_val });
                    } else if is_ref_desc(&res_desc) {
                        asm.emit(Insn::MoveObject { dst, src: fb_val });
                    } else {
                        asm.emit(Insn::Move { dst, src: fb_val });
                    }
                }
                if let Some((ev, prev_r, prev_t)) = prev_err_binding {
                    if let Some(r) = prev_r {
                        self.var_map.insert(ev.clone(), r);
                    } else {
                        self.var_map.remove(&ev);
                    }
                    if let Some(t) = prev_t {
                        self.var_types.insert(ev, t);
                    } else {
                        self.var_types.remove(&ev);
                    }
                }
                asm.jump(l_done);

                asm.bind_label(l_ok);
                self.temp_reg = saved_temp;
                let ok_val = self.coerce_reg(obj_reg, &res_desc, asm);
                if ok_val != dst {
                    if is_wide_desc(&res_desc) {
                        asm.emit(Insn::MoveWide { dst, src: ok_val });
                    } else if is_ref_desc(&res_desc) {
                        asm.emit(Insn::MoveObject { dst, src: ok_val });
                    } else {
                        asm.emit(Insn::Move { dst, src: ok_val });
                    }
                }
                asm.bind_label(l_done);
                self.temp_reg = saved_temp;
                Ok(dst)
            }
            Expr::ComptimeFieldAccess { field_var, .. } => Err(format!(
                "Dynamic comptime field access '.[{}]' can only be used inside 'comptime for {} in fieldsOf(...):'",
                field_var, field_var
            )),
            Expr::Error(err_name) => {
                let dst = self.alloc_reg();
                asm.emit(Insn::ConstString {
                    reg: dst,
                    string: format!("error.{}", err_name),
                });
                self.set_reg_desc(dst, "Ljava/lang/String;");
                Ok(dst)
            }
        }
    }

    fn infer_try_unwrapped_desc(&mut self, expr: &Expr) -> String {
        if let Expr::Call { callee, .. } = expr {
            let ret_ty = match &**callee {
                Expr::Ident(fn_name) => self
                    .all_method_ret_types
                    .get(&(self.class_name.clone(), fn_name.clone()))
                    .cloned(),
                Expr::MemberAccess { object, member } => {
                    let owner_desc = if let Some(cls_internal) = self.resolve_class_path(object) {
                        format!("L{};", cls_internal)
                    } else if let Some(vdesc) = self.resolve_value_struct_desc(object) {
                        vdesc
                    } else {
                        self.infer_expr_desc(object)
                    };
                    self.all_method_ret_types
                        .get(&(owner_desc, member.clone()))
                        .cloned()
                }
                _ => None,
            };
            if let Some(Type::TypedErrorUnion(ok_ty, _) | Type::ErrorUnion(ok_ty)) = ret_ty {
                return self.resolve_type_desc(&ok_ty);
            }
        }
        "Ljava/lang/Object;".to_string()
    }

    fn emit_is_error_sentinel(&mut self, obj_reg: u8, l_is_ok: usize, asm: &mut CodeAsm) {
        let is_str = self.alloc_reg();
        self.set_reg_desc(is_str, "Z");
        asm.emit(Insn::InstanceOf {
            dst: is_str,
            obj: obj_reg,
            type_desc: "Ljava/lang/String;".to_string(),
        });
        asm.branch_if_eqz(is_str, l_is_ok);

        let str_reg = self.alloc_reg();
        asm.emit(Insn::MoveObject {
            dst: str_reg,
            src: obj_reg,
        });
        asm.emit(Insn::CheckCast {
            reg: str_reg,
            type_desc: "Ljava/lang/String;".to_string(),
        });
        self.set_reg_desc(str_reg, "Ljava/lang/String;");

        let pref_reg = self.alloc_reg();
        asm.emit(Insn::ConstString {
            reg: pref_reg,
            string: "error.".to_string(),
        });
        self.set_reg_desc(pref_reg, "Ljava/lang/String;");
        self.max_outs_size = self.max_outs_size.max(2);
        asm.emit(Insn::InvokeVirtual {
            class_desc: "Ljava/lang/String;".to_string(),
            name: "startsWith".to_string(),
            return_type: "Z".to_string(),
            params: vec!["Ljava/lang/String;".to_string()],
            args: vec![str_reg, pref_reg],
        });
        asm.emit(Insn::MoveResult { dst: is_str });
        asm.branch_if_eqz(is_str, l_is_ok);
    }

    fn is_known_synvra_class(&self, desc: &str) -> bool {
        let internal = desc
            .strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or("");
        !internal.is_empty()
            && (self.type_decls.contains_key(internal)
                || self.module_classes.values().any(|v| v == internal))
    }

    fn check_method_annotations(&self, owner_desc: &str, name: &str) -> Result<(), String> {
        let key = (owner_desc.to_string(), name.to_string());
        if let Some(reason) = self.deleted_methods.get(&key) {
            return Err(format!(
                "Cannot call @delete method '{}.{}': {}",
                owner_desc, name, reason
            ));
        }
        Ok(())
    }

    fn emit_binary_op_regs(
        &mut self,
        op: &BinaryOp,
        raw_left: u8,
        left_desc: &str,
        raw_right: u8,
        right_desc: &str,
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        let is_bit_or_shift = matches!(
            op,
            BinaryOp::And | BinaryOp::Or | BinaryOp::Xor | BinaryOp::Shl | BinaryOp::Shr | BinaryOp::Ushr
        );
        let is_shift = matches!(op, BinaryOp::Shl | BinaryOp::Shr | BinaryOp::Ushr);
        let is_double = !is_bit_or_shift && (left_desc == "D" || right_desc == "D");
        let is_float = !is_bit_or_shift && !is_double && (left_desc == "F" || right_desc == "F");
        let is_long = !is_double && !is_float && (left_desc == "J" || (!is_shift && right_desc == "J"));

        let res_desc = if is_double {
            "D"
        } else if is_float {
            "F"
        } else if is_long {
            "J"
        } else {
            "I"
        };

        let (r_left, r_right) = if is_shift {
            (
                self.coerce_reg(raw_left, res_desc, asm),
                self.coerce_reg(raw_right, "I", asm),
            )
        } else {
            (
                self.coerce_reg(raw_left, res_desc, asm),
                self.coerce_reg(raw_right, res_desc, asm),
            )
        };

        let dst = self.alloc_reg_desc(res_desc);
        self.set_reg_desc(dst, res_desc);
        let insn = match (op, res_desc) {
            (BinaryOp::Sub, "D") => Insn::SubDouble { dst, src1: r_left, src2: r_right },
            (BinaryOp::Sub, "F") => Insn::SubFloat { dst, src1: r_left, src2: r_right },
            (BinaryOp::Sub, "J") => Insn::SubLong { dst, src1: r_left, src2: r_right },
            (BinaryOp::Sub, _) => Insn::SubInt { dst, src1: r_left, src2: r_right },
            (BinaryOp::Mul, "D") => Insn::MulDouble { dst, src1: r_left, src2: r_right },
            (BinaryOp::Mul, "F") => Insn::MulFloat { dst, src1: r_left, src2: r_right },
            (BinaryOp::Mul, "J") => Insn::MulLong { dst, src1: r_left, src2: r_right },
            (BinaryOp::Mul, _) => Insn::MulInt { dst, src1: r_left, src2: r_right },
            (BinaryOp::Div, "D") => Insn::DivDouble { dst, src1: r_left, src2: r_right },
            (BinaryOp::Div, "F") => Insn::DivFloat { dst, src1: r_left, src2: r_right },
            (BinaryOp::Div, "J") => Insn::DivLong { dst, src1: r_left, src2: r_right },
            (BinaryOp::Div, _) => Insn::DivInt { dst, src1: r_left, src2: r_right },
            (BinaryOp::Mod, "D") => Insn::RemDouble { dst, src1: r_left, src2: r_right },
            (BinaryOp::Mod, "F") => Insn::RemFloat { dst, src1: r_left, src2: r_right },
            (BinaryOp::Mod, "J") => Insn::RemLong { dst, src1: r_left, src2: r_right },
            (BinaryOp::Mod, _) => Insn::RemInt { dst, src1: r_left, src2: r_right },
            (BinaryOp::And, "J") => Insn::AndLong { dst, src1: r_left, src2: r_right },
            (BinaryOp::And, _) => Insn::AndInt { dst, src1: r_left, src2: r_right },
            (BinaryOp::Or, "J") => Insn::OrLong { dst, src1: r_left, src2: r_right },
            (BinaryOp::Or, _) => Insn::OrInt { dst, src1: r_left, src2: r_right },
            (BinaryOp::Xor, "J") => Insn::XorLong { dst, src1: r_left, src2: r_right },
            (BinaryOp::Xor, _) => Insn::XorInt { dst, src1: r_left, src2: r_right },
            (BinaryOp::Shl, "J") => Insn::ShlLong { dst, src1: r_left, src2: r_right },
            (BinaryOp::Shl, _) => Insn::ShlInt { dst, src1: r_left, src2: r_right },
            (BinaryOp::Shr, "J") => Insn::ShrLong { dst, src1: r_left, src2: r_right },
            (BinaryOp::Shr, _) => Insn::ShrInt { dst, src1: r_left, src2: r_right },
            (BinaryOp::Ushr, "J") => Insn::UshrLong { dst, src1: r_left, src2: r_right },
            (BinaryOp::Ushr, _) => Insn::UshrInt { dst, src1: r_left, src2: r_right },
            _ => unreachable!(),
        };
        asm.emit(insn);
        Ok(dst)
    }

    /// Flattens left-associative `+` chains into a single `StringBuilder` once a `String` appears,
    /// keeping register usage O(1) across arbitrarily long concatenations.
    fn compile_add_chain(&mut self, expr: &Expr, asm: &mut CodeAsm) -> Result<u8, String> {
        let mut terms = Vec::new();
        collect_left_add_terms(expr, &mut terms);

        let base_temp = self.temp_reg;
        let mut acc_reg = self.compile_expr(terms[0], asm)?;
        let mut acc_desc = self.reg_desc(acc_reg);
        let mut sb_reg: Option<u8> = None;

        if acc_desc == "Ljava/lang/String;" && terms.len() > 1 {
            let sb = self.alloc_reg();
            self.emit_sb_init(sb, asm);
            self.emit_sb_append(sb, acc_reg, &acc_desc, asm);
            sb_reg = Some(sb);
            self.temp_reg = sb + 1;
        }

        for term in &terms[1..] {
            if sb_reg.is_none() && acc_desc == "I" {
                if let Expr::Literal(Literal::Int(c)) = term {
                    if *c == 0 {
                        continue;
                    }
                    if *c >= i8::MIN as i64 && *c <= i8::MAX as i64 {
                        let sum = self.alloc_reg();
                        asm.emit(Insn::AddIntLit8 {
                            dst: sum,
                            src: acc_reg,
                            lit: *c as i8,
                        });
                        if sum != base_temp {
                            asm.emit(Insn::Move {
                                dst: base_temp,
                                src: sum,
                            });
                        }
                        self.set_reg_desc(base_temp, "I");
                        acc_reg = base_temp;
                        self.temp_reg = base_temp + 1;
                        continue;
                    }
                }
            }
            let rhs = self.compile_expr(term, asm)?;
            let rhs_desc = self.reg_desc(rhs);
            if let Some(sb) = sb_reg {
                self.emit_sb_append(sb, rhs, &rhs_desc, asm);
                self.temp_reg = sb + 1;
            } else if rhs_desc == "Ljava/lang/String;" {
                let sb = self.alloc_reg();
                self.emit_sb_init(sb, asm);
                self.emit_sb_append(sb, acc_reg, &acc_desc, asm);
                self.emit_sb_append(sb, rhs, &rhs_desc, asm);
                sb_reg = Some(sb);
                self.temp_reg = sb + 1;
            } else {
                let next_desc = if acc_desc == "D" || rhs_desc == "D" {
                    "D"
                } else if acc_desc == "F" || rhs_desc == "F" {
                    "F"
                } else if acc_desc == "J" || rhs_desc == "J" {
                    "J"
                } else {
                    "I"
                };
                let lhs = self.coerce_reg(acc_reg, next_desc, asm);
                let r = self.coerce_reg(rhs, next_desc, asm);
                let sum = self.alloc_reg_desc(next_desc);
                asm.emit(match next_desc {
                    "D" => Insn::AddDouble { dst: sum, src1: lhs, src2: r },
                    "F" => Insn::AddFloat { dst: sum, src1: lhs, src2: r },
                    "J" => Insn::AddLong { dst: sum, src1: lhs, src2: r },
                    _ => Insn::AddInt { dst: sum, src1: lhs, src2: r },
                });
                let wide = is_wide_desc(next_desc);
                if sum != base_temp {
                    if wide {
                        asm.emit(Insn::MoveWide { dst: base_temp, src: sum });
                    } else {
                        asm.emit(Insn::Move { dst: base_temp, src: sum });
                    }
                }
                let need_max = base_temp + if wide { 2 } else { 1 };
                if need_max > self.max_reg {
                    self.max_reg = need_max;
                }
                self.set_reg_desc(base_temp, next_desc);
                acc_reg = base_temp;
                acc_desc = next_desc.to_string();
                self.temp_reg = need_max;
            }
        }

        if let Some(sb) = sb_reg {
            let dst = self.alloc_reg();
            asm.emit(Insn::InvokeVirtual {
                class_desc: "Ljava/lang/StringBuilder;".to_string(),
                name: "toString".to_string(),
                return_type: "Ljava/lang/String;".to_string(),
                params: vec![],
                args: vec![sb],
            });
            asm.emit(Insn::MoveResultObject { dst });
            self.set_reg_desc(dst, "Ljava/lang/String;");
            Ok(dst)
        } else {
            Ok(acc_reg)
        }
    }

    fn emit_sb_init(&mut self, sb: u8, asm: &mut CodeAsm) {
        let sb_desc = "Ljava/lang/StringBuilder;";
        asm.emit(Insn::NewInstance {
            reg: sb,
            type_desc: sb_desc.to_string(),
        });
        self.set_reg_desc(sb, sb_desc);
        self.max_outs_size = self.max_outs_size.max(2);
        asm.emit(Insn::InvokeDirect {
            class_desc: sb_desc.to_string(),
            name: "<init>".to_string(),
            return_type: "V".to_string(),
            params: vec![],
            args: vec![sb],
        });
    }

    fn emit_sb_append(&mut self, sb: u8, reg: u8, desc: &str, asm: &mut CodeAsm) {
        let sb_desc = "Ljava/lang/StringBuilder;";
        let append_param = match desc {
            "Ljava/lang/String;" => "Ljava/lang/String;",
            "I" => "I",
            "F" => "F",
            "Z" => "Z",
            "J" => "J",
            "D" => "D",
            _ if is_ref_desc(desc) => "Ljava/lang/Object;",
            _ => "I",
        };
        let invoke_args = if is_wide_desc(append_param) {
            self.max_outs_size = self.max_outs_size.max(3);
            vec![sb, reg, reg + 1]
        } else {
            self.max_outs_size = self.max_outs_size.max(2);
            vec![sb, reg]
        };
        asm.emit(Insn::InvokeVirtual {
            class_desc: sb_desc.to_string(),
            name: "append".to_string(),
            return_type: sb_desc.to_string(),
            params: vec![append_param.to_string()],
            args: invoke_args,
        });
    }

    fn emit_const_int_into(&self, reg: u8, val: i32, asm: &mut CodeAsm) {
        if (-8..=7).contains(&val) {
            asm.emit(Insn::Const4 {
                reg,
                val: val as i8,
            });
        } else if (-32768..=32767).contains(&val) {
            asm.emit(Insn::Const16 {
                reg,
                val: val as i16,
            });
        } else {
            asm.emit(Insn::Const { reg, val });
        }
    }

    fn emit_const_int(&mut self, val: i32, asm: &mut CodeAsm) -> u8 {
        let reg = self.alloc_reg();
        self.set_reg_desc(reg, "I");
        self.emit_const_int_into(reg, val, asm);
        reg
    }

    /// Allocates and initializes an array literal (`[I`, `[F`, `[T`, or `[Ljava/lang/Object;`).
    fn compile_array_lit(
        &mut self,
        elems: &[Expr],
        force_object_array: bool,
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        let mut compiled = Vec::with_capacity(elems.len());
        for el in elems {
            let r = self.compile_expr(el, asm)?;
            let d = self.reg_desc(r);
            compiled.push((r, d));
        }

        let (arr_desc, store_as_ref) = if force_object_array || compiled.is_empty() {
            ("[Ljava/lang/Object;".to_string(), true)
        } else if compiled.iter().all(|(_, d)| d == "I") {
            ("[I".to_string(), false)
        } else if compiled
            .iter()
            .all(|(_, d)| d == "I" || d == "F")
            && compiled.iter().any(|(_, d)| d == "F")
        {
            ("[F".to_string(), false)
        } else {
            let first = &compiled[0].1;
            if is_ref_desc(first) && compiled.iter().all(|(_, d)| d == first) {
                (format!("[{}", first), true)
            } else {
                // Heterogeneous elements or primitives like Z (which lack aput-boolean) use Object[].
                ("[Ljava/lang/Object;".to_string(), true)
            }
        };

        let len_reg = self.emit_const_int(compiled.len() as i32, asm);
        let arr_reg = self.alloc_reg();
        asm.emit(Insn::NewArray {
            dst: arr_reg,
            size_reg: len_reg,
            type_desc: arr_desc.clone(),
        });
        self.set_reg_desc(arr_reg, &arr_desc);

        // Reuse `len_reg` as the array index register across elements.
        let idx_reg = len_reg;
        for (i, (val_reg, val_desc)) in compiled.into_iter().enumerate() {
            if store_as_ref {
                let put_reg = self.ensure_boxed(val_reg, &val_desc, asm);
                self.emit_const_int_into(idx_reg, i as i32, asm);
                asm.emit(Insn::AputObject {
                    src: put_reg,
                    array: arr_reg,
                    index: idx_reg,
                });
            } else {
                let elem_desc = arr_desc.strip_prefix('[').unwrap_or("I");
                let put_reg = self.coerce_reg(val_reg, elem_desc, asm);
                self.emit_const_int_into(idx_reg, i as i32, asm);
                emit_aput(asm, put_reg, arr_reg, idx_reg, elem_desc);
            }
        }
        Ok(arr_reg)
    }

    /// Unboxes `obj_reg` (`Object` / boxed wrapper) into primitive register `dst` of `prim_desc`.
    fn emit_unbox_into(&mut self, obj_reg: u8, prim_desc: &str, dst: u8, asm: &mut CodeAsm) {
        let tmp = self.alloc_reg();
        asm.emit(Insn::MoveObject { dst: tmp, src: obj_reg });
        self.max_outs_size = self.max_outs_size.max(1);
        match prim_desc {
            "Z" => {
                asm.emit(Insn::CheckCast {
                    reg: tmp,
                    type_desc: "Ljava/lang/Boolean;".to_string(),
                });
                asm.emit(Insn::InvokeVirtual {
                    class_desc: "Ljava/lang/Boolean;".to_string(),
                    name: "booleanValue".to_string(),
                    return_type: "Z".to_string(),
                    params: vec![],
                    args: vec![tmp],
                });
                asm.emit(Insn::MoveResult { dst });
            }
            "J" => {
                asm.emit(Insn::CheckCast {
                    reg: tmp,
                    type_desc: "Ljava/lang/Number;".to_string(),
                });
                asm.emit(Insn::InvokeVirtual {
                    class_desc: "Ljava/lang/Number;".to_string(),
                    name: "longValue".to_string(),
                    return_type: "J".to_string(),
                    params: vec![],
                    args: vec![tmp],
                });
                asm.emit(Insn::MoveResultWide { dst });
            }
            "D" => {
                asm.emit(Insn::CheckCast {
                    reg: tmp,
                    type_desc: "Ljava/lang/Number;".to_string(),
                });
                asm.emit(Insn::InvokeVirtual {
                    class_desc: "Ljava/lang/Number;".to_string(),
                    name: "doubleValue".to_string(),
                    return_type: "D".to_string(),
                    params: vec![],
                    args: vec![tmp],
                });
                asm.emit(Insn::MoveResultWide { dst });
            }
            "F" => {
                asm.emit(Insn::CheckCast {
                    reg: tmp,
                    type_desc: "Ljava/lang/Number;".to_string(),
                });
                asm.emit(Insn::InvokeVirtual {
                    class_desc: "Ljava/lang/Number;".to_string(),
                    name: "floatValue".to_string(),
                    return_type: "F".to_string(),
                    params: vec![],
                    args: vec![tmp],
                });
                asm.emit(Insn::MoveResult { dst });
            }
            _ => {
                asm.emit(Insn::CheckCast {
                    reg: tmp,
                    type_desc: "Ljava/lang/Number;".to_string(),
                });
                asm.emit(Insn::InvokeVirtual {
                    class_desc: "Ljava/lang/Number;".to_string(),
                    name: "intValue".to_string(),
                    return_type: "I".to_string(),
                    params: vec![],
                    args: vec![tmp],
                });
                asm.emit(Insn::MoveResult { dst });
            }
        }
        self.set_reg_desc(dst, prim_desc);
    }

    /// Emits type conversions: `check-cast`, primitive boxing/coercion, and `Number`/`Boolean` unboxing.
    fn compile_cast(
        &mut self,
        expr: &Expr,
        target: &Type,
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        let target_desc = self.resolve_type_desc(target);
        let src_reg = self.compile_expr_expected(expr, Some(&target_desc), asm)?;
        let src_desc = self.reg_desc(src_reg);
        if src_desc == target_desc {
            return Ok(src_reg);
        }

        if !is_ref_desc(&src_desc) && is_ref_desc(&target_desc) {
            let boxed = self.ensure_boxed(src_reg, &src_desc, asm);
            let boxed_desc = self.reg_desc(boxed);
            if target_desc != "Ljava/lang/Object;" && target_desc != boxed_desc {
                asm.emit(Insn::CheckCast {
                    reg: boxed,
                    type_desc: target_desc.clone(),
                });
                self.set_reg_desc(boxed, &target_desc);
            }
            return Ok(boxed);
        }

        if is_ref_desc(&src_desc) && !is_ref_desc(&target_desc) {
            let dst = self.alloc_reg_desc(&target_desc);
            self.emit_unbox_into(src_reg, &target_desc, dst, asm);
            return Ok(dst);
        }

        if !is_ref_desc(&src_desc) && !is_ref_desc(&target_desc) {
            return Ok(self.coerce_reg(src_reg, &target_desc, asm));
        }

        let dst = self.alloc_reg();
        asm.emit(Insn::MoveObject { dst, src: src_reg });
        if target_desc != "Ljava/lang/Object;" {
            asm.emit(Insn::CheckCast {
                reg: dst,
                type_desc: target_desc.clone(),
            });
        }
        self.set_reg_desc(dst, &target_desc);
        Ok(dst)
    }

    /// Compiles call arguments, coercing array literals, primitive `I -> F/J/D`, and `Object` boxing where expected.
    fn compile_call_args(
        &mut self,
        args: &[Expr],
        expected_params: Option<&[&str]>,
        asm: &mut CodeAsm,
    ) -> Result<(Vec<u8>, Vec<String>), String> {
        let mut arg_regs = Vec::with_capacity(args.len());
        let mut arg_descs = Vec::with_capacity(args.len());
        for (idx, arg) in args.iter().enumerate() {
            let expected = expected_params.and_then(|p| p.get(idx).copied());
            let mut reg = match arg {
                Expr::ArrayLit(elems) if expected == Some("[Ljava/lang/Object;") => {
                    self.compile_array_lit(elems, true, asm)?
                }
                _ => self.compile_expr_expected(arg, expected, asm)?,
            };
            if let Some(exp) = expected {
                reg = self.coerce_reg(reg, exp, asm);
            }
            let desc = self.reg_desc(reg);
            arg_regs.push(reg);
            arg_descs.push(desc);
        }
        Ok((arg_regs, arg_descs))
    }

    fn compile_string_interp(
        &mut self,
        parts: &[StringPart],
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        if parts.is_empty() {
            let r = self.alloc_reg();
            self.set_reg_desc(r, "Ljava/lang/String;");
            asm.emit(Insn::ConstString {
                reg: r,
                string: String::new(),
            });
            return Ok(r);
        }
        if parts.len() == 1 {
            if let StringPart::Literal(s) = &parts[0] {
                let r = self.alloc_reg();
                self.set_reg_desc(r, "Ljava/lang/String;");
                asm.emit(Insn::ConstString {
                    reg: r,
                    string: s.clone(),
                });
                return Ok(r);
            }
        }
        let sb = self.alloc_reg();
        self.emit_sb_init(sb, asm);
        self.temp_reg = sb + 1;
        for part in parts {
            match part {
                StringPart::Literal(s) => {
                    if !s.is_empty() {
                        let lr = self.alloc_reg();
                        asm.emit(Insn::ConstString {
                            reg: lr,
                            string: s.clone(),
                        });
                        self.set_reg_desc(lr, "Ljava/lang/String;");
                        self.emit_sb_append(sb, lr, "Ljava/lang/String;", asm);
                        self.temp_reg = sb + 1;
                    }
                }
                StringPart::Expr(e) => {
                    let er = self.compile_expr(e, asm)?;
                    let edesc = self.reg_desc(er);
                    self.emit_sb_append(sb, er, &edesc, asm);
                    self.temp_reg = sb + 1;
                }
            }
        }
        let dst = self.alloc_reg();
        asm.emit(Insn::InvokeVirtual {
            class_desc: "Ljava/lang/StringBuilder;".to_string(),
            name: "toString".to_string(),
            return_type: "Ljava/lang/String;".to_string(),
            params: vec![],
            args: vec![sb],
        });
        asm.emit(Insn::MoveResultObject { dst });
        self.set_reg_desc(dst, "Ljava/lang/String;");
        Ok(dst)
    }

    fn emit_member_access_on_obj(
        &mut self,
        obj_reg: u8,
        member: &str,
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        let obj_desc = self.reg_desc(obj_reg);

        if !is_ref_desc(&obj_desc) {
            // Zero-allocation value struct: wrapped single primitive field access returns self
            return Ok(obj_reg);
        }

        if member == "length" && obj_desc.starts_with('[') {
            let dst = self.alloc_reg();
            asm.emit(Insn::ArrayLength {
                dst,
                array: obj_reg,
            });
            self.set_reg_desc(dst, "I");
            return Ok(dst);
        }

        if obj_desc == "Lsynvra/hook/MethodHookParam;" {
            if let Some(fdesc) = method_hook_param_field_desc(member) {
                let dst = self.alloc_reg();
                asm.emit(make_iget(dst, obj_reg, &obj_desc, member, fdesc));
                self.set_reg_desc(dst, fdesc);
                return Ok(dst);
            }
        } else if obj_desc == "Lsynvra/hook/HookEntry;" {
            if let Some(fdesc) = hook_entry_field_desc(member) {
                let dst = self.alloc_reg();
                asm.emit(make_iget(dst, obj_reg, &obj_desc, member, fdesc));
                self.set_reg_desc(dst, fdesc);
                return Ok(dst);
            }
        }

        let type_internal = obj_desc
            .strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or("");
        if let Some(prop) = self.all_properties.get(&(obj_desc.clone(), member.to_string())).cloned() {
            let ret_desc = self.resolve_type_desc(&prop.prop_type);
            return if prop.is_static {
                self.emit_invoke_and_move(
                    InvokeKind::Static,
                    &obj_desc,
                    &prop.getter_name,
                    &ret_desc,
                    &[],
                    vec![],
                    asm,
                )
            } else {
                self.emit_invoke_and_move(
                    InvokeKind::Virtual,
                    &obj_desc,
                    &prop.getter_name,
                    &ret_desc,
                    &[],
                    vec![obj_reg],
                    asm,
                )
            };
        }
        if let Some(td) = self.type_decls.get(type_internal).cloned() {
            if let Some(f) = td.fields.iter().find(|f| f.name == *member && !f.is_static) {
                let fdesc = self.resolve_field_desc(f);
                let dst = self.alloc_reg_desc(&fdesc);
                asm.emit(make_iget(dst, obj_reg, &obj_desc, member, &fdesc));
                self.set_reg_desc(dst, &fdesc);
                return Ok(dst);
            }
        }

        if let Some((owner_desc, field)) = self
            .sdk
            .as_mut()
            .and_then(|sdk| sdk.resolve_field(&obj_desc, member))
        {
            if !field.is_private && !field.is_static {
                let dst = self.alloc_reg_desc(&field.descriptor);
                asm.emit(make_iget(
                    dst,
                    obj_reg,
                    &owner_desc,
                    member,
                    &field.descriptor,
                ));
                self.set_reg_desc(dst, &field.descriptor);
                return Ok(dst);
            }
        }

        if let Some(ext) = self.find_extension_method(&obj_desc, member, 0) {
            let res = self.emit_invoke_and_move(
                InvokeKind::Static,
                &ext.host_class_desc,
                &ext.method_name,
                &ext.ret_desc,
                &ext.param_descs,
                vec![obj_reg],
                asm,
            )?;
            return Ok(res);
        }

        // Invasive fallback ("dirty hook"): read hidden/private field via SynvraBridge.getField
        self.uses_bridge = true;
        let name_reg = self.alloc_reg();
        asm.emit(Insn::ConstString {
            reg: name_reg,
            string: member.to_string(),
        });
        self.max_outs_size = self.max_outs_size.max(2);
        asm.emit(Insn::InvokeStatic {
            class_desc: "Lsynvra/hook/SynvraBridge;".to_string(),
            name: "getField".to_string(),
            return_type: "Ljava/lang/Object;".to_string(),
            params: vec![
                "Ljava/lang/Object;".to_string(),
                "Ljava/lang/String;".to_string(),
            ],
            args: vec![obj_reg, name_reg],
        });
        let dst = self.alloc_reg();
        asm.emit(Insn::MoveResultObject { dst });
        self.set_reg_desc(dst, "Ljava/lang/Object;");
        Ok(dst)
    }

    fn emit_direct_constructor_call(
        &mut self,
        cls_internal: &str,
        args: &[Expr],
        explicit_params: Option<Vec<String>>,
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        if let Some(td) = self.type_decls.get(cls_internal).cloned() {
            if td.kind == TypeDeclKind::Struct && td.is_value && td.fields.len() == 1 && args.len() == 1 {
                let fdesc = self.resolve_field_desc(&td.fields[0]);
                let val_reg = self.compile_expr_expected(&args[0], Some(&fdesc), asm)?;
                let coerced = self.coerce_reg(val_reg, &fdesc, asm);
                return Ok(coerced);
            }
            if Self::is_packed_pair_value_struct(&td) && args.len() <= 2 {
                let d0 = self.resolve_field_desc(&td.fields[0]);
                let d1 = self.resolve_field_desc(&td.fields[1]);
                let r0 = if !args.is_empty() {
                    let raw = self.compile_expr_expected(&args[0], Some(&d0), asm)?;
                    self.coerce_reg(raw, &d0, asm)
                } else if let Some(def) = &td.fields[0].default_value {
                    let raw = self.compile_expr_expected(def, Some(&d0), asm)?;
                    self.coerce_reg(raw, &d0, asm)
                } else {
                    self.emit_const_int(0, asm)
                };
                let r1 = if args.len() >= 2 {
                    let raw = self.compile_expr_expected(&args[1], Some(&d1), asm)?;
                    self.coerce_reg(raw, &d1, asm)
                } else if let Some(def) = &td.fields[1].default_value {
                    let raw = self.compile_expr_expected(def, Some(&d1), asm)?;
                    self.coerce_reg(raw, &d1, asm)
                } else {
                    self.emit_const_int(0, asm)
                };
                return self.emit_pack_value_pair(r0, &d0, r1, &d1, asm);
            }
        }
        let desc = format!("L{};", cls_internal);
        let resolved_explicit = explicit_params.or_else(|| self.find_class_ctor(cls_internal, args.len()));
        let expected_refs: Option<Vec<&str>> = resolved_explicit
            .as_ref()
            .map(|ps| ps.iter().map(String::as_str).collect());
        let (mut arg_regs, mut arg_descs) =
            self.compile_call_args(args, expected_refs.as_deref(), asm)?;

        let params = if let Some(ps) = resolved_explicit {
            ps
        } else {
            self.sdk
                .as_mut()
                .and_then(|sdk| sdk.resolve_method(cls_internal, "<init>", &arg_descs))
                .map(|(_, _, sig)| sig.params)
                .unwrap_or_else(|| arg_descs.clone())
        };

        self.coerce_regs_to_params(&mut arg_regs, &mut arg_descs, &params, asm);

        let instance_reg = self.alloc_reg();
        self.set_reg_desc(instance_reg, &desc);
        asm.emit(Insn::NewInstance {
            reg: instance_reg,
            type_desc: desc.clone(),
        });

        let mut init_args = Vec::with_capacity(1 + arg_regs.len());
        init_args.push(instance_reg);
        init_args.extend(arg_regs);
        self.emit_invoke_and_move(
            InvokeKind::Direct,
            &desc,
            "<init>",
            "V",
            &params,
            init_args,
            asm,
        )?;
        Ok(instance_reg)
    }

    fn emit_instance_call_on_obj(
        &mut self,
        obj_reg: u8,
        member: &str,
        args: &[Expr],
        asm: &mut CodeAsm,
    ) -> Result<(u8, String), String> {
        let obj_desc = self.reg_desc(obj_reg);

        if obj_desc == "Lsynvra/hook/MethodHookParam;" {
            let sig = method_hook_param_method_sig(member);
            let expected = sig.as_ref().map(|(_, p)| p.as_slice());
            let (arg_regs, arg_descs) = self.compile_call_args(args, expected, asm)?;
            let mut call_args = vec![obj_reg];
            call_args.extend(arg_regs);
            let (ret, params) = match sig {
                Some((r, p)) => (r, p.into_iter().map(str::to_string).collect()),
                None => ("V", arg_descs),
            };
            let res = self.emit_invoke_and_move(
                InvokeKind::Virtual,
                &obj_desc,
                member,
                ret,
                &params,
                call_args,
                asm,
            )?;
            return Ok((res, ret.to_string()));
        }

        if let Some(m) = self.find_module_method(&obj_desc, member, args.len()) {
            self.check_method_annotations(&obj_desc, member)?;
            let exp_refs: Vec<&str> = m.param_descs.iter().map(String::as_str).collect();
            let (arg_regs, _) = self.compile_call_args(args, Some(&exp_refs), asm)?;
            let (kind, call_args) = if m.is_static {
                (InvokeKind::Static, arg_regs)
            } else {
                let mut v = vec![obj_reg];
                v.extend(arg_regs);
                (InvokeKind::Virtual, v)
            };
            let res = self.emit_invoke_and_move(
                kind,
                &obj_desc,
                member,
                &m.ret_desc,
                &m.param_descs,
                call_args,
                asm,
            )?;
            return Ok((res, m.ret_desc));
        }

        let (mut arg_regs, mut arg_descs) = self.compile_call_args(args, None, asm)?;

        if let Some((owner_desc, is_iface, sig)) = self
            .sdk
            .as_mut()
            .and_then(|sdk| sdk.resolve_method(&obj_desc, member, &arg_descs))
        {
            self.coerce_regs_to_params(&mut arg_regs, &mut arg_descs, &sig.params, asm);
            let mut call_args = vec![obj_reg];
            call_args.extend(arg_regs);
            let kind = if is_iface {
                InvokeKind::Interface
            } else {
                InvokeKind::Virtual
            };
            let res = self.emit_invoke_and_move(
                kind,
                &owner_desc,
                member,
                &sig.return_type,
                &sig.params,
                call_args,
                asm,
            )?;
            return Ok((res, sig.return_type));
        }

        if let Some(ext) = self.find_extension_method(&obj_desc, member, args.len()) {
            self.check_method_annotations(&ext.host_class_desc, &ext.method_name)?;
            let exp_refs: Vec<&str> = ext.param_descs[1..].iter().map(String::as_str).collect();
            let (arg_regs, _) = self.compile_call_args(args, Some(&exp_refs), asm)?;
            let mut call_args = vec![obj_reg];
            call_args.extend(arg_regs);
            let res = self.emit_invoke_and_move(
                InvokeKind::Static,
                &ext.host_class_desc,
                &ext.method_name,
                &ext.ret_desc,
                &ext.param_descs,
                call_args,
                asm,
            )?;
            return Ok((res, ext.ret_desc));
        }

        if self.is_known_synvra_class(&obj_desc)
            && !matches!(
                member,
                "toString" | "equals" | "hashCode" | "getClass" | "wait" | "notify" | "notifyAll"
            )
        {
            return Err(format!(
                "Method '{}' with {} argument(s) not found on Synvra type '{}'",
                member,
                args.len(),
                obj_desc
            ));
        }

        let (effective_obj_reg, effective_obj_desc) = if !is_ref_desc(&obj_desc) {
            let boxed = self.ensure_boxed(obj_reg, &obj_desc, asm);
            let bdesc = self.reg_desc(boxed);
            (boxed, bdesc)
        } else {
            (obj_reg, obj_desc.clone())
        };
        let ret = self.infer_instance_call_desc(&effective_obj_desc, member, args, "V");
        let mut call_args = vec![effective_obj_reg];
        call_args.extend(arg_regs);
        let res = self.emit_invoke_and_move(
            InvokeKind::Virtual,
            &effective_obj_desc,
            member,
            &ret,
            &arg_descs,
            call_args,
            asm,
        )?;
        Ok((res, ret))
    }

    fn compile_call(
        &mut self,
        callee: &Expr,
        args: &[Expr],
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        if let Expr::MemberAccess { object, member } = callee {
            // Special fast-path: `System.out.println(...)`
            if let Expr::MemberAccess {
                object: sys_obj,
                member: out_mem,
            } = &**object
            {
                if let Expr::Ident(sys_name) = &**sys_obj {
                    if sys_name == "System" && out_mem == "out" && member == "println" {
                        return self.compile_print(args, asm);
                    }
                }
            }

            // Static Java / SynvraBridge / Cross-module call
            if let Some(cls_internal) = self.resolve_class_path(object) {
                if cls_internal == "synvra/hook/SynvraBridge" {
                    self.uses_bridge = true;
                    return self.emit_bridge_call(member, args, asm);
                }

                let class_desc = format!("L{};", cls_internal);
                if let Some(inline_fn) = self
                    .inline_funcs
                    .get(&(class_desc.clone(), member.clone(), args.len()))
                    .cloned()
                {
                    self.check_method_annotations(&class_desc, member)?;
                    if let Some(res) = self.try_inline_call(&inline_fn, args, asm) {
                        return res;
                    }
                }
                if let Some(m) = self.find_module_method(&class_desc, member, args.len()) {
                    if m.is_static {
                        self.check_method_annotations(&class_desc, member)?;
                        let exp_refs: Vec<&str> = m.param_descs.iter().map(String::as_str).collect();
                        let (arg_regs, _) = self.compile_call_args(args, Some(&exp_refs), asm)?;
                        return self.emit_invoke_and_move(
                            InvokeKind::Static,
                            &class_desc,
                            member,
                            &m.ret_desc,
                            &m.param_descs,
                            arg_regs,
                            asm,
                        );
                    }
                }

                // Check nested class or package-aliased class constructor (`Outer.Inner(...)`, `gfx.Paint(...)`)
                let nested_ctor = format!("{}${}", cls_internal, member);
                let pkg_ctor = format!("{}/{}", cls_internal, member);
                let has_static_method = self
                    .sdk
                    .as_mut()
                    .and_then(|sdk| {
                        let dummy: Vec<String> = Vec::new();
                        sdk.resolve_method(&cls_internal, member, &dummy)
                    })
                    .is_some();
                if !has_static_method && self.has_known_class(&nested_ctor) {
                    return self.emit_direct_constructor_call(&nested_ctor, args, None, asm);
                }
                if !has_static_method && self.has_known_class(&pkg_ctor) {
                    return self.emit_direct_constructor_call(&pkg_ctor, args, None, asm);
                }

                let (mut arg_regs, mut arg_descs) = self.compile_call_args(args, None, asm)?;

                if let Some((owner_desc, _, sig)) = self
                    .sdk
                    .as_mut()
                    .and_then(|sdk| sdk.resolve_method(&cls_internal, member, &arg_descs))
                {
                    self.coerce_regs_to_params(&mut arg_regs, &mut arg_descs, &sig.params, asm);
                    return self.emit_invoke_and_move(
                        InvokeKind::Static,
                        &owner_desc,
                        member,
                        &sig.return_type,
                        &sig.params,
                        arg_regs,
                        asm,
                    );
                }

                if self.is_known_synvra_class(&class_desc) {
                    return Err(format!(
                        "Static method '{}' with {} argument(s) not found on Synvra type '{}'",
                        member,
                        args.len(),
                        class_desc
                    ));
                }

                let ret = if cls_internal == "android/util/Log" {
                    "I"
                } else {
                    "V"
                };
                return self.emit_invoke_and_move(
                    InvokeKind::Static,
                    &class_desc,
                    member,
                    ret,
                    &arg_descs,
                    arg_regs,
                    asm,
                );
            }

            // Zero-allocation unboxed `value struct` method call -> dispatch to static `<method>$v(raw, args...)`
            if let Some(val_cls_desc) = self.resolve_value_struct_desc(object) {
                let unboxed_name = format!("{}$v", member);
                if let Some(m) = self.find_module_method(&val_cls_desc, &unboxed_name, args.len() + 1) {
                    self.check_method_annotations(&val_cls_desc, member)?;
                    let obj_reg = self.compile_expr_expected(object, m.param_descs.first().map(String::as_str), asm)?;
                    let obj_coerced = self.coerce_reg(obj_reg, &m.param_descs[0], asm);
                    let exp_refs: Vec<&str> = m.param_descs[1..].iter().map(String::as_str).collect();
                    let (arg_regs, _) = self.compile_call_args(args, Some(&exp_refs), asm)?;
                    let mut call_args = Vec::with_capacity(1 + arg_regs.len());
                    call_args.push(obj_coerced);
                    call_args.extend(arg_regs);
                    return self.emit_invoke_and_move(
                        InvokeKind::Static,
                        &val_cls_desc,
                        &unboxed_name,
                        &m.ret_desc,
                        &m.param_descs,
                        call_args,
                        asm,
                    );
                }
                return Err(format!(
                    "Method '{}' with {} argument(s) not found on value struct '{}'",
                    member,
                    args.len(),
                    val_cls_desc
                ));
            }

            // Instance method call on variable/expression
            let obj_reg = self.compile_expr(object, asm)?;
            return Ok(self.emit_instance_call_on_obj(obj_reg, member, args, asm)?.0);
        }

        // Built-in `print(...)` and array allocators
        if let Expr::Ident(fn_name) = callee {
            if fn_name == "print" {
                return self.compile_print(args, asm);
            }
            if matches!(
                fn_name.as_str(),
                "newIntArray" | "newFloatArray" | "newObjectArray"
            ) && args.len() == 1
            {
                let raw_sz = self.compile_expr(&args[0], asm)?;
                let sz_reg = self.coerce_reg(raw_sz, "I", asm);
                let arr_desc = match fn_name.as_str() {
                    "newIntArray" => "[I",
                    "newFloatArray" => "[F",
                    _ => "[Ljava/lang/Object;",
                };
                let dst = self.alloc_reg();
                asm.emit(Insn::NewArray {
                    dst,
                    size_reg: sz_reg,
                    type_desc: arr_desc.to_string(),
                });
                self.set_reg_desc(dst, arr_desc);
                return Ok(dst);
            }
        }

        // Constructor or module function call
        let func_name = match callee {
            Expr::Ident(n) => n.clone(),
            _ => "unknown".to_string(),
        };

        // 1. Same-module / current-class method or function call
        let cls = self.class_name.clone();
        if let Some(inline_fn) = self
            .inline_funcs
            .get(&(cls.clone(), func_name.clone(), args.len()))
            .cloned()
        {
            self.check_method_annotations(&cls, &func_name)?;
            if let Some(res) = self.try_inline_call(&inline_fn, args, asm) {
                return res;
            }
        }
        if let Some(m) = self.find_module_method(&cls, &func_name, args.len()) {
            self.check_method_annotations(&cls, &func_name)?;
            let exp_refs: Vec<&str> = m.param_descs.iter().map(String::as_str).collect();
            let (arg_regs, _) = self.compile_call_args(args, Some(&exp_refs), asm)?;
            if !m.is_static {
                if let Some(&self_reg) = self.var_map.get("self") {
                    let mut call_args = vec![self_reg];
                    call_args.extend(arg_regs);
                    return self.emit_invoke_and_move(
                        InvokeKind::Virtual,
                        &cls,
                        &func_name,
                        &m.ret_desc,
                        &m.param_descs,
                        call_args,
                        asm,
                    );
                }
            }
            return self.emit_invoke_and_move(
                InvokeKind::Static,
                &cls,
                &func_name,
                &m.ret_desc,
                &m.param_descs,
                arg_regs,
                asm,
            );
        }

        // 2. Synvra type (`struct`/`class`/`module`) or imported Java constructor (`StringBuilder()`, `BlurHookBridge()`, etc.)
        if let Some(cls_internal) = self.imports.get(&func_name).cloned() {
            let is_synvra_ctor = self.all_class_ctors.contains_key(&cls_internal);
            let is_java_ctor = !self.type_decls.contains_key(&cls_internal)
                && !self.module_classes.values().any(|v| v == &cls_internal)
                && (self.sdk.as_mut().map_or(false, |s| s.has_class(&cls_internal))
                    || cls_internal.contains('/'));
            if is_synvra_ctor || is_java_ctor {
                return self.emit_direct_constructor_call(&cls_internal, args, None, asm);
            }
        }

        // 2.5. Context block `with <expr>:` instance method call
        if !self.func_sigs.contains_key(&func_name) {
            if let Some(&(recv_reg, _)) = self.with_stack.last() {
                return Ok(self.emit_instance_call_on_obj(recv_reg, &func_name, args, asm)?.0);
            }
        }

        let known_mod_sig = self.func_sigs.get(&func_name).cloned();
        let mod_expected_owned: Option<Vec<&str>> = known_mod_sig
            .as_ref()
            .map(|(_, ps)| ps.iter().map(String::as_str).collect());
        let (arg_regs, arg_descs) =
            self.compile_call_args(args, mod_expected_owned.as_deref(), asm)?;
        let (ret_desc, param_descs) = known_mod_sig.unwrap_or_else(|| ("V".to_string(), arg_descs));
        self.emit_invoke_and_move(
            InvokeKind::Static,
            &cls,
            &func_name,
            &ret_desc,
            &param_descs,
            arg_regs,
            asm,
        )
    }

    fn try_inline_call(
        &mut self,
        inline_fn: &FunctionDef,
        args: &[Expr],
        asm: &mut CodeAsm,
    ) -> Option<Result<u8, String>> {
        if self.inlining_stack.contains(&inline_fn.name)
            || !inline_fn.preconditions.is_empty()
            || !inline_fn.postconditions.is_empty()
            || inline_fn.thread_affinity.is_some()
            || inline_fn.body.is_empty()
        {
            return None;
        }
        // Only inline straight-line bodies: 0..N `Assign` statements followed by `Return` or `Expr`
        let last_idx = inline_fn.body.len() - 1;
        for s in &inline_fn.body[..last_idx] {
            if !matches!(s, Stmt::Assign { .. }) {
                return None;
            }
        }
        let tail_expr = match &inline_fn.body[last_idx] {
            Stmt::Return(Some(e)) | Stmt::Expr(e) => e,
            _ => return None,
        };

        let param_descs: Vec<String> = inline_fn
            .params
            .iter()
            .map(|p| self.resolve_type_desc(&p.param_type))
            .collect();
        let mut assigned_in_body: HashSet<&str> = HashSet::new();
        for s in &inline_fn.body[..last_idx] {
            if let Stmt::Assign { target, .. } = s {
                assigned_in_body.insert(target.as_str());
            }
        }
        let mut saved_consts: Vec<(String, Option<Literal>)> = Vec::new();
        let mut non_const_indices: Vec<usize> = Vec::new();
        let mut non_const_exprs: Vec<Expr> = Vec::new();
        let mut non_const_descs: Vec<&str> = Vec::new();
        for (i, p) in inline_fn.params.iter().enumerate() {
            let pdesc = param_descs[i].as_str();
            let can_const_prop = !assigned_in_body.contains(p.name.as_str())
                && matches!(
                    (&args[i], pdesc),
                    (Expr::Literal(Literal::Int(v)), "I")
                        if *v >= i32::MIN as i64 && *v <= i32::MAX as i64
                );
            if can_const_prop {
                if let Expr::Literal(lit) = &args[i] {
                    let prev_c = self.current_constants.insert(p.name.clone(), lit.clone());
                    saved_consts.push((p.name.clone(), prev_c));
                    continue;
                }
            }
            non_const_indices.push(i);
            non_const_exprs.push(args[i].clone());
            non_const_descs.push(pdesc);
        }

        let (compiled_arg_regs, _) =
            match self.compile_call_args(&non_const_exprs, Some(&non_const_descs), asm) {
                Ok(v) => v,
                Err(e) => {
                    for (name, prev_c) in saved_consts.into_iter().rev() {
                        if let Some(c) = prev_c {
                            self.current_constants.insert(name, c);
                        } else {
                            self.current_constants.remove(&name);
                        }
                    }
                    return Some(Err(e));
                }
            };

        let mut saved_bindings: Vec<(String, Option<u8>, Option<Type>)> = Vec::new();
        for (arg_pos, &i) in non_const_indices.iter().enumerate() {
            let p = &inline_fn.params[i];
            let pdesc = &param_descs[i];
            let slot = self.alloc_reg_desc(pdesc);
            if is_wide_desc(pdesc) {
                asm.emit(Insn::MoveWide {
                    dst: slot,
                    src: compiled_arg_regs[arg_pos],
                });
            } else if is_ref_desc(pdesc) {
                asm.emit(Insn::MoveObject {
                    dst: slot,
                    src: compiled_arg_regs[arg_pos],
                });
            } else {
                asm.emit(Insn::Move {
                    dst: slot,
                    src: compiled_arg_regs[arg_pos],
                });
            }
            self.set_reg_desc(slot, pdesc);
            let prev_reg = self.var_map.insert(p.name.clone(), slot);
            let prev_ty = self.var_types.insert(p.name.clone(), p.param_type.clone());
            saved_bindings.push((p.name.clone(), prev_reg, prev_ty));
        }

        self.inlining_stack.insert(inline_fn.name.clone());
        let mut err: Option<String> = None;
        for s in &inline_fn.body[..last_idx] {
            if let Stmt::Assign {
                target,
                explicit_type,
                value,
            } = s
            {
                let exp_desc = explicit_type
                    .as_ref()
                    .filter(|t| **t != Type::Inferred)
                    .map(|t| self.resolve_type_desc(t));
                match self.compile_expr_expected(value, exp_desc.as_deref(), asm) {
                    Ok(raw) => {
                        let desc = exp_desc.unwrap_or_else(|| self.reg_desc(raw));
                        let coerced = self.coerce_reg(raw, &desc, asm);
                        let slot = self.alloc_reg_desc(&desc);
                        if is_wide_desc(&desc) {
                            asm.emit(Insn::MoveWide {
                                dst: slot,
                                src: coerced,
                            });
                        } else if is_ref_desc(&desc) {
                            asm.emit(Insn::MoveObject {
                                dst: slot,
                                src: coerced,
                            });
                        } else {
                            asm.emit(Insn::Move {
                                dst: slot,
                                src: coerced,
                            });
                        }
                        self.set_reg_desc(slot, &desc);
                        let prev_reg = self.var_map.insert(target.clone(), slot);
                        let prev_ty = explicit_type
                            .as_ref()
                            .and_then(|t| self.var_types.insert(target.clone(), t.clone()));
                        saved_bindings.push((target.clone(), prev_reg, prev_ty));
                    }
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
        }

        let res = if let Some(e) = err {
            Err(e)
        } else {
            match self.compile_expr(tail_expr, asm) {
                Ok(raw) => {
                    if inline_fn.return_type != Type::Void && inline_fn.return_type != Type::Inferred {
                        let rdesc = self.resolve_type_desc(&inline_fn.return_type);
                        Ok(self.coerce_reg(raw, &rdesc, asm))
                    } else {
                        Ok(raw)
                    }
                }
                Err(e) => Err(e),
            }
        };

        self.inlining_stack.remove(&inline_fn.name);
        for (name, prev_c) in saved_consts.into_iter().rev() {
            if let Some(c) = prev_c {
                self.current_constants.insert(name, c);
            } else {
                self.current_constants.remove(&name);
            }
        }
        for (name, prev_reg, prev_ty) in saved_bindings.into_iter().rev() {
            if let Some(r) = prev_reg {
                self.var_map.insert(name.clone(), r);
            } else {
                self.var_map.remove(&name);
            }
            if let Some(t) = prev_ty {
                self.var_types.insert(name, t);
            } else {
                self.var_types.remove(&name);
            }
        }

        Some(res)
    }

    fn eval_comptime_expr(&mut self, expr: &Expr) -> Option<Literal> {
        match expr {
            Expr::Literal(lit) => Some(lit.clone()),
            Expr::Comptime(inner) => self.eval_comptime_expr(inner),
            Expr::Ident(name) => self.current_constants.get(name).cloned(),
            Expr::MemberAccess { object, member } => {
                let cls_internal = self.resolve_class_path(object)?;
                let cls_desc = format!("L{};", cls_internal);
                self.all_module_constants
                    .get(&(cls_desc, member.clone()))
                    .cloned()
            }
            Expr::Unary { op, expr: inner } => match (op, self.eval_comptime_expr(inner)?) {
                (UnaryOp::Neg, Literal::Int(v)) => Some(Literal::Int(v.wrapping_neg())),
                (UnaryOp::Neg, Literal::Float(v)) => Some(Literal::Float(-v)),
                (UnaryOp::Not, Literal::Bool(b)) => Some(Literal::Bool(!b)),
                _ => None,
            },
            Expr::Logical { op, left, right } => match (
                op,
                self.eval_comptime_expr(left)?,
                self.eval_comptime_expr(right)?,
            ) {
                (LogicalOp::And, Literal::Bool(a), Literal::Bool(b)) => Some(Literal::Bool(a && b)),
                (LogicalOp::Or, Literal::Bool(a), Literal::Bool(b)) => Some(Literal::Bool(a || b)),
                _ => None,
            },
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => match self.eval_comptime_expr(cond)? {
                Literal::Bool(true) => self.eval_comptime_expr(then_expr),
                Literal::Bool(false) => self.eval_comptime_expr(else_expr),
                _ => None,
            },
            Expr::Binary { op, left, right } => {
                let l = self.eval_comptime_expr(left)?;
                let r = self.eval_comptime_expr(right)?;
                match (l, r) {
                    (Literal::Int(a), Literal::Int(b)) => {
                        // Unified bit-width rules across DEX, Native AOT, and comptime:
                        // If both operands fit in i32, use 32-bit two's-complement wrapping arithmetic
                        // (so `comptime (2147483647 + 1) == -2147483648` matches runtime!);
                        // if either operand exceeds i32 range (e.g. `4294967296`), use full 64-bit i64!
                        let wide = a < i32::MIN as i64
                            || a > i32::MAX as i64
                            || b < i32::MIN as i64
                            || b > i32::MAX as i64;
                        if wide {
                            match op {
                                BinaryOp::Add => Some(Literal::Int(a.wrapping_add(b))),
                                BinaryOp::Sub => Some(Literal::Int(a.wrapping_sub(b))),
                                BinaryOp::Mul => Some(Literal::Int(a.wrapping_mul(b))),
                                BinaryOp::Div if b != 0 && !(a == i64::MIN && b == -1) => {
                                    Some(Literal::Int(a.wrapping_div(b)))
                                }
                                BinaryOp::Mod if b != 0 && !(a == i64::MIN && b == -1) => {
                                    Some(Literal::Int(a.wrapping_rem(b)))
                                }
                                BinaryOp::And => Some(Literal::Int(a & b)),
                                BinaryOp::Or => Some(Literal::Int(a | b)),
                                BinaryOp::Xor => Some(Literal::Int(a ^ b)),
                                BinaryOp::Shl => Some(Literal::Int(a.wrapping_shl((b as u32) & 63))),
                                BinaryOp::Shr => Some(Literal::Int(a.wrapping_shr((b as u32) & 63))),
                                BinaryOp::Ushr => {
                                    Some(Literal::Int(((a as u64).wrapping_shr((b as u32) & 63)) as i64))
                                }
                                BinaryOp::Eq => Some(Literal::Bool(a == b)),
                                BinaryOp::Ne => Some(Literal::Bool(a != b)),
                                BinaryOp::Lt => Some(Literal::Bool(a < b)),
                                BinaryOp::Le => Some(Literal::Bool(a <= b)),
                                BinaryOp::Gt => Some(Literal::Bool(a > b)),
                                BinaryOp::Ge => Some(Literal::Bool(a >= b)),
                                _ => None,
                            }
                        } else {
                            let ai = a as i32;
                            let bi = b as i32;
                            match op {
                                BinaryOp::Add => Some(Literal::Int(ai.wrapping_add(bi) as i64)),
                                BinaryOp::Sub => Some(Literal::Int(ai.wrapping_sub(bi) as i64)),
                                BinaryOp::Mul => Some(Literal::Int(ai.wrapping_mul(bi) as i64)),
                                BinaryOp::Div if bi != 0 && !(ai == i32::MIN && bi == -1) => {
                                    Some(Literal::Int(ai.wrapping_div(bi) as i64))
                                }
                                BinaryOp::Mod if bi != 0 && !(ai == i32::MIN && bi == -1) => {
                                    Some(Literal::Int(ai.wrapping_rem(bi) as i64))
                                }
                                BinaryOp::And => Some(Literal::Int((ai & bi) as i64)),
                                BinaryOp::Or => Some(Literal::Int((ai | bi) as i64)),
                                BinaryOp::Xor => Some(Literal::Int((ai ^ bi) as i64)),
                                BinaryOp::Shl => Some(Literal::Int(ai.wrapping_shl((bi as u32) & 31) as i64)),
                                BinaryOp::Shr => Some(Literal::Int(ai.wrapping_shr((bi as u32) & 31) as i64)),
                                BinaryOp::Ushr => {
                                    Some(Literal::Int(((ai as u32).wrapping_shr((bi as u32) & 31)) as i32 as i64))
                                }
                                BinaryOp::Eq => Some(Literal::Bool(ai == bi)),
                                BinaryOp::Ne => Some(Literal::Bool(ai != bi)),
                                BinaryOp::Lt => Some(Literal::Bool(ai < bi)),
                                BinaryOp::Le => Some(Literal::Bool(ai <= bi)),
                                BinaryOp::Gt => Some(Literal::Bool(ai > bi)),
                                BinaryOp::Ge => Some(Literal::Bool(ai >= bi)),
                                _ => None,
                            }
                        }
                    }
                    (Literal::Float(a), Literal::Float(b)) => match op {
                        BinaryOp::Add => Some(Literal::Float(a + b)),
                        BinaryOp::Sub => Some(Literal::Float(a - b)),
                        BinaryOp::Mul => Some(Literal::Float(a * b)),
                        BinaryOp::Div if b != 0.0 => Some(Literal::Float(a / b)),
                        _ => None,
                    },
                    _ => None,
                }
            }
            Expr::Call { callee, args } => {
                let fn_name = match &**callee {
                    Expr::Ident(n) => n.as_str(),
                    Expr::MemberAccess { member, .. } => member.as_str(),
                    _ => return None,
                };
                match fn_name {
                    "typeName" if args.len() == 1 => {
                        if let Some(tname) = Self::extract_type_name_arg(&args[0]) {
                            return Some(Literal::String(tname));
                        }
                        return None;
                    }
                    "fieldCount" if args.len() == 1 => {
                        let tname = Self::extract_type_name_arg(&args[0])?;
                        let internal = self.resolve_class_internal(&tname);
                        let td = self.type_decls.get(&internal)?;
                        let count = td
                            .fields
                            .iter()
                            .filter(|f| !f.is_static && !f.name.ends_with("$backing"))
                            .count();
                        return Some(Literal::Int(count as i64));
                    }
                    "hasField" if args.len() == 2 => {
                        let tname = Self::extract_type_name_arg(&args[0])?;
                        let field_lit = match self.eval_comptime_expr(&args[1])? {
                            Literal::String(s) => s,
                            _ => return None,
                        };
                        let internal = self.resolve_class_internal(&tname);
                        let td = self.type_decls.get(&internal)?;
                        let has = td
                            .fields
                            .iter()
                            .any(|f| !f.is_static && !f.name.ends_with("$backing") && f.name == field_lit);
                        return Some(Literal::Bool(has));
                    }
                    "embed" if args.len() == 1 => {
                        let rel = match self.eval_comptime_expr(&args[0])? {
                            Literal::String(s) => s,
                            _ => return None,
                        };
                        let path = self.resolve_embed_path(&rel).ok()?;
                        let content = std::fs::read_to_string(&path).ok()?;
                        return Some(Literal::String(content));
                    }
                    _ => {}
                }
                let mut eval_args = Vec::with_capacity(args.len());
                for a in args {
                    eval_args.push(self.eval_comptime_expr(a)?);
                }
                match (fn_name, eval_args.as_slice()) {
                    ("argb", [Literal::Int(a), Literal::Int(r), Literal::Int(g), Literal::Int(b)]) => {
                        let packed = (((*a as i32) & 0xFF) << 24)
                            | (((*r as i32) & 0xFF) << 16)
                            | (((*g as i32) & 0xFF) << 8)
                            | ((*b as i32) & 0xFF);
                        Some(Literal::Int(packed as i64))
                    }
                    ("rgb", [Literal::Int(r), Literal::Int(g), Literal::Int(b)]) => {
                        let packed = (0xFFu32 as i32) << 24
                            | (((*r as i32) & 0xFF) << 16)
                            | (((*g as i32) & 0xFF) << 8)
                            | ((*b as i32) & 0xFF);
                        Some(Literal::Int(packed as i64))
                    }
                    ("withAlpha", [Literal::Int(c), Literal::Int(a)]) => {
                        let packed = ((*c as i32) & 0x00FF_FFFF) | (((*a as i32) & 0xFF) << 24);
                        Some(Literal::Int(packed as i64))
                    }
                    ("ColorVal", [Literal::Int(c)]) => Some(Literal::Int(*c)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn extract_type_name_arg(expr: &Expr) -> Option<String> {
        match expr {
            Expr::Ident(n) => Some(n.clone()),
            Expr::MemberAccess { object, member } => {
                Some(format!("{}.{}", Self::extract_type_name_arg(object)?, member))
            }
            _ => None,
        }
    }

    fn resolve_embed_path(&self, rel: &str) -> Result<std::path::PathBuf, String> {
        let p = std::path::Path::new(rel);
        if p.is_absolute() {
            if p.exists() {
                return Ok(p.to_path_buf());
            }
            return Err(format!("comptime embed file not found: '{}'", rel));
        }
        if let Some(dir) = &self.current_source_dir {
            let joined = dir.join(p);
            if joined.exists() {
                return Ok(joined);
            }
        }
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        Err(format!("comptime embed file not found: '{}'", rel))
    }

    fn compile_comptime_expr(&mut self, inner: &Expr, asm: &mut CodeAsm) -> Result<u8, String> {
        if let Expr::Call { callee, args } = inner {
            if let Expr::Ident(fn_name) = &**callee {
                match fn_name.as_str() {
                    "encrypt" | "obfuscate" if args.len() == 1 => {
                        let plain = match &args[0] {
                            Expr::Literal(Literal::String(s)) => s.clone(),
                            other => match self.eval_comptime_expr(other) {
                                Some(Literal::String(s)) => s,
                                _ => {
                                    return Err(
                                        "comptime encrypt(...) expects a string literal or comptime string"
                                            .to_string(),
                                    )
                                }
                            },
                        };
                        return self.emit_encrypted_string(&plain, asm);
                    }
                    "embed" if args.len() == 1 => {
                        let rel = match self.eval_comptime_expr(&args[0]) {
                            Some(Literal::String(s)) => s,
                            _ => return Err("comptime embed(...) expects a string path".to_string()),
                        };
                        let path = self.resolve_embed_path(&rel)?;
                        let content = std::fs::read_to_string(&path).map_err(|e| {
                            format!("comptime embed('{}') failed: {}", path.display(), e)
                        })?;
                        return self.compile_literal(&Literal::String(content), asm);
                    }
                    "embedBytes" if args.len() == 1 => {
                        let rel = match self.eval_comptime_expr(&args[0]) {
                            Some(Literal::String(s)) => s,
                            _ => return Err("comptime embedBytes(...) expects a string path".to_string()),
                        };
                        let path = self.resolve_embed_path(&rel)?;
                        let bytes = std::fs::read(&path).map_err(|e| {
                            format!("comptime embedBytes('{}') failed: {}", path.display(), e)
                        })?;
                        let len_reg = self.emit_const_int(bytes.len() as i32, asm);
                        let arr_reg = self.alloc_reg();
                        asm.emit(Insn::NewArray {
                            dst: arr_reg,
                            size_reg: len_reg,
                            type_desc: "[B".to_string(),
                        });
                        self.set_reg_desc(arr_reg, "[B");
                        if !bytes.is_empty() {
                            let idx_reg = len_reg;
                            let val_reg = self.alloc_reg();
                            self.set_reg_desc(val_reg, "B");
                            for (i, &b) in bytes.iter().enumerate() {
                                self.emit_const_int_into(idx_reg, i as i32, asm);
                                self.emit_const_int_into(val_reg, (b as i8) as i32, asm);
                                asm.emit(Insn::AputByte {
                                    src: val_reg,
                                    array: arr_reg,
                                    index: idx_reg,
                                });
                            }
                        }
                        return Ok(arr_reg);
                    }
                    "fieldsOf" if args.len() == 1 => {
                        let tname = Self::extract_type_name_arg(&args[0])
                            .ok_or_else(|| "comptime fieldsOf(...) expects a type name".to_string())?;
                        let internal = self.resolve_class_internal(&tname);
                        let td = self
                            .type_decls
                            .get(&internal)
                            .cloned()
                            .ok_or_else(|| format!("comptime fieldsOf: unknown Synvra type '{}'", tname))?;
                        let names: Vec<Expr> = td
                            .fields
                            .iter()
                            .filter(|f| !f.is_static && !f.name.ends_with("$backing"))
                            .map(|f| Expr::Literal(Literal::String(f.name.clone())))
                            .collect();
                        if names.is_empty() {
                            let len_reg = self.emit_const_int(0, asm);
                            let arr_reg = self.alloc_reg();
                            asm.emit(Insn::NewArray {
                                dst: arr_reg,
                                size_reg: len_reg,
                                type_desc: "[Ljava/lang/String;".to_string(),
                            });
                            self.set_reg_desc(arr_reg, "[Ljava/lang/String;");
                            return Ok(arr_reg);
                        }
                        return self.compile_array_lit(&names, false, asm);
                    }
                    "fieldCount" | "hasField" | "typeName" => {
                        if let Some(lit) = self.eval_comptime_expr(inner) {
                            return self.compile_literal(&lit, asm);
                        }
                        return Err(format!("comptime {}(...) could not be resolved at compile time", fn_name));
                    }
                    _ => {}
                }
            }
        }
        if let Some(lit) = self.eval_comptime_expr(inner) {
            return self.compile_literal(&lit, asm);
        }
        self.compile_expr(inner, asm)
    }

    fn emit_encrypted_string(&mut self, plain: &str, asm: &mut CodeAsm) -> Result<u8, String> {
        let code_points: Vec<i32> = plain.chars().map(|c| c as i32).collect();
        let len = code_points.len() as i32;
        let key: i32 = (0x5A3C_9E71u32 as i32) ^ (len.wrapping_mul(0x1357_9BDF));

        let len_reg = self.alloc_reg();
        self.set_reg_desc(len_reg, "I");
        self.emit_const_int_into(len_reg, len, asm);

        let arr_reg = self.alloc_reg();
        self.set_reg_desc(arr_reg, "[I");
        asm.emit(Insn::NewArray {
            dst: arr_reg,
            size_reg: len_reg,
            type_desc: "[I".to_string(),
        });

        let idx_reg = self.alloc_reg();
        self.set_reg_desc(idx_reg, "I");
        let val_reg = self.alloc_reg();
        self.set_reg_desc(val_reg, "I");

        for (i, &cp) in code_points.iter().enumerate() {
            self.emit_const_int_into(idx_reg, i as i32, asm);
            self.emit_const_int_into(val_reg, cp ^ key, asm);
            asm.emit(Insn::Aput {
                src: val_reg,
                array: arr_reg,
                index: idx_reg,
            });
        }

        let key_reg = self.alloc_reg();
        self.set_reg_desc(key_reg, "I");
        self.emit_const_int_into(key_reg, key, asm);
        asm.emit(Insn::Const4 { reg: idx_reg, val: 0 });

        let l_loop = asm.new_label();
        let l_done = asm.new_label();
        asm.bind_label(l_loop);
        asm.branch_if_ge(idx_reg, len_reg, l_done);
        asm.emit(Insn::Aget {
            dst: val_reg,
            array: arr_reg,
            index: idx_reg,
        });
        asm.emit(Insn::XorInt {
            dst: val_reg,
            src1: val_reg,
            src2: key_reg,
        });
        asm.emit(Insn::Aput {
            src: val_reg,
            array: arr_reg,
            index: idx_reg,
        });
        asm.emit(Insn::AddIntLit8 {
            dst: idx_reg,
            src: idx_reg,
            lit: 1,
        });
        asm.jump(l_loop);
        asm.bind_label(l_done);

        asm.emit(Insn::Const4 { reg: idx_reg, val: 0 });
        let dst = self.alloc_reg();
        self.set_reg_desc(dst, "Ljava/lang/String;");
        asm.emit(Insn::NewInstance {
            reg: dst,
            type_desc: "Ljava/lang/String;".to_string(),
        });
        self.max_outs_size = self.max_outs_size.max(4);
        asm.emit(Insn::InvokeDirect {
            class_desc: "Ljava/lang/String;".to_string(),
            name: "<init>".to_string(),
            return_type: "V".to_string(),
            params: vec!["[I".to_string(), "I".to_string(), "I".to_string()],
            args: vec![dst, arr_reg, idx_reg, len_reg],
        });
        Ok(dst)
    }

    fn emit_bridge_call(
        &mut self,
        member: &str,
        args: &[Expr],
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        let sig = bridge_method_sig(member, args.len());
        let expected = sig.as_ref().map(|(_, p)| p.as_slice());
        let (arg_regs, arg_descs) = self.compile_call_args(args, expected, asm)?;
        let (ret, params) = match sig {
            Some((r, p)) => (r, p.into_iter().map(str::to_string).collect()),
            None => ("V", arg_descs),
        };
        self.emit_invoke_and_move(
            InvokeKind::Static,
            "Lsynvra/hook/SynvraBridge;",
            member,
            ret,
            &params,
            arg_regs,
            asm,
        )
    }

    fn emit_invoke_and_move(
        &mut self,
        kind: InvokeKind,
        class_desc: &str,
        name: &str,
        return_type: &str,
        params: &[String],
        args: Vec<u8>,
        asm: &mut CodeAsm,
    ) -> Result<u8, String> {
        let mut expanded_args = Vec::with_capacity(args.len() * 2);
        for (idx, &arg_reg) in args.iter().enumerate() {
            expanded_args.push(arg_reg);
            let is_wide = if kind == InvokeKind::Static {
                params.get(idx).map_or_else(
                    || is_wide_desc(&self.reg_desc(arg_reg)),
                    |p| is_wide_desc(p),
                )
            } else if idx == 0 {
                false
            } else {
                params.get(idx - 1).map_or_else(
                    || is_wide_desc(&self.reg_desc(arg_reg)),
                    |p| is_wide_desc(p),
                )
            };
            if is_wide {
                expanded_args.push(arg_reg + 1);
            }
        }

        self.max_outs_size = self.max_outs_size.max(expanded_args.len() as u16);
        let insn = if expanded_args.len() > 5 {
            let already_contiguous = !expanded_args.is_empty()
                && expanded_args[0] < PARAM_REG_BASE
                && expanded_args.windows(2).all(|w| w[1] == w[0] + 1);
            let first_reg = if already_contiguous {
                expanded_args[0]
            } else {
                let start = self.temp_reg;
                for (idx, &src) in args.iter().enumerate() {
                    let is_wide = if kind == InvokeKind::Static {
                        params.get(idx).map_or_else(
                            || is_wide_desc(&self.reg_desc(src)),
                            |p| is_wide_desc(p),
                        )
                    } else if idx == 0 {
                        false
                    } else {
                        params.get(idx - 1).map_or_else(
                            || is_wide_desc(&self.reg_desc(src)),
                            |p| is_wide_desc(p),
                        )
                    };
                    let desc = self.reg_desc(src);
                    if is_wide {
                        let dst = self.alloc_reg_desc("J");
                        asm.emit(Insn::MoveWide { dst, src });
                    } else if is_ref_desc(&desc) {
                        let dst = self.alloc_reg();
                        asm.emit(Insn::MoveObject { dst, src });
                        self.set_reg_desc(dst, &desc);
                    } else {
                        let dst = self.alloc_reg();
                        asm.emit(Insn::Move { dst, src });
                        self.set_reg_desc(dst, &desc);
                    }
                }
                start
            };
            let count = expanded_args.len() as u8;
            match kind {
                InvokeKind::Virtual => Insn::InvokeVirtualRange {
                    class_desc: class_desc.to_string(),
                    name: name.to_string(),
                    return_type: return_type.to_string(),
                    params: params.to_vec(),
                    first_reg,
                    count,
                },
                InvokeKind::Direct => Insn::InvokeDirectRange {
                    class_desc: class_desc.to_string(),
                    name: name.to_string(),
                    return_type: return_type.to_string(),
                    params: params.to_vec(),
                    first_reg,
                    count,
                },
                InvokeKind::Static => Insn::InvokeStaticRange {
                    class_desc: class_desc.to_string(),
                    name: name.to_string(),
                    return_type: return_type.to_string(),
                    params: params.to_vec(),
                    first_reg,
                    count,
                },
                InvokeKind::Interface => Insn::InvokeInterfaceRange {
                    class_desc: class_desc.to_string(),
                    name: name.to_string(),
                    return_type: return_type.to_string(),
                    params: params.to_vec(),
                    first_reg,
                    count,
                },
            }
        } else {
            match kind {
                InvokeKind::Static => Insn::InvokeStatic {
                    class_desc: class_desc.to_string(),
                    name: name.to_string(),
                    return_type: return_type.to_string(),
                    params: params.to_vec(),
                    args: expanded_args,
                },
                InvokeKind::Interface => Insn::InvokeInterface {
                    class_desc: class_desc.to_string(),
                    name: name.to_string(),
                    return_type: return_type.to_string(),
                    params: params.to_vec(),
                    args: expanded_args,
                },
                InvokeKind::Virtual => Insn::InvokeVirtual {
                    class_desc: class_desc.to_string(),
                    name: name.to_string(),
                    return_type: return_type.to_string(),
                    params: params.to_vec(),
                    args: expanded_args,
                },
                InvokeKind::Direct => Insn::InvokeDirect {
                    class_desc: class_desc.to_string(),
                    name: name.to_string(),
                    return_type: return_type.to_string(),
                    params: params.to_vec(),
                    args: expanded_args,
                },
            }
        };
        asm.emit(insn);

        if return_type != "V" {
            let dst = self.alloc_reg_desc(return_type);
            if is_wide_desc(return_type) {
                asm.emit(Insn::MoveResultWide { dst });
            } else if is_ref_desc(return_type) {
                asm.emit(Insn::MoveResultObject { dst });
            } else {
                asm.emit(Insn::MoveResult { dst });
            }
            self.set_reg_desc(dst, return_type);
            Ok(dst)
        } else {
            Ok(0)
        }
    }

    /// Materializes a boolean expression into a `Z` register using short-circuit `compile_branch`.
    fn compile_bool_value(&mut self, expr: &Expr, asm: &mut CodeAsm) -> Result<u8, String> {
        let dst = self.alloc_reg();
        self.set_reg_desc(dst, "Z");
        let l_done = asm.new_label();
        asm.emit(Insn::Const4 { reg: dst, val: 0 });
        self.compile_branch(expr, l_done, false, asm)?;
        asm.emit(Insn::Const4 { reg: dst, val: 1 });
        asm.bind_label(l_done);
        Ok(dst)
    }

    /// Evaluates `expr` for its boolean truthiness and jumps to `target` iff equal to `jump_if_true`,
    /// eliminating intermediate boolean register materialization and zero/null literal constants.
    fn compile_branch(
        &mut self,
        expr: &Expr,
        target: usize,
        jump_if_true: bool,
        asm: &mut CodeAsm,
    ) -> Result<(), String> {
        let saved_temp = self.temp_reg;
        match expr {
            Expr::Literal(Literal::Bool(b)) => {
                if *b == jump_if_true {
                    asm.jump(target);
                }
            }
            Expr::Literal(Literal::Null) => {
                if !jump_if_true {
                    asm.jump(target);
                }
            }
            Expr::Unary {
                op: UnaryOp::Not,
                expr: inner,
            } => {
                self.compile_branch(inner, target, !jump_if_true, asm)?;
            }
            Expr::Logical {
                op: LogicalOp::And,
                left,
                right,
            } => {
                if jump_if_true {
                    let l_fall = asm.new_label();
                    self.compile_branch(left, l_fall, false, asm)?;
                    self.compile_branch(right, target, true, asm)?;
                    asm.bind_label(l_fall);
                } else {
                    self.compile_branch(left, target, false, asm)?;
                    self.compile_branch(right, target, false, asm)?;
                }
            }
            Expr::Logical {
                op: LogicalOp::Or,
                left,
                right,
            } => {
                if jump_if_true {
                    self.compile_branch(left, target, true, asm)?;
                    self.compile_branch(right, target, true, asm)?;
                } else {
                    let l_fall = asm.new_label();
                    self.compile_branch(left, l_fall, true, asm)?;
                    self.compile_branch(right, target, false, asm)?;
                    asm.bind_label(l_fall);
                }
            }
            Expr::IsType {
                expr: inner,
                target: ty,
                negated,
            } => {
                let src_raw = self.compile_expr(inner, asm)?;
                let src_desc = self.reg_desc(src_raw);
                let src_obj = self.ensure_boxed(src_raw, &src_desc, asm);
                let raw_target = self.resolve_type_desc(ty);
                let target_desc = if is_ref_desc(&raw_target) {
                    raw_target
                } else {
                    boxed_wrapper_desc(&raw_target).to_string()
                };
                let tmp = self.alloc_reg();
                asm.emit(Insn::InstanceOf {
                    dst: tmp,
                    obj: src_obj,
                    type_desc: target_desc,
                });
                let jump_on_nz = if *negated { !jump_if_true } else { jump_if_true };
                if jump_on_nz {
                    asm.branch_if_nez(tmp, target);
                } else {
                    asm.branch_if_eqz(tmp, target);
                }
            }
            Expr::Binary { op, left, right }
                if matches!(
                    op,
                    BinaryOp::Eq
                        | BinaryOp::Ne
                        | BinaryOp::Lt
                        | BinaryOp::Le
                        | BinaryOp::Gt
                        | BinaryOp::Ge
                ) =>
            {
                let zero_side = if is_zero_or_null_literal(right) {
                    Some((&**left, op.clone()))
                } else if is_zero_or_null_literal(left) {
                    Some((&**right, flip_cmp(op)))
                } else {
                    None
                };
                if let Some((val_expr, rel_op)) = zero_side {
                    let r_val = self.compile_expr(val_expr, asm)?;
                    let val_desc = self.reg_desc(r_val);
                    if !matches!(val_desc.as_str(), "F" | "D" | "J")
                        && (matches!(rel_op, BinaryOp::Eq | BinaryOp::Ne)
                            || !is_ref_desc(&val_desc))
                    {
                        let effective = if jump_if_true { rel_op } else { negate_cmp(&rel_op) };
                        let insn = match effective {
                            BinaryOp::Eq => Insn::IfEqz { reg: r_val, offset: 0 },
                            BinaryOp::Ne => Insn::IfNez { reg: r_val, offset: 0 },
                            BinaryOp::Lt => Insn::IfLtz { reg: r_val, offset: 0 },
                            BinaryOp::Le => Insn::IfLez { reg: r_val, offset: 0 },
                            BinaryOp::Gt => Insn::IfGtz { reg: r_val, offset: 0 },
                            BinaryOp::Ge => Insn::IfGez { reg: r_val, offset: 0 },
                            _ => unreachable!(),
                        };
                        asm.branch(insn, target);
                        self.temp_reg = saved_temp;
                        return Ok(());
                    }
                }

                let raw_left = self.compile_expr(left, asm)?;
                let left_desc = self.reg_desc(raw_left);
                let exp_r = match left_desc.as_str() {
                    "D" => Some("D"),
                    "J" => Some("J"),
                    _ => None,
                };
                let raw_right = self.compile_expr_expected(right, exp_r, asm)?;
                let right_desc = self.reg_desc(raw_right);
                let is_double = left_desc == "D" || right_desc == "D";
                let is_float = !is_double && (left_desc == "F" || right_desc == "F");
                let is_long = !is_double && !is_float && (left_desc == "J" || right_desc == "J");
                if is_double || is_float || is_long {
                    let cmp_desc = if is_double { "D" } else if is_float { "F" } else { "J" };
                    let r_l = self.coerce_reg(raw_left, cmp_desc, asm);
                    let r_r = self.coerce_reg(raw_right, cmp_desc, asm);
                    let cmp_reg = self.alloc_reg();
                    self.set_reg_desc(cmp_reg, "I");
                    asm.emit(match (cmp_desc, op) {
                        ("D", BinaryOp::Lt | BinaryOp::Le) => {
                            Insn::CmpgDouble { dst: cmp_reg, src1: r_l, src2: r_r }
                        }
                        ("D", _) => Insn::CmplDouble { dst: cmp_reg, src1: r_l, src2: r_r },
                        ("F", BinaryOp::Lt | BinaryOp::Le) => {
                            Insn::CmpgFloat { dst: cmp_reg, src1: r_l, src2: r_r }
                        }
                        ("F", _) => Insn::CmplFloat { dst: cmp_reg, src1: r_l, src2: r_r },
                        _ => Insn::CmpLong { dst: cmp_reg, src1: r_l, src2: r_r },
                    });
                    let effective = if jump_if_true { op.clone() } else { negate_cmp(op) };
                    let branch = match effective {
                        BinaryOp::Eq => Insn::IfEqz { reg: cmp_reg, offset: 0 },
                        BinaryOp::Ne => Insn::IfNez { reg: cmp_reg, offset: 0 },
                        BinaryOp::Lt => Insn::IfLtz { reg: cmp_reg, offset: 0 },
                        BinaryOp::Le => Insn::IfLez { reg: cmp_reg, offset: 0 },
                        BinaryOp::Gt => Insn::IfGtz { reg: cmp_reg, offset: 0 },
                        BinaryOp::Ge => Insn::IfGez { reg: cmp_reg, offset: 0 },
                        _ => unreachable!(),
                    };
                    asm.branch(branch, target);
                } else if matches!(op, BinaryOp::Eq | BinaryOp::Ne)
                    && (left_desc == "Ljava/lang/String;" || right_desc == "Ljava/lang/String;")
                    && is_ref_desc(&left_desc)
                    && is_ref_desc(&right_desc)
                {
                    self.max_outs_size = self.max_outs_size.max(2);
                    asm.emit(Insn::InvokeStatic {
                        class_desc: "Ljava/util/Objects;".to_string(),
                        name: "equals".to_string(),
                        return_type: "Z".to_string(),
                        params: vec![
                            "Ljava/lang/Object;".to_string(),
                            "Ljava/lang/Object;".to_string(),
                        ],
                        args: vec![raw_left, raw_right],
                    });
                    let eq_reg = self.alloc_reg();
                    asm.emit(Insn::MoveResult { dst: eq_reg });
                    self.set_reg_desc(eq_reg, "Z");
                    let want_nz = (*op == BinaryOp::Eq) == jump_if_true;
                    if want_nz {
                        asm.branch_if_nez(eq_reg, target);
                    } else {
                        asm.branch_if_eqz(eq_reg, target);
                    }
                } else {
                    let is_ref = is_ref_desc(&left_desc) && is_ref_desc(&right_desc);
                    let (r_left, r_right) = if !is_ref {
                        (
                            self.coerce_reg(raw_left, "I", asm),
                            self.coerce_reg(raw_right, "I", asm),
                        )
                    } else {
                        (raw_left, raw_right)
                    };
                    let effective = if jump_if_true { op.clone() } else { negate_cmp(op) };
                    let branch = match effective {
                        BinaryOp::Eq => Insn::IfEq { reg_a: r_left, reg_b: r_right, offset: 0 },
                        BinaryOp::Ne => Insn::IfNe { reg_a: r_left, reg_b: r_right, offset: 0 },
                        BinaryOp::Lt => Insn::IfLt { reg_a: r_left, reg_b: r_right, offset: 0 },
                        BinaryOp::Le => Insn::IfLe { reg_a: r_left, reg_b: r_right, offset: 0 },
                        BinaryOp::Gt => Insn::IfGt { reg_a: r_left, reg_b: r_right, offset: 0 },
                        BinaryOp::Ge => Insn::IfGe { reg_a: r_left, reg_b: r_right, offset: 0 },
                        _ => unreachable!(),
                    };
                    asm.branch_ref_cmp(branch, target, is_ref);
                }
            }
            _ => {
                let cond_reg = self.compile_expr(expr, asm)?;
                let cond_desc = self.reg_desc(cond_reg);
                if cond_desc == "Ljava/lang/Boolean;" {
                    let b_reg = self.alloc_reg();
                    self.set_reg_desc(b_reg, "Z");
                    let l_is_null = asm.new_label();
                    let l_checked = asm.new_label();
                    asm.branch_if_eqz(cond_reg, l_is_null);
                    self.max_outs_size = self.max_outs_size.max(1);
                    asm.emit(Insn::InvokeVirtual {
                        class_desc: "Ljava/lang/Boolean;".to_string(),
                        name: "booleanValue".to_string(),
                        return_type: "Z".to_string(),
                        params: vec![],
                        args: vec![cond_reg],
                    });
                    asm.emit(Insn::MoveResult { dst: b_reg });
                    asm.jump(l_checked);
                    asm.bind_label(l_is_null);
                    asm.emit(Insn::Const4 { reg: b_reg, val: 0 });
                    asm.bind_label(l_checked);
                    if jump_if_true {
                        asm.branch_if_nez(b_reg, target);
                    } else {
                        asm.branch_if_eqz(b_reg, target);
                    }
                } else if jump_if_true {
                    asm.branch_if_nez(cond_reg, target);
                } else {
                    asm.branch_if_eqz(cond_reg, target);
                }
            }
        }
        self.temp_reg = saved_temp;
        Ok(())
    }

    fn compile_print(&mut self, args: &[Expr], asm: &mut CodeAsm) -> Result<u8, String> {
        let out_reg = self.alloc_reg();
        asm.emit(Insn::SgetObject {
            reg: out_reg,
            class_desc: "Ljava/lang/System;".to_string(),
            name: "out".to_string(),
            type_desc: "Ljava/io/PrintStream;".to_string(),
        });
        let (arg_reg, param_desc) = if let Some(arg) = args.first() {
            let r = self.compile_expr(arg, asm)?;
            let d = self.reg_desc(r);
            let print_param = match d.as_str() {
                "Ljava/lang/String;" => "Ljava/lang/String;",
                "I" => "I",
                "F" => "F",
                "Z" => "Z",
                "J" => "J",
                "D" => "D",
                _ if is_ref_desc(&d) => "Ljava/lang/Object;",
                _ => "I",
            };
            (r, print_param.to_string())
        } else {
            let empty = self.alloc_reg();
            asm.emit(Insn::ConstString {
                reg: empty,
                string: "".to_string(),
            });
            (empty, "Ljava/lang/String;".to_string())
        };
        let invoke_args = if is_wide_desc(&param_desc) {
            self.max_outs_size = self.max_outs_size.max(3);
            vec![out_reg, arg_reg, arg_reg + 1]
        } else {
            self.max_outs_size = self.max_outs_size.max(2);
            vec![out_reg, arg_reg]
        };
        asm.emit(Insn::InvokeVirtual {
            class_desc: "Ljava/io/PrintStream;".to_string(),
            name: "println".to_string(),
            return_type: "V".to_string(),
            params: vec![param_desc],
            args: invoke_args,
        });
        Ok(out_reg)
    }

}

fn is_ref_desc(desc: &str) -> bool {
    desc.starts_with('L') || desc.starts_with('[')
}

fn emit_aget(asm: &mut CodeAsm, dst: u8, array: u8, index: u8, elem_desc: &str) {
    if is_ref_desc(elem_desc) {
        asm.emit(Insn::AgetObject { dst, array, index });
    } else {
        match elem_desc {
            "Z" => asm.emit(Insn::AgetBoolean { dst, array, index }),
            "B" => asm.emit(Insn::AgetByte { dst, array, index }),
            "C" => asm.emit(Insn::AgetChar { dst, array, index }),
            "S" => asm.emit(Insn::AgetShort { dst, array, index }),
            "J" | "D" => asm.emit(Insn::AgetWide { dst, array, index }),
            _ => asm.emit(Insn::Aget { dst, array, index }),
        };
    }
}

fn emit_aput(asm: &mut CodeAsm, src: u8, array: u8, index: u8, elem_desc: &str) {
    if is_ref_desc(elem_desc) {
        asm.emit(Insn::AputObject { src, array, index });
    } else {
        match elem_desc {
            "Z" => asm.emit(Insn::AputBoolean { src, array, index }),
            "B" => asm.emit(Insn::AputByte { src, array, index }),
            "C" => asm.emit(Insn::AputChar { src, array, index }),
            "S" => asm.emit(Insn::AputShort { src, array, index }),
            "J" | "D" => asm.emit(Insn::AputWide { src, array, index }),
            _ => asm.emit(Insn::Aput { src, array, index }),
        };
    }
}

fn is_zero_or_null_literal(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Literal(Literal::Null | Literal::Int(0) | Literal::Bool(false))
    )
}

fn flip_cmp(op: &BinaryOp) -> BinaryOp {
    match op {
        BinaryOp::Eq => BinaryOp::Eq,
        BinaryOp::Ne => BinaryOp::Ne,
        BinaryOp::Lt => BinaryOp::Gt,
        BinaryOp::Le => BinaryOp::Ge,
        BinaryOp::Gt => BinaryOp::Lt,
        BinaryOp::Ge => BinaryOp::Le,
        other => other.clone(),
    }
}

fn negate_cmp(op: &BinaryOp) -> BinaryOp {
    match op {
        BinaryOp::Eq => BinaryOp::Ne,
        BinaryOp::Ne => BinaryOp::Eq,
        BinaryOp::Lt => BinaryOp::Ge,
        BinaryOp::Le => BinaryOp::Gt,
        BinaryOp::Gt => BinaryOp::Le,
        BinaryOp::Ge => BinaryOp::Lt,
        other => other.clone(),
    }
}

pub fn is_wide_desc(desc: &str) -> bool {
    desc == "J" || desc == "D"
}

pub fn desc_reg_size(desc: &str) -> u16 {
    if is_wide_desc(desc) {
        2
    } else {
        1
    }
}

fn make_iput(src: u8, obj: u8, class_desc: &str, name: &str, fdesc: &str) -> Insn {
    match fdesc {
        "Z" => Insn::IputBoolean {
            src,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "B" => Insn::IputByte {
            src,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "C" => Insn::IputChar {
            src,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "S" => Insn::IputShort {
            src,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "J" | "D" => Insn::IputWide {
            src,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        _ if is_ref_desc(fdesc) => Insn::IputObject {
            src,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        _ => Insn::Iput {
            src,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
    }
}

fn make_iget(dst: u8, obj: u8, class_desc: &str, name: &str, fdesc: &str) -> Insn {
    match fdesc {
        "Z" => Insn::IgetBoolean {
            dst,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "B" => Insn::IgetByte {
            dst,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "C" => Insn::IgetChar {
            dst,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "S" => Insn::IgetShort {
            dst,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "J" | "D" => Insn::IgetWide {
            dst,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        _ if is_ref_desc(fdesc) => Insn::IgetObject {
            dst,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        _ => Insn::Iget {
            dst,
            obj,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
    }
}

fn make_sget(reg: u8, class_desc: &str, name: &str, fdesc: &str) -> Insn {
    match fdesc {
        "Z" => Insn::SgetBoolean {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "B" => Insn::SgetByte {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "C" => Insn::SgetChar {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "S" => Insn::SgetShort {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "J" | "D" => Insn::SgetWide {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        _ if is_ref_desc(fdesc) => Insn::SgetObject {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        _ => Insn::Sget {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
    }
}

fn make_sput(reg: u8, class_desc: &str, name: &str, fdesc: &str) -> Insn {
    match fdesc {
        "Z" => Insn::SputBoolean {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "B" => Insn::SputByte {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "C" => Insn::SputChar {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "S" => Insn::SputShort {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        "J" | "D" => Insn::SputWide {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        _ if is_ref_desc(fdesc) => Insn::SputObject {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
        _ => Insn::Sput {
            reg,
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            type_desc: fdesc.to_string(),
        },
    }
}

fn boxed_wrapper_desc(prim_desc: &str) -> &'static str {
    match prim_desc {
        "Z" => "Ljava/lang/Boolean;",
        "B" => "Ljava/lang/Byte;",
        "S" => "Ljava/lang/Short;",
        "C" => "Ljava/lang/Character;",
        "J" => "Ljava/lang/Long;",
        "F" => "Ljava/lang/Float;",
        "D" => "Ljava/lang/Double;",
        "V" => "Ljava/lang/Void;",
        _ => "Ljava/lang/Integer;",
    }
}

fn is_unboxable_wrapper(ref_desc: &str, prim_desc: &str) -> bool {
    if ref_desc == "Ljava/lang/Object;" {
        return true;
    }
    match prim_desc {
        "Z" => ref_desc == "Ljava/lang/Boolean;",
        "I" | "F" | "B" | "S" | "J" | "D" => {
            matches!(
                ref_desc,
                "Ljava/lang/Number;"
                    | "Ljava/lang/Integer;"
                    | "Ljava/lang/Float;"
                    | "Ljava/lang/Double;"
                    | "Ljava/lang/Long;"
                    | "Ljava/lang/Short;"
                    | "Ljava/lang/Byte;"
            )
        }
        _ => false,
    }
}

fn merge_value_descs(a: &str, b: &str, a_is_null: bool, b_is_null: bool) -> String {
    if a == b {
        return a.to_string();
    }
    if !is_ref_desc(a) && !is_ref_desc(b) {
        if a == "F" || b == "F" {
            return "F".to_string();
        }
        return "I".to_string();
    }
    if a_is_null && is_ref_desc(b) {
        return b.to_string();
    }
    if b_is_null && is_ref_desc(a) {
        return a.to_string();
    }
    "Ljava/lang/Object;".to_string()
}

fn desc_to_type(desc: &str) -> Type {
    match desc {
        "V" => Type::Void,
        "Z" => Type::Bool,
        "B" => Type::I8,
        "S" => Type::I16,
        "I" => Type::I32,
        "J" => Type::I64,
        "F" => Type::F32,
        "D" => Type::F64,
        "Ljava/lang/String;" => Type::Str,
        d if d.starts_with('[') => Type::Array(Box::new(desc_to_type(&d[1..]))),
        d => Type::Class(d.to_string()),
    }
}

fn collect_left_add_terms<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    if let Expr::Binary {
        op: BinaryOp::Add,
        left,
        right,
    } = expr
    {
        collect_left_add_terms(left, out);
        out.push(right);
    } else {
        out.push(expr);
    }
}

fn bridge_static_field_desc(member: &str) -> Option<&'static str> {
    match member {
        "unsafeInstance" => Some("Ljava/lang/Object;"),
        "hiddenApiUnsealed" | "isVectorActive" | "hooksAttached" => Some("Z"),
        "vectorApiVersion" => Some("I"),
        "hookRegistry" => Some("Ljava/util/HashMap;"),
        "hookEntries" | "unhookHandles" => Some("Ljava/util/ArrayList;"),
        "targetClassLoader" => Some("Ljava/lang/ClassLoader;"),
        _ => None,
    }
}

fn method_hook_param_field_desc(member: &str) -> Option<&'static str> {
    match member {
        "method" => Some("Ljava/lang/reflect/Member;"),
        "backupMethod" => Some("Ljava/lang/reflect/Method;"),
        "thisObject" | "result" => Some("Ljava/lang/Object;"),
        "args" => Some("[Ljava/lang/Object;"),
        "throwable" => Some("Ljava/lang/Throwable;"),
        "returnEarly" => Some("Z"),
        "chainIndex" => Some("I"),
        "hookKey" => Some("Ljava/lang/String;"),
        _ => None,
    }
}

fn hook_entry_field_desc(member: &str) -> Option<&'static str> {
    match member {
        "targetClass" | "targetMethod" | "targetSignature" | "handlerClass" | "handlerMethod" => {
            Some("Ljava/lang/String;")
        }
        "priority" | "phase" => Some("I"),
        "targetMember" => Some("Ljava/lang/reflect/Member;"),
        "handlerReflectMethod" => Some("Ljava/lang/reflect/Method;"),
        _ => None,
    }
}

fn method_hook_param_method_sig(member: &str) -> Option<(&'static str, Vec<&'static str>)> {
    match member {
        "setResult" => Some(("V", vec!["Ljava/lang/Object;"])),
        "setThrowable" => Some(("V", vec!["Ljava/lang/Throwable;"])),
        "getResult" | "proceed" => Some(("Ljava/lang/Object;", vec![])),
        "getThrowable" => Some(("Ljava/lang/Throwable;", vec![])),
        "hasThrowable" => Some(("Z", vec![])),
        "arg" => Some(("Ljava/lang/Object;", vec!["I"])),
        "setArg" => Some(("V", vec!["I", "Ljava/lang/Object;"])),
        "proceedWith" => Some(("Ljava/lang/Object;", vec!["[Ljava/lang/Object;"])),
        _ => None,
    }
}

fn bridge_method_sig(member: &str, arg_count: usize) -> Option<(&'static str, Vec<&'static str>)> {
    match member {
        "unsealHiddenApi" => Some(("Z", vec![])),
        "getUnsafe" => Some(("Ljava/lang/Object;", vec![])),
        "installHooks" => Some(("V", vec![])),
        "getHookCount" => Some(("I", vec![])),
        "unhookAll" => Some(("V", vec![])),
        "isHooksAttached" => Some(("Z", vec![])),
        "attachHooks" if arg_count == 1 => Some(("I", vec!["Ljava/lang/ClassLoader;"])),
        "attachHooks" if arg_count == 2 => {
            Some(("I", vec!["Ljava/lang/ClassLoader;", "Ljava/lang/Object;"]))
        }
        "resolveClassInLoader" => Some((
            "Ljava/lang/Class;",
            vec!["Ljava/lang/String;", "Ljava/lang/ClassLoader;"],
        )),
        "resolveMembersInLoader" => Some((
            "Ljava/util/ArrayList;",
            vec![
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/ClassLoader;",
            ],
        )),
        "resolveBridgeHookMethod" => Some((
            "[Ljava/lang/Object;",
            vec!["Ljava/lang/ClassLoader;", "Ljava/lang/Object;"],
        )),
        "invokeXposedCallback" => Some((
            "V",
            vec!["Lsynvra/hook/HookEntry;", "Ljava/lang/Object;", "I"],
        )),
        "getField" => Some(("Ljava/lang/Object;", vec!["Ljava/lang/Object;", "Ljava/lang/String;"])),
        "setField" => Some((
            "Z",
            vec!["Ljava/lang/Object;", "Ljava/lang/String;", "Ljava/lang/Object;"],
        )),
        "loadDexBytes" => Some((
            "Ljava/lang/ClassLoader;",
            vec!["[B", "Ljava/lang/ClassLoader;"],
        )),
        "executableDexDesc" => Some(("Ljava/lang/String;", vec!["Ljava/lang/reflect/Member;"])),
        "matchesSignature" => Some(("Z", vec!["Ljava/lang/reflect/Member;", "Ljava/lang/String;"])),
        "resolveMember" => Some((
            "Ljava/lang/reflect/Member;",
            vec!["Ljava/lang/String;", "Ljava/lang/String;", "Ljava/lang/String;"],
        )),
        "callMethod" => Some((
            "Ljava/lang/Object;",
            vec!["Ljava/lang/Object;", "Ljava/lang/String;", "[Ljava/lang/Object;"],
        )),
        "invokeOriginal" => Some((
            "Ljava/lang/Object;",
            vec!["Ljava/lang/reflect/Member;", "Ljava/lang/Object;", "[Ljava/lang/Object;"],
        )),
        "deoptimize" => Some(("Z", vec!["Ljava/lang/reflect/Member;"])),
        "createVectorProxy" => Some((
            "Ljava/lang/Object;",
            vec!["Ljava/lang/Class;", "Ljava/lang/String;"],
        )),
        "registerVectorHook" => Some((
            "Lsynvra/hook/HookEntry;",
            vec![
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "I",
            ],
        )),
        "registerVectorHookPhase" => Some((
            "Lsynvra/hook/HookEntry;",
            vec![
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "I",
                "I",
            ],
        )),
        "registerArtHook" => Some((
            "V",
            vec![
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
            ],
        )),
        "proceedChain" => Some(("Ljava/lang/Object;", vec!["Lsynvra/hook/MethodHookParam;"])),
        "dispatchHookParamKey" => Some((
            "Lsynvra/hook/MethodHookParam;",
            vec!["Ljava/lang/String;", "Ljava/lang/Object;", "[Ljava/lang/Object;"],
        )),
        "dispatchHookParam" => Some((
            "Lsynvra/hook/MethodHookParam;",
            vec![
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/Object;",
                "[Ljava/lang/Object;",
            ],
        )),
        "dispatchHook" => Some((
            "Ljava/lang/Object;",
            vec![
                "Ljava/lang/String;",
                "Ljava/lang/String;",
                "Ljava/lang/Object;",
                "[Ljava/lang/Object;",
            ],
        )),
        "onContractViolation" => Some((
            "V",
            vec!["Ljava/lang/String;", "Ljava/lang/String;", "Z"],
        )),
        _ => None,
    }
}

fn stmts_contain_await(stmts: &[Stmt]) -> bool {
    stmts.iter().any(stmt_contains_await)
}

fn stmt_contains_await(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Assign { value, .. }
        | Stmt::Expr(value)
        | Stmt::Return(Some(value))
        | Stmt::ContractAssert { cond: value, .. } => expr_contains_await(value),
        Stmt::MemberAssign { object, value, .. } => {
            expr_contains_await(object) || expr_contains_await(value)
        }
        Stmt::ArrayAssign {
            array,
            index,
            value,
        } => expr_contains_await(array) || expr_contains_await(index) || expr_contains_await(value),
        Stmt::Defer(inner) | Stmt::ErrDefer(inner) => stmt_contains_await(inner),
        Stmt::Guard { cond, else_branch } => {
            expr_contains_await(cond) || stmts_contain_await(else_branch)
        }
        Stmt::GuardLet { value, else_branch, .. } => {
            expr_contains_await(value) || stmts_contain_await(else_branch)
        }
        Stmt::Throw(expr) => expr_contains_await(expr),
        Stmt::With { target, body } => expr_contains_await(target) || stmts_contain_await(body),
        Stmt::Destructure { value, .. } => expr_contains_await(value),
        Stmt::If {
            cond,
            then_branch,
            else_branch,
        } => {
            expr_contains_await(cond)
                || stmts_contain_await(then_branch)
                || else_branch.as_ref().map_or(false, |b| stmts_contain_await(b))
        }
        Stmt::While { cond, body } => expr_contains_await(cond) || stmts_contain_await(body),
        Stmt::For {
            start, end, body, ..
        } => expr_contains_await(start) || expr_contains_await(end) || stmts_contain_await(body),
        Stmt::ForEach { iterable, body, .. } => {
            expr_contains_await(iterable) || stmts_contain_await(body)
        }
        Stmt::Lock { obj, body } => expr_contains_await(obj) || stmts_contain_await(body),
        Stmt::TryCatch {
            try_body,
            catch_body,
            ..
        } => stmts_contain_await(try_body) || stmts_contain_await(catch_body),
        Stmt::Block(stmts) => stmts_contain_await(stmts),
        Stmt::Arena { body, .. } => stmts_contain_await(body),
        Stmt::IfChain { parts, then_branch, else_branch } => {
            parts.iter().any(|p| match p {
                IfCondPart::Expr(e) | IfCondPart::Let { value: e, .. } => expr_contains_await(e),
            }) || stmts_contain_await(then_branch)
                || else_branch.as_ref().map_or(false, |b| stmts_contain_await(b))
        }
        Stmt::ComptimeFor { body, .. } => stmts_contain_await(body),
        Stmt::ExhaustiveWhen { subject, desugared, .. } => {
            expr_contains_await(subject) || stmt_contains_await(desugared)
        }
        Stmt::Asm(_) => false,
        Stmt::Break | Stmt::Continue | Stmt::Return(None) => false,
    }
}

fn expr_contains_await(expr: &Expr) -> bool {
    match expr {
        Expr::Await(_) => true,
        Expr::Binary { left, right, .. }
        | Expr::Logical { left, right, .. }
        | Expr::NullCoalesce { left, right } => {
            expr_contains_await(left) || expr_contains_await(right)
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_contains_await(cond)
                || expr_contains_await(then_expr)
                || expr_contains_await(else_expr)
        }
        Expr::Call { callee, args } => {
            expr_contains_await(callee) || args.iter().any(expr_contains_await)
        }
        Expr::MemberAccess { object, .. } | Expr::SafeMemberAccess { object, .. } => {
            expr_contains_await(object)
        }
        Expr::SafeCall { object, args, .. } => {
            expr_contains_await(object) || args.iter().any(expr_contains_await)
        }
        Expr::StringInterp(parts) => parts.iter().any(|p| match p {
            StringPart::Literal(_) => false,
            StringPart::Expr(e) => expr_contains_await(e),
        }),
        Expr::Unary { expr, .. }
        | Expr::Borrow { expr, .. }
        | Expr::Deref(expr)
        | Expr::Cast { expr, .. }
        | Expr::SafeCast { expr, .. }
        | Expr::IsType { expr, .. }
        | Expr::NewArray { size: expr, .. } => expr_contains_await(expr),
        Expr::ArrayLit(elems) => elems.iter().any(expr_contains_await),
        Expr::ArrayAccess { array, index } => {
            expr_contains_await(array) || expr_contains_await(index)
        }
        Expr::Old(inner)
        | Expr::Comptime(inner)
        | Expr::TryPropagate(inner)
        | Expr::ComptimeFieldAccess { object: inner, .. } => expr_contains_await(inner),
        Expr::CatchError { expr, fallback, .. } => {
            expr_contains_await(expr) || expr_contains_await(fallback)
        }
        Expr::Error(_) => false,
        Expr::Literal(_) | Expr::Ident(_) | Expr::ClassLiteral(_) => false,
    }
}

fn count_awaits(stmts: &[Stmt]) -> usize {
    stmts
        .iter()
        .map(|s| match s {
            Stmt::Assign {
                value: Expr::Await(_),
                ..
            }
            | Stmt::Expr(Expr::Await(_)) => 1,
            Stmt::Defer(inner) | Stmt::ErrDefer(inner) => count_awaits(std::slice::from_ref(&**inner)),
            Stmt::Guard { else_branch, .. } | Stmt::GuardLet { else_branch, .. } => count_awaits(else_branch),
            Stmt::If {
                then_branch,
                else_branch,
                ..
            } => {
                count_awaits(then_branch)
                    + else_branch.as_ref().map_or(0, |b| count_awaits(b))
            }
            Stmt::While { body, .. }
            | Stmt::For { body, .. }
            | Stmt::ForEach { body, .. }
            | Stmt::Lock { body, .. }
            | Stmt::Block(body)
            | Stmt::With { body, .. } => count_awaits(body),
            Stmt::TryCatch {
                try_body,
                catch_body,
                ..
            } => count_awaits(try_body) + count_awaits(catch_body),
            Stmt::IfChain {
                then_branch,
                else_branch,
                ..
            } => count_awaits(then_branch) + else_branch.as_ref().map_or(0, |b| count_awaits(b)),
            Stmt::ComptimeFor { body, .. } => count_awaits(body),
            Stmt::ExhaustiveWhen { desugared, .. } => count_awaits(std::slice::from_ref(&**desugared)),
            _ => 0,
        })
        .sum()
}

fn collect_assigned_vars(stmts: &[Stmt], out: &mut BTreeSet<String>) {
    for s in stmts {
        match s {
            Stmt::Assign { target, .. } => {
                out.insert(target.clone());
            }
            Stmt::For { var, body, .. } | Stmt::ForEach { var, body, .. } => {
                out.insert(var.clone());
                collect_assigned_vars(body, out);
            }
            Stmt::Defer(inner) | Stmt::ErrDefer(inner) => collect_assigned_vars(std::slice::from_ref(&**inner), out),
            Stmt::Guard { else_branch, .. } => collect_assigned_vars(else_branch, out),
            Stmt::GuardLet { target, else_branch, .. } => {
                out.insert(target.clone());
                collect_assigned_vars(else_branch, out);
            }
            Stmt::If {
                then_branch,
                else_branch,
                ..
            } => {
                collect_assigned_vars(then_branch, out);
                if let Some(eb) = else_branch {
                    collect_assigned_vars(eb, out);
                }
            }
            Stmt::IfChain {
                parts,
                then_branch,
                else_branch,
            } => {
                for p in parts {
                    if let IfCondPart::Let { name, .. } = p {
                        out.insert(name.clone());
                    }
                }
                collect_assigned_vars(then_branch, out);
                if let Some(eb) = else_branch {
                    collect_assigned_vars(eb, out);
                }
            }
            Stmt::ComptimeFor { body, .. } => collect_assigned_vars(body, out),
            Stmt::ExhaustiveWhen { desugared, .. } => {
                collect_assigned_vars(std::slice::from_ref(&**desugared), out);
            }
            Stmt::While { body, .. } | Stmt::Lock { body, .. } | Stmt::Block(body) | Stmt::With { body, .. } | Stmt::Arena { body, .. } => {
                collect_assigned_vars(body, out);
            }
            Stmt::Destructure { names, .. } => {
                for n in names {
                    out.insert(n.clone());
                }
            }
            Stmt::TryCatch {
                try_body,
                catch_var,
                catch_body,
                ..
            } => {
                collect_assigned_vars(try_body, out);
                if let Some(cv) = catch_var {
                    out.insert(cv.clone());
                }
                collect_assigned_vars(catch_body, out);
            }
            _ => {}
        }
    }
}

fn collect_smart_casts(cond: &Expr, want_negated: bool, out: &mut Vec<(String, Type)>) {
    match cond {
        Expr::IsType {
            expr,
            target,
            negated,
        } if *negated == want_negated => {
            if let Expr::Ident(name) = &**expr {
                out.push((name.clone(), target.clone()));
            }
        }
        Expr::Logical {
            op: LogicalOp::And,
            left,
            right,
        } if !want_negated => {
            collect_smart_casts(left, false, out);
            collect_smart_casts(right, false, out);
        }
        _ => {}
    }
}

fn type_to_desc(ty: &Type) -> String {
    match ty {
        Type::Void => "V".to_string(),
        Type::Bool => "Z".to_string(),
        Type::I8 | Type::U8 => "B".to_string(),
        Type::I16 | Type::U16 => "S".to_string(),
        Type::I32 => "I".to_string(),
        Type::I64 => "J".to_string(),
        Type::F32 => "F".to_string(),
        Type::F64 => "D".to_string(),
        Type::Str => "Ljava/lang/String;".to_string(),
        Type::Array(inner) => format!("[{}", type_to_desc(inner)),
        Type::Class(desc) => desc.clone(),
        Type::Ref(inner, _) => type_to_desc(inner),
        Type::Custom(name) => format!("L{};", to_internal_name(name)),
        Type::Generic(base, args) => format!("L{};", to_internal_name(&mangle_generic_name(base, args))),
        Type::ErrorUnion(_) | Type::TypedErrorUnion(_, _) => "Ljava/lang/Object;".to_string(),
        Type::Inferred => "I".to_string(),
    }
}

fn parse_mangled_tag_to_type(tag: &str) -> Type {
    match tag {
        "i8" => Type::I8,
        "u8" => Type::U8,
        "i16" => Type::I16,
        "u16" => Type::U16,
        "i32" => Type::I32,
        "i64" => Type::I64,
        "f32" => Type::F32,
        "f64" => Type::F64,
        "bool" => Type::Bool,
        "str" => Type::Str,
        other => Type::Custom(other.to_string()),
    }
}

fn substitute_type(ty: &Type, subst: &HashMap<String, Type>) -> Type {
    match ty {
        Type::Custom(name) => {
            if let Some(rep) = subst.get(name) {
                rep.clone()
            } else {
                Type::Custom(name.clone())
            }
        }
        Type::Generic(base, args) => {
            let new_args: Vec<Type> = args.iter().map(|a| substitute_type(a, subst)).collect();
            Type::Custom(mangle_generic_name(base, &new_args))
        }
        Type::Array(inner) => Type::Array(Box::new(substitute_type(inner, subst))),
        Type::Ref(inner, is_mut) => Type::Ref(Box::new(substitute_type(inner, subst)), *is_mut),
        Type::ErrorUnion(inner) => Type::ErrorUnion(Box::new(substitute_type(inner, subst))),
        Type::TypedErrorUnion(inner, err) => {
            Type::TypedErrorUnion(Box::new(substitute_type(inner, subst)), err.clone())
        }
        other => other.clone(),
    }
}

fn format_synvra_type_name(ty: &Type) -> String {
    match ty {
        Type::Void => "void".to_string(),
        Type::Bool => "bool".to_string(),
        Type::I8 => "i8".to_string(),
        Type::U8 => "u8".to_string(),
        Type::I16 => "i16".to_string(),
        Type::U16 => "u16".to_string(),
        Type::I32 => "i32".to_string(),
        Type::I64 => "i64".to_string(),
        Type::F32 => "f32".to_string(),
        Type::F64 => "f64".to_string(),
        Type::Str => "str".to_string(),
        Type::Array(inner) => format!("[{}]", format_synvra_type_name(inner)),
        Type::Class(c) => c.clone(),
        Type::Ref(inner, is_mut) => {
            if *is_mut {
                format!("&mut {}", format_synvra_type_name(inner))
            } else {
                format!("&{}", format_synvra_type_name(inner))
            }
        }
        Type::Custom(name) => name.clone(),
        Type::Generic(base, args) => {
            let parts: Vec<String> = args.iter().map(format_synvra_type_name).collect();
            format!("{}<{}>", base, parts.join(", "))
        }
        Type::ErrorUnion(inner) => format!("!{}", format_synvra_type_name(inner)),
        Type::TypedErrorUnion(inner, err) => format!("{} ! {}", format_synvra_type_name(inner), err),
        Type::Inferred => "inferred".to_string(),
    }
}

fn substitute_comptime_field_var_expr(expr: &Expr, var: &str, fname: &str, ftype: &str) -> Expr {
    match expr {
        Expr::MemberAccess { object, member } => {
            if let Expr::Ident(id) = &**object {
                if id == var {
                    if member == "name" {
                        return Expr::Literal(Literal::String(fname.to_string()));
                    }
                    if member == "type" {
                        return Expr::Literal(Literal::String(ftype.to_string()));
                    }
                }
            }
            Expr::MemberAccess {
                object: Box::new(substitute_comptime_field_var_expr(object, var, fname, ftype)),
                member: member.clone(),
            }
        }
        Expr::ComptimeFieldAccess { object, field_var } => {
            let new_obj = substitute_comptime_field_var_expr(object, var, fname, ftype);
            if field_var == var {
                Expr::MemberAccess {
                    object: Box::new(new_obj),
                    member: fname.to_string(),
                }
            } else {
                Expr::ComptimeFieldAccess {
                    object: Box::new(new_obj),
                    field_var: field_var.clone(),
                }
            }
        }
        Expr::Ident(id) if id == var => Expr::Literal(Literal::String(fname.to_string())),
        Expr::Unary { op, expr } => Expr::Unary {
            op: op.clone(),
            expr: Box::new(substitute_comptime_field_var_expr(expr, var, fname, ftype)),
        },
        Expr::Binary { op, left, right } => Expr::Binary {
            op: op.clone(),
            left: Box::new(substitute_comptime_field_var_expr(left, var, fname, ftype)),
            right: Box::new(substitute_comptime_field_var_expr(right, var, fname, ftype)),
        },
        Expr::Logical { op, left, right } => Expr::Logical {
            op: op.clone(),
            left: Box::new(substitute_comptime_field_var_expr(left, var, fname, ftype)),
            right: Box::new(substitute_comptime_field_var_expr(right, var, fname, ftype)),
        },
        Expr::Call { callee, args } => Expr::Call {
            callee: Box::new(substitute_comptime_field_var_expr(callee, var, fname, ftype)),
            args: args
                .iter()
                .map(|a| substitute_comptime_field_var_expr(a, var, fname, ftype))
                .collect(),
        },
        Expr::SafeCall {
            object,
            member,
            args,
        } => Expr::SafeCall {
            object: Box::new(substitute_comptime_field_var_expr(object, var, fname, ftype)),
            member: member.clone(),
            args: args
                .iter()
                .map(|a| substitute_comptime_field_var_expr(a, var, fname, ftype))
                .collect(),
        },
        Expr::SafeMemberAccess { object, member } => Expr::SafeMemberAccess {
            object: Box::new(substitute_comptime_field_var_expr(object, var, fname, ftype)),
            member: member.clone(),
        },
        Expr::StringInterp(parts) => Expr::StringInterp(
            parts
                .iter()
                .map(|p| match p {
                    StringPart::Literal(s) => StringPart::Literal(s.clone()),
                    StringPart::Expr(e) => {
                        StringPart::Expr(substitute_comptime_field_var_expr(e, var, fname, ftype))
                    }
                })
                .collect(),
        ),
        Expr::Borrow { is_mut, expr } => Expr::Borrow {
            is_mut: *is_mut,
            expr: Box::new(substitute_comptime_field_var_expr(expr, var, fname, ftype)),
        },
        Expr::Deref(e) => Expr::Deref(Box::new(substitute_comptime_field_var_expr(e, var, fname, ftype))),
        Expr::Await(e) => Expr::Await(Box::new(substitute_comptime_field_var_expr(e, var, fname, ftype))),
        Expr::Old(e) => Expr::Old(Box::new(substitute_comptime_field_var_expr(e, var, fname, ftype))),
        Expr::Comptime(e) => {
            Expr::Comptime(Box::new(substitute_comptime_field_var_expr(e, var, fname, ftype)))
        }
        Expr::TryPropagate(e) => {
            Expr::TryPropagate(Box::new(substitute_comptime_field_var_expr(e, var, fname, ftype)))
        }
        Expr::CatchError {
            expr,
            err_var,
            fallback,
        } => Expr::CatchError {
            expr: Box::new(substitute_comptime_field_var_expr(expr, var, fname, ftype)),
            err_var: err_var.clone(),
            fallback: Box::new(substitute_comptime_field_var_expr(fallback, var, fname, ftype)),
        },
        Expr::ArrayLit(elems) => Expr::ArrayLit(
            elems
                .iter()
                .map(|e| substitute_comptime_field_var_expr(e, var, fname, ftype))
                .collect(),
        ),
        Expr::ArrayAccess { array, index } => Expr::ArrayAccess {
            array: Box::new(substitute_comptime_field_var_expr(array, var, fname, ftype)),
            index: Box::new(substitute_comptime_field_var_expr(index, var, fname, ftype)),
        },
        Expr::Cast { expr, target } => Expr::Cast {
            expr: Box::new(substitute_comptime_field_var_expr(expr, var, fname, ftype)),
            target: target.clone(),
        },
        Expr::SafeCast { expr, target } => Expr::SafeCast {
            expr: Box::new(substitute_comptime_field_var_expr(expr, var, fname, ftype)),
            target: target.clone(),
        },
        Expr::IsType {
            expr,
            target,
            negated,
        } => Expr::IsType {
            expr: Box::new(substitute_comptime_field_var_expr(expr, var, fname, ftype)),
            target: target.clone(),
            negated: *negated,
        },
        Expr::NullCoalesce { left, right } => Expr::NullCoalesce {
            left: Box::new(substitute_comptime_field_var_expr(left, var, fname, ftype)),
            right: Box::new(substitute_comptime_field_var_expr(right, var, fname, ftype)),
        },
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => Expr::Ternary {
            cond: Box::new(substitute_comptime_field_var_expr(cond, var, fname, ftype)),
            then_expr: Box::new(substitute_comptime_field_var_expr(then_expr, var, fname, ftype)),
            else_expr: Box::new(substitute_comptime_field_var_expr(else_expr, var, fname, ftype)),
        },
        Expr::NewArray { elem_type, size } => Expr::NewArray {
            elem_type: elem_type.clone(),
            size: Box::new(substitute_comptime_field_var_expr(size, var, fname, ftype)),
        },
        other => other.clone(),
    }
}

fn substitute_comptime_field_var_stmt(stmt: &Stmt, var: &str, fname: &str, ftype: &str) -> Stmt {
    match stmt {
        Stmt::Assign {
            target,
            explicit_type,
            value,
        } => Stmt::Assign {
            target: target.clone(),
            explicit_type: explicit_type.clone(),
            value: substitute_comptime_field_var_expr(value, var, fname, ftype),
        },
        Stmt::MemberAssign {
            object,
            member,
            value,
        } => Stmt::MemberAssign {
            object: substitute_comptime_field_var_expr(object, var, fname, ftype),
            member: member.clone(),
            value: substitute_comptime_field_var_expr(value, var, fname, ftype),
        },
        Stmt::ArrayAssign {
            array,
            index,
            value,
        } => Stmt::ArrayAssign {
            array: substitute_comptime_field_var_expr(array, var, fname, ftype),
            index: substitute_comptime_field_var_expr(index, var, fname, ftype),
            value: substitute_comptime_field_var_expr(value, var, fname, ftype),
        },
        Stmt::Expr(e) => Stmt::Expr(substitute_comptime_field_var_expr(e, var, fname, ftype)),
        Stmt::Return(e) => Stmt::Return(
            e.as_ref()
                .map(|x| substitute_comptime_field_var_expr(x, var, fname, ftype)),
        ),
        Stmt::Throw(e) => Stmt::Throw(substitute_comptime_field_var_expr(e, var, fname, ftype)),
        Stmt::ContractAssert { cond, message } => Stmt::ContractAssert {
            cond: substitute_comptime_field_var_expr(cond, var, fname, ftype),
            message: message.clone(),
        },
        Stmt::Defer(s) => {
            Stmt::Defer(Box::new(substitute_comptime_field_var_stmt(s, var, fname, ftype)))
        }
        Stmt::ErrDefer(s) => {
            Stmt::ErrDefer(Box::new(substitute_comptime_field_var_stmt(s, var, fname, ftype)))
        }
        Stmt::Guard { cond, else_branch } => Stmt::Guard {
            cond: substitute_comptime_field_var_expr(cond, var, fname, ftype),
            else_branch: else_branch
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        },
        Stmt::GuardLet {
            target,
            explicit_type,
            value,
            else_branch,
        } => Stmt::GuardLet {
            target: target.clone(),
            explicit_type: explicit_type.clone(),
            value: substitute_comptime_field_var_expr(value, var, fname, ftype),
            else_branch: else_branch
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        },
        Stmt::If {
            cond,
            then_branch,
            else_branch,
        } => Stmt::If {
            cond: substitute_comptime_field_var_expr(cond, var, fname, ftype),
            then_branch: then_branch
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
            else_branch: else_branch.as_ref().map(|eb| {
                eb.iter()
                    .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                    .collect()
            }),
        },
        Stmt::IfChain {
            parts,
            then_branch,
            else_branch,
        } => Stmt::IfChain {
            parts: parts
                .iter()
                .map(|p| match p {
                    IfCondPart::Expr(e) => {
                        IfCondPart::Expr(substitute_comptime_field_var_expr(e, var, fname, ftype))
                    }
                    IfCondPart::Let {
                        name,
                        explicit_type,
                        value,
                    } => IfCondPart::Let {
                        name: name.clone(),
                        explicit_type: explicit_type.clone(),
                        value: substitute_comptime_field_var_expr(value, var, fname, ftype),
                    },
                })
                .collect(),
            then_branch: then_branch
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
            else_branch: else_branch.as_ref().map(|eb| {
                eb.iter()
                    .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                    .collect()
            }),
        },
        Stmt::While { cond, body } => Stmt::While {
            cond: substitute_comptime_field_var_expr(cond, var, fname, ftype),
            body: body
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        },
        Stmt::For {
            var: lv,
            start,
            end,
            body,
        } => Stmt::For {
            var: lv.clone(),
            start: substitute_comptime_field_var_expr(start, var, fname, ftype),
            end: substitute_comptime_field_var_expr(end, var, fname, ftype),
            body: body
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        },
        Stmt::ForEach {
            var: lv,
            iterable,
            body,
        } => Stmt::ForEach {
            var: lv.clone(),
            iterable: substitute_comptime_field_var_expr(iterable, var, fname, ftype),
            body: body
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        },
        Stmt::With { target, body } => Stmt::With {
            target: substitute_comptime_field_var_expr(target, var, fname, ftype),
            body: body
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        },
        Stmt::Lock { obj, body } => Stmt::Lock {
            obj: substitute_comptime_field_var_expr(obj, var, fname, ftype),
            body: body
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        },
        Stmt::Block(stmts) => Stmt::Block(
            stmts
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        ),
        Stmt::Arena { name, body } => Stmt::Arena {
            name: name.clone(),
            body: body
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        },
        Stmt::TryCatch {
            try_body,
            catch_var,
            catch_type,
            catch_body,
        } => Stmt::TryCatch {
            try_body: try_body
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
            catch_var: catch_var.clone(),
            catch_type: catch_type.clone(),
            catch_body: catch_body
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        },
        Stmt::Destructure { names, value } => Stmt::Destructure {
            names: names.clone(),
            value: substitute_comptime_field_var_expr(value, var, fname, ftype),
        },
        Stmt::ComptimeFor {
            var: inner_var,
            target_type,
            body,
        } => Stmt::ComptimeFor {
            var: inner_var.clone(),
            target_type: target_type.clone(),
            body: body
                .iter()
                .map(|s| substitute_comptime_field_var_stmt(s, var, fname, ftype))
                .collect(),
        },
        Stmt::ExhaustiveWhen {
            subject,
            covered_variants,
            has_else,
            desugared,
        } => Stmt::ExhaustiveWhen {
            subject: substitute_comptime_field_var_expr(subject, var, fname, ftype),
            covered_variants: covered_variants.clone(),
            has_else: *has_else,
            desugared: Box::new(substitute_comptime_field_var_stmt(desugared, var, fname, ftype)),
        },
        other => other.clone(),
    }
}

fn collect_generic_instantiations_from_type(
    ty: &Type,
    templates: &HashMap<String, (usize, TypeDecl)>,
    insts: &mut Vec<(String, Vec<Type>)>,
) {
    match ty {
        Type::Generic(base, args) => {
            for a in args {
                collect_generic_instantiations_from_type(a, templates, insts);
            }
            let norm_args: Vec<Type> = args
                .iter()
                .map(|a| substitute_type(a, &HashMap::new()))
                .collect();
            if templates.contains_key(base) {
                let entry = (base.clone(), norm_args);
                if !insts.contains(&entry) {
                    insts.push(entry);
                }
            }
        }
        Type::Array(inner) | Type::Ref(inner, _) | Type::ErrorUnion(inner) => {
            collect_generic_instantiations_from_type(inner, templates, insts);
        }
        _ => {}
    }
}

fn collect_generic_instantiations_from_expr(
    expr: &Expr,
    templates: &HashMap<String, (usize, TypeDecl)>,
    insts: &mut Vec<(String, Vec<Type>)>,
) {
    match expr {
        Expr::Ident(name) => {
            if let Some((base, rest)) = name.split_once("__") {
                if let Some((_, td)) = templates.get(base) {
                    let parts: Vec<&str> = rest.split('_').collect();
                    if parts.len() == td.type_params.len() {
                        let args: Vec<Type> = parts.into_iter().map(parse_mangled_tag_to_type).collect();
                        let entry = (base.to_string(), args);
                        if !insts.contains(&entry) {
                            insts.push(entry);
                        }
                    }
                }
            }
        }
        Expr::Call { callee, args } => {
            collect_generic_instantiations_from_expr(callee, templates, insts);
            for a in args {
                collect_generic_instantiations_from_expr(a, templates, insts);
            }
        }
        Expr::MemberAccess { object, .. } | Expr::SafeMemberAccess { object, .. } => {
            collect_generic_instantiations_from_expr(object, templates, insts);
        }
        Expr::SafeCall { object, args, .. } => {
            collect_generic_instantiations_from_expr(object, templates, insts);
            for a in args {
                collect_generic_instantiations_from_expr(a, templates, insts);
            }
        }
        Expr::Unary { expr, .. }
        | Expr::Borrow { expr, .. }
        | Expr::Deref(expr)
        | Expr::Old(expr)
        | Expr::Comptime(expr)
        | Expr::Await(expr) => {
            collect_generic_instantiations_from_expr(expr, templates, insts);
        }
        Expr::Binary { left, right, .. }
        | Expr::Logical { left, right, .. }
        | Expr::NullCoalesce { left, right }
        | Expr::ArrayAccess { array: left, index: right } => {
            collect_generic_instantiations_from_expr(left, templates, insts);
            collect_generic_instantiations_from_expr(right, templates, insts);
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            collect_generic_instantiations_from_expr(cond, templates, insts);
            collect_generic_instantiations_from_expr(then_expr, templates, insts);
            collect_generic_instantiations_from_expr(else_expr, templates, insts);
        }
        Expr::Cast { expr, target }
        | Expr::SafeCast { expr, target }
        | Expr::IsType { expr, target, .. } => {
            collect_generic_instantiations_from_expr(expr, templates, insts);
            collect_generic_instantiations_from_type(target, templates, insts);
        }
        Expr::NewArray { elem_type, size } => {
            collect_generic_instantiations_from_type(elem_type, templates, insts);
            collect_generic_instantiations_from_expr(size, templates, insts);
        }
        Expr::ArrayLit(elems) => {
            for e in elems {
                collect_generic_instantiations_from_expr(e, templates, insts);
            }
        }
        Expr::ClassLiteral(ty) => collect_generic_instantiations_from_type(ty, templates, insts),
        _ => {}
    }
}

fn collect_generic_instantiations_from_stmt(
    stmt: &Stmt,
    templates: &HashMap<String, (usize, TypeDecl)>,
    insts: &mut Vec<(String, Vec<Type>)>,
) {
    match stmt {
        Stmt::Assign {
            explicit_type,
            value,
            ..
        } => {
            if let Some(t) = explicit_type {
                collect_generic_instantiations_from_type(t, templates, insts);
            }
            collect_generic_instantiations_from_expr(value, templates, insts);
        }
        Stmt::MemberAssign { object, value, .. } => {
            collect_generic_instantiations_from_expr(object, templates, insts);
            collect_generic_instantiations_from_expr(value, templates, insts);
        }
        Stmt::ArrayAssign {
            array,
            index,
            value,
        } => {
            collect_generic_instantiations_from_expr(array, templates, insts);
            collect_generic_instantiations_from_expr(index, templates, insts);
            collect_generic_instantiations_from_expr(value, templates, insts);
        }
        Stmt::Expr(e) | Stmt::Throw(e) | Stmt::ContractAssert { cond: e, .. } => {
            collect_generic_instantiations_from_expr(e, templates, insts);
        }
        Stmt::Return(Some(e)) => collect_generic_instantiations_from_expr(e, templates, insts),
        Stmt::Defer(s) | Stmt::ErrDefer(s) => {
            collect_generic_instantiations_from_stmt(s, templates, insts);
        }
        Stmt::Guard { cond, else_branch } => {
            collect_generic_instantiations_from_expr(cond, templates, insts);
            for s in else_branch {
                collect_generic_instantiations_from_stmt(s, templates, insts);
            }
        }
        Stmt::GuardLet {
            explicit_type,
            value,
            else_branch,
            ..
        } => {
            if let Some(t) = explicit_type {
                collect_generic_instantiations_from_type(t, templates, insts);
            }
            collect_generic_instantiations_from_expr(value, templates, insts);
            for s in else_branch {
                collect_generic_instantiations_from_stmt(s, templates, insts);
            }
        }
        Stmt::If {
            cond,
            then_branch,
            else_branch,
        } => {
            collect_generic_instantiations_from_expr(cond, templates, insts);
            for s in then_branch {
                collect_generic_instantiations_from_stmt(s, templates, insts);
            }
            if let Some(eb) = else_branch {
                for s in eb {
                    collect_generic_instantiations_from_stmt(s, templates, insts);
                }
            }
        }
        Stmt::While { cond, body } => {
            collect_generic_instantiations_from_expr(cond, templates, insts);
            for s in body {
                collect_generic_instantiations_from_stmt(s, templates, insts);
            }
        }
        Stmt::For {
            start, end, body, ..
        } => {
            collect_generic_instantiations_from_expr(start, templates, insts);
            collect_generic_instantiations_from_expr(end, templates, insts);
            for s in body {
                collect_generic_instantiations_from_stmt(s, templates, insts);
            }
        }
        Stmt::ForEach { iterable, body, .. } => {
            collect_generic_instantiations_from_expr(iterable, templates, insts);
            for s in body {
                collect_generic_instantiations_from_stmt(s, templates, insts);
            }
        }
        Stmt::With { target, body } | Stmt::Lock { obj: target, body } => {
            collect_generic_instantiations_from_expr(target, templates, insts);
            for s in body {
                collect_generic_instantiations_from_stmt(s, templates, insts);
            }
        }
        Stmt::Block(stmts) | Stmt::Arena { body: stmts, .. } => {
            for s in stmts {
                collect_generic_instantiations_from_stmt(s, templates, insts);
            }
        }
        Stmt::TryCatch {
            try_body,
            catch_body,
            ..
        } => {
            for s in try_body {
                collect_generic_instantiations_from_stmt(s, templates, insts);
            }
            for s in catch_body {
                collect_generic_instantiations_from_stmt(s, templates, insts);
            }
        }
        Stmt::Destructure { value, .. } => {
            collect_generic_instantiations_from_expr(value, templates, insts);
        }
        _ => {}
    }
}

fn specialize_type_decl(td: &TypeDecl, args: &[Type]) -> TypeDecl {
    let mut subst = HashMap::new();
    for (tp, arg) in td.type_params.iter().zip(args.iter()) {
        subst.insert(tp.clone(), arg.clone());
    }
    let mut spec = td.clone();
    spec.name = mangle_generic_name(&td.name, args);
    spec.type_params.clear();
    for f in &mut spec.fields {
        f.field_type = substitute_type(&f.field_type, &subst);
    }
    for c in &mut spec.constructors {
        for p in &mut c.params {
            p.param_type = substitute_type(&p.param_type, &subst);
        }
    }
    for m in &mut spec.methods {
        m.return_type = substitute_type(&m.return_type, &subst);
        for p in &mut m.params {
            p.param_type = substitute_type(&p.param_type, &subst);
        }
    }
    spec
}

fn monomorphize_modules(modules: &[Module]) -> Vec<Module> {
    let mut templates: HashMap<String, (usize, TypeDecl)> = HashMap::new();
    for (m_idx, m) in modules.iter().enumerate() {
        for td in &m.types {
            if !td.type_params.is_empty() {
                templates.insert(td.name.clone(), (m_idx, td.clone()));
            }
        }
    }
    if templates.is_empty() {
        return modules.to_vec();
    }

    let mut insts: Vec<(String, Vec<Type>)> = Vec::new();
    for m in modules {
        for g in &m.globals {
            if let Some(t) = &g.var_type {
                collect_generic_instantiations_from_type(t, &templates, &mut insts);
            }
            collect_generic_instantiations_from_expr(&g.value, &templates, &mut insts);
        }
        for s in &m.init_stmts {
            collect_generic_instantiations_from_stmt(s, &templates, &mut insts);
        }
        for td in &m.types {
            if !td.type_params.is_empty() {
                continue;
            }
            for f in &td.fields {
                collect_generic_instantiations_from_type(&f.field_type, &templates, &mut insts);
                if let Some(d) = &f.default_value {
                    collect_generic_instantiations_from_expr(d, &templates, &mut insts);
                }
            }
            for c in &td.constructors {
                for p in &c.params {
                    collect_generic_instantiations_from_type(&p.param_type, &templates, &mut insts);
                }
                for s in &c.body {
                    collect_generic_instantiations_from_stmt(s, &templates, &mut insts);
                }
            }
            for meth in &td.methods {
                collect_generic_instantiations_from_type(&meth.return_type, &templates, &mut insts);
                for p in &meth.params {
                    collect_generic_instantiations_from_type(&p.param_type, &templates, &mut insts);
                }
                for s in &meth.body {
                    collect_generic_instantiations_from_stmt(s, &templates, &mut insts);
                }
            }
        }
        for func in &m.functions {
            collect_generic_instantiations_from_type(&func.return_type, &templates, &mut insts);
            for p in &func.params {
                collect_generic_instantiations_from_type(&p.param_type, &templates, &mut insts);
            }
            for s in &func.body {
                collect_generic_instantiations_from_stmt(s, &templates, &mut insts);
            }
        }
    }

    let mut out = modules.to_vec();
    for m in &mut out {
        m.types.retain(|td| td.type_params.is_empty());
    }
    for (base, args) in insts {
        if let Some((m_idx, td)) = templates.get(&base) {
            let spec = specialize_type_decl(td, &args);
            out[*m_idx].types.push(spec);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::reader::DexIndex;
    use crate::lexer::Lexer;
    use crate::parser::Parser;

    fn compile_sources(sources: &[(&str, &str)], stubs: &[&Path]) -> Result<Vec<u8>, String> {
        let mut modules = Vec::with_capacity(sources.len());
        for (mod_name, src) in sources {
            let tokens = Lexer::new(src).tokenize()?;
            let module = Parser::new(tokens).parse_module(mod_name)?;
            modules.push(module);
        }
        let mut checker = crate::checker::BorrowChecker::new();
        for module in &modules {
            checker
                .check_module(module)
                .map_err(|errs| errs.join("; "))?;
        }
        let mut sdk = SdkIndex::load_default();
        if !stubs.is_empty() {
            let s = sdk.get_or_insert_with(SdkIndex::new_empty);
            for p in stubs {
                s.add_stub_path(p)?;
            }
        }
        let cg = Codegen::with_sdk_and_contracts("Main", sdk, ContractPolicy::Enforce);
        cg.compile_modules(&modules)?.build()
    }

    #[test]
    fn test_new_language_features_codegen() {
        let src = r#"
package com.test
module FeatureProbe

import java.util.ArrayList

volatile enabled: bool = true
matrix: [f32] = [f32; 9]
lockObj: Object = null

init:
    lockObj = Object()
    matrix[0] = 1.5

sync fn compute(self, scale: f32 = 2.0, extra: Object = null) -> i32:
    lock lockObj:
        cls = FeatureProbe.class
        name: str = cls.getName()
        num = (extra as? Number) ?? 3
        isStr = extra is str
        ok = (isStr and name.length() > 0) ? (scale > 1.0) : (scale >= 0.5)
        acc = 0.0
        for v in matrix:
            acc = acc + v
        items = ArrayList()
        items.add(extra)
        for _item in items:
            acc = acc + 1.0
        try:
            if ok:
                return (acc as i32) + num.intValue()
            return 0
        catch _e as Throwable:
            return -1
"#;
        let dex_bytes = compile_sources(&[("FeatureProbe", src)], &[]).expect("FeatureProbe compilation failed");
        let idx = DexIndex::from_bytes(dex_bytes).expect("Invalid DEX output");
        let cls = idx
            .get_class("com/test/FeatureProbe")
            .expect("FeatureProbe class missing");

        assert!(cls.fields.iter().any(|f| f.name == "enabled" && f.is_static && f.descriptor == "Z"));
        assert!(cls.fields.iter().any(|f| f.name == "matrix" && f.descriptor == "[F"));
        assert!(cls.methods.iter().any(|m| m.name == "<clinit>" && m.is_static));
        assert!(cls.methods.iter().any(|m| m.name == "<init>"));
        assert!(cls.methods.iter().any(|m| {
            m.name == "compute"
                && !m.is_static
                && m.params == vec!["F".to_string(), "Ljava/lang/Object;".to_string()]
                && m.return_type == "I"
        }));
        assert!(cls.methods.iter().any(|m| {
            m.name == "compute"
                && !m.is_static
                && m.params == vec!["F".to_string()]
                && m.return_type == "I"
        }));
        assert!(cls.methods.iter().any(|m| {
            m.name == "compute" && !m.is_static && m.params.is_empty() && m.return_type == "I"
        }));
    }

    #[test]
    fn test_blurbgmessage_multi_module_dex_metadata() {
        let stub_path = Path::new("stubs/exteragram.sstub");
        if !stub_path.exists() {
            return;
        }
        let s1 = std::fs::read_to_string("examples/blurbgmessage_synvra/blur_config.syn").unwrap();
        let s2 = std::fs::read_to_string("examples/blurbgmessage_synvra/blur_drawer.syn").unwrap();
        let s3 = std::fs::read_to_string("examples/blurbgmessage_synvra/blur_hook_bridge.syn").unwrap();

        let dex_bytes = compile_sources(
            &[
                ("BlurConfig", &s1),
                ("BlurDrawer", &s2),
                ("BlurHookBridge", &s3),
            ],
            &[stub_path],
        )
        .expect("blurbgmessage build failed");
        let idx = DexIndex::from_bytes(dex_bytes).expect("Invalid DEX");

        let cfg = idx.get_class("com/swaga/blurbgmessage/BlurConfig").expect("BlurConfig");
        assert!(cfg.fields.iter().any(|f| f.name == "transparency" && f.is_static && f.descriptor == "I"));
        assert!(cfg.methods.iter().any(|m| m.name == "setTransparency" && m.is_static));

        let _drawer = idx.get_class("com/swaga/blurbgmessage/BlurDrawer").expect("BlurDrawer");
        let log_cls = idx
            .get_class("com/swaga/blurbgmessage/BlurDrawer$BridgeLog")
            .expect("BlurDrawer$BridgeLog");
        assert!(log_cls.fields.iter().any(|f| f.name == "TAG" && f.is_static));
        assert!(log_cls.fields.iter().any(|f| f.name == "INSTANCE" && f.is_static));
        assert!(log_cls.methods.iter().any(|m| m.name == "write" && m.is_static));

        let src_cls = idx
            .get_class("com/swaga/blurbgmessage/BlurDrawer$WallpaperSource")
            .expect("BlurDrawer$WallpaperSource");
        assert!(src_cls.methods.iter().any(|m| m.name == "extractBitmap" && m.is_static));

        let renderer = idx
            .get_class("com/swaga/blurbgmessage/BlurDrawer$GlassRenderer")
            .expect("BlurDrawer$GlassRenderer");
        assert!(renderer.methods.iter().any(|m| {
            m.name == "getGlassColor"
                && m.params == vec!["Lorg/telegram/ui/ActionBar/MessageDrawable;".to_string()]
                && m.return_type == "I"
        }));
        assert!(renderer.methods.iter().any(|m| m.name == "useGlass" && m.params.len() == 1));
        assert!(renderer.methods.iter().any(|m| m.name == "useGlass" && m.params.len() == 2));

        let bridge = idx
            .get_class("com/swaga/blurbgmessage/BlurHookBridge")
            .expect("BlurHookBridge");
        assert!(bridge.fields.iter().any(|f| f.name == "installed" && f.is_static));
        assert!(bridge.methods.iter().any(|m| m.name == "onLoad" && !m.is_static && m.params.len() == 1));
        assert!(bridge.methods.iter().any(|m| m.name == "onLoad" && !m.is_static && m.params.len() == 2));
        assert!(bridge.methods.iter().any(|m| m.name == "installHooks" && m.is_static && m.params.len() == 2));
        assert!(bridge.methods.iter().any(|m| m.name == "isInstalled" && m.is_static && m.return_type == "Z"));

        let mb = idx.get_class("synvra/hook/SynvraBridge").expect("SynvraBridge");
        assert!(idx.get_class("synvra/hook/SynvraXposedHook").is_some());
        assert!(idx.get_class("synvra/hook/MethodHookParam").is_some());
        assert!(idx.get_class("synvra/hook/HookEntry").is_some());
        assert!(idx.get_class("synvra/hook/HookInvocationHandler").is_none());

        assert!(mb.methods.iter().any(|m| m.name == "<clinit>" && m.is_static));
        assert!(mb.methods.iter().any(|m| m.name == "dispatchDirectHook" && m.is_static));
        assert!(mb.methods.iter().any(|m| m.name == "lookupField" && m.is_static));
        assert!(mb.methods.iter().any(|m| m.name == "lookupMethods" && m.is_static));
        assert!(mb.methods.iter().any(|m| m.name == "findMethod" && m.is_static));
        assert!(mb.fields.iter().any(|f| f.name == "fieldCache" && f.is_static));
        assert!(mb.fields.iter().any(|f| f.name == "methodCache" && f.is_static));
        assert!(mb.fields.iter().any(|f| f.name == "xpClass" && f.is_static));

        for pruned in [
            "proceedChain",
            "invokeOriginal",
            "loadDexBytes",
            "getUnsafe",
            "createVectorProxy",
            "registerArtHook",
            "getHookCount",
            "dispatchHook",
            "dispatchHookParam",
            "dispatchHookParamKey",
        ] {
            assert!(
                !mb.methods.iter().any(|m| m.name == pruned),
                "Expected unused SynvraBridge.{pruned} to be tree-shaken"
            );
        }
    }

    #[test]
    fn test_hook_runtime_tree_shaking_minimal_apps() {
        // 1) Bridge reflection app: keeps only field helpers + fieldCache + <clinit>, omits hooks/proxies.
        let bridge_src = r#"
package com.test

fn probe(obj: Object) -> Object:
    SynvraBridge.unsealHiddenApi()
    SynvraBridge.setField(obj, "flag", "ok")
    return SynvraBridge.getField(obj, "flag")
"#;
        let bridge_dex = compile_sources(&[("BridgeProbe", bridge_src)], &[])
            .expect("BridgeProbe compile failed");
        let b_idx = DexIndex::from_bytes(bridge_dex).expect("Invalid bridge DEX");
        assert!(b_idx.get_class("synvra/hook/HookInvocationHandler").is_none());
        assert!(b_idx.get_class("synvra/hook/SynvraXposedHook").is_none());
        assert!(b_idx.get_class("synvra/hook/HookEntry").is_none());
        assert!(b_idx.get_class("synvra/hook/MethodHookParam").is_none());

        let mb = b_idx.get_class("synvra/hook/SynvraBridge").expect("SynvraBridge");
        assert!(mb.methods.iter().any(|m| m.name == "<clinit>"));
        assert!(mb.methods.iter().any(|m| m.name == "unsealHiddenApi"));
        assert!(mb.methods.iter().any(|m| m.name == "lookupField"));
        assert!(mb.methods.iter().any(|m| m.name == "findField"));
        assert!(mb.methods.iter().any(|m| m.name == "getField"));
        assert!(mb.methods.iter().any(|m| m.name == "setField"));
        assert!(mb.fields.iter().any(|f| f.name == "fieldCache"));
        assert!(!mb.fields.iter().any(|f| f.name == "methodCache"));
        for pruned in [
            "proceedChain",
            "invokeOriginal",
            "loadDexBytes",
            "getUnsafe",
            "callMethod",
            "installHooks",
            "attachHooks",
        ] {
            assert!(
                !mb.methods.iter().any(|m| m.name == pruned),
                "BridgeProbe should prune unused SynvraBridge.{pruned}"
            );
        }

        // 2) Contract-only app: keeps only onContractViolation, omits <clinit> and reflection caches.
        let contract_src = r#"
package com.test

sync fn positive_only(x: i32) -> i32:
    pre x > 0, "x must be positive"
    return x * 2
"#;
        let contract_dex = compile_sources(&[("ContractProbe", contract_src)], &[])
            .expect("ContractProbe compile failed");
        let c_idx = DexIndex::from_bytes(contract_dex).expect("Invalid contract DEX");
        assert!(c_idx.get_class("synvra/hook/HookInvocationHandler").is_none());
        assert!(c_idx.get_class("synvra/hook/SynvraXposedHook").is_none());
        assert!(c_idx.get_class("synvra/hook/HookEntry").is_none());
        assert!(c_idx.get_class("synvra/hook/MethodHookParam").is_none());

        let cb = c_idx.get_class("synvra/hook/SynvraBridge").expect("SynvraBridge");
        assert!(cb.methods.iter().any(|m| m.name == "onContractViolation"));
        assert!(!cb.methods.iter().any(|m| m.name == "<clinit>"));
        assert!(cb.fields.is_empty());
        for pruned in [
            "proceedChain",
            "invokeOriginal",
            "loadDexBytes",
            "getUnsafe",
            "getField",
            "callMethod",
        ] {
            assert!(
                !cb.methods.iter().any(|m| m.name == pruned),
                "ContractProbe should prune unused SynvraBridge.{pruned}"
            );
        }
    }

    #[test]
    fn test_structured_imports_and_unused_duplicate_collision_checks() {
        let valid_src = r#"
module ImportProbe alias com.test.imports

import android:
    graphics:
        Bitmap, Paint
        drawable: ColorDrawable as CD
    util.Log
import java.util as ju
import java.lang.StringBuilder as _

sync fn probe(d: CD, name: String) -> i32:
    b = Bitmap.createBitmap(4, 4, Bitmap.Config.ARGB_8888)
    p = Paint()
    arr = ju.ArrayList()
    arr.add(b)
    arr.add(p)
    arr.add(d)
    Log.d("Probe", f"item={name}, size={arr.size()}")
    return arr.size()
"#;
        let dex_bytes =
            compile_sources(&[("ImportProbe", valid_src)], &[]).expect("Valid structured imports failed");
        let idx = DexIndex::from_bytes(dex_bytes).expect("Invalid DEX");
        assert!(idx.get_class("com/test/imports/ImportProbe").is_some());

        // Unused import fails by default, passes with allow_unused_imports = true
        let unused_src = r#"
module UnusedProbe alias com.test.imports
import java.util.ArrayList
import android.util.Log
sync fn ok() -> void: Log.d("Tag", "hi")
"#;
        let tokens = Lexer::new(unused_src).tokenize().unwrap();
        let unused_mod = Parser::new(tokens).parse_module("UnusedProbe").unwrap();
        let errs = crate::checker::BorrowChecker::new()
            .check_module(&unused_mod)
            .unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("Unused import 'java.util.ArrayList'")),
            "Expected unused import error, got {:?}",
            errs
        );
        crate::checker::BorrowChecker::with_unused_imports_allowed(true)
            .check_module(&unused_mod)
            .expect("Expected --allow-unused-imports mode to accept unused import");

        // Duplicate import detection
        let dup_src = r#"
import android.util.Log
import android.util.Log
sync fn ok() -> void: Log.d("Tag", "hi")
"#;
        let tokens = Lexer::new(dup_src).tokenize().unwrap();
        let dup_mod = Parser::new(tokens).parse_module("DupProbe").unwrap();
        let dup_errs = crate::checker::BorrowChecker::new()
            .check_module(&dup_mod)
            .unwrap_err();
        assert!(
            dup_errs.iter().any(|e| e.contains("Duplicate import 'android.util.Log'")),
            "Expected duplicate import error, got {:?}",
            dup_errs
        );

        // Import alias collision detection
        let col_src = r#"
import a.b.Item
import c.d.Item
sync fn ok(x: Item) -> Object = x
"#;
        let tokens = Lexer::new(col_src).tokenize().unwrap();
        let col_mod = Parser::new(tokens).parse_module("CollisionProbe").unwrap();
        let col_errs = crate::checker::BorrowChecker::new()
            .check_module(&col_mod)
            .unwrap_err();
        assert!(
            col_errs.iter().any(|e| e.contains("collides")),
            "Expected collision error, got {:?}",
            col_errs
        );

        // Const immutability check
        let const_src = r#"
const LIMIT: i32 = 10
sync fn bad() -> void:
    LIMIT = 20
"#;
        let tokens = Lexer::new(const_src).tokenize().unwrap();
        let const_mod = Parser::new(tokens).parse_module("ConstProbe").unwrap();
        let const_errs = crate::checker::BorrowChecker::new()
            .check_module(&const_mod)
            .unwrap_err();
        assert!(
            const_errs.iter().any(|e| e.contains("const") && e.contains("LIMIT")),
            "Expected const reassignment error, got {:?}",
            const_errs
        );
    }

    #[test]
    fn test_oop_sugar_and_smart_casts_codegen() {
        let src = r#"
module Demo alias com.test.CustomDemo

import android.graphics.drawable: ColorDrawable, Drawable
import java.lang.StringBuilder

const VERSION: i32 = 2

struct Vec2:
    x: i32
    y: i32 = 1

    fn lenSq() -> i32 = x * x + y * y

class Counter:
    count: i32

    init(): self.count = 0

    init(start: i32): self.count = start

    fn inc(delta: i32 = 1) -> i32:
        count += delta
        return count

    static fn makeZero() -> Counter = Counter()

object Utils:
    const LABEL: String = "v2"

    sync fn format(msg: String) -> String = f"{LABEL}:{msg}"

    sync fn describe(d: Drawable, sb: StringBuilder, tag: String) -> i32:
        sb?.append("ok")
        score = VERSION
        score *= 3
        score -= 1
        when d:
            is ColorDrawable -> score += (d.getColor() & 0xFF)
            else -> score += 5
        if d is ColorDrawable:
            score += d.getAlpha()
        if tag == "blur":
            score += 10
        v = Vec2(3)
        score += v.lenSq()
        c = Counter.makeZero()
        return score + c.inc() + (sb?.length() ?? 0)
"#;
        let dex_bytes = compile_sources(&[("Demo", src)], &[]).expect("Demo compilation failed");
        let idx = DexIndex::from_bytes(dex_bytes).expect("Invalid DEX");

        assert!(idx.get_class("com/test/CustomDemo").is_some());
        let vec2 = idx.get_class("com/test/CustomDemo$Vec2").expect("Vec2");
        assert!(vec2.methods.iter().any(|m| m.name == "<init>" && m.params.len() == 1));
        assert!(vec2.methods.iter().any(|m| m.name == "<init>" && m.params.len() == 2));
        assert!(vec2.methods.iter().any(|m| m.name == "lenSq" && !m.is_static && m.return_type == "I"));

        let counter = idx.get_class("com/test/CustomDemo$Counter").expect("Counter");
        assert!(counter.methods.iter().any(|m| m.name == "<init>" && m.params.is_empty()));
        assert!(counter.methods.iter().any(|m| m.name == "<init>" && m.params == vec!["I".to_string()]));
        assert!(counter.methods.iter().any(|m| m.name == "inc" && !m.is_static && m.params.is_empty()));
        assert!(counter.methods.iter().any(|m| m.name == "inc" && !m.is_static && m.params == vec!["I".to_string()]));
        assert!(counter.methods.iter().any(|m| m.name == "makeZero" && m.is_static));

        let utils = idx.get_class("com/test/CustomDemo$Utils").expect("Utils");
        assert!(utils.fields.iter().any(|f| f.name == "INSTANCE" && f.is_static));
        assert!(utils.fields.iter().any(|f| f.name == "LABEL" && f.is_static));
        assert!(utils.methods.iter().any(|m| m.name == "format" && m.is_static && m.return_type == "Ljava/lang/String;"));
        assert!(utils.methods.iter().any(|m| m.name == "describe" && m.is_static && m.return_type == "I"));
    }

    #[test]
    fn test_extensions_guard_errdefer_and_local_imports() {
        let sibling_src = r#"
module HelperConfig alias com.test.ext.HelperConfig

val ENABLED: bool = true
val FACTOR: i32 = 42

sync fn isReady() -> bool:
    return ENABLED
"#;

        let main_src = r#"
module ExtDemo alias com.test.ext.ExtDemo

import .HelperConfig
import android.graphics.Paint

extend Paint:
    sync fn setAlphaPct(pct: f32) -> void:
        val a = (pct * 255.0) as i32
        self.setAlpha(a)

    sync fn calcScore() -> i32:
        return 100

sync fn testGuard(p: Paint, flag: bool) -> i32:
    guard flag else:
        return -1
    guard val safe_paint = p else:
        return -2
    safe_paint.setAlphaPct(0.5)
    return safe_paint.calcScore() + HelperConfig.FACTOR

sync fn testErrDefer(p: Paint) -> i32:
    p.setAlpha(10)
    errdefer p.setAlpha(0)
    return 1
"#;

        let dex_bytes = compile_sources(&[("HelperConfig", sibling_src), ("ExtDemo", main_src)], &[])
            .expect("Compilation failed");
        let idx = DexIndex::from_bytes(dex_bytes).expect("Invalid DEX");

        let helper_cls = idx.get_class("com/test/ext/HelperConfig").expect("HelperConfig class missing");
        assert!(helper_cls.methods.iter().any(|m| m.name == "isReady"));

        let demo_cls = idx.get_class("com/test/ext/ExtDemo").expect("ExtDemo class missing");
        assert!(demo_cls.methods.iter().any(|m| m.name == "setAlphaPct" && m.is_static));
        assert!(demo_cls.methods.iter().any(|m| m.name == "calcScore" && m.is_static));
        assert!(demo_cls.methods.iter().any(|m| m.name == "testGuard" && m.is_static));
        assert!(demo_cls.methods.iter().any(|m| m.name == "testErrDefer" && m.is_static));
    }

    #[test]
    fn test_const_inlining_destructuring_with_and_value_structs() {
        let sibling_src = r#"
module SiblingConfig alias com.test.opt.SiblingConfig

const MAGIC: i32 = 42
const FLAG: bool = true
const TITLE: String = "SynvraSpeed"
"#;

        let main_src = r#"
module OptDemo alias com.test.opt.OptDemo

import .SiblingConfig
import android.graphics.Paint

struct FastColor:
    value: i32

extend Paint:
    val isTransparent: bool get:
        return self.getAlpha() == 0

sync fn testInlining() -> i32:
    val m = SiblingConfig.MAGIC
    val f = SiblingConfig.FLAG
    val t = SiblingConfig.TITLE
    return m

sync fn testDestructure() -> i32:
    val arr = [10, 20, 30]
    val (a, b, c) = arr
    return a + b + c

sync fn testWithBlock(p: Paint) -> bool:
    with p:
        setAlpha(255)
    return p.isTransparent

sync fn testValueStruct() -> i32:
    val c = FastColor(12345)
    return c.value

sync fn testGuardSmartCast(p: Object) -> i32:
    guard p is Paint else:
        return -1
    return p.getAlpha()
"#;

        let dex_bytes = compile_sources(&[("SiblingConfig", sibling_src), ("OptDemo", main_src)], &[])
            .expect("Compilation failed");
        let idx = DexIndex::from_bytes(dex_bytes).expect("Invalid DEX");

        let opt_cls = idx.get_class("com/test/opt/OptDemo").expect("OptDemo class missing");
        assert!(opt_cls.methods.iter().any(|m| m.name == "testInlining" && m.is_static && m.return_type == "I"));
        assert!(opt_cls.methods.iter().any(|m| m.name == "testDestructure" && m.is_static && m.return_type == "I"));
        assert!(opt_cls.methods.iter().any(|m| m.name == "testWithBlock" && m.is_static && m.return_type == "Z"));
        assert!(opt_cls.methods.iter().any(|m| m.name == "testValueStruct" && m.is_static && m.return_type == "I"));
        assert!(opt_cls.methods.iter().any(|m| m.name == "testGuardSmartCast" && m.is_static && m.return_type == "I"));
        assert!(opt_cls.methods.iter().any(|m| m.name == "isTransparent" && m.is_static && m.return_type == "Z"));
    }

    #[test]
    fn test_smart_hooks_generics_inline_comptime_and_stdlib() {
        let src = r#"
module NextGenShowcase alias com.test.nextgen.NextGenShowcase

import std.gfx
import std.col
import std.reflect
import std.bench
import android.graphics: Canvas, Paint, Path, Matrix, Bitmap
import org.telegram.ui.ActionBar.MessageDrawable

struct Pair<A, B>:
    let first: A
    let second: B

inline sync fn fastScale(x: i32, factor: i32) -> i32:
    let prod = x * factor
    return prod + 1

sync fn exerciseAll(canvas: Canvas, paint: Paint, path: Path, matrix: Matrix, bmp: Bitmap, target: Object) -> i32:
    let comptimeColor = comptime ColorUtils.argb(128, 42, 82, 190)
    let hiddenName = comptime encrypt("org.telegram.messenger.SecretConfig")
    let pair = Pair<i32, f32>(comptimeColor, 2.5)
    let nums = List<i32>(8)
    nums.add(fastScale(10, 3))
    let floats = List<f32>(4)
    floats.add(pair.second)
    let map = Map<i32, i32>(16)
    map.put(1, nums.get(0))
    let objMap = Map<i32, Object>(16)
    objMap.put(1, hiddenName)
    let lru = LruCache<Object, Object>(8)
    lru.put(hiddenName, target)
    let ring = RingBuffer<Object>(8)
    ring.push(hiddenName)

    let scheme = MD3Tokens.dynamicDarkScheme(0xFF6750A4)
    let lightScheme = MD3Tokens.dynamicLightScheme(0xFF6750A4)
    let elevColor = MD3Tokens.surfaceAtLevel(scheme.surfaceContainer, scheme.surfaceTint, 2)
    let glassTint = ColorUtils.tintForGlass(elevColor, lightScheme.primary, 84)
    let eased = Easings.smoothStep(0.5) + Easings.emphasizedDecelerate(0.3) + Easings.overshoot(0.7)
    let px = Units.dp(12.0)

    Bench.measure("render_frame"):
        canvas.withSave:
            canvas.withTranslation(4.0, 8.0):
                PathKit.roundRect(path, 0.0, 0.0, 120.0, 64.0, 16.0, 16.0)
                PathKit.squircle(path, 0.0, 0.0, 120.0, 64.0, 16.0)
                PathKit.bubblePath(path, 0.0, 0.0, 120.0, 64.0, 16.0, true)
                let grad = ShaderKit.linearVertical(0.0, 64.0, glassTint, scheme.primaryContainer)
                ShaderKit.fitCoverMatrix(matrix, 100, 100, 200, 200)
                MD3Components.drawGlassPath(canvas, path, paint, paint, grad, glassTint, scheme.outlineVariant, 1.5)
                MD3Components.drawElevatedCard(canvas, paint, 0.0, 0.0, 120.0, 64.0, 16.0, scheme, 2)
                MD3Components.drawSwitch(canvas, paint, 8.0, 8.0, 52.0, 32.0, eased * 0.5, scheme)
                MD3Components.drawLinearProgress(canvas, paint, 8.0, 48.0, 112.0, 52.0, 0.65, scheme.primary, scheme.surfaceContainerHighest)
                MD3Components.drawSelectionOverlay(canvas, path, paint, scheme.primary, 0.8)

    let reflVal = Reflect.getInt(target, "currentType", 7)
    return map.get(1, 0) + px + reflVal

@before(MessageDrawable.draw, 10)
sync fn onBeforeDraw(param: MethodHookParam, canvas: Canvas, paint: Paint):
    if canvas != null and paint != null:
        paint.setAlpha(200)

@before(MessageDrawable.*, "(Landroid/graphics/Canvas;)V", priority = 25)
sync fn onWildcardCanvasDraw(param: MethodHookParam, canvas: Canvas):
    if canvas != null:
        let _ = canvas.save()
        canvas.restore()
"#;

        let dex_bytes = compile_sources(&[("NextGenShowcase", src)], &[])
            .expect("NextGenShowcase compilation failed");
        let idx = DexIndex::from_bytes(dex_bytes).expect("Invalid DEX");

        assert!(
            !idx.has_string("org.telegram.messenger.SecretConfig"),
            "Plaintext string inside comptime encrypt(...) must NOT appear in DEX string pool"
        );
        assert!(
            idx.get_class("com/test/nextgen/NextGenShowcase$Pair__i32_f32")
                .is_some(),
            "Monomorphized Pair<i32, f32> class must be emitted"
        );
        assert!(
            idx.get_class("std/gfx/ColorUtils").is_some()
                && idx.get_class("std/gfx/MD3Tokens").is_some()
                && idx.get_class("std/gfx/MD3Components").is_some()
                && idx.get_class("std/col/IntList").is_some()
                && idx.get_class("std/col/IntIntMap").is_some()
                && idx.get_class("std/reflect/Reflect").is_some()
                && idx.get_class("std/bench/Bench").is_some(),
            "Used std.gfx / std.col / std.reflect / std.bench classes must be emitted"
        );
    }

    #[test]
    fn test_art17_audit_regressions_and_optimizations() {
        let src = r#"
module AuditRegressions alias com.test.audit.AuditRegressions
import java.lang: Boolean
import std.gfx
import std.bench

enum Tier:
    Low,
    Mid,
    High

value struct Meters:
    raw: i32
    fn doubled(self) -> i32:
        return self.raw * 2

struct Box<T>:
    item: T
    fn get(self) -> T:
        return self.item

inline sync fn packTint(c: i32, a: i32) -> i32:
    return (c & 0x00FFFFFF) | (a << 24)

sync fn check_all(flag: Boolean, x: i32, take: bool) -> !i32:
    val u: i32 = x >>> 24
    val big: i64 = 10000000000 + 2500000000
    val dbl: f64 = 3.5 * 2.0
    val packed: i32 = packTint(x, 0x33)
    val m = Meters(21)
    val md: i32 = m.doubled()
    val bx = Box<i32>(99)
    val bv: i32 = bx.get()
    val cv = ColorVal(0xAA112233)
    val ca: i32 = cv.alpha()
    guard flag else:
        return error.FlagFalse
    acc: i32 = u + packed + md + bv + ca + Tier.High
    if take:
        defer acc = acc + 10
        acc = acc + 1
    arena scratch:
        if big < 0 || dbl < 0.0:
            errdefer acc = acc + 1
            return error.Impossible
    Bench.measure("reg_test"):
        acc = acc * 4
    return acc
"#;
        let dex_bytes = compile_sources(&[("AuditRegressions", src)], &[])
            .expect("AuditRegressions compilation failed");
        let idx = DexIndex::from_bytes(dex_bytes).expect("Invalid DEX");

        let main_cls = idx
            .get_class("com/test/audit/AuditRegressions")
            .expect("Main class missing");
        let check_all = main_cls
            .methods
            .iter()
            .find(|m| m.name == "check_all")
            .expect("check_all method missing");
        assert_eq!(
            check_all.return_type, "Ljava/lang/Object;",
            "Error union !i32 must lower to Ljava/lang/Object;"
        );

        let meters_cls = idx
            .get_class("com/test/audit/AuditRegressions$Meters")
            .expect("Meters value struct class missing");
        assert!(
            meters_cls.methods.iter().any(|m| m.name == "doubled$v" && m.params == vec!["I"]),
            "1-field value struct must emit unboxed static companion method doubled$v(I)I"
        );

        let box_cls = idx
            .get_class("com/test/audit/AuditRegressions$Box__i32")
            .expect("Regular 1-field struct Box<i32> must remain a boxed class");
        assert!(
            box_cls.methods.iter().any(|m| m.name == "get" && !m.is_static),
            "Regular 1-field struct Box<i32> must keep virtual instance method get()"
        );

        let tier_cls = idx
            .get_class("com/test/audit/AuditRegressions$Tier")
            .expect("Enum class Tier missing");
        assert!(
            tier_cls.methods.iter().any(|m| m.name == "<clinit>"),
            "Enum class must emit <clinit> to initialize static variant fields"
        );

        let bench_cls = idx
            .get_class("std/bench/Bench")
            .expect("Bench class missing");
        let end_measure = bench_cls
            .methods
            .iter()
            .find(|m| m.name == "endMeasureUs" && m.params.len() == 2)
            .expect("Bench.endMeasureUs(J, String) missing");
        assert_eq!(
            end_measure.params,
            vec!["J".to_string(), "Ljava/lang/String;".to_string()],
            "Bench.endMeasureUs must accept 64-bit nanos (J) and label"
        );
    }

    #[test]
    fn test_v2_seven_modern_language_features_positive_dex() {
        let src = r#"
package com.test.v2
module ModernV2

error MathErr:
    DivByZero
    Overflow

sync fn safeDiv(a: i32, b: i32) -> i32 ! MathErr:
    if b == 0:
        return MathErr.DivByZero
    return a / b

sync fn chainDiv(a: i32, b: i32) -> i32 ! MathErr:
    val q = try safeDiv(a, b)
    return q + 1

enum Mode:
    Fast
    Safe

sync fn modeName(m: Mode, boost: bool) -> str:
    match m:
        case Mode.Fast if boost -> return "turbo"
        case Mode.Fast -> return "fast"
        case Mode.Safe -> return "safe"

sync fn optStr(ok: bool) -> str:
    if ok:
        return "hi"
    return null

sync fn checkIfLet(aOk: bool, bOk: bool) -> i32:
    if let a = optStr(aOk) and a.length() > 0 and let b = optStr(bOk):
        return a.length() + b.length()
    else:
        return 0

value struct Vec2:
    x: f32
    y: f32
    fn dot(other: Vec2) -> f32 = x * other.x + y * other.y

value struct Size:
    w: i32
    h: i32
    fn area() -> i32 = w * h

linear struct Fd:
    raw: i32
    fn close(consume self) -> i32 = self.raw

struct Profile:
    id: i32
    name: str

@deprecated("use newFn")
sync fn oldFn(x: i32) -> i32 = x

object Settings:
    volatile prop alpha: i32 = 128:
        get() = field
        set(v):
            field = v

    prop version: i32 = 3:
        get() = field

@sendable
struct Msg:
    id: i32
    body: str

volatile counter: i32 = 0
gate: Object = null

init:
    gate = Object()

@worker
sync fn bump(n: i32) -> i32:
    counter = counter + n
    return counter

@main_thread
sync fn trigger(n: i32) -> i32:
    lock gate:
        return bump(n)

sync fn runAll() -> i32:
    val r1 = chainDiv(10, 2) catch -1
    val r2 = chainDiv(10, 0) catch |e| (e == MathErr.DivByZero ? 7 : 0)
    val s = modeName(Mode.Fast, true)
    val c = checkIfLet(true, true)
    val v = Vec2(1.0, 2.0)
    val d = v.dot(Vec2(3.0, 4.0))
    val sz = Size(4, 5)
    val (w, h) = sz
    val fd = Fd(9)
    val closed = fd.close()
    val tn = comptime typeName(Profile)
    val fc = comptime fieldCount(Profile)
    val hf = comptime hasField(Profile, "name")
    val fs = comptime fieldsOf(Profile)
    val p = Profile(1, "Ada")
    val acc = ""
    comptime for f in fieldsOf(Profile):
        acc = acc + f"{f.name}:{f.type}={p.[f]};"
    Settings.alpha = 200
    val dep = oldFn(1)
    val msg = Msg(1, tn)
    return r1 + r2 + c + sz.area() + w + h + closed + fc + fs.length + Settings.alpha + Settings.version + dep + msg.id + trigger(1) + (d as i32) + s.length() + acc.length() + (hf ? 1 : 0)
"#;
        let dex_bytes = compile_sources(&[("ModernV2", src)], &[])
            .expect("ModernV2 positive compilation failed");
        let idx = DexIndex::from_bytes(dex_bytes).expect("Invalid DEX");

        let main_cls = idx.get_class("com/test/v2/ModernV2").expect("ModernV2 missing");
        let mode_fn = main_cls.methods.iter().find(|m| m.name == "modeName").expect("modeName");
        assert_eq!(mode_fn.params, vec!["I".to_string(), "Z".to_string()], "Enum param must lower to I");

        let err_cls = idx.get_class("com/test/v2/ModernV2$MathErr").expect("MathErr missing");
        assert!(err_cls.fields.iter().any(|f| f.name == "DivByZero" && f.descriptor == "Ljava/lang/String;"));

        let vec2 = idx.get_class("com/test/v2/ModernV2$Vec2").expect("Vec2 missing");
        let dot_v = vec2.methods.iter().find(|m| m.name == "dot$v").expect("Vec2.dot$v missing");
        assert_eq!(dot_v.params, vec!["J".to_string(), "J".to_string()], "2-field f32 value struct must pack into J");
        assert_eq!(dot_v.return_type, "F");

        let size = idx.get_class("com/test/v2/ModernV2$Size").expect("Size missing");
        let area_v = size.methods.iter().find(|m| m.name == "area$v").expect("Size.area$v missing");
        assert_eq!(area_v.params, vec!["J".to_string()], "2-field i32 value struct must pack into J");
        assert_eq!(area_v.return_type, "I");

        let settings = idx.get_class("com/test/v2/ModernV2$Settings").expect("Settings missing");
        assert!(settings.fields.iter().any(|f| f.name == "alpha$backing" && f.descriptor == "I"));
        assert!(settings.methods.iter().any(|m| m.name == "get$alpha" && m.return_type == "I"));
        assert!(settings.methods.iter().any(|m| m.name == "set$alpha" && m.params == vec!["I".to_string()]));
        assert!(settings.methods.iter().any(|m| m.name == "get$version" && m.return_type == "I"));
        assert!(!settings.methods.iter().any(|m| m.name == "set$version"));
    }

    #[test]
    fn test_v2_seven_modern_language_features_negative_rejections() {
        let cases: &[(&str, &str, &str)] = &[
            (
                "typed_error_wrong_variant",
                r#"
error ErrA:
    Bad
error ErrB:
    Other
sync fn f() -> i32 ! ErrA:
    return ErrB.Other
"#,
                "ErrA",
            ),
            (
                "try_outside_error_union",
                r#"
error E:
    Fail
sync fn inner() -> i32 ! E:
    return E.Fail
sync fn bad() -> i32:
    val x = try inner()
    return x
"#,
                "try",
            ),
            (
                "non_exhaustive_enum_guarded_variant",
                r#"
enum Color:
    Red
    Blue
sync fn f(c: Color, flag: bool) -> i32:
    match c:
        case Color.Red if flag -> return 1
        case Color.Blue -> return 2
"#,
                "Non-exhaustive",
            ),
            (
                "linear_unconsumed",
                r#"
linear struct Res:
    id: i32
    fn dropIt(consume self) -> void:
        return
sync fn leak() -> void:
    val r = Res(1)
"#,
                "not consumed",
            ),
            (
                "linear_use_after_consume",
                r#"
linear struct Res:
    id: i32
    fn dropIt(consume self) -> void:
        return
sync fn uaf() -> void:
    val r = Res(1)
    r.dropIt()
    r.dropIt()
"#,
                "moved",
            ),
            (
                "call_deleted_method",
                r#"
@delete("removed in v2")
sync fn gone() -> void:
    return
sync fn caller() -> void:
    gone()
"#,
                "removed in v2",
            ),
            (
                "nonexistent_synvra_method",
                r#"
class Foo:
    x: i32
sync fn bad(f: Foo) -> void:
    f.doesNotExist()
"#,
                "not found",
            ),
            (
                "write_readonly_prop",
                r#"
object Cfg:
    prop ro: i32 = 5:
        get() = field
sync fn bad() -> void:
    Cfg.ro = 10
"#,
                "read-only",
            ),
            (
                "worker_calls_main_thread",
                r#"
@main_thread
sync fn uiOnly() -> void:
    return
@worker
sync fn bg() -> void:
    uiOnly()
"#,
                "@worker",
            ),
            (
                "main_thread_calls_worker_unlocked",
                r#"
@worker
sync fn bgWork() -> void:
    return
@main_thread
sync fn uiWork() -> void:
    bgWork()
"#,
                "@main_thread",
            ),
            (
                "worker_mutates_non_volatile_global",
                r#"
shared: i32 = 0
@worker
sync fn race() -> void:
    shared = 1
"#,
                "volatile",
            ),
            (
                "sendable_with_non_sendable_field",
                r#"
class MutableBox:
    v: i32
@sendable
struct BadPacket:
    box: MutableBox
"#,
                "@sendable",
            ),
        ];

        for (name, src, expected_substr) in cases {
            let res = compile_sources(&[(*name, *src)], &[]);
            let err = res.expect_err(&format!("Case '{}' should have failed compilation", name));
            assert!(
                err.to_lowercase().contains(&expected_substr.to_lowercase()),
                "Case '{}' error did not contain '{}': got '{}'",
                name,
                expected_substr,
                err
            );
        }

        // Hook target verification against SDK (`java.lang.String` exists in android.jar)
        let bad_hook_src = r#"
import java.lang.String
@before(String.noSuchMethodOnJavaString, 10)
sync fn onBad(param: MethodHookParam) -> void:
    return
"#;
        if SdkIndex::load_default().is_some() {
            let err = compile_sources(&[("BadHook", bad_hook_src)], &[])
                .expect_err("Expected hook on nonexistent String method to fail");
            assert!(
                err.contains("noSuchMethodOnJavaString"),
                "Unexpected hook verification error: {}",
                err
            );
        }
    }

}
