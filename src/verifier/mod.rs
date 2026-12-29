//! Rattle-Grade Instant Self-Verification Engine for Synvra.
//!
//! Runs WITHOUT compiling DEX bytecode (typically 1-5ms) and validates:
//! 1. Lexical & syntactic correctness (with actionable hints)
//! 2. Semantic, borrow, ownership, error-union, exhaustiveness, concurrency, and contract rules
//! 3. Filesystem path existence (`stub`, `comptime embed`, `comptime embedBytes`, `native`)
//! 4. Native `.so` ELF dynamic symbol table verification (C, C++, Rust, Python, Rattle, etc.)
//! 5. Cross-module & SDK import/method/hook compatibility
//! 6. Deep UI / panel / menu verification & 100% deterministic layout preview
//!
//! Automatically writes `.synvra/diagnostics.json` and `.synvra/preview.txt`
//! so AI agents (OpenCode, Claude Code, Codex, Antigravity, Hermes Agent)
//! always have live self-check results and exact UI previews on disk.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::ast::{Expr, Literal, Module, Stmt};
use crate::checker::BorrowChecker;
use crate::lexer::Lexer;
use crate::native::{inspect_elf_so, is_ffi_safe_type, resolve_native_lib_path};
use crate::parser::Parser as SynvraParser;
use crate::sdk::SdkIndex;
use crate::ui::{
    collect_known_functions, compute_layout, escape_json, render_ascii_preview,
    render_json_preview, verify_module_ui, PreviewTree, UiSeverity,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: String,
    pub category: String,
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub hint: Option<String>,
}

#[derive(Clone, Debug)]
pub struct VerificationReport {
    pub files: Vec<String>,
    pub diagnostics: Vec<Diagnostic>,
    pub previews: Vec<PreviewTree>,
    pub elapsed_ms: f64,
}

impl VerificationReport {
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count()
    }

    pub fn is_ok(&self) -> bool {
        self.error_count() == 0
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"ok\": {},\n", self.is_ok()));
        out.push_str(&format!("  \"errors\": {},\n", self.error_count()));
        out.push_str(&format!("  \"warnings\": {},\n", self.warning_count()));
        out.push_str(&format!("  \"elapsed_ms\": {:.2},\n", self.elapsed_ms));
        out.push_str("  \"files\": [");
        for (i, f) in self.files.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("\"{}\"", escape_json(f)));
        }
        out.push_str("],\n");
        out.push_str("  \"diagnostics\": [\n");
        for (i, d) in self.diagnostics.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"severity\": \"{}\",\n", d.severity.as_str()));
            out.push_str(&format!("      \"code\": \"{}\",\n", escape_json(&d.code)));
            out.push_str(&format!("      \"category\": \"{}\",\n", escape_json(&d.category)));
            out.push_str(&format!("      \"file\": \"{}\",\n", escape_json(&d.file)));
            out.push_str(&format!("      \"line\": {},\n", d.line));
            out.push_str(&format!("      \"col\": {},\n", d.col));
            out.push_str(&format!("      \"message\": \"{}\"", escape_json(&d.message)));
            if let Some(ref h) = d.hint {
                out.push_str(&format!(",\n      \"hint\": \"{}\"\n", escape_json(h)));
            } else {
                out.push('\n');
            }
            out.push_str("    }");
            if i + 1 < self.diagnostics.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ],\n");
        out.push_str(&format!("  \"ui_previews\": {}\n", render_json_preview(&self.previews)));
        out.push_str("}\n");
        out
    }

    pub fn render_human(&self) -> String {
        let mut out = String::new();
        for d in &self.diagnostics {
            let tag = match d.severity {
                Severity::Error => "ERROR",
                Severity::Warning => "WARN ",
            };
            out.push_str(&format!(
                "[{} {}] {}:{}:{} ({}) — {}\n",
                tag, d.code, d.file, d.line, d.col, d.category, d.message
            ));
            if let Some(ref h) = d.hint {
                out.push_str(&format!("  hint: {}\n", h));
            }
        }
        if self.is_ok() {
            out.push_str(&format!(
                "Synvra verify OK: {} file(s), 0 errors, {} warning(s), {} UI preview(s) in {:.2}ms\n",
                self.files.len(),
                self.warning_count(),
                self.previews.len(),
                self.elapsed_ms
            ));
        } else {
            out.push_str(&format!(
                "Synvra verify FAILED: {} error(s), {} warning(s) across {} file(s) in {:.2}ms\n",
                self.error_count(),
                self.warning_count(),
                self.files.len(),
                self.elapsed_ms
            ));
        }
        out
    }

    /// Writes live machine-readable self-check artifacts into `.synvra/` in the workspace.
    pub fn write_live_artifacts(&self, workspace_root: &Path) {
        let state_dir = workspace_root.join(".synvra");
        if fs::create_dir_all(&state_dir).is_err() {
            return;
        }
        let _ = fs::write(state_dir.join("diagnostics.json"), self.to_json());
        let mut preview_txt = String::new();
        for tree in &self.previews {
            preview_txt.push_str(&render_ascii_preview(tree));
            preview_txt.push('\n');
        }
        let _ = fs::write(state_dir.join("preview.txt"), preview_txt);
    }
}

/// Runs full instant verification on one or more `.syn` / `.synvra` files without compiling DEX.
pub fn verify_files(
    paths: &[PathBuf],
    stubs: &[PathBuf],
    allow_unused_imports: bool,
) -> VerificationReport {
    let start = Instant::now();
    let mut diagnostics = Vec::new();
    let mut parsed_modules: Vec<(PathBuf, Module)> = Vec::new();
    let file_names: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();

    // Step 1: Parse all files (parallel when multiple files)
    let parse_results: Vec<(PathBuf, Result<Module, String>)> = if paths.len() > 1 {
        std::thread::scope(|s| {
            let handles: Vec<_> = paths
                .iter()
                .map(|path| {
                    s.spawn(move || (path.clone(), parse_single_file(path)))
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_else(|_| (PathBuf::new(), Err("Parser thread panicked".to_string()))))
                .collect()
        })
    } else {
        paths
            .iter()
            .map(|p| (p.clone(), parse_single_file(p)))
            .collect()
    };

    for (path, res) in parse_results {
        match res {
            Ok(module) => parsed_modules.push((path, module)),
            Err(err) => {
                let (line, col) = extract_line_col(&err);
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "SYN001".to_string(),
                    category: "syntax".to_string(),
                    file: path.display().to_string(),
                    line,
                    col,
                    message: err,
                    hint: Some("Check indentation, colons/braces, and expression syntax.".to_string()),
                });
            }
        }
    }

    // Collect stub hints from parsed modules
    let mut all_stubs: Vec<PathBuf> = stubs.to_vec();
    for (path, m) in &parsed_modules {
        for hint in &m.stub_hints {
            let resolved = resolve_relative(hint, path.parent());
            if resolved.exists() {
                if !all_stubs.contains(&resolved) {
                    all_stubs.push(resolved);
                }
            } else {
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "PATH001".to_string(),
                    category: "path".to_string(),
                    file: path.display().to_string(),
                    line: 1,
                    col: 1,
                    message: format!("Declared stub file '{}' does not exist", hint),
                    hint: Some(format!(
                        "Generate it with `synvra stubs target.apk -o {}` or fix the path.",
                        hint
                    )),
                });
            }
        }
    }

    let mut sdk = SdkIndex::load_with_stubs(&all_stubs);
    let modules_only: Vec<Module> = parsed_modules.iter().map(|(_, m)| m.clone()).collect();
    let known_functions = collect_known_functions(&modules_only);
    let module_names: HashSet<String> = modules_only.iter().map(|m| m.name.clone()).collect();

    // Step 2: Semantic + BorrowChecker + Path + Native FFI + SDK + UI checks
    let mut previews = Vec::new();
    for (idx, (path, m)) in parsed_modules.iter().enumerate() {
        let file_str = path.display().to_string();

        // 2a. BorrowChecker & Type/Ownership/Concurrency/Contracts
        let mut checker = BorrowChecker::with_unused_imports_allowed(allow_unused_imports);
        for (other_idx, other_mod) in modules_only.iter().enumerate() {
            if other_idx != idx {
                checker.register_module_symbols(other_mod);
            }
        }
        // Register synthetic types for UI & Native declarations so code referencing them checks cleanly
        let mut check_mod = m.clone();
        for u in &m.ui_decls {
            check_mod.types.push(crate::ui::lower_ui_decl_to_type(u));
        }
        for n in &m.native_libs {
            check_mod.types.push(crate::native::lower_native_decl_to_type(n));
        }
        if let Err(errors) = checker.check_module(&check_mod) {
            for e in errors {
                let (line, col) = extract_line_col(&e);
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "SEM001".to_string(),
                    category: "semantic".to_string(),
                    file: file_str.clone(),
                    line,
                    col,
                    message: e,
                    hint: None,
                });
            }
        }

        // 2b. Import existence & SDK compatibility check
        verify_imports(&file_str, m, &module_names, &mut sdk, &mut diagnostics);

        // 2c. Embedded asset path existence check (`comptime embed(...)`, `comptime embedBytes(...)`)
        verify_embed_paths(&file_str, path.parent(), m, &mut diagnostics);

        // 2d. Native library & ELF `.so` symbol verification
        verify_native_libs(&file_str, path.parent(), m, &mut diagnostics);

        // 2e. Hook target verification against SDK/stubs
        verify_hooks(&file_str, m, &mut sdk, &mut diagnostics);

        // 2f. Deep UI / panel / menu verification & deterministic layout preview
        for ud in verify_module_ui(m, &known_functions) {
            diagnostics.push(Diagnostic {
                severity: match ud.severity {
                    UiSeverity::Error => Severity::Error,
                    UiSeverity::Warning => Severity::Warning,
                },
                code: ud.code,
                category: format!("ui:{}", ud.ui_name),
                file: file_str.clone(),
                line: ud.line,
                col: ud.col,
                message: ud.message,
                hint: ud.hint,
            });
        }
        for decl in &m.ui_decls {
            previews.push(compute_layout(decl));
        }
    }

    VerificationReport {
        files: file_names,
        diagnostics,
        previews,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    }
}

fn parse_single_file(path: &Path) -> Result<Module, String> {
    let source = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?;
    let module_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Main");
    let tokens = Lexer::new(&source).tokenize()?;
    let mut module = SynvraParser::new(tokens).parse_module(module_name)?;
    module.source_dir = path.parent().map(|p| p.to_path_buf());
    Ok(module)
}

fn resolve_relative(p: &str, base: Option<&Path>) -> PathBuf {
    let candidate = Path::new(p);
    if candidate.is_absolute() || candidate.exists() {
        return candidate.to_path_buf();
    }
    if let Some(dir) = base {
        let joined = dir.join(candidate);
        if joined.exists() {
            return joined;
        }
    }
    candidate.to_path_buf()
}

fn verify_imports(
    file: &str,
    module: &Module,
    local_modules: &HashSet<String>,
    sdk: &mut Option<SdkIndex>,
    diags: &mut Vec<Diagnostic>,
) {
    let builtin_std = ["std.gfx", "std.col", "std.reflect", "std.bench", "std.sys", "std.ui", "std.native"];
    for imp in &module.imports {
        let p = imp.path.as_str();
        if p.starts_with('.') {
            let sibling = p.trim_start_matches('.');
            let base = sibling.split('.').next().unwrap_or(sibling);
            if !local_modules.contains(base) {
                // Check if sibling file exists in source_dir
                let exists_on_disk = module.source_dir.as_ref().map_or(false, |d| {
                    d.join(format!("{}.syn", base)).exists()
                        || d.join(format!("{}.synvra", base)).exists()
                        || d.join(format!("{}.syn", to_snake_case(base))).exists()
                });
                if !exists_on_disk {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "IMP001".to_string(),
                        category: "import".to_string(),
                        file: file.to_string(),
                        line: imp.line,
                        col: imp.col,
                        message: format!("Sibling import '{}' was not found among input modules or directory files", p),
                        hint: Some(format!("Pass `{}.syn` to `synvra verify`/`build` or verify the module name.", to_snake_case(base))),
                    });
                }
            }
            continue;
        }
        if builtin_std.iter().any(|s| p == *s || p.starts_with(&format!("{}.", s))) {
            continue;
        }
        if p.starts_with("synvra.") || p.starts_with("java.") || p.starts_with("javax.") {
            continue;
        }
        // If SDK has indexed classes, check whether Android/app class exists
        if let Some(sdk_idx) = sdk.as_mut() {
            if p.contains('.') {
                let internal = p.replace('.', "/");
                if sdk_idx.get_class(&internal).is_none() {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "IMP002".to_string(),
                        category: "import".to_string(),
                        file: file.to_string(),
                        line: imp.line,
                        col: imp.col,
                        message: format!("Imported JVM class '{}' was not found in loaded SDK/stubs", p),
                        hint: Some("Check class spelling or load the target APK/JAR via `-s target.sstub`.".to_string()),
                    });
                }
            }
        }
    }
}

fn verify_embed_paths(
    file: &str,
    base_dir: Option<&Path>,
    module: &Module,
    diags: &mut Vec<Diagnostic>,
) {
    for g in &module.globals {
        scan_expr_embeds(file, base_dir, &g.value, diags);
    }
    for f in &module.functions {
        for s in &f.body {
            scan_stmt_embeds(file, base_dir, s, diags);
        }
    }
    for t in &module.types {
        for m in &t.methods {
            for s in &m.body {
                scan_stmt_embeds(file, base_dir, s, diags);
            }
        }
    }
}

fn scan_stmt_embeds(file: &str, base_dir: Option<&Path>, stmt: &Stmt, diags: &mut Vec<Diagnostic>) {
    match stmt {
        Stmt::Assign { value, .. }
        | Stmt::MemberAssign { value, .. }
        | Stmt::ArrayAssign { value, .. }
        | Stmt::Expr(value)
        | Stmt::Throw(value)
        | Stmt::Destructure { value, .. } => scan_expr_embeds(file, base_dir, value, diags),
        Stmt::Return(Some(v)) => scan_expr_embeds(file, base_dir, v, diags),
        Stmt::If { cond, then_branch, else_branch } => {
            scan_expr_embeds(file, base_dir, cond, diags);
            for s in then_branch {
                scan_stmt_embeds(file, base_dir, s, diags);
            }
            if let Some(eb) = else_branch {
                for s in eb {
                    scan_stmt_embeds(file, base_dir, s, diags);
                }
            }
        }
        Stmt::While { cond, body } => {
            scan_expr_embeds(file, base_dir, cond, diags);
            for s in body {
                scan_stmt_embeds(file, base_dir, s, diags);
            }
        }
        Stmt::For { body, .. }
        | Stmt::ForEach { body, .. }
        | Stmt::Lock { body, .. }
        | Stmt::With { body, .. }
        | Stmt::Arena { body, .. }
        | Stmt::Block(body) => {
            for s in body {
                scan_stmt_embeds(file, base_dir, s, diags);
            }
        }
        Stmt::TryCatch { try_body, catch_body, .. } => {
            for s in try_body {
                scan_stmt_embeds(file, base_dir, s, diags);
            }
            for s in catch_body {
                scan_stmt_embeds(file, base_dir, s, diags);
            }
        }
        Stmt::Defer(inner) | Stmt::ErrDefer(inner) => scan_stmt_embeds(file, base_dir, inner, diags),
        _ => {}
    }
}

fn scan_expr_embeds(file: &str, base_dir: Option<&Path>, expr: &Expr, diags: &mut Vec<Diagnostic>) {
    match expr {
        Expr::Comptime(inner) => scan_expr_embeds(file, base_dir, inner, diags),
        Expr::Call { callee, args } => {
            if let Expr::Ident(name) = callee.as_ref() {
                if (name == "embed" || name == "embedBytes") && args.len() == 1 {
                    if let Expr::Literal(Literal::String(rel_path)) = &args[0] {
                        let resolved = resolve_relative(rel_path, base_dir);
                        if !resolved.exists() {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "PATH002".to_string(),
                                category: "path".to_string(),
                                file: file.to_string(),
                                line: 1,
                                col: 1,
                                message: format!("Embedded asset '{}' not found on disk", rel_path),
                                hint: Some(format!("Create '{}' relative to {} or fix the path.", rel_path, file)),
                            });
                        }
                    }
                }
            }
            for a in args {
                scan_expr_embeds(file, base_dir, a, diags);
            }
        }
        Expr::Binary { left, right, .. } | Expr::Logical { left, right, .. } => {
            scan_expr_embeds(file, base_dir, left, diags);
            scan_expr_embeds(file, base_dir, right, diags);
        }
        Expr::Ternary { cond, then_expr, else_expr } => {
            scan_expr_embeds(file, base_dir, cond, diags);
            scan_expr_embeds(file, base_dir, then_expr, diags);
            scan_expr_embeds(file, base_dir, else_expr, diags);
        }
        _ => {}
    }
}

fn verify_native_libs(
    file: &str,
    base_dir: Option<&Path>,
    module: &Module,
    diags: &mut Vec<Diagnostic>,
) {
    for lib in &module.native_libs {
        // Validate FFI-safe types for all declared functions
        for nf in &lib.functions {
            for p in &nf.params {
                if !is_ffi_safe_type(&p.param_type) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "FFI001".to_string(),
                        category: "native".to_string(),
                        file: file.to_string(),
                        line: nf.line,
                        col: nf.col,
                        message: format!(
                            "Parameter '{}' of native function '{}.{}' has non-FFI-safe type {:?}",
                            p.name, lib.alias, nf.name, p.param_type
                        ),
                        hint: Some("Use primitive types (i32, i64, f32, f64, bool), str, or primitive arrays ([u8], [i32], [f32]).".to_string()),
                    });
                }
            }
            if !is_ffi_safe_type(&nf.return_type) {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "FFI002".to_string(),
                    category: "native".to_string(),
                    file: file.to_string(),
                    line: nf.line,
                    col: nf.col,
                    message: format!(
                        "Return type {:?} of native function '{}.{}' is not FFI-safe",
                        nf.return_type, lib.alias, nf.name
                    ),
                    hint: Some("Use void, primitives, str, or primitive arrays for native return types.".to_string()),
                });
            }
        }

        // Check if `.so` exists on disk and inspect its ELF exported symbols!
        if let Some(resolved) = resolve_native_lib_path(&lib.lib_path, base_dir) {
            if resolved.extension().and_then(|s| s.to_str()) == Some("so") {
                match inspect_elf_so(&resolved) {
                    Ok(elf) => {
                        for nf in &lib.functions {
                            let sym = nf.symbol.as_deref().unwrap_or(&nf.name);
                            if !elf.exported_symbols.is_empty() && !elf.exported_symbols.contains(sym) {
                                diags.push(Diagnostic {
                                    severity: Severity::Error,
                                    code: "FFI003".to_string(),
                                    category: "native".to_string(),
                                    file: file.to_string(),
                                    line: nf.line,
                                    col: nf.col,
                                    message: format!(
                                        "Native symbol '{}' not exported by '{}' ({}, {} exported symbols)",
                                        sym,
                                        resolved.display(),
                                        elf.arch,
                                        elf.exported_symbols.len()
                                    ),
                                    hint: Some(format!(
                                        "Run `synvra native inspect {}` to list exported symbols or add `extern \"C\"` / `#[no_mangle]`.",
                                        resolved.display()
                                    )),
                                });
                            }
                        }
                    }
                    Err(e) => {
                        diags.push(Diagnostic {
                            severity: Severity::Warning,
                            code: "FFI004".to_string(),
                            category: "native".to_string(),
                            file: file.to_string(),
                            line: lib.line,
                            col: lib.col,
                            message: format!("Could not parse native library '{}': {}", resolved.display(), e),
                            hint: Some("Ensure the file is a valid compiled ELF .so shared library.".to_string()),
                        });
                    }
                }
            }
        } else {
            diags.push(Diagnostic {
                severity: Severity::Warning,
                code: "FFI005".to_string(),
                category: "native".to_string(),
                file: file.to_string(),
                line: lib.line,
                col: lib.col,
                message: format!(
                    "Native library '{}' was not found locally (checked path, libs/, libs/<abi>/)",
                    lib.lib_path
                ),
                hint: Some(format!(
                    "Place '{}' in `libs/arm64-v8a/` or compile it with `synvra native build <src> -o libs/arm64-v8a`.",
                    lib.lib_path
                )),
            });
        }
    }
}

fn verify_hooks(file: &str, module: &Module, sdk: &mut Option<SdkIndex>, diags: &mut Vec<Diagnostic>) {
    let Some(sdk_idx) = sdk.as_mut() else {
        return;
    };
    for h in &module.hooks {
        let internal = h.target_class.replace('.', "/");
        if let Some(cls) = sdk_idx.get_class(&internal) {
            if h.target_method != "*" && h.target_method != "<init>" {
                let exists = cls.methods.iter().any(|m| m.name == h.target_method);
                if !exists {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "HOOK001".to_string(),
                        category: "hook".to_string(),
                        file: file.to_string(),
                        line: 1,
                        col: 1,
                        message: format!(
                            "Hook target method '{}.{}' does not exist in loaded SDK/stubs",
                            h.target_class, h.target_method
                        ),
                        hint: Some("Check the exact Java method name or use wildcard `*` with a signature.".to_string()),
                    });
                }
            }
        }
    }
}

fn extract_line_col(msg: &str) -> (usize, usize) {
    let mut line = 1usize;
    let mut col = 1usize;
    if let Some(idx) = msg.find("line ") {
        let rest = &msg[idx + 5..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(n) = digits.parse::<usize>() {
            line = n;
        }
    }
    if let Some(idx) = msg.find("col ") {
        let rest = &msg[idx + 4..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(n) = digits.parse::<usize>() {
            col = n;
        }
    }
    (line, col)
}

fn to_snake_case(s: &str) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if ch.is_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Continuously watches a directory for `.syn` / `.synvra` edits and updates
/// `.synvra/diagnostics.json` + `.synvra/preview.txt` in real time.
pub fn watch_directory(dir: &Path, stubs: &[PathBuf], allow_unused_imports: bool) -> Result<(), String> {
    println!(
        "Synvra live verifier watching '{}' -> .synvra/diagnostics.json & .synvra/preview.txt (Ctrl+C to stop)",
        dir.display()
    );
    let mut last_fingerprints: HashMap<PathBuf, u64> = HashMap::new();

    loop {
        let files = collect_syn_files(dir);
        let mut current: HashMap<PathBuf, u64> = HashMap::new();
        for f in &files {
            if let Ok(bytes) = fs::read(f) {
                current.insert(f.clone(), fnv1a_64(&bytes));
            }
        }

        if current != last_fingerprints {
            last_fingerprints = current;
            if !files.is_empty() {
                let report = verify_files(&files, stubs, allow_unused_imports);
                report.write_live_artifacts(dir);
                print!("{}", report.render_human());
            }
        }

        std::thread::sleep(Duration::from_millis(350));
    }
}

pub fn collect_syn_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_syn_files_rec(dir, &mut out);
    out.sort();
    out
}

fn collect_syn_files_rec(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') || name_str == "target" || name_str == "node_modules" {
            continue;
        }
        if path.is_dir() {
            collect_syn_files_rec(&path, out);
        } else if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            if ext == "syn" || ext == "synvra" {
                out.push(path);
            }
        }
    }
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}
