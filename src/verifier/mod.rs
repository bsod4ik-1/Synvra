//! Rattle-Grade Exhaustive Real-Time Self-Verification Engine for Synvra (v1.2.0).
//!
//! Runs WITHOUT compiling DEX bytecode (typically 1-8ms) with:
//! - Bounded thread pool (`available_parallelism()`, no 200-thread explosion)
//! - O(N) shared cross-module symbol registration (no O(N^2) blowup)
//! - Strict UTF-8 validation (invalid UTF-8 produces explicit `SYN001` error)
//! - Full static type/undefined-var checks (`TYPE001`-`TYPE007`)
//! - Call graph, arity, `@delete`/`@deprecated`, accurate unconditional recursion (`CALL002`-`CALL004`)
//! - Control-flow, constant-folded division by zero `(3 - 3)`, branch-scoped array bounds (`newIntArray(N)`),
//!   empty catch, dead code, missing return (including inline `asm: return`), test-block verification (`FLOW001`-`FLOW008`)
//! - Null safety, static bounds, inverted ranges (`SAFE001`-`SAFE004`)
//! - Memory leak, double-close, single-branch close, static Android Context leak, draw-loop alloc (`MEM001`-`MEM007`)
//! - Performance checks: nested loop depth >= 3, string concat in loops, main-thread file I/O (`PERF001`-`PERF004`)
//! - Security & ANR checks (`SEC001`-`SEC003`), Native AOT compatibility (`--target native` -> `AOT001`)
//! - Filesystem path checks for explicit `-s` stubs, `stub "..."`, `embed()`, and native ELF `.so` symbols
//! - Deep UI/panel/menu/route/contrast/geometry verification (`UI001`-`UI035`)
//! - Lazy PNG rendering (`--no-preview`), atomic artifact ordering (`preview.png` before `status.txt`),
//!   stale artifact cleanup, `--strict` consistency, `--profile` timing breakdown, `explain`, and `doctor`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::ast::{
    BinaryOp, ContractPolicy, Expr, FunctionDef, Literal, LogicalOp, Module, Stmt, ThreadAffinity,
    Type, UnaryOp,
};
use crate::checker::BorrowChecker;
use crate::lexer::Lexer;
use crate::native::{inspect_elf_so, is_ffi_safe_type, resolve_native_lib_path};
use crate::parser::Parser as SynvraParser;
use crate::sdk::SdkIndex;
use crate::ui::render::render_png_screenshot;
use crate::ui::{
    collect_known_function_sigs, collect_known_functions, collect_known_ui_targets, compute_layout,
    escape_json, render_ascii_preview, render_json_preview, verify_module_ui_with_sigs,
    PreviewTree, UiSeverity,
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
    pub snippet: Option<String>,
    pub widget_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct VerifyOptions {
    pub allow_unused_imports: bool,
    pub strict: bool,
    pub no_preview: bool,
    pub target: Option<String>,
    pub all_targets: bool,
    pub profile: bool,
}

#[derive(Clone, Debug, Default)]
pub struct PassProfile {
    pub parse_ms: f64,
    pub borrow_ms: f64,
    pub deep_ms: f64,
    pub ui_ms: f64,
    pub io_ms: f64,
    pub total_ms: f64,
}

#[derive(Clone, Debug)]
pub struct VerificationReport {
    pub files: Vec<String>,
    pub diagnostics: Vec<Diagnostic>,
    pub previews: Vec<PreviewTree>,
    pub elapsed_ms: f64,
    pub strict: bool,
    pub profile: PassProfile,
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
        if self.strict {
            self.error_count() == 0 && self.warning_count() == 0
        } else {
            self.error_count() == 0
        }
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"ok\": {},\n", self.is_ok()));
        out.push_str(&format!("  \"strict\": {},\n", self.strict));
        out.push_str(&format!("  \"errors\": {},\n", self.error_count()));
        out.push_str(&format!("  \"warnings\": {},\n", self.warning_count()));
        out.push_str(&format!("  \"elapsed_ms\": {:.2},\n", self.elapsed_ms));
        out.push_str(&format!(
            "  \"profile\": {{\"parse_ms\": {:.2}, \"borrow_ms\": {:.2}, \"deep_ms\": {:.2}, \"ui_ms\": {:.2}, \"io_ms\": {:.2}, \"total_ms\": {:.2}}},\n",
            self.profile.parse_ms, self.profile.borrow_ms, self.profile.deep_ms, self.profile.ui_ms, self.profile.io_ms, self.profile.total_ms
        ));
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
            if let Some(ref wid) = d.widget_id {
                out.push_str(&format!(",\n      \"widget_id\": \"{}\"", escape_json(wid)));
            }
            if let Some(ref h) = d.hint {
                out.push_str(&format!(",\n      \"hint\": \"{}\"", escape_json(h)));
            }
            if let Some(ref s) = d.snippet {
                out.push_str(&format!(",\n      \"snippet\": \"{}\"", escape_json(s)));
            }
            out.push_str("\n    }");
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

    pub fn render_human(&self, show_profile: bool) -> String {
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
            if let Some(ref snip) = d.snippet {
                out.push_str(&format!("  {:>4} | {}\n", d.line, snip));
                if d.col > 0 {
                    let caret_pad = " ".repeat(d.col.saturating_sub(1).min(80));
                    out.push_str(&format!("       | {}^\n", caret_pad));
                }
            }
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
        if show_profile {
            out.push_str(&format!(
                "  profile: parse={:.2}ms borrow={:.2}ms deep={:.2}ms ui={:.2}ms io={:.2}ms total={:.2}ms\n",
                self.profile.parse_ms,
                self.profile.borrow_ms,
                self.profile.deep_ms,
                self.profile.ui_ms,
                self.profile.io_ms,
                self.profile.total_ms
            ));
        }
        out
    }

    /// Writes live machine-readable self-check artifacts into `.synvra/` in strict order:
    /// 1. `preview.png` (removed if no UI, skipped when `no_preview == true`)
    /// 2. `preview.txt`
    /// 3. `diagnostics.json`
    /// 4. `status.txt` LAST so readers polling `status.txt` always see consistent PNG/JSON!
    pub fn write_live_artifacts(&mut self, workspace_root: &Path, no_preview: bool) -> Result<(), String> {
        let t_io = Instant::now();
        let state_dir = workspace_root.join(".synvra");
        fs::create_dir_all(&state_dir)
            .map_err(|e| format!("Failed to create {}: {}", state_dir.display(), e))?;

        let png_path = state_dir.join("preview.png");
        if !no_preview {
            if !self.previews.is_empty() {
                let err_ids = collect_error_widget_ids(&self.diagnostics);
                let png_bytes = render_png_screenshot(&self.previews, &err_ids);
                if png_bytes.is_empty() {
                    return Err("PNG exceeds 64 megapixels".into());
                }
                fs::write(&png_path, png_bytes)
                    .map_err(|e| format!("Failed to write {}: {}", png_path.display(), e))?;
            } else if png_path.exists() {
                let _ = fs::remove_file(&png_path);
            }
        }

        let mut preview_txt = String::new();
        for tree in &self.previews {
            preview_txt.push_str(&render_ascii_preview(tree));
            preview_txt.push('\n');
        }
        fs::write(state_dir.join("preview.txt"), preview_txt)
            .map_err(|e| format!("Failed to write preview.txt: {}", e))?;

        self.profile.io_ms = t_io.elapsed().as_secs_f64() * 1000.0;
        self.profile.total_ms = self.elapsed_ms + self.profile.io_ms;

        fs::write(state_dir.join("diagnostics.json"), self.to_json())
            .map_err(|e| format!("Failed to write diagnostics.json: {}", e))?;

        let status_line = if self.is_ok() {
            format!(
                "OK errors={} warnings={} ui_previews={} elapsed_ms={:.2}\n",
                self.error_count(),
                self.warning_count(),
                self.previews.len(),
                self.elapsed_ms
            )
        } else {
            format!(
                "FAIL errors={} warnings={} strict={} ui_previews={} elapsed_ms={:.2}\n",
                self.error_count(),
                self.warning_count(),
                self.strict,
                self.previews.len(),
                self.elapsed_ms
            )
        };
        fs::write(state_dir.join("status.txt"), status_line)
            .map_err(|e| format!("Failed to write status.txt: {}", e))?;
        Ok(())
    }
}

pub fn collect_error_widget_ids(diags: &[Diagnostic]) -> HashSet<String> {
    let mut ids = HashSet::new();
    for d in diags {
        if let Some(ref wid) = d.widget_id {
            ids.insert(wid.clone());
        }
    }
    ids
}

#[derive(Clone)]
struct FnArity {
    min_args: usize,
    max_args: usize,
    deleted: Option<String>,
    deprecated: Option<String>,
}

/// Runs full instant verification on one or more `.syn` / `.synvra` files without compiling DEX.
pub fn verify_files(
    paths: &[PathBuf],
    stubs: &[PathBuf],
    opts: &VerifyOptions,
) -> VerificationReport {
    let total_start = Instant::now();
    let mut profile = PassProfile::default();
    let mut diagnostics = Vec::new();
    let mut parsed_paths: Vec<PathBuf> = Vec::with_capacity(paths.len());
    let mut parsed_modules: Vec<Module> = Vec::with_capacity(paths.len());
    let file_names: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();

    // Validate explicitly provided `-s` stub files exist and record PATH001 in JSON diagnostics
    let mut all_stubs: Vec<PathBuf> = Vec::new();
    for s in stubs {
        if s.exists() {
            if !all_stubs.contains(s) {
                all_stubs.push(s.clone());
            }
        } else {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "PATH001".to_string(),
                category: "path".to_string(),
                file: s.display().to_string(),
                line: 1,
                col: 1,
                message: format!("Explicitly passed stub file '{}' does not exist", s.display()),
                hint: Some(format!("Verify path or generate with `synvra stubs app.apk -o {}`.", s.display())),
                snippet: None,
                widget_id: None,
            });
        }
    }

    // Step 1: Read & parse all files using a BOUNDED thread pool (avoids 200-thread explosion)
    let t_parse = Instant::now();
    let parse_results = parse_files_bounded(paths);
    profile.parse_ms = t_parse.elapsed().as_secs_f64() * 1000.0;

    let mut source_map: HashMap<String, Vec<String>> = HashMap::new();
    for (path, src_opt, res) in parse_results {
        let fkey = path.display().to_string();
        if let Some(src) = src_opt {
            let lines: Vec<String> = src.lines().map(|l| l.to_string()).collect();
            source_map.insert(fkey.clone(), lines);
        }
        match res {
            Ok(module) => {
                parsed_paths.push(path);
                parsed_modules.push(module);
            }
            Err(err) => {
                let (line, col) = extract_line_col(&err);
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "SYN001".to_string(),
                    category: "syntax".to_string(),
                    file: fkey,
                    line,
                    col,
                    message: err,
                    hint: Some("Check UTF-8 encoding, indentation, colons/braces, and expression syntax.".to_string()),
                    snippet: None,
                    widget_id: None,
                });
            }
        }
    }

    // Collect stub hints from parsed modules
    for (path, m) in parsed_paths.iter().zip(parsed_modules.iter()) {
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
                    snippet: None,
                    widget_id: None,
                });
            }
        }
    }

    let mut sdk = SdkIndex::load_with_stubs(&all_stubs);
    // Zero-clone module slice references (eliminates 1,600+ deep Module clones on 800-file projects!)
    let known_functions = collect_known_functions(&parsed_modules);
    let known_fn_sigs = collect_known_function_sigs(&parsed_modules);
    let known_ui_targets = collect_known_ui_targets(&parsed_modules);
    let module_names: HashSet<String> = parsed_modules.iter().map(|m| m.name.clone()).collect();
    let fn_arities = build_function_arity_table(&parsed_modules);

    // Build shared global symbol set ONCE (O(N), avoids O(N^2) blowup on 200+ modules!)
    let mut global_known_symbols: HashSet<String> = HashSet::new();
    add_builtins(&mut global_known_symbols);
    for m in &parsed_modules {
        global_known_symbols.insert(m.name.clone());
        if let Some(ref mc) = m.module_class {
            global_known_symbols.insert(mc.clone());
        }
        for f in &m.functions {
            global_known_symbols.insert(f.name.clone());
        }
        for g in &m.globals {
            global_known_symbols.insert(g.name.clone());
        }
        for t in &m.types {
            global_known_symbols.insert(t.name.clone());
        }
        for u in &m.ui_decls {
            global_known_symbols.insert(u.name.clone());
        }
        for n in &m.native_libs {
            global_known_symbols.insert(n.alias.clone());
        }
    }

    // Step 2a: BorrowChecker pass — TRUE O(N) via SharedModuleSymbols with ZERO cloning when no UI/FFI lowering needed!
    let t_borrow = Instant::now();
    let shared_symbols = crate::checker::SharedModuleSymbols::from_modules(&parsed_modules);
    for (path, m) in parsed_paths.iter().zip(parsed_modules.iter()) {
        let file_str = path.display().to_string();
        let mut checker = BorrowChecker::with_shared_symbols(&shared_symbols, opts.allow_unused_imports);
        let check_res = if m.ui_decls.is_empty() && m.native_libs.is_empty() {
            checker.check_module(m)
        } else {
            let mut check_mod = m.clone();
            for u in &m.ui_decls {
                check_mod.types.push(crate::ui::lower_ui_decl_to_type(u));
            }
            for n in &m.native_libs {
                check_mod.types.push(crate::native::lower_native_decl_to_type(n));
            }
            checker.check_module(&check_mod)
        };
        if let Err(errors) = check_res {
            let lines = source_map.get(&file_str).map(|v| v.as_slice()).unwrap_or(&[]);
            for e in errors {
                let (_, col) = extract_line_col(&e);
                let line = locate_checker_error_line(lines, &e);
                let code = if e.starts_with("TYPE001") {
                    "TYPE001"
                } else if e.starts_with("TYPE008") {
                    "TYPE008"
                } else if e.starts_with("TYPE009") {
                    "TYPE009"
                } else {
                    "SEM001"
                };
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: code.to_string(),
                    category: "semantic".to_string(),
                    file: file_str.clone(),
                    line,
                    col,
                    message: e,
                    hint: None,
                    snippet: None,
                    widget_id: None,
                });
            }
        }
    }
    profile.borrow_ms = t_borrow.elapsed().as_secs_f64() * 1000.0;

    // Step 2b: Deep Static Analysis (paths, imports, FFI, hooks, flow, memory, perf, undefined vars, DEX reg limits, AOT compat)
    let t_deep = Instant::now();
    let check_native = opts.all_targets
        || opts
            .target
            .as_deref()
            .map_or(false, |t| t.eq_ignore_ascii_case("native") || t.eq_ignore_ascii_case("exe"));
    for (path, m) in parsed_paths.iter().zip(parsed_modules.iter()) {
        let file_str = path.display().to_string();
        let src_lines = source_map.get(&file_str).map(|v| v.as_slice()).unwrap_or(&[]);

        verify_duplicates(&file_str, m, &mut diagnostics);
        verify_imports(&file_str, m, &module_names, &mut sdk, &mut diagnostics);
        verify_embed_paths(&file_str, path.parent(), m, &mut diagnostics);
        verify_native_libs(&file_str, path.parent(), m, &mut diagnostics);
        verify_hooks(&file_str, m, &mut sdk, &mut diagnostics);
        verify_deep_code_quality(&file_str, src_lines, m, &fn_arities, &global_known_symbols, &mut diagnostics);

        // Optional backend compatibility check (`synvra verify --target native` or `--all-targets`)
        // Includes `test` blocks so JVM-only APIs inside tests are caught BEFORE execution (Fixes #12 & TEST010)!
        if check_native {
            if let Err(aot_err) = crate::native_aot::emit_c99(
                std::slice::from_ref(m),
                ContractPolicy::Enforce,
                false,
            ) {
                let code = if aot_err.starts_with("PATH002") { "PATH002" } else { "AOT001" };
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: code.to_string(),
                    category: "aot".to_string(),
                    file: file_str.clone(),
                    line: 1,
                    col: 1,
                    message: aot_err,
                    hint: Some("Adjust construct for Native AOT or target `--target dex`.".to_string()),
                    snippet: None,
                    widget_id: None,
                });
            }
            for t in &m.tests {
                let mut probe = m.clone();
                probe.functions.push(crate::make_test_fn(
                    "__synvra_verify_native_test".to_string(),
                    t.body.clone(),
                ));
                if let Err(aot_err) = crate::native_aot::emit_c99(
                    std::slice::from_ref(&probe),
                    ContractPolicy::Enforce,
                    false,
                ) {
                    let test_line = locate_line(src_lines, &t.name, 1);
                    let code = if aot_err.starts_with("PATH002") { "PATH002" } else { "TEST010" };
                    diagnostics.push(Diagnostic {
                        severity: Severity::Error,
                        code: code.to_string(),
                        category: "aot".to_string(),
                        file: file_str.clone(),
                        line: test_line,
                        col: 1,
                        message: format!("Test '{}' uses Native AOT unsupported construct: {}", t.name, aot_err),
                        hint: Some("Avoid JVM-only APIs in native tests or run under `--target dex`.".to_string()),
                        snippet: None,
                        widget_id: None,
                    });
                }
            }
        }
    }
    if check_native && !opts.all_targets {
        diagnostics.retain(|d| !d.code.starts_with("DEX"));
    }
    profile.deep_ms = t_deep.elapsed().as_secs_f64() * 1000.0;

    // Step 2c: Deep UI Verification + Cached PreviewTree computation
    let t_ui = Instant::now();
    let mut previews = Vec::new();
    for (path, m) in parsed_paths.iter().zip(parsed_modules.iter()) {
        let file_str = path.display().to_string();
        for ud in verify_module_ui_with_sigs(m, &known_functions, &known_fn_sigs, &known_ui_targets) {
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
                snippet: None,
                widget_id: ud.widget_id,
            });
        }
        for decl in &m.ui_decls {
            previews.push(compute_layout(decl));
        }
    }
    profile.ui_ms = t_ui.elapsed().as_secs_f64() * 1000.0;

    // Attach source line snippets to every diagnostic
    for d in &mut diagnostics {
        if d.line > 0 {
            if let Some(lines) = source_map.get(&d.file) {
                if let Some(src_line) = lines.get(d.line - 1) {
                    d.snippet = Some(src_line.clone());
                }
            }
        }
    }

    let elapsed_ms = total_start.elapsed().as_secs_f64() * 1000.0;
    profile.total_ms = elapsed_ms;

    VerificationReport {
        files: file_names,
        diagnostics,
        previews,
        elapsed_ms,
        strict: opts.strict,
        profile,
    }
}

/// Bounded worker thread pool (max `available_parallelism().min(8)` threads) so 200+ files
/// never spawn 200 OS threads!
fn parse_files_bounded(paths: &[PathBuf]) -> Vec<(PathBuf, Option<String>, Result<Module, String>)> {
    if paths.len() <= 2 {
        return paths.iter().map(|p| read_and_parse_single(p)).collect();
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(8)
        .min(paths.len());
    let chunk_size = (paths.len() + workers - 1) / workers;
    let mut results = Vec::with_capacity(paths.len());

    std::thread::scope(|s| {
        let handles: Vec<_> = paths
            .chunks(chunk_size)
            .map(|chunk| {
                s.spawn(move || {
                    chunk
                        .iter()
                        .map(|p| read_and_parse_single(p))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for h in handles {
            if let Ok(part) = h.join() {
                results.extend(part);
            }
        }
    });
    results
}

fn read_and_parse_single(path: &Path) -> (PathBuf, Option<String>, Result<Module, String>) {
    match fs::read_to_string(path) {
        Err(e) => (
            path.to_path_buf(),
            None,
            Err(format!("Failed to read '{}' as valid UTF-8: {}", path.display(), e)),
        ),
        Ok(source) => {
            let module_name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Main");
            let parsed = Lexer::new(&source)
                .tokenize()
                .and_then(|tokens| SynvraParser::new(tokens).parse_module(module_name))
                .map(|mut m| {
                    m.source_dir = path.parent().map(|p| p.to_path_buf());
                    m
                });
            (path.to_path_buf(), Some(source), parsed)
        }
    }
}

/// Locates the 1-based line number of a pattern token/identifier inside source lines for accurate diagnostics.
fn locate_line(lines: &[String], needle: &str, min_line: usize) -> usize {
    if needle.is_empty() || lines.is_empty() {
        return min_line.max(1);
    }
    let start = min_line.saturating_sub(1).min(lines.len());
    for (idx, line) in lines.iter().enumerate().skip(start) {
        if line.contains(needle) {
            return idx + 1;
        }
    }
    min_line.max(1)
}

/// Locates the exact line of an assignment `target: T = ...` or `target = ...`, skipping function headers.
fn locate_assign_line(lines: &[String], target: &str, has_type: bool, min_line: usize) -> usize {
    if target.is_empty() || lines.is_empty() {
        return min_line.max(1);
    }
    let start = min_line.saturating_sub(1).min(lines.len());
    let mut fallback = None;
    for (idx, line) in lines.iter().enumerate().skip(start) {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#')
            || trimmed.starts_with("fn ")
            || trimmed.starts_with("sync fn ")
            || trimmed.starts_with("async fn ")
            || trimmed.starts_with("inline ")
            || trimmed.starts_with("static fn ")
        {
            continue;
        }
        let body = trimmed
            .strip_prefix("val ")
            .or_else(|| trimmed.strip_prefix("var "))
            .or_else(|| trimmed.strip_prefix("let "))
            .or_else(|| trimmed.strip_prefix("const "))
            .unwrap_or(trimmed);
        if let Some(rest) = body.strip_prefix(target) {
            let after = rest.trim_start();
            if has_type && after.starts_with(':') && after.contains('=') {
                return idx + 1;
            }
            if !has_type && after.starts_with('=') && !after.starts_with("==") {
                return idx + 1;
            }
            if fallback.is_none() && (after.starts_with(':') || (after.starts_with('=') && !after.starts_with("=="))) {
                fallback = Some(idx + 1);
            }
        }
    }
    fallback.unwrap_or_else(|| locate_line(lines, target, min_line))
}

/// Resolves exact 1-based line number for `BorrowChecker` errors (`TYPE001`, `TYPE008`, `TYPE009`, etc.)
/// so both `synvra verify` and `synvra build` report the offending statement instead of line 1!
pub fn locate_checker_error_line(lines: &[String], err: &str) -> usize {
    let (mut line, _) = extract_line_col(err);
    if lines.is_empty() {
        return line;
    }
    let mut search_from = 1usize;
    if let Some(ctx) = err
        .rsplit(" in '")
        .next()
        .filter(|_| err.contains(" in '"))
        .and_then(|v| v.split('\'').next())
    {
        if ctx.starts_with("test \"") {
            search_from = locate_line(lines, ctx, 1);
        } else {
            search_from = locate_line(lines, &format!("fn {}", ctx), 1);
        }
    }
    if err.starts_with("TYPE009") {
        if let Some(name) = err
            .split("in call to '")
            .nth(1)
            .and_then(|v| v.split('\'').next())
        {
            let short = name.rsplit('.').next().unwrap_or(name);
            let start = search_from.saturating_sub(1).min(lines.len());
            for (i, l) in lines.iter().enumerate().skip(start) {
                if l.contains(&format!("{short}(")) && !l.contains(&format!("fn {short}(")) {
                    return i + 1;
                }
            }
        }
    } else if err.starts_with("TYPE008") {
        if let Some(var) = err
            .split("to variable '")
            .nth(1)
            .or_else(|| err.split("global '").nth(1))
            .and_then(|v| v.split('\'').next())
        {
            let is_typed = err.contains("of type ");
            let mut found = locate_assign_line(lines, var, true, search_from);
            if found == search_from || !lines.get(found.saturating_sub(1)).is_some_and(|l| l.contains(var)) {
                found = locate_assign_line(lines, var, false, search_from);
            }
            if is_typed {
                // Prefer the last matching assignment inside this function if the first was a valid typed init and second is bad reassign
                let start = search_from.saturating_sub(1).min(lines.len());
                let mut candidates = Vec::new();
                for (i, l) in lines.iter().enumerate().skip(start) {
                    let t = l.trim_start();
                    if i + 1 > search_from
                        && (t.starts_with("fn ") || t.starts_with("sync fn ") || t.starts_with("async fn ") || t.starts_with("test \""))
                    {
                        break;
                    }
                    let body = t
                        .strip_prefix("val ")
                        .or_else(|| t.strip_prefix("var "))
                        .or_else(|| t.strip_prefix("let "))
                        .or_else(|| t.strip_prefix("const "))
                        .unwrap_or(t);
                    if let Some(rest) = body.strip_prefix(var) {
                        let after = rest.trim_start();
                        if (after.starts_with(':') && after.contains('='))
                            || (after.starts_with('=') && !after.starts_with("=="))
                        {
                            candidates.push(i + 1);
                        }
                    }
                }
                if let Some(&last_cand) = candidates.last() {
                    return last_cand;
                }
            }
            return found;
        }
    } else if err.starts_with("TYPE001") {
        let found = locate_line(lines, "return ", search_from);
        if found > 1 || search_from == 1 {
            return found;
        }
    }
    if line == 1 && search_from > 1 {
        line = search_from;
    }
    line
}

fn build_function_arity_table(modules: &[Module]) -> HashMap<String, FnArity> {
    let mut table = HashMap::new();
    for m in modules {
        for f in &m.functions {
            let max_args = f.params.iter().filter(|p| p.name != "self").count();
            let min_args = f
                .params
                .iter()
                .filter(|p| p.name != "self" && p.default_value.is_none())
                .count();
            let entry = FnArity {
                min_args,
                max_args,
                deleted: f.deleted_reason.clone(),
                deprecated: f.deprecated_reason.clone(),
            };
            table.insert(f.name.clone(), entry.clone());
            table.insert(format!("{}.{}", m.name, f.name), entry);
        }
        for t in &m.types {
            for meth in &t.methods {
                let max_args = meth.params.iter().filter(|p| p.name != "self").count();
                let min_args = meth
                    .params
                    .iter()
                    .filter(|p| p.name != "self" && p.default_value.is_none())
                    .count();
                table.insert(
                    format!("{}.{}", t.name, meth.name),
                    FnArity {
                        min_args,
                        max_args,
                        deleted: meth.deleted_reason.clone(),
                        deprecated: meth.deprecated_reason.clone(),
                    },
                );
            }
        }
        for n in &m.native_libs {
            for nf in &n.functions {
                table.insert(
                    format!("{}.{}", n.alias, nf.name),
                    FnArity {
                        min_args: nf.params.len(),
                        max_args: nf.params.len(),
                        deleted: None,
                        deprecated: None,
                    },
                );
            }
        }
    }
    table
}

fn verify_duplicates(file: &str, m: &Module, diags: &mut Vec<Diagnostic>) {
    let mut seen_globals = HashSet::new();
    for g in &m.globals {
        if !seen_globals.insert(g.name.as_str()) {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "SEC003".to_string(),
                category: "duplicate".to_string(),
                file: file.to_string(),
                line: 1,
                col: 1,
                message: format!("Duplicate global variable declaration '{}'", g.name),
                hint: Some("Remove or rename the duplicate global declaration.".to_string()),
                snippet: None,
                widget_id: None,
            });
        }
        if let Some(ref ty) = g.var_type {
            check_static_android_leak(file, &g.name, ty, diags);
        }
    }

    let mut seen_types = HashSet::new();
    for t in &m.types {
        if !seen_types.insert(t.name.as_str()) {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "SEC003".to_string(),
                category: "duplicate".to_string(),
                file: file.to_string(),
                line: 1,
                col: 1,
                message: format!("Duplicate type declaration '{}'", t.name),
                hint: Some("Every struct/class/object/enum in a module must have a unique name.".to_string()),
                snippet: None,
                widget_id: None,
            });
        }
        for f in &t.fields {
            if f.is_static || t.kind == crate::ast::TypeDeclKind::Object {
                check_static_android_leak(file, &format!("{}.{}", t.name, f.name), &f.field_type, diags);
            }
        }
    }

    let mut seen_fns: HashSet<(String, usize)> = HashSet::new();
    for f in &m.functions {
        if !seen_fns.insert((f.name.clone(), f.params.len())) {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "SEC003".to_string(),
                category: "duplicate".to_string(),
                file: file.to_string(),
                line: 1,
                col: 1,
                message: format!(
                    "Duplicate function '{}' with {} parameter(s)",
                    f.name,
                    f.params.len()
                ),
                hint: Some("Rename the duplicate function or differentiate its parameter count.".to_string()),
                snippet: None,
                widget_id: None,
            });
        }
    }
}

fn check_static_android_leak(file: &str, binding: &str, ty: &Type, diags: &mut Vec<Diagnostic>) {
    let type_name = match ty {
        Type::Custom(s) | Type::Class(s) => s.as_str(),
        _ => return,
    };
    let leaf = type_name
        .trim_start_matches('L')
        .trim_end_matches(';')
        .rsplit(&['/', '.'][..])
        .next()
        .unwrap_or(type_name);
    if matches!(
        leaf,
        "Context" | "Activity" | "AppCompatActivity" | "Fragment" | "View" | "TextView"
            | "ImageView" | "WebView" | "RecyclerView" | "Dialog" | "Window"
    ) {
        diags.push(Diagnostic {
            severity: Severity::Warning,
            code: "MEM002".to_string(),
            category: "memory".to_string(),
            file: file.to_string(),
            line: 1,
            col: 1,
            message: format!(
                "Potential Android memory leak: static/global '{}' holds a '{}' reference",
                binding, leaf
            ),
            hint: Some("Use WeakReference or Application context instead of storing Activity/View/Context in static fields.".to_string()),
            snippet: None,
            widget_id: None,
        });
    }
}

const LEAKABLE_RESOURCES: &[&str] = &[
    "FileInputStream", "FileOutputStream", "BufferedReader", "BufferedWriter",
    "InputStream", "OutputStream", "Socket", "ServerSocket", "Cursor",
    "SQLiteDatabase", "ParcelFileDescriptor", "MediaPlayer", "AudioRecord",
    "Bitmap", "RandomAccessFile", "ZipFile", "HttpURLConnection",
];

const DRAW_ALLOC_TYPES: &[&str] = &[
    "Paint", "Path", "Rect", "RectF", "Matrix", "LinearGradient",
    "RadialGradient", "BitmapShader", "BlurMaskFilter", "PorterDuffXfermode",
];

const BLOCKING_CALLS: &[&str] = &[
    "Thread.sleep", "Http.get", "Http.postJson", "Fs.readText", "Fs.writeText",
    "Sys.exec", "URLConnection", "openConnection", "getInputStream",
];

const SECRET_KEYWORDS: &[&str] = &[
    "sk-", "sk_live_", "ghp_", "gho_", "AIzaSy", "AKIA", "-----BEGIN PRIVATE KEY-----",
];

#[derive(Clone)]
struct SymbolScope<'a> {
    global: &'a HashSet<String>,
    module: &'a HashSet<String>,
    locals: HashSet<String>,
    wide: HashSet<String>,
    narrow_i32: HashSet<String>,
}

impl<'a> SymbolScope<'a> {
    fn new(global: &'a HashSet<String>, module: &'a HashSet<String>) -> Self {
        Self {
            global,
            module,
            locals: HashSet::new(),
            wide: HashSet::new(),
            narrow_i32: HashSet::new(),
        }
    }
    fn contains(&self, name: &str) -> bool {
        self.locals.contains(name) || self.module.contains(name) || self.global.contains(name)
    }
    fn insert(&mut self, name: String) {
        self.locals.insert(name);
    }
}

const BUILTIN_TYPE_SYMBOLS: &[&str] = &[
    "System", "String", "Math", "Object", "Thread", "Class", "Self", "self",
    "Integer", "Long", "Float", "Double", "Boolean", "Character", "Byte", "Short", "Number",
    "Throwable", "Exception", "RuntimeException", "Error", "StringBuilder",
    "ArrayList", "HashMap", "HashSet", "List", "Map", "Set", "Arrays", "Collections",
    "File", "FileInputStream", "FileOutputStream", "InputStream", "OutputStream",
    "BufferedReader", "BufferedWriter", "ZipFile", "Socket", "ServerSocket",
    "Bitmap", "Canvas", "Paint", "Path", "Rect", "RectF", "Point", "PointF",
    "Matrix", "Shader", "BitmapShader", "LinearGradient", "Color", "PorterDuff",
    "PorterDuffColorFilter", "ColorFilter", "Log", "Context", "Activity", "View",
    "Resources", "DisplayMetrics", "Build", "Intent", "Bundle", "Handler", "Looper",
    "Sys", "Fs", "Http", "Json", "AndroidUi", "ColorUtils", "MD3Components", "Bench",
    "IntList", "FloatList", "IntIntMap", "IntObjMap", "LruCache",
    "SynvraBridge", "MethodHookParam", "Reflect",
];

fn add_builtins(global_known_symbols: &mut HashSet<String>) {
    for sym in [
        "self",
        "Self",
        "super",
        "true",
        "false",
        "null",
        "print",
        "println",
        "newIntArray",
        "newLongArray",
        "newFloatArray",
        "newDoubleArray",
        "newByteArray",
        "newObjectArray",
        "newStringArray",
        "len",
        "sizeof",
        "typeName",
        "fieldCount",
        "hasField",
        "fieldsOf",
        "embed",
        "embedBytes",
        "encrypt",
        "obfuscate",
        "System",
        "Runtime",
        "Math",
        "String",
        "Object",
        "Integer",
        "Long",
        "Float",
        "Double",
        "Boolean",
        "Number",
        "Character",
        "StringBuilder",
        "Thread",
        "Class",
        "Exception",
        "Throwable",
        "RuntimeException",
        "Error",
        "Objects",
        "Arrays",
        "SynvraBridge",
        "MethodHookParam",
        "HookEntry",
        "SynvraXposedHook",
        "Sys",
        "Fs",
        "Http",
        "Json",
        "AndroidUi",
        "ColorUtils",
        "MD3Components",
        "Bench",
        "Reflect",
        "IntList",
        "FloatList",
        "IntIntMap",
        "IntObjMap",
        "LruCache",
        "Log",
        "Path",
        "Paint",
        "Canvas",
        "Bitmap",
        "BitmapFactory",
        "Matrix",
        "Rect",
        "RectF",
        "Color",
        "Drawable",
        "BitmapDrawable",
        "ColorDrawable",
        "View",
        "Context",
        "Activity",
        "File",
        "FileInputStream",
        "FileOutputStream",
        "BufferedReader",
        "InputStreamReader",
        "URL",
        "error",
        "old",
        "field",
    ] {
        global_known_symbols.insert(sym.to_string());
    }
}

fn is_float_expr(e: &Expr) -> bool {
    match e {
        Expr::Literal(Literal::Float(_)) => true,
        Expr::Cast { target, .. } => matches!(target, Type::F32 | Type::F64),
        Expr::Unary { op: UnaryOp::Neg, expr } | Expr::Comptime(expr) | Expr::Old(expr) => {
            is_float_expr(expr)
        }
        Expr::Binary { op, left, right } => {
            !matches!(
                op,
                BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge
            ) && (is_float_expr(left) || is_float_expr(right))
        }
        _ => false,
    }
}

fn wide_expr(e: &Expr, wide: &HashSet<String>) -> bool {
    match e {
        Expr::Ident(n) => wide.contains(n),
        Expr::Literal(Literal::Int(n)) => i32::try_from(*n).is_err(),
        Expr::Cast { target, .. } => matches!(target, Type::I64 | Type::F64),
        Expr::Comptime(e)
        | Expr::Old(e)
        | Expr::Unary {
            op: crate::ast::UnaryOp::Neg,
            expr: e,
        } => wide_expr(e, wide),
        Expr::Binary { op, left, right } => {
            use crate::ast::BinaryOp::*;
            match op {
                Eq | Ne | Ge | Gt | Le | Lt => false,
                Shl | Shr | Ushr => wide_expr(left, wide),
                _ => wide_expr(left, wide) || wide_expr(right, wide),
            }
        }
        _ => false,
    }
}
fn count_stmt_local_slots(stmts: &[Stmt], seen: &mut HashSet<String>, wide: &mut HashSet<String>) -> usize {
    let mut slots = 0usize;
    for s in stmts {
        match s {
            Stmt::Assign {
                target,
                explicit_type,
                value,
            } => {
                if seen.insert(target.clone()) {
                    let is_wide = match explicit_type {
                        Some(Type::I64 | Type::F64) => true,
                        None | Some(Type::Inferred) => wide_expr(value, wide),
                        _ => false,
                    };
                    if is_wide {
                        wide.insert(target.clone());
                    }
                    slots += if is_wide { 2 } else { 1 };
                }
            }
            Stmt::If {
                then_branch,
                else_branch,
                ..
            }
            | Stmt::IfChain {
                then_branch,
                else_branch,
                ..
            } => {
                slots += count_stmt_local_slots(then_branch, seen, wide);
                if let Some(eb) = else_branch {
                    slots += count_stmt_local_slots(eb, seen, wide);
                }
            }
            Stmt::While { body, .. }
            | Stmt::For { body, .. }
            | Stmt::ForEach { body, .. }
            | Stmt::Block(body)
            | Stmt::Lock { body, .. }
            | Stmt::Arena { body, .. }
            | Stmt::With { body, .. } => {
                slots += count_stmt_local_slots(body, seen, wide);
            }
            Stmt::TryCatch {
                try_body, catch_body, ..
            } => {
                slots += count_stmt_local_slots(try_body, seen, wide);
                slots += count_stmt_local_slots(catch_body, seen, wide);
            }
            _ => {}
        }
    }
    slots
}

fn verify_deep_code_quality(
    file: &str,
    src_lines: &[String],
    m: &Module,
    fn_arities: &HashMap<String, FnArity>,
    global_known_symbols: &HashSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    let global_names: HashSet<String> = m.globals.iter().map(|g| g.name.clone()).collect();
    // Zero-clone module-only local symbol table (O(|module|) instead of O(N^2)!)
    let mut mod_scope_symbols: HashSet<String> = HashSet::new();
    for imp in &m.imports {
        mod_scope_symbols.insert(imp.binding().to_string());
    }
    for t in &m.types {
        mod_scope_symbols.insert(t.name.clone());
        for f in &t.fields {
            mod_scope_symbols.insert(f.name.clone());
        }
        for meth in &t.methods {
            mod_scope_symbols.insert(meth.name.clone());
        }
    }

    for f in &m.functions {
        let fn_line = locate_line(src_lines, &format!("fn {}", f.name), 1);
        analyze_function(file, src_lines, fn_line, None, f, &global_names, global_known_symbols, &mod_scope_symbols, fn_arities, diags);
    }
    for t in &m.types {
        let mut type_scope = mod_scope_symbols.clone();
        for f in &t.fields {
            type_scope.insert(f.name.clone());
        }
        for p in &t.properties {
            type_scope.insert(p.name.clone());
        }
        for meth in &t.methods {
            let fn_line = locate_line(src_lines, &format!("fn {}", meth.name), 1);
            analyze_function(file, src_lines, fn_line, Some(&t.name), meth, &global_names, global_known_symbols, &type_scope, fn_arities, diags);
        }
    }
    for h in &m.hooks {
        let fn_line = locate_line(src_lines, &format!("fn {}", h.function.name), 1);
        analyze_function(file, src_lines, fn_line, Some("hook"), &h.function, &global_names, global_known_symbols, &mod_scope_symbols, fn_arities, diags);
    }
    if !m.init_stmts.is_empty() {
        let init = crate::make_test_fn("init".into(), m.init_stmts.clone());
        analyze_function(
            file,
            src_lines,
            locate_line(src_lines, "init:", 1),
            None,
            &init,
            &global_names,
            global_known_symbols,
            &mod_scope_symbols,
            fn_arities,
            diags,
        );
    }
    for test in &m.tests {
        let test_line = locate_line(src_lines, &test.name, 1);
        let synth = FunctionDef {
            name: format!("test(\"{}\")", test.name),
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
        analyze_function(file, src_lines, test_line, None, &synth, &global_names, global_known_symbols, &mod_scope_symbols, fn_arities, diags);
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_function(
    file: &str,
    src_lines: &[String],
    fn_line: usize,
    owner: Option<&str>,
    f: &FunctionDef,
    global_names: &HashSet<String>,
    global_known_symbols: &HashSet<String>,
    mod_symbols: &HashSet<String>,
    fn_arities: &HashMap<String, FnArity>,
    diags: &mut Vec<Diagnostic>,
) {
    let full_name = match owner {
        Some(o) => format!("{}.{}", o, f.name),
        None => f.name.clone(),
    };
    let is_draw_fn = {
        let lower = f.name.to_ascii_lowercase();
        lower == "ondraw" || lower == "draw" || lower.contains("drawframe") || lower.contains("renderframe")
    };
    let is_main_thread = f.thread_affinity == Some(ThreadAffinity::MainThread);

    // DEX002: Predict parameter register overflow BEFORE build!
    let mut param_slots: usize = if f.takes_self { 1 } else { 0 };
    for p in &f.params {
        param_slots += match p.param_type {
            Type::I64 | Type::F64 => 2,
            _ => 1,
        };
    }
    if param_slots > 55 {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "DEX002".to_string(),
            category: "dex".to_string(),
            file: file.to_string(),
            line: fn_line,
            col: 1,
            message: format!(
                "Function '{}' requires {} parameter register slots (max 55 in DEX u8 param window)",
                full_name, param_slots
            ),
            hint: Some("Group parameters into a `struct` to reduce parameter register pressure.".to_string()),
            snippet: None,
            widget_id: None,
        });
    }

    // DEX001: Predict local register overflow BEFORE build (Fixes #28!)
    let mut seen_locals_count = HashSet::new();
    let wide_params: HashSet<_> = f
        .params
        .iter()
        .filter(|p| matches!(p.param_type, Type::I64 | Type::F64))
        .map(|p| p.name.clone())
        .collect();
    let local_slots = count_stmt_local_slots(&f.body, &mut seen_locals_count, &mut wide_params.clone());
    if local_slots >= 200 || local_slots + param_slots > 248 {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "DEX001".to_string(),
            category: "dex".to_string(),
            file: file.to_string(),
            line: fn_line,
            col: 1,
            message: format!(
                "Function '{}' declares ~{} local register slots (+ {} params), exceeding Dalvik u8 register limit",
                full_name, local_slots, param_slots
            ),
            hint: Some("Split this function into smaller helper functions.".to_string()),
            snippet: None,
            widget_id: None,
        });
    }

    // FLOW002: Non-void function must have a guaranteed return path (recognizes inline `asm: return`!)
    if !matches!(f.return_type, Type::Void | Type::Inferred)
        && !f.body.is_empty()
        && !stmts_definitely_return(&f.body)
    {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "FLOW002".to_string(),
            category: "control-flow".to_string(),
            file: file.to_string(),
            line: fn_line,
            col: 1,
            message: format!(
                "Function '{}' declares return type {:?} but not all paths return a value",
                full_name, f.return_type
            ),
            hint: Some("Add an explicit `return <value>` on every branch or at the end of the function.".to_string()),
            snippet: None,
            widget_id: None,
        });
    }

    // CALL003: Accurate unconditional direct infinite recursion detection
    if has_unconditional_self_call(&f.body, &f.name) {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "CALL003".to_string(),
            category: "call".to_string(),
            file: file.to_string(),
            line: locate_line(src_lines, &format!("{}(", f.name), fn_line + 1),
            col: 1,
            message: format!("Function '{}' unconditionally calls itself (guaranteed StackOverflowError)", full_name),
            hint: Some("Add a base-case `if` or `guard` returning before the recursive call.".to_string()),
            snippet: None,
            widget_id: None,
        });
    }

    let mut null_vars: HashSet<String> = HashSet::new();
    let mut array_lengths: HashMap<String, usize> = HashMap::new();
    let mut acquired_resources: Vec<(String, String)> = Vec::new();
    let mut closed_resources: HashSet<String> = HashSet::new();
    let mut declared_locals: HashSet<String> = HashSet::new();
    let mut visible_vars = SymbolScope::new(global_known_symbols, mod_symbols);
    visible_vars.wide = wide_params;
    for p in &f.params {
        visible_vars.insert(p.name.clone());
        if matches!(p.param_type, Type::I32) {
            visible_vars.narrow_i32.insert(p.name.clone());
        }
    }
    let mut used_idents: HashSet<String> = HashSet::new();

    analyze_stmt_list(
        file,
        src_lines,
        fn_line,
        &full_name,
        &f.body,
        0,
        false,
        is_draw_fn,
        is_main_thread,
        global_names,
        fn_arities,
        &mut null_vars,
        &mut array_lengths,
        &mut acquired_resources,
        &mut closed_resources,
        &mut declared_locals,
        &mut visible_vars,
        &mut used_idents,
        diags,
    );

    // MEM001: Check for acquired resources that were never closed/recycled/released or returned
    let returned_idents = collect_returned_idents(&f.body);
    for (var_name, res_type) in acquired_resources {
        if !closed_resources.contains(&var_name) && !returned_idents.contains(&var_name) {
            diags.push(Diagnostic {
                severity: Severity::Warning,
                code: "MEM001".to_string(),
                category: "memory".to_string(),
                file: file.to_string(),
                line: locate_line(src_lines, &var_name, fn_line),
                col: 1,
                message: format!(
                    "Possible resource leak in '{}': '{}' ({}) is never closed/recycled/released",
                    full_name, var_name, res_type
                ),
                hint: Some(format!(
                    "Add `defer {}.close()` (or `defer {}.recycle()` for Bitmap) right after creating it.",
                    var_name, var_name
                )),
                snippet: None,
                widget_id: None,
            });
        }
    }

    // FLOW007: Unused local variable warning (skip `_`-prefixed intentional discards)
    for local in &declared_locals {
        if !local.starts_with('_') && !used_idents.contains(local) {
            diags.push(Diagnostic {
                severity: Severity::Warning,
                code: "FLOW007".to_string(),
                category: "unused".to_string(),
                file: file.to_string(),
                line: locate_line(src_lines, local, fn_line),
                col: 1,
                message: format!("Unused local variable '{}' in '{}'", local, full_name),
                hint: Some(format!("Remove '{}' or prefix with '_{}' if intentionally unused.", local, local)),
                snippet: None,
                widget_id: None,
            });
        }
    }
}

/// Evaluates constant integer expressions (e.g. `3 - 3 -> 0`, `2 * 0 -> 0`, `1 + 2 -> 3`).
fn eval_const_i64(expr: &Expr) -> Option<i64> {
    match expr {
        Expr::Literal(Literal::Int(v)) => Some(*v),
        Expr::Unary { op: UnaryOp::Neg, expr } => eval_const_i64(expr).map(|v| v.wrapping_neg()),
        Expr::Binary { op, left, right } => {
            let a = eval_const_i64(left)?;
            let b = eval_const_i64(right)?;
            match op {
                BinaryOp::Add => Some(a.wrapping_add(b)),
                BinaryOp::Sub => Some(a.wrapping_sub(b)),
                BinaryOp::Mul => Some(a.wrapping_mul(b)),
                BinaryOp::Div if b != 0 => Some(a.wrapping_div(b)),
                BinaryOp::Mod if b != 0 => Some(a.wrapping_rem(b)),
                BinaryOp::And => Some(a & b),
                BinaryOp::Or => Some(a | b),
                BinaryOp::Xor => Some(a ^ b),
                BinaryOp::Shl => Some(a.wrapping_shl(b as u32)),
                BinaryOp::Shr => Some(a.wrapping_shr(b as u32)),
                _ => None,
            }
        }
        Expr::Comptime(inner) => eval_const_i64(inner),
        _ => None,
    }
}

fn infer_static_array_len(expr: &Expr) -> Option<usize> {
    match expr {
        Expr::ArrayLit(elems) => Some(elems.len()),
        Expr::NewArray { size, .. } => eval_const_i64(size).filter(|&n| n >= 0).map(|n| n as usize),
        Expr::Call { callee, args } if args.len() == 1 => {
            if let Expr::Ident(n) = callee.as_ref() {
                if matches!(
                    n.as_str(),
                    "newIntArray" | "newLongArray" | "newFloatArray" | "newDoubleArray"
                        | "newByteArray" | "newObjectArray" | "newStringArray"
                ) {
                    return eval_const_i64(&args[0]).filter(|&v| v >= 0).map(|v| v as usize);
                }
            }
            None
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_stmt_list(
    file: &str,
    src_lines: &[String],
    fn_line: usize,
    fn_name: &str,
    stmts: &[Stmt],
    loop_depth: usize,
    in_arena: bool,
    is_draw_fn: bool,
    is_main_thread: bool,
    global_names: &HashSet<String>,
    fn_arities: &HashMap<String, FnArity>,
    null_vars: &mut HashSet<String>,
    array_lengths: &mut HashMap<String, usize>,
    acquired_resources: &mut Vec<(String, String)>,
    closed_resources: &mut HashSet<String>,
    declared_locals: &mut HashSet<String>,
    visible_vars: &mut SymbolScope<'_>,
    used_idents: &mut HashSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    // PERF001: Deeply nested loops (>= 3 levels) warning
    if loop_depth == 3 {
        diags.push(Diagnostic {
            severity: Severity::Warning,
            code: "PERF001".to_string(),
            category: "performance".to_string(),
            file: file.to_string(),
            line: fn_line,
            col: 1,
            message: format!("Deeply nested loop (depth >= 3) inside '{}'", fn_name),
            hint: Some("Check algorithmic complexity (O(N^3)); consider flattening or using a hash map.".to_string()),
            snippet: None,
            widget_id: None,
        });
    }

    let mut terminated = false;
    for stmt in stmts {
        if terminated {
            diags.push(Diagnostic {
                severity: Severity::Warning,
                code: "FLOW001".to_string(),
                category: "control-flow".to_string(),
                file: file.to_string(),
                line: fn_line,
                col: 1,
                message: format!("Unreachable statement after return/throw/break/continue in '{}'", fn_name),
                hint: Some("Remove the unreachable dead code.".to_string()),
                snippet: None,
                widget_id: None,
            });
            break;
        }

        match stmt {
            Stmt::Assign {
                target,
                explicit_type,
                value,
            } => {
                let wide = wide_expr(value, &visible_vars.wide);
                let float_rhs = is_float_expr(value);
                let is_existing_i32 = explicit_type.is_none() && visible_vars.narrow_i32.contains(target);
                let is_explicit_i32 = matches!(explicit_type, Some(Type::I32));

                if matches!(explicit_type, Some(Type::I64 | Type::F64)) {
                    visible_vars.wide.insert(target.clone());
                    visible_vars.narrow_i32.remove(target);
                } else if is_explicit_i32 {
                    visible_vars.narrow_i32.insert(target.clone());
                    visible_vars.wide.remove(target);
                } else if explicit_type.is_none() && !visible_vars.contains(target) {
                    if wide {
                        visible_vars.wide.insert(target.clone());
                    } else if matches!(value, Expr::Literal(Literal::Int(_))) {
                        visible_vars.narrow_i32.insert(target.clone());
                    }
                }

                // TYPE002 (+ TYPE015 on narrowing reassignment): catch BOTH `x: i32 = big` AND `y: i32 = 3; y = big` (Fixes #7!)
                let assign_line = locate_assign_line(src_lines, target, explicit_type.is_some(), fn_line);
                if (is_explicit_i32 || is_existing_i32) && (wide || float_rhs) {
                    let msg = if is_existing_i32 {
                        format!(
                            "Implicit numeric narrowing (TYPE015) on reassignment to i32 variable '{}'",
                            target
                        )
                    } else {
                        format!("Implicit numeric narrowing to i32 for '{}'", target)
                    };
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "TYPE002".into(),
                        category: "type".into(),
                        file: file.into(),
                        line: assign_line,
                        col: 1,
                        message: msg,
                        hint: Some(format!(
                            "Use an explicit `as i32` cast or declare `{}` as `i64`/`f64`.",
                            target
                        )),
                        snippet: None,
                        widget_id: None,
                    });
                } else if loop_depth > 0
                    && matches!(value, Expr::ArrayLit(items) if items.iter().all(|i| matches!(i, Expr::Literal(_))))
                {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "PERF003".into(),
                        category: "performance".into(),
                        file: file.into(),
                        line: assign_line,
                        col: 1,
                        message: format!("Repeated allocation of a constant array in loop for '{}'", target),
                        hint: Some("Hoist constant arrays outside the loop.".into()),
                        snippet: None,
                        widget_id: None,
                    });
                } else if loop_depth > 0 && !in_arena {
                    if let Some(len) = infer_static_array_len(value) {
                        if len >= 1024 {
                            diags.push(Diagnostic {
                                severity: Severity::Warning,
                                code: "MEM010".into(),
                                category: "memory".into(),
                                file: file.into(),
                                line: assign_line,
                                col: 1,
                                message: format!(
                                    "Large array allocation ({} elements) inside loop without `arena` for '{}'",
                                    len, target
                                ),
                                hint: Some("Wrap per-iteration allocations in `arena pool:` or hoist buffer allocation outside the loop.".into()),
                                snippet: None,
                                widget_id: None,
                            });
                        }
                    }
                }
                if global_names.contains(target) && explicit_type.is_some() {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "FLOW008".to_string(),
                        category: "shadowing".to_string(),
                        file: file.to_string(),
                        line: assign_line,
                        col: 1,
                        message: format!("Local '{}' shadows module global '{}' in '{}'", target, target, fn_name),
                        hint: Some("Rename the local variable to avoid accidental shadowing.".to_string()),
                        snippet: None,
                        widget_id: None,
                    });
                }
                analyze_expr(
                    file, src_lines, fn_line, fn_name, value, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                declared_locals.insert(target.clone());
                visible_vars.insert(target.clone());
                if matches!(value, Expr::Literal(Literal::Null)) {
                    null_vars.insert(target.clone());
                } else {
                    null_vars.remove(target);
                }
                if let Some(len) = infer_static_array_len(value) {
                    array_lengths.insert(target.clone(), len);
                } else {
                    array_lengths.remove(target);
                }
                if let Some(res_ty) = detect_resource_ctor(value) {
                    acquired_resources.push((target.clone(), res_ty));
                }
            }
            Stmt::Destructure { names, value } => {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, value, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                for n in names {
                    declared_locals.insert(n.clone());
                    visible_vars.insert(n.clone());
                }
            }
            Stmt::MemberAssign { object, value, .. } => {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, object, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                analyze_expr(
                    file, src_lines, fn_line, fn_name, value, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
            }
            Stmt::ArrayAssign { array, index, value } => {
                check_array_bounds(file, src_lines, fn_line, fn_name, array, index, array_lengths, diags);
                analyze_expr(
                    file, src_lines, fn_line, fn_name, array, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                analyze_expr(
                    file, src_lines, fn_line, fn_name, index, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                analyze_expr(
                    file, src_lines, fn_line, fn_name, value, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
            }
            Stmt::Expr(e) => {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
            }
            Stmt::Defer(inner) | Stmt::ErrDefer(inner) => {
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, &[inner.as_ref().clone()], loop_depth, in_arena, is_draw_fn,
                    is_main_thread, global_names, fn_arities, null_vars, array_lengths,
                    acquired_resources, closed_resources, declared_locals, visible_vars, used_idents, diags,
                );
            }
            Stmt::If { cond, then_branch, else_branch } => {
                check_constant_condition(file, fn_line, fn_name, "if", cond, diags);
                analyze_expr(
                    file, src_lines, fn_line, fn_name, cond, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                // Branch-isolated state for null_vars, array_lengths, closed_resources, visible_vars!
                let const_true = matches!(cond, Expr::Literal(Literal::Bool(true)));
                let const_false = matches!(cond, Expr::Literal(Literal::Bool(false)));
                let mut then_nulls = null_vars.clone();
                let mut then_lens = array_lengths.clone();
                let mut then_closed = closed_resources.clone();
                let mut then_vis = visible_vars.clone();
                if let Some(non_null_var) = extract_non_null_guard(cond) {
                    then_nulls.remove(&non_null_var);
                }
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, then_branch, loop_depth, in_arena, is_draw_fn, is_main_thread,
                    global_names, fn_arities, &mut then_nulls, &mut then_lens, acquired_resources,
                    &mut then_closed, declared_locals, &mut then_vis, used_idents, diags,
                );
                if let Some(eb) = else_branch {
                    let mut else_nulls = null_vars.clone();
                    let mut else_lens = array_lengths.clone();
                    let mut else_closed = closed_resources.clone();
                    let mut else_vis = visible_vars.clone();
                    if let Some(is_null_var) = extract_is_null_guard(cond) {
                        else_nulls.remove(&is_null_var);
                    }
                    analyze_stmt_list(
                        file, src_lines, fn_line, fn_name, eb, loop_depth, in_arena, is_draw_fn, is_main_thread,
                        global_names, fn_arities, &mut else_nulls, &mut else_lens, acquired_resources,
                        &mut else_closed, declared_locals, &mut else_vis, used_idents, diags,
                    );
                    // Sound null merging across if/else (Fixes #5 + FLOW010 while preserving #23!):
                    // - Constant `if true:` -> only `then` executes
                    // - Constant `if false:` -> only `else` executes
                    // - One branch exits -> only surviving branch flows forward
                    // - Both branches survive -> union (null on ANY reachable path triggers SAFE001!)
                    let then_rets = stmts_definitely_return(then_branch);
                    let else_rets = stmts_definitely_return(eb);
                    if const_true {
                        *null_vars = then_nulls;
                        *array_lengths = then_lens;
                    } else if const_false {
                        *null_vars = else_nulls;
                        *array_lengths = else_lens;
                    } else if then_rets && !else_rets {
                        *null_vars = else_nulls;
                        *array_lengths = else_lens;
                    } else if else_rets && !then_rets {
                        *null_vars = then_nulls;
                        *array_lengths = then_lens;
                    } else {
                        let merged_nulls: HashSet<String> = then_nulls
                            .union(&else_nulls)
                            .cloned()
                            .collect();
                        *null_vars = merged_nulls;

                        // Sound array length merging (Fixes #4 + SAFE010):
                        // Minimum guaranteed length across both branches catches out-of-bounds on the shorter branch!
                        let mut merged_lens = HashMap::new();
                        for (k, &tlen) in &then_lens {
                            if let Some(&elen) = else_lens.get(k) {
                                if tlen != elen {
                                    diags.push(Diagnostic {
                                        severity: Severity::Warning,
                                        code: "SAFE010".to_string(),
                                        category: "bounds".to_string(),
                                        file: file.to_string(),
                                        line: locate_line(src_lines, k, fn_line),
                                        col: 1,
                                        message: format!(
                                            "Array '{}' resized across conditional branches ({} vs {}) in '{}'; minimum guaranteed length is {}",
                                            k, tlen, elen, fn_name, tlen.min(elen)
                                        ),
                                        hint: Some("Guard index bounds dynamically or keep array size consistent across branches.".to_string()),
                                        snippet: None,
                                        widget_id: None,
                                    });
                                }
                                merged_lens.insert(k.clone(), tlen.min(elen));
                            }
                        }
                        *array_lengths = merged_lens;
                    }
                    // MEM007: Resource closed in only one branch
                    for (res_var, _) in acquired_resources.iter() {
                        let in_t = then_closed.contains(res_var) && !closed_resources.contains(res_var);
                        let in_e = else_closed.contains(res_var) && !closed_resources.contains(res_var);
                        if in_t ^ in_e {
                            diags.push(Diagnostic {
                                severity: Severity::Warning,
                                code: "MEM007".to_string(),
                                category: "memory".to_string(),
                                file: file.to_string(),
                                line: locate_line(src_lines, res_var, fn_line),
                                col: 1,
                                message: format!(
                                    "Resource '{}' in '{}' is closed on only one branch of if/else",
                                    res_var, fn_name
                                ),
                                hint: Some(format!("Use `defer {}.close()` so every path closes it cleanly.", res_var)),
                                snippet: None,
                                widget_id: None,
                            });
                        }
                        if in_t && in_e {
                            closed_resources.insert(res_var.clone());
                        }
                    }
                    if then_rets && else_rets {
                        terminated = true;
                    }
                } else {
                    let then_rets = stmts_definitely_return(then_branch);
                    if const_true {
                        *null_vars = then_nulls;
                        *array_lengths = then_lens;
                    } else if const_false {
                        // Dead then-branch: pre-state unchanged
                    } else if then_rets {
                        // `if x == null: return` guarantees `x` is non-null on fallthrough!
                        if let Some(is_null_var) = extract_is_null_guard(cond) {
                            null_vars.remove(&is_null_var);
                        }
                    } else {
                        // Both fallthrough and then-branch can reach statements below:
                        // Union nulls and take min guaranteed array length (Fixes #4 & #5!)
                        for v in then_nulls {
                            null_vars.insert(v);
                        }
                        let mut to_remove = Vec::new();
                        for (k, old_len) in array_lengths.iter_mut() {
                            if let Some(&tlen) = then_lens.get(k) {
                                if tlen != *old_len {
                                    diags.push(Diagnostic {
                                        severity: Severity::Warning,
                                        code: "SAFE010".to_string(),
                                        category: "bounds".to_string(),
                                        file: file.to_string(),
                                        line: locate_line(src_lines, k, fn_line),
                                        col: 1,
                                        message: format!(
                                            "Array '{}' conditionally resized ({} -> {}) in '{}'; minimum guaranteed length is {}",
                                            k, *old_len, tlen, fn_name, (*old_len).min(tlen)
                                        ),
                                        hint: Some("Check bounds before indexing after a conditional array reassignment.".to_string()),
                                        snippet: None,
                                        widget_id: None,
                                    });
                                    *old_len = (*old_len).min(tlen);
                                }
                            } else {
                                to_remove.push(k.clone());
                            }
                        }
                        for k in to_remove {
                            array_lengths.remove(&k);
                        }
                    }
                }
            }
            Stmt::While { cond, body } => {
                if matches!(cond, Expr::Literal(Literal::Bool(false))) {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "FLOW003".to_string(),
                        category: "control-flow".to_string(),
                        file: file.to_string(),
                        line: locate_line(src_lines, "while", fn_line),
                        col: 1,
                        message: format!("Loop condition `while false` never executes in '{}'", fn_name),
                        hint: Some("Remove the dead loop or fix the condition.".to_string()),
                        snippet: None,
                        widget_id: None,
                    });
                } else if matches!(cond, Expr::Literal(Literal::Bool(true))) && !stmts_contain_exit(body) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "FLOW004".to_string(),
                        category: "control-flow".to_string(),
                        file: file.to_string(),
                        line: locate_line(src_lines, "while true", fn_line),
                        col: 1,
                        message: format!("Infinite `while true` loop in '{}' has no break, return, or throw", fn_name),
                        hint: Some("Add an exit condition with `break` or `return`.".to_string()),
                        snippet: None,
                        widget_id: None,
                    });
                }
                analyze_expr(
                    file, src_lines, fn_line, fn_name, cond, loop_depth + 1, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                let mut loop_vis = visible_vars.clone();
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, body, loop_depth + 1, in_arena, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, &mut loop_vis, used_idents, diags,
                );
            }
            Stmt::For { var, start, end, body } => {
                if let (Some(a), Some(b)) = (eval_const_i64(start), eval_const_i64(end)) {
                    if a >= b {
                        diags.push(Diagnostic {
                            severity: Severity::Warning,
                            code: "SAFE003".to_string(),
                            category: "bounds".to_string(),
                            file: file.to_string(),
                            line: locate_line(src_lines, "..", fn_line),
                            col: 1,
                            message: format!("Empty or inverted range `{}..{}` in '{}' will execute 0 times", a, b, fn_name),
                            hint: Some("Ensure range start < end (e.g. `for i in 0..10:`).".to_string()),
                            snippet: None,
                            widget_id: None,
                        });
                    }
                }
                analyze_expr(
                    file, src_lines, fn_line, fn_name, start, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                analyze_expr(
                    file, src_lines, fn_line, fn_name, end, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                let mut loop_vis = visible_vars.clone();
                loop_vis.insert(var.clone());
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, body, loop_depth + 1, in_arena, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, &mut loop_vis, used_idents, diags,
                );
            }
            Stmt::ForEach { var, iterable, body } => {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, iterable, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                let mut loop_vis = visible_vars.clone();
                loop_vis.insert(var.clone());
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, body, loop_depth + 1, in_arena, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, &mut loop_vis, used_idents, diags,
                );
            }
            Stmt::TryCatch { try_body, catch_var, catch_body, .. } => {
                let mut t_vis = visible_vars.clone();
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, try_body, loop_depth, in_arena, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, &mut t_vis, used_idents, diags,
                );
                if catch_body.is_empty() {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "FLOW006".to_string(),
                        category: "error-handling".to_string(),
                        file: file.to_string(),
                        line: locate_line(src_lines, "catch", fn_line),
                        col: 1,
                        message: format!("Empty `catch` block silently swallows exceptions in '{}'", fn_name),
                        hint: Some("Log the exception or return an explicit fallback/error.".to_string()),
                        snippet: None,
                        widget_id: None,
                    });
                } else {
                    let mut c_vis = visible_vars.clone();
                    if let Some(cv) = catch_var {
                        c_vis.insert(cv.clone());
                    }
                    analyze_stmt_list(
                        file, src_lines, fn_line, fn_name, catch_body, loop_depth, in_arena, is_draw_fn, is_main_thread,
                        global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                        closed_resources, declared_locals, &mut c_vis, used_idents, diags,
                    );
                }
            }
            Stmt::Guard { cond, else_branch } => {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, cond, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                if let Some(non_null_var) = extract_non_null_guard(cond) {
                    null_vars.remove(&non_null_var);
                }
                let mut e_vis = visible_vars.clone();
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, else_branch, loop_depth, in_arena, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, &mut e_vis, used_idents, diags,
                );
            }
            Stmt::GuardLet { target, value, else_branch, .. } => {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, value, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                declared_locals.insert(target.clone());
                visible_vars.insert(target.clone());
                null_vars.remove(target);
                let mut e_vis = visible_vars.clone();
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, else_branch, loop_depth, in_arena, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, &mut e_vis, used_idents, diags,
                );
            }
            Stmt::IfChain { parts, then_branch, else_branch } => {
                let mut c_vis = visible_vars.clone();
                for p in parts {
                    match p {
                        crate::ast::IfCondPart::Expr(e) => analyze_expr(
                            file, src_lines, fn_line, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                            fn_arities, null_vars, array_lengths, closed_resources, &c_vis, used_idents, diags,
                        ),
                        crate::ast::IfCondPart::Let { name, value, .. } => {
                            analyze_expr(
                                file, src_lines, fn_line, fn_name, value, loop_depth, is_draw_fn, is_main_thread,
                                fn_arities, null_vars, array_lengths, closed_resources, &c_vis, used_idents, diags,
                            );
                            c_vis.insert(name.clone());
                        }
                    }
                }
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, then_branch, loop_depth, in_arena, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, &mut c_vis, used_idents, diags,
                );
                if let Some(eb) = else_branch {
                    let mut e_vis = visible_vars.clone();
                    analyze_stmt_list(
                        file, src_lines, fn_line, fn_name, eb, loop_depth, in_arena, is_draw_fn, is_main_thread,
                        global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                        closed_resources, declared_locals, &mut e_vis, used_idents, diags,
                    );
                }
            }
            Stmt::Asm(lines) => {
                if lines.is_empty() {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "SAFE004".to_string(),
                        category: "asm".to_string(),
                        file: file.to_string(),
                        line: locate_line(src_lines, "asm:", fn_line),
                        col: 1,
                        message: format!("Empty `asm:` block in '{}'", fn_name),
                        hint: Some("Remove the empty `asm:` block or add Dalvik instructions.".to_string()),
                        snippet: None,
                        widget_id: None,
                    });
                }
            }
            Stmt::Arena { body, .. } => {
                let mut b_vis = visible_vars.clone();
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, body, loop_depth, true, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, &mut b_vis, used_idents, diags,
                );
            }
            Stmt::Lock { body, .. }
            | Stmt::Block(body) => {
                let mut b_vis = visible_vars.clone();
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, body, loop_depth, in_arena, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, &mut b_vis, used_idents, diags,
                );
            }
            Stmt::With { target, body } => {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, target, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                // Inside `with target:`, bare method/property calls belong to `target`, so skip TYPE006 inside `with`
                let _ = body;
            }
            Stmt::ExhaustiveWhen { desugared, .. } => {
                analyze_stmt_list(
                    file, src_lines, fn_line, fn_name, &[desugared.as_ref().clone()], loop_depth, in_arena, is_draw_fn,
                    is_main_thread, global_names, fn_arities, null_vars, array_lengths,
                    acquired_resources, closed_resources, declared_locals, visible_vars, used_idents, diags,
                );
            }
            Stmt::Return(opt) => {
                if let Some(e) = opt {
                    analyze_expr(
                        file, src_lines, fn_line, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                        fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                    );
                }
                terminated = true;
            }
            Stmt::Throw(e) => {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
                terminated = true;
            }
            Stmt::Break | Stmt::Continue => {
                terminated = true;
            }
            Stmt::ContractAssert { cond, .. } => {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, cond, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_expr(
    file: &str,
    src_lines: &[String],
    fn_line: usize,
    fn_name: &str,
    expr: &Expr,
    loop_depth: usize,
    is_draw_fn: bool,
    is_main_thread: bool,
    fn_arities: &HashMap<String, FnArity>,
    null_vars: &HashSet<String>,
    array_lengths: &HashMap<String, usize>,
    closed_resources: &mut HashSet<String>,
    visible_vars: &SymbolScope<'_>,
    used_idents: &mut HashSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    match expr {
        Expr::Ident(name) => {
            used_idents.insert(name.clone());
            // TYPE006: Undefined variable/symbol detection BEFORE build (catches capitalized `MissingValue` too — Fixes #26!)
            if !name.starts_with("__")
                && !matches!(name.as_str(), "android" | "java" | "javax" | "org" | "com" | "io" | "std" | "synvra" | "kotlin")
                && !BUILTIN_TYPE_SYMBOLS.contains(&name.as_str())
                && !visible_vars.contains(name)
            {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "TYPE006".to_string(),
                    category: "type".to_string(),
                    file: file.to_string(),
                    line: locate_line(src_lines, name, fn_line),
                    col: 1,
                    message: format!("Undefined variable or symbol '{}' in '{}'", name, fn_name),
                    hint: Some(format!("Declare `val {} = ...` or import/define `{}`.", name, name)),
                    snippet: None,
                    widget_id: None,
                });
            }
        }
        Expr::Literal(Literal::String(s)) => {
            if s.len() >= 16 && SECRET_KEYWORDS.iter().any(|kw| s.starts_with(kw) || s.contains("BEGIN PRIVATE KEY")) {
                diags.push(Diagnostic {
                    severity: Severity::Warning,
                    code: "SEC001".to_string(),
                    category: "security".to_string(),
                    file: file.to_string(),
                    line: locate_line(src_lines, &s[..8.min(s.len())], fn_line),
                    col: 1,
                    message: format!("Possible hardcoded secret/API key literal in '{}'", fn_name),
                    hint: Some("Use `Sys.env(\"API_KEY\")` or `comptime encrypt(\"...\")` so plaintext secrets never enter the DEX string pool.".to_string()),
                    snippet: None,
                    widget_id: None,
                });
            }
        }
        Expr::Comptime(_) => {}
        Expr::Binary { op, left, right } => {
            // FLOW005: Division or modulo by constant zero (including `3 - 3`, `2 * 0`, `0.0`)
            if matches!(op, BinaryOp::Div | BinaryOp::Mod) {
                let is_zero = eval_const_i64(right) == Some(0)
                    || matches!(right.as_ref(), Expr::Literal(Literal::Float(v)) if *v == 0.0);
                if is_zero {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "FLOW005".to_string(),
                        category: "math".to_string(),
                        file: file.to_string(),
                        line: locate_line(src_lines, if *op == BinaryOp::Div { "/" } else { "%" }, fn_line),
                        col: 1,
                        message: format!("Division or modulo by zero in '{}'", fn_name),
                        hint: Some("Guard divisor != 0 before dividing.".to_string()),
                        snippet: None,
                        widget_id: None,
                    });
                }
            }
            // PERF002: String concatenation inside loops
            if loop_depth > 0
                && *op == BinaryOp::Add
                && (matches!(left.as_ref(), Expr::Literal(Literal::String(_)))
                    || matches!(right.as_ref(), Expr::Literal(Literal::String(_))))
            {
                diags.push(Diagnostic {
                    severity: Severity::Warning,
                    code: "PERF002".to_string(),
                    category: "performance".to_string(),
                    file: file.to_string(),
                    line: fn_line,
                    col: 1,
                    message: format!("String concatenation with `+` inside a loop in '{}'", fn_name),
                    hint: Some("Use `StringBuilder` to avoid O(N^2) allocations inside loops.".to_string()),
                    snippet: None,
                    widget_id: None,
                });
            }
            analyze_expr(
                file, src_lines, fn_line, fn_name, left, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
            analyze_expr(
                file, src_lines, fn_line, fn_name, right, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
        }
        Expr::Logical { left, right, .. } | Expr::NullCoalesce { left, right } => {
            analyze_expr(
                file, src_lines, fn_line, fn_name, left, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
            analyze_expr(
                file, src_lines, fn_line, fn_name, right, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
        }
        Expr::Unary { expr: inner, .. }
        | Expr::Deref(inner)
        | Expr::Borrow { expr: inner, .. }
        | Expr::Cast { expr: inner, .. }
        | Expr::SafeCast { expr: inner, .. }
        | Expr::IsType { expr: inner, .. }
        | Expr::Await(inner)
        | Expr::Old(inner)
        | Expr::TryPropagate(inner) => {
            analyze_expr(
                file, src_lines, fn_line, fn_name, inner, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
        }
        Expr::Ternary { cond, then_expr, else_expr } => {
            check_constant_condition(file, fn_line, fn_name, "ternary/if-expr", cond, diags);
            // TYPE007: Incompatible literal branch types in ternary/if-expression (e.g. `if c: 1 else: "str"`)
            let t_is_str = matches!(then_expr.as_ref(), Expr::Literal(Literal::String(_)));
            let e_is_str = matches!(else_expr.as_ref(), Expr::Literal(Literal::String(_)));
            let t_is_num = matches!(then_expr.as_ref(), Expr::Literal(Literal::Int(_) | Literal::Float(_)));
            let e_is_num = matches!(else_expr.as_ref(), Expr::Literal(Literal::Int(_) | Literal::Float(_)));
            if (t_is_str && e_is_num) || (t_is_num && e_is_str) {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "TYPE007".to_string(),
                    category: "type".to_string(),
                    file: file.to_string(),
                    line: fn_line,
                    col: 1,
                    message: format!("Incompatible conditional branch types (number vs string) in '{}'", fn_name),
                    hint: Some("Ensure both `then` and `else` branches produce compatible types.".to_string()),
                    snippet: None,
                    widget_id: None,
                });
            }
            analyze_expr(
                file, src_lines, fn_line, fn_name, cond, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
            analyze_expr(
                file, src_lines, fn_line, fn_name, then_expr, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
            analyze_expr(
                file, src_lines, fn_line, fn_name, else_expr, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
        }
        Expr::MemberAccess { object, member } => {
            if let Expr::Ident(var) = object.as_ref() {
                if null_vars.contains(var) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "SAFE001".to_string(),
                        category: "null-safety".to_string(),
                        file: file.to_string(),
                        line: locate_line(src_lines, &format!("{}.{}", var, member), fn_line),
                        col: 1,
                        message: format!(
                            "Definite null dereference: '{}.{}' in '{}' while '{}' is null",
                            var, member, fn_name, var
                        ),
                        hint: Some(format!("Use null-safe access `{}?.{}` or guard `if {} != null:`.", var, member, var)),
                        snippet: None,
                        widget_id: None,
                    });
                }
            }
            analyze_expr(
                file, src_lines, fn_line, fn_name, object, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
        }
        Expr::ArrayAccess { array, index } => {
            check_array_bounds(file, src_lines, fn_line, fn_name, array, index, array_lengths, diags);
            analyze_expr(
                file, src_lines, fn_line, fn_name, array, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
            analyze_expr(
                file, src_lines, fn_line, fn_name, index, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
        }
        Expr::ArrayLit(elems) => {
            for e in elems {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
            }
        }
        Expr::StringInterp(parts) => {
            for p in parts {
                if let crate::ast::StringPart::Expr(e) = p {
                    analyze_expr(
                        file, src_lines, fn_line, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                        fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                    );
                }
            }
        }
        Expr::Call { callee, args } => {
            let mut flagged_null_callee = false;
            let call_key = match callee.as_ref() {
                Expr::Ident(n) => {
                    if !visible_vars.contains(n)
                        && !n.split_once("__").is_some_and(|(base, _)| visible_vars.contains(base))
                        && !fn_arities.contains_key(n)
                        && !BUILTIN_TYPE_SYMBOLS.contains(&n.as_str())
                    {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "CALL001".into(),
                            category: "call".into(),
                            file: file.into(),
                            line: locate_line(src_lines, &format!("{n}("), fn_line),
                            col: 1,
                            message: format!("Unknown function '{n}'"),
                            hint: None,
                            snippet: None,
                            widget_id: None,
                        });
                    }
                    Some(n.clone())
                }
                Expr::MemberAccess { object, member } => {
                    if let Expr::Ident(obj) = object.as_ref() {
                        if matches!(member.as_str(), "close" | "recycle" | "release" | "disconnect" | "dispose") {
                            if !closed_resources.insert(obj.clone()) {
                                // MEM006: Double-close / double-recycle detection
                                diags.push(Diagnostic {
                                    severity: Severity::Warning,
                                    code: "MEM006".to_string(),
                                    category: "memory".to_string(),
                                    file: file.to_string(),
                                    line: locate_line(src_lines, &format!("{}.{}", obj, member), fn_line),
                                    col: 1,
                                    message: format!("Resource '{}' is closed/recycled more than once in '{}'", obj, fn_name),
                                    hint: Some("Keep a single `defer x.close()` to avoid double-free/double-recycle.".to_string()),
                                    snippet: None,
                                    widget_id: None,
                                });
                            }
                        }
                        if null_vars.contains(obj) {
                            flagged_null_callee = true;
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "SAFE001".to_string(),
                                category: "null-safety".to_string(),
                                file: file.to_string(),
                                line: locate_line(src_lines, &format!("{}.{}", obj, member), fn_line),
                                col: 1,
                                message: format!(
                                    "Definite null method call '{}.{}()' in '{}' while '{}' is null",
                                    obj, member, fn_name, obj
                                ),
                                hint: Some(format!("Use safe call `{}?.{}()` or check `{} != null`.", obj, member, obj)),
                                snippet: None,
                                widget_id: None,
                            });
                        }
                        Some(format!("{}.{}", obj, member))
                    } else {
                        Some(member.clone())
                    }
                }
                _ => None,
            };

            if let Some(ref key) = call_key {
                if let Some(sig) = fn_arities.get(key) {
                    if args.len() < sig.min_args || args.len() > sig.max_args {
                        let expected = if sig.min_args == sig.max_args {
                            format!("{}", sig.min_args)
                        } else {
                            format!("{}..={}", sig.min_args, sig.max_args)
                        };
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "CALL002".to_string(),
                            category: "call".to_string(),
                            file: file.to_string(),
                            line: locate_line(src_lines, &format!("{}(", key.rsplit('.').next().unwrap_or(key)), fn_line),
                            col: 1,
                            message: format!(
                                "Wrong argument count in call to '{}' inside '{}': expected {}, got {}",
                                key, fn_name, expected, args.len()
                            ),
                            hint: Some(format!("Pass {} argument(s) to '{}'.", expected, key)),
                            snippet: None,
                            widget_id: None,
                        });
                    }
                    if let Some(ref reason) = sig.deleted {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "CALL004".to_string(),
                            category: "deleted".to_string(),
                            file: file.to_string(),
                            line: locate_line(src_lines, key, fn_line),
                            col: 1,
                            message: format!("Call to @delete function '{}' in '{}': {}", key, fn_name, reason),
                            hint: Some("Remove this call or migrate to the replacement API.".to_string()),
                            snippet: None,
                            widget_id: None,
                        });
                    }
                    if let Some(ref reason) = sig.deprecated {
                        diags.push(Diagnostic {
                            severity: Severity::Warning,
                            code: "CALL004".to_string(),
                            category: "deprecation".to_string(),
                            file: file.to_string(),
                            line: locate_line(src_lines, key, fn_line),
                            col: 1,
                            message: format!("Call to deprecated function '{}' in '{}': {}", key, fn_name, reason),
                            hint: None,
                            snippet: None,
                            widget_id: None,
                        });
                    }
                }

                if (is_draw_fn || loop_depth > 0) && DRAW_ALLOC_TYPES.contains(&key.as_str()) {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "MEM003".to_string(),
                        category: "performance".to_string(),
                        file: file.to_string(),
                        line: locate_line(src_lines, key, fn_line),
                        col: 1,
                        message: format!(
                            "Allocating '{}' inside {} '{}' causes GC jank at 60/120fps",
                            key,
                            if is_draw_fn { "draw callback" } else { "loop in" },
                            fn_name
                        ),
                        hint: Some(format!("Hoist `{}` to a cached field/global and reuse `.reset()`.", key)),
                        snippet: None,
                        widget_id: None,
                    });
                }

                if is_main_thread && BLOCKING_CALLS.iter().any(|b| key == b || key.ends_with(b)) {
                    let code = if key.starts_with("Fs.") { "PERF004" } else { "SEC002" };
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: code.to_string(),
                        category: "anr".to_string(),
                        file: file.to_string(),
                        line: locate_line(src_lines, key, fn_line),
                        col: 1,
                        message: format!(
                            "Blocking call '{}' inside @main_thread function '{}' risks Android ANR / frame drops",
                            key, fn_name
                        ),
                        hint: Some("Move blocking I/O or sleep into a `@worker` function or background thread.".to_string()),
                        snippet: None,
                        widget_id: None,
                    });
                }
            }

            // Do not flag function names as undefined variables if they're callees (checked via arity/imports)
            // Also skip re-entering MemberAccess if SAFE001 was already emitted for this null receiver (Fixes #25!)
            if !flagged_null_callee && !matches!(callee.as_ref(), Expr::Ident(_)) {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, callee, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
            } else if let Expr::Ident(cname) = callee.as_ref() {
                used_idents.insert(cname.clone());
            } else if flagged_null_callee {
                if let Expr::MemberAccess { object, .. } = callee.as_ref() {
                    if let Expr::Ident(obj) = object.as_ref() {
                        used_idents.insert(obj.clone());
                    }
                }
            }
            for a in args {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, a, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
            }
        }
        Expr::SafeCall { object, args, .. } => {
            analyze_expr(
                file, src_lines, fn_line, fn_name, object, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
            for a in args {
                analyze_expr(
                    file, src_lines, fn_line, fn_name, a, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
                );
            }
        }
        Expr::SafeMemberAccess { object, .. } => {
            analyze_expr(
                file, src_lines, fn_line, fn_name, object, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
        }
        Expr::CatchError { expr: inner, fallback, .. } => {
            analyze_expr(
                file, src_lines, fn_line, fn_name, inner, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
            analyze_expr(
                file, src_lines, fn_line, fn_name, fallback, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, visible_vars, used_idents, diags,
            );
        }
        _ => {}
    }
}

fn detect_resource_ctor(expr: &Expr) -> Option<String> {
    if let Expr::Call { callee, .. } = expr {
        match callee.as_ref() {
            Expr::Ident(name) if LEAKABLE_RESOURCES.contains(&name.as_str()) => {
                return Some(name.clone());
            }
            Expr::MemberAccess { object, member } => {
                if let Expr::Ident(obj) = object.as_ref() {
                    if (obj == "Bitmap" && member.starts_with("create"))
                        || (obj == "BitmapFactory" && member.starts_with("decode"))
                        || (member == "openConnection")
                    {
                        return Some(obj.clone());
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn check_array_bounds(
    file: &str,
    src_lines: &[String],
    fn_line: usize,
    fn_name: &str,
    array: &Expr,
    index: &Expr,
    array_lengths: &HashMap<String, usize>,
    diags: &mut Vec<Diagnostic>,
) {
    if let Some(i) = eval_const_i64(index) {
        let needle = format!("[{}]", i);
        if i < 0 {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "SAFE002".to_string(),
                category: "bounds".to_string(),
                file: file.to_string(),
                line: locate_line(src_lines, &needle, fn_line),
                col: 1,
                message: format!("Negative array index [{}] in '{}' will throw ArrayIndexOutOfBoundsException", i, fn_name),
                hint: Some("Use a non-negative index >= 0.".to_string()),
                snippet: None,
                widget_id: None,
            });
            return;
        }
        let known_len = match array {
            Expr::ArrayLit(elems) => Some(elems.len()),
            Expr::Ident(name) => array_lengths.get(name).copied(),
            _ => infer_static_array_len(array),
        };
        if let Some(len) = known_len {
            if (i as usize) >= len {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "SAFE002".to_string(),
                    category: "bounds".to_string(),
                    file: file.to_string(),
                    line: locate_line(src_lines, &needle, fn_line),
                    col: 1,
                    message: format!(
                        "Static out-of-bounds array index [{}] for array of length {} in '{}'",
                        i, len, fn_name
                    ),
                    hint: Some(format!("Valid indices are 0..{}.", len)),
                    snippet: None,
                    widget_id: None,
                });
            }
        }
    }
}

fn check_constant_condition(
    file: &str,
    fn_line: usize,
    fn_name: &str,
    kind: &str,
    cond: &Expr,
    diags: &mut Vec<Diagnostic>,
) {
    let msg = match cond {
        Expr::Literal(Literal::Bool(true)) => Some(format!("Constant `true` condition in {} inside '{}'", kind, fn_name)),
        Expr::Literal(Literal::Bool(false)) => Some(format!("Constant `false` condition in {} inside '{}'", kind, fn_name)),
        Expr::Binary { op: BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Gt, left, right }
            if left == right =>
        {
            Some(format!("Self-comparison condition (`x op x`) is always constant in {} inside '{}'", kind, fn_name))
        }
        _ => None,
    };
    if let Some(m) = msg {
        diags.push(Diagnostic {
            severity: Severity::Warning,
            code: "FLOW003".to_string(),
            category: "control-flow".to_string(),
            file: file.to_string(),
            line: fn_line,
            col: 1,
            message: m,
            hint: Some("Verify whether this branch condition was intended or is a logic typo.".to_string()),
            snippet: None,
            widget_id: None,
        });
    }
}

fn extract_non_null_guard(cond: &Expr) -> Option<String> {
    if let Expr::Binary { op: BinaryOp::Ne, left, right } = cond {
        if matches!(right.as_ref(), Expr::Literal(Literal::Null)) {
            if let Expr::Ident(v) = left.as_ref() {
                return Some(v.clone());
            }
        }
        if matches!(left.as_ref(), Expr::Literal(Literal::Null)) {
            if let Expr::Ident(v) = right.as_ref() {
                return Some(v.clone());
            }
        }
    }
    None
}

fn extract_is_null_guard(cond: &Expr) -> Option<String> {
    if let Expr::Binary { op: BinaryOp::Eq, left, right } = cond {
        if matches!(right.as_ref(), Expr::Literal(Literal::Null)) {
            if let Expr::Ident(v) = left.as_ref() {
                return Some(v.clone());
            }
        }
        if matches!(left.as_ref(), Expr::Literal(Literal::Null)) {
            if let Expr::Ident(v) = right.as_ref() {
                return Some(v.clone());
            }
        }
    }
    None
}

fn stmts_definitely_return(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Return(_) | Stmt::Throw(_) => return true,
            Stmt::Asm(lines) => {
                if lines.iter().any(|l| {
                    let t = l.trim_start();
                    t.starts_with("return") || t.starts_with("throw")
                }) {
                    return true;
                }
            }
            Stmt::If { then_branch, else_branch: Some(eb), .. } => {
                if stmts_definitely_return(then_branch) && stmts_definitely_return(eb) {
                    return true;
                }
            }
            Stmt::IfChain { then_branch, else_branch: Some(eb), .. } => {
                if stmts_definitely_return(then_branch) && stmts_definitely_return(eb) {
                    return true;
                }
            }
            Stmt::Block(inner) | Stmt::Lock { body: inner, .. } | Stmt::Arena { body: inner, .. } => {
                if stmts_definitely_return(inner) {
                    return true;
                }
            }
            Stmt::ExhaustiveWhen { has_else: true, desugared, .. } => {
                if stmts_definitely_return(&[desugared.as_ref().clone()]) {
                    return true;
                }
            }
            Stmt::TryCatch { try_body, catch_body, .. } => {
                if stmts_definitely_return(try_body) && stmts_definitely_return(catch_body) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn stmts_contain_exit(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Break | Stmt::Return(_) | Stmt::Throw(_) => return true,
            Stmt::If { then_branch, else_branch, .. } => {
                if stmts_contain_exit(then_branch)
                    || else_branch.as_ref().map_or(false, |eb| stmts_contain_exit(eb))
                {
                    return true;
                }
            }
            Stmt::Guard { else_branch, .. } | Stmt::GuardLet { else_branch, .. } => {
                if stmts_contain_exit(else_branch) {
                    return true;
                }
            }
            Stmt::Block(b) | Stmt::Lock { body: b, .. } | Stmt::With { body: b, .. } => {
                if stmts_contain_exit(b) {
                    return true;
                }
            }
            Stmt::TryCatch { try_body, catch_body, .. } => {
                if stmts_contain_exit(try_body) || stmts_contain_exit(catch_body) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn stmts_may_return_or_throw(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Return(_) | Stmt::Throw(_) => return true,
            Stmt::If { then_branch, else_branch, .. } => {
                if stmts_may_return_or_throw(then_branch)
                    || else_branch.as_ref().map_or(false, |eb| stmts_may_return_or_throw(eb))
                {
                    return true;
                }
            }
            Stmt::Block(b) | Stmt::Lock { body: b, .. } | Stmt::Arena { body: b, .. } => {
                if stmts_may_return_or_throw(b) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Accurate unconditional recursion detector:
/// - Only stops if a conditional branch CAN actually return/throw (an unrelated `if log: print(...)` does NOT hide recursion!)
/// - Does NOT treat short-circuited RHS of `&&`/`||` or conditional ternary branches as unconditional!
fn has_unconditional_self_call(stmts: &[Stmt], fn_name: &str) -> bool {
    for s in stmts {
        match s {
            Stmt::If { cond, then_branch, else_branch } => {
                if expr_unconditionally_calls(cond, fn_name) {
                    return true;
                }
                // If an if branch can exit early without recursing, a base case exists
                if stmts_may_return_or_throw(then_branch)
                    || else_branch.as_ref().map_or(false, |eb| stmts_may_return_or_throw(eb))
                {
                    return false;
                }
            }
            Stmt::Guard { cond, else_branch } => {
                if expr_unconditionally_calls(cond, fn_name) {
                    return true;
                }
                if stmts_may_return_or_throw(else_branch) {
                    return false;
                }
            }
            Stmt::GuardLet { value, else_branch, .. } => {
                if expr_unconditionally_calls(value, fn_name) {
                    return true;
                }
                if stmts_may_return_or_throw(else_branch) {
                    return false;
                }
            }
            Stmt::ExhaustiveWhen { .. } => return false,
            Stmt::Return(Some(e)) => {
                return expr_unconditionally_calls(e, fn_name);
            }
            Stmt::Return(None) | Stmt::Throw(_) => return false,
            Stmt::Expr(e) | Stmt::Assign { value: e, .. } => {
                if expr_unconditionally_calls(e, fn_name) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn expr_unconditionally_calls(expr: &Expr, name: &str) -> bool {
    match expr {
        Expr::Call { callee, args } => {
            if matches!(callee.as_ref(), Expr::Ident(n) if n == name) {
                return true;
            }
            args.iter().any(|a| expr_unconditionally_calls(a, name))
        }
        Expr::Binary { left, right, .. } => {
            expr_unconditionally_calls(left, name) || expr_unconditionally_calls(right, name)
        }
        // Short-circuit logical ops: ONLY left is unconditional; right is conditional (e.g. `n > 0 && rec(n - 1)`)!
        Expr::Logical { op: LogicalOp::And | LogicalOp::Or, left, .. } => {
            expr_unconditionally_calls(left, name)
        }
        // Ternary: ONLY condition is unconditional (or BOTH branches)
        Expr::Ternary { cond, then_expr, else_expr } => {
            expr_unconditionally_calls(cond, name)
                || (expr_unconditionally_calls(then_expr, name)
                    && expr_unconditionally_calls(else_expr, name))
        }
        Expr::Unary { expr: inner, .. } | Expr::Cast { expr: inner, .. } => {
            expr_unconditionally_calls(inner, name)
        }
        _ => false,
    }
}

fn collect_returned_idents(stmts: &[Stmt]) -> HashSet<String> {
    let mut out = HashSet::new();
    for s in stmts {
        match s {
            Stmt::Return(Some(Expr::Ident(n))) => {
                out.insert(n.clone());
            }
            Stmt::If { then_branch, else_branch, .. } => {
                out.extend(collect_returned_idents(then_branch));
                if let Some(eb) = else_branch {
                    out.extend(collect_returned_idents(eb));
                }
            }
            Stmt::Block(b) | Stmt::Lock { body: b, .. } => {
                out.extend(collect_returned_idents(b));
            }
            _ => {}
        }
    }
    out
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
    let builtin_std = [
        "std.gfx", "std.col", "std.reflect", "std.bench",
        "std.sys", "std.io", "std.net", "std.json", "std.android", "std.ui", "std.native",
    ];
    for imp in &module.imports {
        let p = imp.path.as_str();
        if p.starts_with('.') {
            let sibling = p.trim_start_matches('.');
            let base = sibling.split('.').next().unwrap_or(sibling);
            if !local_modules.contains(base) {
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
                        snippet: None,
                        widget_id: None,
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
                        snippet: None,
                        widget_id: None,
                    });
                }
            }
        }
    }
}

fn verify_embed_paths(file: &str, base_dir: Option<&Path>, module: &Module, diags: &mut Vec<Diagnostic>) {
    for path in collect_embed_paths(module, base_dir) {
        if !path.is_file() {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "PATH002".into(),
                category: "path".into(),
                file: file.into(),
                line: 1,
                col: 1,
                message: format!("Embedded asset '{}' not found on disk", path.display()),
                hint: None,
                snippet: None,
                widget_id: None,
            });
        }
    }
}

/// Collects all `comptime embed(...)` / `embedBytes(...)` file paths referenced in a module (for incremental cache!).
pub fn collect_embed_paths(module: &Module, base_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn visit_e(expr: &Expr, base: Option<&Path>, out: &mut Vec<PathBuf>) {
        match expr {
            Expr::ArrayLit(items) => {
                for e in items {
                    visit_e(e, base, out)
                }
            }
            Expr::StringInterp(parts) => {
                for part in parts {
                    if let crate::ast::StringPart::Expr(e) = part {
                        visit_e(e, base, out)
                    }
                }
            }
            Expr::SafeCall { object, args, .. } => {
                visit_e(object, base, out);
                for e in args {
                    visit_e(e, base, out)
                }
            }
            Expr::ArrayAccess {
                array: left,
                index: right,
            }
            | Expr::NullCoalesce { left, right }
            | Expr::CatchError {
                expr: left,
                fallback: right,
                ..
            } => {
                visit_e(left, base, out);
                visit_e(right, base, out)
            }
            Expr::Unary { expr: inner, .. }
            | Expr::Borrow { expr: inner, .. }
            | Expr::Cast { expr: inner, .. }
            | Expr::SafeCast { expr: inner, .. }
            | Expr::IsType { expr: inner, .. }
            | Expr::MemberAccess { object: inner, .. }
            | Expr::SafeMemberAccess { object: inner, .. }
            | Expr::ComptimeFieldAccess { object: inner, .. }
            | Expr::NewArray { size: inner, .. }
            | Expr::Deref(inner)
            | Expr::Old(inner)
            | Expr::Await(inner)
            | Expr::TryPropagate(inner)
            | Expr::Comptime(inner) => visit_e(inner, base, out),
            Expr::Call { callee, args } => {
                visit_e(callee, base, out);
                if let Expr::Ident(n) = callee.as_ref() {
                    if (n == "embed" || n == "embedBytes") && args.len() == 1 {
                        if let Expr::Literal(Literal::String(rel)) = &args[0] {
                            out.push(resolve_relative(rel, base));
                        }
                    }
                }
                for a in args {
                    visit_e(a, base, out);
                }
            }
            Expr::Binary { left, right, .. } | Expr::Logical { left, right, .. } => {
                visit_e(left, base, out);
                visit_e(right, base, out);
            }
            Expr::Ternary { cond, then_expr, else_expr } => {
                visit_e(cond, base, out);
                visit_e(then_expr, base, out);
                visit_e(else_expr, base, out);
            }
            _ => {}
        }
    }
    fn visit_s(stmt: &Stmt, base: Option<&Path>, out: &mut Vec<PathBuf>) {
        match stmt {
            Stmt::For { start, end, .. } => {
                visit_e(start, base, out);
                visit_e(end, base, out)
            }
            Stmt::MemberAssign { object: e, .. }
            | Stmt::With { target: e, .. }
            | Stmt::Lock { obj: e, .. }
            | Stmt::ForEach { iterable: e, .. } => visit_e(e, base, out),
            Stmt::ArrayAssign { array, index, .. } => {
                visit_e(array, base, out);
                visit_e(index, base, out)
            }
            _ => {}
        }
        match stmt {
            Stmt::Guard {
                cond: value,
                else_branch,
            }
            | Stmt::GuardLet { value, else_branch, .. } => {
                visit_e(value, base, out);
                for s in else_branch {
                    visit_s(s, base, out)
                }
            }
            Stmt::ExhaustiveWhen { subject, desugared, .. } => {
                visit_e(subject, base, out);
                visit_s(desugared, base, out)
            }
            Stmt::IfChain {
                parts,
                then_branch,
                else_branch,
            } => {
                for part in parts {
                    let (crate::ast::IfCondPart::Expr(e) | crate::ast::IfCondPart::Let { value: e, .. }) = part;
                    visit_e(e, base, out)
                }
                for s in then_branch.iter().chain(else_branch.iter().flatten()) {
                    visit_s(s, base, out)
                }
            }
            Stmt::ComptimeFor { body, .. } => {
                for s in body {
                    visit_s(s, base, out)
                }
            }
            Stmt::ContractAssert { cond: value, .. }
            | Stmt::Assign { value, .. }
            | Stmt::MemberAssign { value, .. }
            | Stmt::ArrayAssign { value, .. }
            | Stmt::Expr(value)
            | Stmt::Throw(value)
            | Stmt::Destructure { value, .. } => visit_e(value, base, out),
            Stmt::Return(Some(v)) => visit_e(v, base, out),
            Stmt::If { cond, then_branch, else_branch } => {
                visit_e(cond, base, out);
                for s in then_branch { visit_s(s, base, out); }
                if let Some(eb) = else_branch { for s in eb { visit_s(s, base, out); } }
            }
            Stmt::While { cond, body } => {
                visit_e(cond, base, out);
                for s in body { visit_s(s, base, out); }
            }
            Stmt::For { body, .. } | Stmt::ForEach { body, .. } | Stmt::Lock { body, .. }
            | Stmt::With { body, .. } | Stmt::Arena { body, .. } | Stmt::Block(body) => {
                for s in body { visit_s(s, base, out); }
            }
            Stmt::TryCatch { try_body, catch_body, .. } => {
                for s in try_body { visit_s(s, base, out); }
                for s in catch_body { visit_s(s, base, out); }
            }
            Stmt::Defer(inner) | Stmt::ErrDefer(inner) => visit_s(inner, base, out),
            _ => {}
        }
    }
    for g in &module.globals {
        visit_e(&g.value, base_dir, &mut out);
    }
    for s in &module.init_stmts {
        visit_s(s, base_dir, &mut out);
    }
    for f in module
        .functions
        .iter()
        .chain(module.types.iter().flat_map(|t| &t.methods))
        .chain(
            module
                .hooks
                .iter()
                .chain(module.types.iter().flat_map(|t| &t.hooks))
                .map(|h| &h.function),
        )
    {
        for p in &f.params {
            if let Some(e) = &p.default_value {
                visit_e(e, base_dir, &mut out)
            }
        }
        for c in f.preconditions.iter().chain(&f.postconditions) {
            visit_e(&c.cond, base_dir, &mut out)
        }
        for s in &f.body {
            visit_s(s, base_dir, &mut out)
        }
    }
    for t in &module.tests {
        for s in &t.body {
            visit_s(s, base_dir, &mut out)
        }
    }
    for t in &module.types {
        for e in &t.invariants {
            visit_e(e, base_dir, &mut out)
        }
        for e in t.fields.iter().filter_map(|f| f.default_value.as_ref()) {
            visit_e(e, base_dir, &mut out)
        }
        for c in &t.constructors {
            for s in &c.body {
                visit_s(s, base_dir, &mut out)
            }
        }
        for p in t
            .constructors
            .iter()
            .flat_map(|c| &c.params)
            .chain(t.variants.iter().flat_map(|v| &v.payload))
        {
            if let Some(e) = &p.default_value {
                visit_e(e, base_dir, &mut out)
            }
        }
        for s in &t.static_init_stmts {
            visit_s(s, base_dir, &mut out);
        }
    }
    for lib in &module.native_libs {
        for p in lib.functions.iter().flat_map(|f| &f.params) {
            if let Some(e) = &p.default_value {
                visit_e(e, base_dir, &mut out)
            }
        }
    }
    for ui in &module.ui_decls {
        for prop in &ui.props {
            visit_e(&prop.value, base_dir, &mut out)
        }
        let mut nodes: Vec<_> = ui.children.iter().collect();
        while let Some(node) = nodes.pop() {
            for prop in &node.props {
                visit_e(&prop.value, base_dir, &mut out)
            }
            nodes.extend(&node.children);
        }
    }
    out.sort();
    out.dedup();
    out
}

fn verify_native_libs(
    file: &str,
    base_dir: Option<&Path>,
    module: &Module,
    diags: &mut Vec<Diagnostic>,
) {
    for lib in &module.native_libs {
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
                        snippet: None,
                        widget_id: None,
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
                    snippet: None,
                    widget_id: None,
                });
            }
        }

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
                                    snippet: None,
                                    widget_id: None,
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
                            snippet: None,
                            widget_id: None,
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
                snippet: None,
                widget_id: None,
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
                        snippet: None,
                        widget_id: None,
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

/// Continuously watches a directory for `.syn`/`.synvra` AND referenced `embed()` / `stub` edits or deletions!
pub fn watch_directory(dir: &Path, stubs: &[PathBuf], opts: &VerifyOptions) -> Result<(), String> {
    println!(
        "Synvra live verifier watching '{}' -> .synvra/{{diagnostics.json,preview.txt,preview.png,status.txt}} (Ctrl+C to stop)",
        dir.display()
    );
    let mut last_fingerprints: HashMap<PathBuf, u64> = HashMap::new();
    let mut tracked_aux_paths: HashSet<PathBuf> = HashSet::new();
    let mut had_files = false;

    loop {
        let files = collect_syn_files(dir);
        let mut current: HashMap<PathBuf, u64> = HashMap::new();
        for f in &files {
            if let Ok(bytes) = fs::read(f) {
                current.insert(f.clone(), fnv1a_64(&bytes));
            }
        }
        // Also fingerprint tracked embedded assets & stubs (0 = missing/deleted!)
        for aux in &tracked_aux_paths {
            let h = fs::read(aux).map(|b| fnv1a_64(&b)).unwrap_or(0);
            current.insert(aux.clone(), h);
        }

        if current != last_fingerprints || (files.is_empty() && had_files) {
            if files.is_empty() {
                had_files = false;
                tracked_aux_paths.clear();
                let mut empty_report = VerificationReport {
                    files: vec![],
                    diagnostics: vec![],
                    previews: vec![],
                    elapsed_ms: 0.0,
                    strict: opts.strict,
                    profile: PassProfile::default(),
                };
                let _ = empty_report.write_live_artifacts(dir, opts.no_preview);
                println!("Synvra watch: no .syn/.synvra files remain (cleared .synvra/ artifacts)");
            } else {
                had_files = true;
                // Refresh tracked embed() and stub paths from current sources
                tracked_aux_paths.clear();
                for s in stubs {
                    tracked_aux_paths.insert(s.clone());
                }
                for f in &files {
                    if let Ok(src) = fs::read_to_string(f) {
                        if let Ok(toks) = Lexer::new(&src).tokenize() {
                            if let Ok(m) = SynvraParser::new(toks).parse_module("WatchMod") {
                                for ep in collect_embed_paths(&m, f.parent()) {
                                    tracked_aux_paths.insert(ep);
                                }
                                for lib in &m.native_libs {
                                    tracked_aux_paths.insert(
                                        resolve_native_lib_path(&lib.lib_path, f.parent())
                                            .unwrap_or_else(|| resolve_relative(&lib.lib_path, f.parent())),
                                    );
                                }
                                for sh in &m.stub_hints {
                                    tracked_aux_paths.insert(resolve_relative(sh, f.parent()));
                                }
                            }
                        }
                    }
                }
                for aux in &tracked_aux_paths {
                    let h = fs::read(aux).map(|b| fnv1a_64(&b)).unwrap_or(0);
                    current.insert(aux.clone(), h);
                }

                let mut report = verify_files(&files, stubs, opts);
                if let Err(e) = report.write_live_artifacts(dir, opts.no_preview) {
                    eprintln!("[synvra watch warning] {}", e);
                }
                print!("{}", report.render_human(opts.profile));
            }
            last_fingerprints = current;
        }

        std::thread::sleep(Duration::from_millis(200));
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

/// Fast zero-reparse static safety pass called by `synvra build` for 100% build/verify parity
/// on out-of-bounds indices (`SAFE002`), definite null derefs (`SAFE001`), div-by-zero (`FLOW005`),
/// and DEX register limit overflow (`DEX001`/`DEX002`).
pub fn check_parsed_modules_safety(paths: &[PathBuf], modules: &[Module]) -> Vec<Diagnostic> {
    let fn_arities = build_function_arity_table(modules);
    let mut global_known_symbols: HashSet<String> = HashSet::new();
    add_builtins(&mut global_known_symbols);
    for m in modules {
        global_known_symbols.insert(m.name.clone());
        if let Some(ref mc) = m.module_class {
            global_known_symbols.insert(mc.clone());
        }
        for f in &m.functions {
            global_known_symbols.insert(f.name.clone());
        }
        for g in &m.globals {
            global_known_symbols.insert(g.name.clone());
        }
        for t in &m.types {
            global_known_symbols.insert(t.name.clone());
        }
        for u in &m.ui_decls {
            global_known_symbols.insert(u.name.clone());
        }
        for n in &m.native_libs {
            global_known_symbols.insert(n.alias.clone());
        }
    }
    let mut filtered_diags = Vec::new();
    let empty_lines: &[String] = &[];
    let is_blocking_err = |d: &Diagnostic| {
        d.severity == Severity::Error
            && matches!(
                d.code.as_str(),
                "SAFE001" | "SAFE002" | "FLOW005" | "DEX001" | "DEX002" | "CALL001" | "CALL002"
            )
    };
    for (path, m) in paths.iter().zip(modules.iter()) {
        let fstr = path.display().to_string();
        let mut mod_diags = Vec::new();
        verify_deep_code_quality(&fstr, empty_lines, m, &fn_arities, &global_known_symbols, &mut mod_diags);
        // Zero extra disk I/O on clean builds; lazily read source lines ONLY when a blocking error is found (Fixes #13!)
        if mod_diags.iter().any(&is_blocking_err) {
            if let Ok(src) = fs::read_to_string(path) {
                let lines: Vec<String> = src.lines().map(|l| l.to_string()).collect();
                mod_diags.clear();
                verify_deep_code_quality(&fstr, &lines, m, &fn_arities, &global_known_symbols, &mut mod_diags);
            }
        }
        filtered_diags.extend(mod_diags.into_iter().filter(&is_blocking_err));
    }
    filtered_diags
}

/// Detailed diagnostic code explanation for AI agents & developers (`synvra explain <CODE>`).
pub fn explain_code(code: &str) -> String {
    match code.to_ascii_uppercase().as_str() {
        "SYN001" => "SYN001 (Syntax / Encoding Error)\nTriggered when a file has invalid UTF-8 or invalid Synvra syntax.\nFix: Ensure valid UTF-8 encoding, balanced colons/braces, and matching indentation.".to_string(),
        "TYPE001" => "TYPE001 (Incompatible Return Type)\nTriggered when a function returns a value incompatible with its declared return type (e.g. returning a String from `-> i32`).\nFix: Return a matching type or update the function signature.".to_string(),
        "TYPE002" => "TYPE002 (Narrowing / Numeric Precision Loss)\nTriggered when implicitly narrowing a wider numeric type (e.g. f64/i64 -> i32) on declaration or reassignment without an explicit `as` cast.\nFix: Add an explicit cast (e.g. `val x = big as i32`) or keep wider precision.".to_string(),
        "TYPE003" | "TYPE009" => "TYPE003 / TYPE009 (Incompatible Argument Type)\nTriggered when passing an argument whose type is incompatible with the callee's parameter type (e.g. passing `str` to `i32`).\nFix: Pass a value of the declared parameter type or convert explicitly.".to_string(),
        "TYPE006" => "TYPE006 (Undefined Variable or Symbol)\nTriggered when referencing a variable, constant, or type that is neither declared in scope nor imported.\nFix: Declare it with `val x = ...`, pass it as a parameter, or add an `import`.".to_string(),
        "TYPE007" => "TYPE007 (Incompatible Conditional Branch Types)\nTriggered when `if cond: a else: b` returns incompatible types (e.g. number vs string).\nFix: Make both branches evaluate to the same type.".to_string(),
        "TYPE008" => "TYPE008 (Incompatible Variable Assignment Type)\nTriggered when assigning a value whose type conflicts with a variable's declared type (e.g. `a: i32 = \"str\"`).\nFix: Match the assigned expression type to the declared variable type.".to_string(),
        "TYPE015" => "TYPE015 (Variable Type/Width Loss on Reassignment)\nTriggered when reassigning an existing typed variable (e.g. `i32`) from a wider/incompatible value (`i64`/`f64`) that silently truncates precision.\nFix: Declare the variable with the wider type (`i64`/`f64`) or insert an explicit `as i32` cast.".to_string(),
        "DEX001" => "DEX001 (Local Register Limit Exceeded)\nTriggered when a single DEX method allocates >= 200 local register slots (or locals + params > 248).\nFix: Split the method into smaller helper functions.".to_string(),
        "DEX002" => "DEX002 (Parameter Register Limit Exceeded)\nTriggered when a function's parameters exceed 55 Dalvik u8 parameter register slots.\nFix: Group related parameters into a `struct`.".to_string(),
        "AOT001" => "AOT001 (Unsupported Native AOT Construct)\nTriggered when a statement/expression is Android-JVM-specific and cannot lower to C11/GNU11 Native AOT.\nFix: Compile with `--target dex` or rewrite using portable Synvra primitives.".to_string(),
        "AOT003" => "AOT003 (Missing Cross-Compiler for Target Triple)\nTriggered when `--target native --triple <triple>` cannot find `<triple>-gcc` or clang cross-sysroot.\nFix: Install `<triple>-gcc` (e.g. `aarch64-linux-gnu-gcc`) or omit `--triple` for host native build.".to_string(),
        "AOT004" => "AOT004 (Missing `main()` Entry Point)\nTriggered when compiling `--target native` without a `main()` function.\nFix: Define `sync fn main(): ...`.".to_string(),
        "AOT010" => "AOT010 (Repeated Evaluation of Side-Effecting Expression)\nEnsures null-coalescing (`??`) and contract captures evaluate side-effecting expressions strictly once across DEX and Native AOT.\nFix: Bind side-effecting expressions to a temporary variable before reusing them.".to_string(),
        "AOT011" => "AOT011 (Order-Dependent Argument Evaluation)\nEnsures multi-argument calls and binary expressions with side effects evaluate strictly left-to-right across DEX, UI Simulator, and Native AOT.\nFix: Sequence stateful calls into explicit variables for maximum clarity.".to_string(),
        "AOT012" => "AOT012 (Excessive Volatile Qualification in Native AOT)\nNative AOT applies `volatile` strictly to functions containing `try`/`defer`/`errdefer` (`setjmp`), keeping compute loops in CPU registers at full -O3 speed.".to_string(),
        "PERF001" => "PERF001 (Deeply Nested Loop)\nTriggered when loop nesting depth reaches >= 3 (O(N^3) risk).\nFix: Flatten loops, precompute indices, or use an IntIntMap/HashMap.".to_string(),
        "PERF002" => "PERF002 (String Concatenation in Loop)\nTriggered when concatenating strings with `+` inside a loop.\nFix: Accumulate with `StringBuilder` or wrap short-lived strings in `arena`.".to_string(),
        "PERF003" => "PERF003 (Loop-Invariant Computation)\nTriggered when repeating invariant allocations or work inside a hot loop.\nFix: Hoist invariant calculations outside the loop.".to_string(),
        "PERF010" => "PERF010 (Performance Regression Threshold)\nTracks build/runtime benchmark regressions against a previous baseline.".to_string(),
        "PATH001" => "PATH001 (Missing Stub File)\nTriggered when an explicit `-s <stub>` or `stub \"...\"` file does not exist.\nFix: Generate it with `synvra stubs target.apk -o out.sstub` or fix the path.".to_string(),
        "PATH002" => "PATH002 (Missing Embedded Asset)\nTriggered when `comptime embed(\"...\")` or `embedBytes(\"...\")` references a file that does not exist on disk.\nFix: Create the asset file or fix its relative path.".to_string(),
        "FFI001" | "FFI002" => "FFI001 / FFI002 (Non-FFI-Safe Type)\nTriggered when a `native` function signature uses a non-C-ABI type.\nFix: Use primitives (i32, i64, f32, f64, bool), `str`, or primitive arrays.".to_string(),
        "FFI003" => "FFI003 (Missing Exported ELF Symbol)\nTriggered when a declared `native` symbol is not exported in the `.so` file's `.dynsym`.\nFix: Check symbol names with `synvra native inspect <lib.so>` or add `extern \"C\"` / `#[no_mangle]`.".to_string(),
        "FFI005" => "FFI005 (Native Library Missing Locally)\nTriggered when a declared `native \"libfoo.so\"` library was not found on disk.\nFix: Build it via `synvra native build` or place it in `libs/<abi>/`.".to_string(),
        "FFI006" => "FFI006 (Incompatible Native Library Architecture / Cross-Compiler Missing)\nTriggered when cross-compiling a `.so` without the matching `<triple>-gcc` or when the output ELF architecture mismatches `--target`.\nFix: Install the target cross-compiler (e.g. `aarch64-linux-gnu-gcc`).".to_string(),
        "CALL001" => "CALL001 (Unknown Function Call)\nTriggered when invoking a function that is neither built-in nor declared/imported in scope.\nFix: Define the function, import its module, or check for typos.".to_string(),
        "CALL002" => "CALL002 (Wrong Argument Count)\nTriggered when calling a function with fewer or more arguments than its `min..=max` arity.\nFix: Pass the exact required number of arguments.".to_string(),
        "CALL003" => "CALL003 (Unconditional Infinite Recursion)\nTriggered when a function calls itself unconditionally on every path.\nFix: Add a base-case `if` or `guard` returning before the recursive call.".to_string(),
        "FLOW001" => "FLOW001 (Unreachable Code)\nTriggered by statements after `return`, `throw`, `break`, or `continue`.\nFix: Remove dead code.".to_string(),
        "FLOW002" => "FLOW002 (Missing Return Value)\nTriggered when a non-void function can exit without returning a value.\nFix: Ensure every branch ends in `return <expr>`.".to_string(),
        "FLOW004" => "FLOW004 (Infinite `while true` Loop)\nTriggered when `while true:` contains no `break`, `return`, or `throw`.\nFix: Add an explicit exit condition.".to_string(),
        "FLOW005" => "FLOW005 (Division or Modulo by Zero)\nTriggered by `/ 0`, `% 0`, or constant expressions evaluating to `0` such as `(3 - 3)`.\nFix: Guard divisor `!= 0` before dividing.".to_string(),
        "FLOW010" => "FLOW010 (Nullable State After Branch Merge)\nTriggered when a variable can be `null` on at least one reachable branch of `if`/`else` and is dereferenced afterward.\nFix: Assign a non-null value on every reachable branch or guard with `if x != null:` / `?.`.".to_string(),
        "SAFE001" => "SAFE001 (Definite / Possible Null Dereference)\nTriggered when accessing a field/method on a variable that is null on a reachable path (including after branch merges).\nFix: Use safe navigation `x?.foo()` or guard `if x != null:`.".to_string(),
        "SAFE002" => "SAFE002 (Static Out-of-Bounds or Negative Array Index)\nTriggered by negative indices (`arr[-1]`) or indices `>= min_length` on known-size arrays (`[1,2][5]`, `newIntArray(2)[2]`, or arrays shrunk in an `if` branch).\nFix: Ensure `0 <= idx < arr.length`.".to_string(),
        "SAFE010" => "SAFE010 (Conditional Array Resize Across Branches)\nTriggered when an array variable is reassigned to a different static length inside an `if`/`else` branch.\nFix: Validate bounds dynamically before indexing after the conditional.".to_string(),
        "MEM001" => "MEM001 (Resource Leak)\nTriggered when an OS/Android resource (`FileInputStream`, `Bitmap`, `Cursor`, `Socket`) is opened without closing.\nFix: Add `defer res.close()` (or `defer bmp.recycle()`) immediately after allocation.".to_string(),
        "MEM002" => "MEM002 (Static Android Context/Activity/View Leak)\nTriggered when a static/global field stores an `Activity`, `Context`, `Fragment`, or `View`.\nFix: Store `ApplicationContext` or a `WeakReference`.".to_string(),
        "MEM003" => "MEM003 (Allocation Inside Draw/Hot Loop)\nTriggered when allocating `Paint`/`Path`/`Rect`/`Matrix` inside `onDraw` or a loop.\nFix: Hoist the allocation outside the draw loop and call `.reset()`.".to_string(),
        "MEM006" => "MEM006 (Double Close / Double Recycle)\nTriggered when `.close()` / `.recycle()` is called multiple times on the same resource.\nFix: Use a single `defer x.close()`.".to_string(),
        "MEM007" => "MEM007 (Resource Closed Only On One Branch)\nTriggered when a resource is closed inside only `if` or only `else`.\nFix: Use `defer x.close()` at declaration scope.".to_string(),
        "MEM010" => "MEM010 (Linear Heap Memory Growth Inside Loop)\nTriggered when allocating large arrays inside a loop without a scoped `arena` pool.\nFix: Wrap per-iteration allocations in `arena pool:` or reuse a pre-allocated buffer.".to_string(),
        "MEM011" => "MEM011 (Stack-Eligible Temporary Loop Strings)\nNon-escaping loop strings consumed by `print`, `.length()`, or `==`/`!=` automatically use O(1) stack + reusable scratch buffers in Native AOT.".to_string(),
        "TEST010" => "TEST010 (JVM-Only API Inside Native Test)\nTriggered under `verify --target native` when a `test` block invokes a JVM-only API (e.g. `Sys.prop`) that cannot run natively.\nFix: Keep native unit tests portable or run with `--allow-compile-only` / DEX runner.".to_string(),
        "TEST011" => "TEST011 (Compile-Only Test Without Execution)\n`synvra test` fails by default if any test only compiles without executing; pass `--allow-compile-only` to permit JVM-only compile checks.".to_string(),
        "SEC001" => "SEC001 (Hardcoded Secret Literal)\nTriggered when a token/API key appears in plaintext.\nFix: Use `Sys.env(...)` or `comptime encrypt(\"...\")`.".to_string(),
        "SEC002" | "PERF004" => "SEC002 / PERF004 (Blocking I/O or Sleep on @main_thread)\nTriggered when calling `Thread.sleep`, `Http.*`, or `Fs.*` inside `@main_thread`.\nFix: Dispatch blocking work to a `@worker` function.".to_string(),
        "UI020" | "UI021" | "UI035" => "UI020 / UI021 / UI035 (Layout Overflow)\nTriggered when a widget (including nested children) overflows its parent's horizontal or vertical bounds.\nFix: Reduce dimensions/gaps or wrap in a `scroll` container.".to_string(),
        "UI029" => "UI029 (Overlapping Widgets)\nTriggered when two sibling widgets have intersecting bounding boxes.\nFix: Remove conflicting explicit sizes or separate them into rows/columns.".to_string(),
        "UI032" => "UI032 (Low WCAG Color Contrast)\nTriggered when alpha-composited text/background contrast ratio is below WCAG AA (4.5:1).\nFix: Increase brightness/opacity difference between `bg` and `color`.".to_string(),
        "UI040" => "UI040 (Incompatible UI Event Handler Signature)\nTriggered when a widget callback (`on_click`, `on_change`, `on_submit`) expects unsupported parameter counts or incompatible parameter types (e.g. `button` calling 1-arg fn, or `slider` calling `str` fn).\nFix: Match handler signature (`button`: `()`, `slider`: `()` or `(f64/i32)`, `input`: `()` or `(str)`, `toggle`: `()` or `(bool)`).".to_string(),
        "UI041" => "UI041 (Unsupported Expression in UI Simulator)\nTriggered when a UI handler evaluates an expression not supported in pre-compilation simulation.\nFix: Simplify handler logic or verify with Native AOT / DEX tests.".to_string(),
        "UI042" => "UI042 (UI Simulator vs Native/DEX Semantic Parity)\nEnsures identical IEEE-754 float equality, reference-shared arrays, `i32`/`i64` typing, `??`, and exception payloads across UI Simulator, Native AOT, and DEX.".to_string(),
        "UI043" => "UI043 (Unreachable Slider Maximum Value)\nTriggered when `(max - min)` is not evenly divisible by `step`, making `max` unreachable via stepped dragging.\nFix: Choose `step` that evenly divides `(max - min)` or adjust `max`.".to_string(),
        _ => format!("No detailed manual entry for '{}'. Run `synvra verify --json` for exact message & hint.", code),
    }
}

/// Environment diagnostics command (`synvra doctor`).
pub fn run_doctor() -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Synvra Doctor — v{} ({}/{})\n",
        crate::updater::CURRENT_VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    let checks: &[(&str, &[&str])] = &[
        ("clang", &["--version"]),
        ("gcc", &["--version"]),
        ("aarch64-linux-gnu-gcc", &["--version"]),
        ("rustc", &["--version"]),
        ("javac", &["-version"]),
        ("java", &["-version"]),
        ("curl", &["--version"]),
        ("rish", &["-c", "echo ok"]),
    ];
    for (bin, args) in checks {
        let status = Command::new(bin).args(*args).output();
        match status {
            Ok(o) if o.status.success() => {
                let out_s = String::from_utf8_lossy(&o.stdout);
                let err_s = String::from_utf8_lossy(&o.stderr);
                let first = out_s
                    .lines()
                    .next()
                    .or_else(|| err_s.lines().next())
                    .unwrap_or("ok")
                    .to_string();
                out.push_str(&format!("  [OK]   {:<24} {}\n", bin, first.trim()));
            }
            _ => out.push_str(&format!("  [MISS] {:<24} not found\n", bin)),
        }
    }
    let has_android_jar = Path::new("android.jar").exists() || Path::new("libs/android.jar").exists();
    out.push_str(&format!(
        "  [{}] android.jar              {}\n",
        if has_android_jar { "OK  " } else { "INFO" },
        if has_android_jar { "present" } else { "not in cwd (using built-in core stubs + offline fallback)" }
    ));
    out
}
