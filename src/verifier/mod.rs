//! Rattle-Grade Exhaustive Real-Time Self-Verification Engine for Synvra.
//!
//! Runs WITHOUT compiling DEX bytecode (typically 1-8ms) and runs 35+ static passes:
//! 1. Lexical & syntactic correctness with source-line snippets & actionable hints (`SYN001`)
//! 2. Multi-module borrow, ownership, linear resource, error-set, exhaustiveness, contract & concurrency (`SEM001`)
//! 3. Call graph & argument count / arity + fuzzy typo suggestions + infinite recursion (`CALL001`-`CALL004`)
//! 4. Control-flow, unreachable code, missing returns, constant conditions, infinite loops, div-by-zero, empty catch, unused vars, shadowing (`FLOW001`-`FLOW008`)
//! 5. Null-safety, static array bounds, inverted ranges, empty asm (`SAFE001`-`SAFE004`)
//! 6. Memory & Android leak prevention: unclosed resources (`Bitmap`/`Cursor`/`Stream`/`Socket`), static `Context`/`Activity`/`View` leaks, allocations in `onDraw`/hot loops (`MEM001`-`MEM004`)
//! 7. Security & Android ANR detection: hardcoded secrets, blocking calls in `@main_thread`, duplicate declarations (`SEC001`-`SEC003`)
//! 8. Filesystem asset & stub path existence (`PATH001`-`PATH002`)
//! 9. Cross-module, SDK/stub imports & hook targets (`IMP001`-`IMP002`, `HOOK001`)
//! 10. Native `.so` FFI ABI safety & pure-Rust ELF dynamic symbol table verification (`FFI001`-`FFI005`)
//! 11. Deep UI / panel / menu / route / geometry collision / misalignment / clipping verification (`UI001`-`UI031`)
//!
//! Automatically writes live workspace artifacts:
//! - `.synvra/diagnostics.json` (machine-readable diagnostics + layout trees)
//! - `.synvra/preview.txt` (100% deterministic ASCII wireframes)
//! - `.synvra/preview.png` (visual PNG screenshot of primary panel/menu with error highlights)
//! - `.synvra/status.txt` (one-line status for instant agent polling)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::ast::{
    BinaryOp, Expr, FunctionDef, Literal, Module, Stmt, ThreadAffinity, Type, UnaryOp,
};
use crate::checker::BorrowChecker;
use crate::lexer::Lexer;
use crate::native::{inspect_elf_so, is_ffi_safe_type, resolve_native_lib_path};
use crate::parser::Parser as SynvraParser;
use crate::sdk::SdkIndex;
use crate::ui::render::render_png_screenshot;
use crate::ui::{
    collect_known_functions, collect_known_ui_targets, compute_layout, escape_json,
    render_ascii_preview, render_json_preview, verify_module_ui_with_targets, PreviewTree,
    UiSeverity,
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

    pub fn is_strict_ok(&self) -> bool {
        self.error_count() == 0 && self.warning_count() == 0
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
        out
    }

    /// Writes live machine-readable self-check artifacts into `.synvra/` in the workspace.
    pub fn write_live_artifacts(&self, workspace_root: &Path) {
        let state_dir = workspace_root.join(".synvra");
        if fs::create_dir_all(&state_dir).is_err() {
            return;
        }
        let _ = fs::write(state_dir.join("diagnostics.json"), self.to_json());
        let status_line = if self.is_ok() {
            format!(
                "OK errors=0 warnings={} ui_previews={} elapsed_ms={:.2}\n",
                self.warning_count(),
                self.previews.len(),
                self.elapsed_ms
            )
        } else {
            format!(
                "FAIL errors={} warnings={} ui_previews={} elapsed_ms={:.2}\n",
                self.error_count(),
                self.warning_count(),
                self.previews.len(),
                self.elapsed_ms
            )
        };
        let _ = fs::write(state_dir.join("status.txt"), status_line);

        let mut preview_txt = String::new();
        for tree in &self.previews {
            preview_txt.push_str(&render_ascii_preview(tree));
            preview_txt.push('\n');
        }
        let _ = fs::write(state_dir.join("preview.txt"), preview_txt);

        // Render live PNG screenshot of the first UI declaration with error boxes highlighted
        if let Some(first_tree) = self.previews.first() {
            let err_ids = extract_error_widget_ids(&self.diagnostics);
            let png_bytes = render_png_screenshot(first_tree, &err_ids);
            let _ = fs::write(state_dir.join("preview.png"), png_bytes);
        }
    }
}

fn extract_error_widget_ids(diags: &[Diagnostic]) -> HashSet<String> {
    let mut ids = HashSet::new();
    for d in diags {
        if d.category.starts_with("ui:") {
            for part in d.message.split('#').skip(1) {
                let id: String = part
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .collect();
                if !id.is_empty() {
                    ids.insert(id);
                }
            }
            if let Some(idx) = d.message.find("id '") {
                let rest = &d.message[idx + 4..];
                if let Some(end) = rest.find('\'') {
                    ids.insert(rest[..end].to_string());
                }
            }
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
    allow_unused_imports: bool,
) -> VerificationReport {
    let start = Instant::now();
    let mut diagnostics = Vec::new();
    let mut parsed_modules: Vec<(PathBuf, String, Module)> = Vec::new();
    let file_names: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();

    // Step 1: Read & parse all files (parallel when > 1 file)
    let parse_results: Vec<(PathBuf, String, Result<Module, String>)> = if paths.len() > 1 {
        std::thread::scope(|s| {
            let handles: Vec<_> = paths
                .iter()
                .map(|path| {
                    s.spawn(move || {
                        let src = fs::read_to_string(path).unwrap_or_default();
                        let res = parse_source_str(path, &src);
                        (path.clone(), src, res)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| (PathBuf::new(), String::new(), Err("Parser thread panicked".to_string())))
                })
                .collect()
        })
    } else {
        paths
            .iter()
            .map(|p| {
                let src = fs::read_to_string(p).unwrap_or_default();
                let res = parse_source_str(p, &src);
                (p.clone(), src, res)
            })
            .collect()
    };

    let mut source_map: HashMap<String, Vec<String>> = HashMap::new();
    for (path, src, res) in parse_results {
        let fkey = path.display().to_string();
        let lines: Vec<String> = src.lines().map(|l| l.to_string()).collect();
        source_map.insert(fkey.clone(), lines);
        match res {
            Ok(module) => parsed_modules.push((path, src, module)),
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
                    hint: Some("Check indentation, colons/braces, and expression syntax.".to_string()),
                    snippet: None,
                });
            }
        }
    }

    // Collect stub hints from parsed modules
    let mut all_stubs: Vec<PathBuf> = stubs.to_vec();
    for (path, _, m) in &parsed_modules {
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
                });
            }
        }
    }

    let mut sdk = SdkIndex::load_with_stubs(&all_stubs);
    let modules_only: Vec<Module> = parsed_modules.iter().map(|(_, _, m)| m.clone()).collect();
    let known_functions = collect_known_functions(&modules_only);
    let known_ui_targets = collect_known_ui_targets(&modules_only);
    let module_names: HashSet<String> = modules_only.iter().map(|m| m.name.clone()).collect();
    let fn_arities = build_function_arity_table(&modules_only);

    // Step 2: Run all 35+ deep verification passes on every module
    let mut previews = Vec::new();
    for (idx, (path, _, m)) in parsed_modules.iter().enumerate() {
        let file_str = path.display().to_string();

        // 2a. Multi-module BorrowChecker & Type/Ownership/Concurrency/Contracts
        let mut checker = BorrowChecker::with_unused_imports_allowed(allow_unused_imports);
        for (other_idx, other_mod) in modules_only.iter().enumerate() {
            if other_idx != idx {
                checker.register_module_symbols(other_mod);
            }
        }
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
                    snippet: None,
                });
            }
        }

        // 2b. Duplicate declarations check (`SEC003`)
        verify_duplicates(&file_str, m, &mut diagnostics);

        // 2c. Import existence & SDK compatibility (`IMP001`-`IMP002`)
        verify_imports(&file_str, m, &module_names, &mut sdk, &mut diagnostics);

        // 2d. Embedded asset path existence (`PATH002`)
        verify_embed_paths(&file_str, path.parent(), m, &mut diagnostics);

        // 2e. Native library & ELF `.so` symbol verification (`FFI001`-`FFI005`)
        verify_native_libs(&file_str, path.parent(), m, &mut diagnostics);

        // 2f. Hook target verification against SDK/stubs (`HOOK001`)
        verify_hooks(&file_str, m, &mut sdk, &mut diagnostics);

        // 2g. Deep static analysis: Call graph/arity, Control flow, Null/Bounds, Memory/Resource leaks, Android ANR & Security
        verify_deep_code_quality(&file_str, m, &fn_arities, &mut diagnostics);

        // 2h. Deep UI / panel / menu / route / geometry verification (`UI001`-`UI031`)
        for ud in verify_module_ui_with_targets(m, &known_functions, &known_ui_targets) {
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
            });
        }
        for decl in &m.ui_decls {
            previews.push(compute_layout(decl));
        }
    }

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

    VerificationReport {
        files: file_names,
        diagnostics,
        previews,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    }
}

fn parse_source_str(path: &Path, source: &str) -> Result<Module, String> {
    if !path.exists() {
        return Err(format!("Failed to read '{}': file not found", path.display()));
    }
    let module_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Main");
    let tokens = Lexer::new(source).tokenize()?;
    let mut module = SynvraParser::new(tokens).parse_module(module_name)?;
    module.source_dir = path.parent().map(|p| p.to_path_buf());
    Ok(module)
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
            });
        }
        // MEM002: Static Android Context/Activity/View/Fragment leak detection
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

fn verify_deep_code_quality(
    file: &str,
    m: &Module,
    fn_arities: &HashMap<String, FnArity>,
    diags: &mut Vec<Diagnostic>,
) {
    let global_names: HashSet<String> = m.globals.iter().map(|g| g.name.clone()).collect();
    for f in &m.functions {
        analyze_function(file, None, f, &global_names, fn_arities, diags);
    }
    for t in &m.types {
        for meth in &t.methods {
            analyze_function(file, Some(&t.name), meth, &global_names, fn_arities, diags);
        }
    }
    for h in &m.hooks {
        analyze_function(file, Some("hook"), &h.function, &global_names, fn_arities, diags);
    }
}

fn analyze_function(
    file: &str,
    owner: Option<&str>,
    f: &FunctionDef,
    global_names: &HashSet<String>,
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

    // FLOW002: Non-void function must have a guaranteed return path
    if !matches!(f.return_type, Type::Void | Type::Inferred) && !f.body.is_empty() && !stmts_definitely_return(&f.body) {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "FLOW002".to_string(),
            category: "control-flow".to_string(),
            file: file.to_string(),
            line: 1,
            col: 1,
            message: format!(
                "Function '{}' declares return type {:?} but not all paths return a value",
                full_name, f.return_type
            ),
            hint: Some("Add an explicit `return <value>` on every branch or at the end of the function.".to_string()),
            snippet: None,
        });
    }

    // CALL003: Unconditional direct infinite recursion detection
    if has_unconditional_self_call(&f.body, &f.name) {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "CALL003".to_string(),
            category: "call".to_string(),
            file: file.to_string(),
            line: 1,
            col: 1,
            message: format!("Function '{}' unconditionally calls itself (guaranteed StackOverflowError)", full_name),
            hint: Some("Add a base-case `if` or `guard` returning before the recursive call.".to_string()),
            snippet: None,
        });
    }

    let mut null_vars: HashSet<String> = HashSet::new();
    let mut array_lengths: HashMap<String, usize> = HashMap::new();
    let mut acquired_resources: Vec<(String, String)> = Vec::new();
    let mut closed_resources: HashSet<String> = HashSet::new();
    let mut declared_locals: HashSet<String> = HashSet::new();
    let mut used_idents: HashSet<String> = HashSet::new();

    analyze_stmt_list(
        file,
        &full_name,
        &f.body,
        0,
        is_draw_fn,
        is_main_thread,
        global_names,
        fn_arities,
        &mut null_vars,
        &mut array_lengths,
        &mut acquired_resources,
        &mut closed_resources,
        &mut declared_locals,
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
                line: 1,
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
                line: 1,
                col: 1,
                message: format!("Unused local variable '{}' in '{}'", local, full_name),
                hint: Some(format!("Remove '{}' or prefix with '_{}' if intentionally unused.", local, local)),
                snippet: None,
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_stmt_list(
    file: &str,
    fn_name: &str,
    stmts: &[Stmt],
    loop_depth: usize,
    is_draw_fn: bool,
    is_main_thread: bool,
    global_names: &HashSet<String>,
    fn_arities: &HashMap<String, FnArity>,
    null_vars: &mut HashSet<String>,
    array_lengths: &mut HashMap<String, usize>,
    acquired_resources: &mut Vec<(String, String)>,
    closed_resources: &mut HashSet<String>,
    declared_locals: &mut HashSet<String>,
    used_idents: &mut HashSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut terminated = false;
    for stmt in stmts {
        if terminated {
            diags.push(Diagnostic {
                severity: Severity::Warning,
                code: "FLOW001".to_string(),
                category: "control-flow".to_string(),
                file: file.to_string(),
                line: 1,
                col: 1,
                message: format!("Unreachable statement after return/throw/break/continue in '{}'", fn_name),
                hint: Some("Remove the unreachable dead code.".to_string()),
                snippet: None,
            });
            break;
        }

        match stmt {
            Stmt::Assign { target, explicit_type, value } => {
                if global_names.contains(target) && explicit_type.is_some() {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "FLOW008".to_string(),
                        category: "shadowing".to_string(),
                        file: file.to_string(),
                        line: 1,
                        col: 1,
                        message: format!("Local '{}' shadows module global '{}' in '{}'", target, target, fn_name),
                        hint: Some("Rename the local variable to avoid accidental shadowing.".to_string()),
                        snippet: None,
                    });
                }
                declared_locals.insert(target.clone());
                analyze_expr(
                    file, fn_name, value, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                if matches!(value, Expr::Literal(Literal::Null)) {
                    null_vars.insert(target.clone());
                } else {
                    null_vars.remove(target);
                }
                if let Expr::ArrayLit(elems) = value {
                    array_lengths.insert(target.clone(), elems.len());
                } else {
                    array_lengths.remove(target);
                }
                if let Some(res_ty) = detect_resource_ctor(value) {
                    acquired_resources.push((target.clone(), res_ty));
                }
            }
            Stmt::MemberAssign { object, value, .. } => {
                analyze_expr(
                    file, fn_name, object, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                analyze_expr(
                    file, fn_name, value, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
            }
            Stmt::ArrayAssign { array, index, value } => {
                check_array_bounds(file, fn_name, array, index, array_lengths, diags);
                analyze_expr(
                    file, fn_name, array, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                analyze_expr(
                    file, fn_name, index, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                analyze_expr(
                    file, fn_name, value, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
            }
            Stmt::Expr(e) => {
                analyze_expr(
                    file, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
            }
            Stmt::Defer(inner) | Stmt::ErrDefer(inner) => {
                analyze_stmt_list(
                    file, fn_name, &[inner.as_ref().clone()], loop_depth, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, used_idents, diags,
                );
            }
            Stmt::If { cond, then_branch, else_branch } => {
                check_constant_condition(file, fn_name, "if", cond, diags);
                analyze_expr(
                    file, fn_name, cond, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                let mut then_nulls = null_vars.clone();
                if let Some(non_null_var) = extract_non_null_guard(cond) {
                    then_nulls.remove(&non_null_var);
                }
                analyze_stmt_list(
                    file, fn_name, then_branch, loop_depth, is_draw_fn, is_main_thread,
                    global_names, fn_arities, &mut then_nulls, array_lengths, acquired_resources,
                    closed_resources, declared_locals, used_idents, diags,
                );
                if let Some(eb) = else_branch {
                    let mut else_nulls = null_vars.clone();
                    analyze_stmt_list(
                        file, fn_name, eb, loop_depth, is_draw_fn, is_main_thread,
                        global_names, fn_arities, &mut else_nulls, array_lengths, acquired_resources,
                        closed_resources, declared_locals, used_idents, diags,
                    );
                }
                if else_branch.as_ref().map_or(false, |eb| stmts_definitely_return(then_branch) && stmts_definitely_return(eb)) {
                    terminated = true;
                }
            }
            Stmt::While { cond, body } => {
                if matches!(cond, Expr::Literal(Literal::Bool(false))) {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "FLOW003".to_string(),
                        category: "control-flow".to_string(),
                        file: file.to_string(),
                        line: 1,
                        col: 1,
                        message: format!("Loop condition `while false` never executes in '{}'", fn_name),
                        hint: Some("Remove the dead loop or fix the condition.".to_string()),
                        snippet: None,
                    });
                } else if matches!(cond, Expr::Literal(Literal::Bool(true))) && !stmts_contain_exit(body) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "FLOW004".to_string(),
                        category: "control-flow".to_string(),
                        file: file.to_string(),
                        line: 1,
                        col: 1,
                        message: format!("Infinite `while true` loop in '{}' has no break, return, or throw", fn_name),
                        hint: Some("Add an exit condition with `break` or `return`.".to_string()),
                        snippet: None,
                    });
                }
                analyze_expr(
                    file, fn_name, cond, loop_depth + 1, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                analyze_stmt_list(
                    file, fn_name, body, loop_depth + 1, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, used_idents, diags,
                );
            }
            Stmt::For { start, end, body, .. } => {
                if let (Expr::Literal(Literal::Int(a)), Expr::Literal(Literal::Int(b))) = (start, end) {
                    if a >= b {
                        diags.push(Diagnostic {
                            severity: Severity::Warning,
                            code: "SAFE003".to_string(),
                            category: "bounds".to_string(),
                            file: file.to_string(),
                            line: 1,
                            col: 1,
                            message: format!("Empty or inverted range `{}..{}` in '{}' will execute 0 times", a, b, fn_name),
                            hint: Some("Ensure range start < end (e.g. `for i in 0..10:`).".to_string()),
                            snippet: None,
                        });
                    }
                }
                analyze_expr(
                    file, fn_name, start, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                analyze_expr(
                    file, fn_name, end, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                analyze_stmt_list(
                    file, fn_name, body, loop_depth + 1, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, used_idents, diags,
                );
            }
            Stmt::ForEach { iterable, body, .. } => {
                analyze_expr(
                    file, fn_name, iterable, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                analyze_stmt_list(
                    file, fn_name, body, loop_depth + 1, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, used_idents, diags,
                );
            }
            Stmt::TryCatch { try_body, catch_body, .. } => {
                analyze_stmt_list(
                    file, fn_name, try_body, loop_depth, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, used_idents, diags,
                );
                if catch_body.is_empty() {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "FLOW006".to_string(),
                        category: "error-handling".to_string(),
                        file: file.to_string(),
                        line: 1,
                        col: 1,
                        message: format!("Empty `catch` block silently swallows exceptions in '{}'", fn_name),
                        hint: Some("Log the exception or return an explicit fallback/error.".to_string()),
                        snippet: None,
                    });
                } else {
                    analyze_stmt_list(
                        file, fn_name, catch_body, loop_depth, is_draw_fn, is_main_thread,
                        global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                        closed_resources, declared_locals, used_idents, diags,
                    );
                }
            }
            Stmt::Guard { cond, else_branch } => {
                analyze_expr(
                    file, fn_name, cond, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                if let Some(non_null_var) = extract_non_null_guard(cond) {
                    null_vars.remove(&non_null_var);
                }
                analyze_stmt_list(
                    file, fn_name, else_branch, loop_depth, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, used_idents, diags,
                );
            }
            Stmt::GuardLet { target, value, else_branch, .. } => {
                declared_locals.insert(target.clone());
                null_vars.remove(target);
                analyze_expr(
                    file, fn_name, value, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                analyze_stmt_list(
                    file, fn_name, else_branch, loop_depth, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, used_idents, diags,
                );
            }
            Stmt::Asm(lines) => {
                if lines.is_empty() {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "SAFE004".to_string(),
                        category: "asm".to_string(),
                        file: file.to_string(),
                        line: 1,
                        col: 1,
                        message: format!("Empty `asm:` block in '{}'", fn_name),
                        hint: Some("Remove the empty `asm:` block or add Dalvik instructions.".to_string()),
                        snippet: None,
                    });
                }
            }
            Stmt::Lock { body, .. }
            | Stmt::With { body, .. }
            | Stmt::Arena { body, .. }
            | Stmt::Block(body) => {
                analyze_stmt_list(
                    file, fn_name, body, loop_depth, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, used_idents, diags,
                );
            }
            Stmt::ExhaustiveWhen { desugared, .. } => {
                analyze_stmt_list(
                    file, fn_name, &[desugared.as_ref().clone()], loop_depth, is_draw_fn, is_main_thread,
                    global_names, fn_arities, null_vars, array_lengths, acquired_resources,
                    closed_resources, declared_locals, used_idents, diags,
                );
            }
            Stmt::Return(opt) => {
                if let Some(e) = opt {
                    analyze_expr(
                        file, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                        fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                    );
                }
                terminated = true;
            }
            Stmt::Throw(e) => {
                analyze_expr(
                    file, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
                terminated = true;
            }
            Stmt::Break | Stmt::Continue => {
                terminated = true;
            }
            Stmt::ContractAssert { cond, .. } => {
                analyze_expr(
                    file, fn_name, cond, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_expr(
    file: &str,
    fn_name: &str,
    expr: &Expr,
    loop_depth: usize,
    is_draw_fn: bool,
    is_main_thread: bool,
    fn_arities: &HashMap<String, FnArity>,
    null_vars: &HashSet<String>,
    array_lengths: &HashMap<String, usize>,
    closed_resources: &mut HashSet<String>,
    used_idents: &mut HashSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    match expr {
        Expr::Ident(name) => {
            used_idents.insert(name.clone());
        }
        Expr::Literal(Literal::String(s)) => {
            // SEC001: Hardcoded secret/token warning (skip if inside `comptime encrypt(...)`)
            if s.len() >= 16 && SECRET_KEYWORDS.iter().any(|kw| s.starts_with(kw) || s.contains("BEGIN PRIVATE KEY")) {
                diags.push(Diagnostic {
                    severity: Severity::Warning,
                    code: "SEC001".to_string(),
                    category: "security".to_string(),
                    file: file.to_string(),
                    line: 1,
                    col: 1,
                    message: format!("Possible hardcoded secret/API key literal in '{}'", fn_name),
                    hint: Some("Use `Sys.env(\"API_KEY\")` or `comptime encrypt(\"...\")` so plaintext secrets never enter the DEX string pool.".to_string()),
                    snippet: None,
                });
            }
        }
        Expr::Comptime(_) => {
            // Skip plaintext secret warning inside comptime encrypt(...)
        }
        Expr::Binary { op, left, right } => {
            // FLOW005: Division or modulo by literal zero
            if matches!(op, BinaryOp::Div | BinaryOp::Mod) {
                let is_zero = matches!(right.as_ref(), Expr::Literal(Literal::Int(0)))
                    || matches!(right.as_ref(), Expr::Literal(Literal::Float(v)) if *v == 0.0);
                if is_zero {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "FLOW005".to_string(),
                        category: "math".to_string(),
                        file: file.to_string(),
                        line: 1,
                        col: 1,
                        message: format!("Division or modulo by zero in '{}'", fn_name),
                        hint: Some("Guard divisor != 0 before dividing.".to_string()),
                        snippet: None,
                    });
                }
            }
            analyze_expr(
                file, fn_name, left, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
            analyze_expr(
                file, fn_name, right, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
        }
        Expr::Logical { left, right, .. } | Expr::NullCoalesce { left, right } => {
            analyze_expr(
                file, fn_name, left, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
            analyze_expr(
                file, fn_name, right, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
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
                file, fn_name, inner, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
        }
        Expr::Ternary { cond, then_expr, else_expr } => {
            check_constant_condition(file, fn_name, "ternary/if-expr", cond, diags);
            analyze_expr(
                file, fn_name, cond, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
            analyze_expr(
                file, fn_name, then_expr, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
            analyze_expr(
                file, fn_name, else_expr, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
        }
        Expr::MemberAccess { object, member } => {
            // SAFE001: Definite null dereference
            if let Expr::Ident(var) = object.as_ref() {
                if null_vars.contains(var) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "SAFE001".to_string(),
                        category: "null-safety".to_string(),
                        file: file.to_string(),
                        line: 1,
                        col: 1,
                        message: format!(
                            "Definite null dereference: '{}.{}' in '{}' while '{}' is null",
                            var, member, fn_name, var
                        ),
                        hint: Some(format!("Use null-safe access `{}?.{}` or guard `if {} != null:`.", var, member, var)),
                        snippet: None,
                    });
                }
            }
            analyze_expr(
                file, fn_name, object, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
        }
        Expr::ArrayAccess { array, index } => {
            check_array_bounds(file, fn_name, array, index, array_lengths, diags);
            analyze_expr(
                file, fn_name, array, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
            analyze_expr(
                file, fn_name, index, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
        }
        Expr::ArrayLit(elems) => {
            for e in elems {
                analyze_expr(
                    file, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
            }
        }
        Expr::StringInterp(parts) => {
            for p in parts {
                if let crate::ast::StringPart::Expr(e) = p {
                    analyze_expr(
                        file, fn_name, e, loop_depth, is_draw_fn, is_main_thread,
                        fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                    );
                }
            }
        }
        Expr::Call { callee, args } => {
            let call_key = match callee.as_ref() {
                Expr::Ident(n) => Some(n.clone()),
                Expr::MemberAccess { object, member } => {
                    if let Expr::Ident(obj) = object.as_ref() {
                        if matches!(member.as_str(), "close" | "recycle" | "release" | "disconnect" | "dispose") {
                            closed_resources.insert(obj.clone());
                        }
                        if null_vars.contains(obj) {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "SAFE001".to_string(),
                                category: "null-safety".to_string(),
                                file: file.to_string(),
                                line: 1,
                                col: 1,
                                message: format!(
                                    "Definite null method call '{}.{}()' in '{}' while '{}' is null",
                                    obj, member, fn_name, obj
                                ),
                                hint: Some(format!("Use safe call `{}?.{}()` or check `{} != null`.", obj, member, obj)),
                                snippet: None,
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
                // CALL002 + CALL004: Arity, @delete, @deprecated verification for known functions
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
                            line: 1,
                            col: 1,
                            message: format!(
                                "Wrong argument count in call to '{}' inside '{}': expected {}, got {}",
                                key, fn_name, expected, args.len()
                            ),
                            hint: Some(format!("Pass {} argument(s) to '{}'.", expected, key)),
                            snippet: None,
                        });
                    }
                    if let Some(ref reason) = sig.deleted {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "CALL004".to_string(),
                            category: "deleted".to_string(),
                            file: file.to_string(),
                            line: 1,
                            col: 1,
                            message: format!("Call to @delete function '{}' in '{}': {}", key, fn_name, reason),
                            hint: Some("Remove this call or migrate to the replacement API.".to_string()),
                            snippet: None,
                        });
                    }
                    if let Some(ref reason) = sig.deprecated {
                        diags.push(Diagnostic {
                            severity: Severity::Warning,
                            code: "CALL004".to_string(),
                            category: "deprecation".to_string(),
                            file: file.to_string(),
                            line: 1,
                            col: 1,
                            message: format!("Call to deprecated function '{}' in '{}': {}", key, fn_name, reason),
                            hint: None,
                            snippet: None,
                        });
                    }
                }

                // MEM003: Graphics object allocation inside onDraw / draw / hot loops
                if (is_draw_fn || loop_depth > 0) && DRAW_ALLOC_TYPES.contains(&key.as_str()) {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "MEM003".to_string(),
                        category: "performance".to_string(),
                        file: file.to_string(),
                        line: 1,
                        col: 1,
                        message: format!(
                            "Allocating '{}' inside {} '{}' causes GC jank at 60/120fps",
                            key,
                            if is_draw_fn { "draw callback" } else { "loop in" },
                            fn_name
                        ),
                        hint: Some(format!("Hoist `{}` to a cached field/global and reuse `.reset()`.", key)),
                        snippet: None,
                    });
                }

                // SEC002: Blocking I/O or sleep on @main_thread (Android ANR prevention)
                if is_main_thread && BLOCKING_CALLS.iter().any(|b| key == b || key.ends_with(b)) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "SEC002".to_string(),
                        category: "anr".to_string(),
                        file: file.to_string(),
                        line: 1,
                        col: 1,
                        message: format!(
                            "Blocking call '{}' inside @main_thread function '{}' risks Android ANR / frame drops",
                            key, fn_name
                        ),
                        hint: Some("Move blocking I/O or sleep into a `@worker` function or background thread.".to_string()),
                        snippet: None,
                    });
                }
            }

            analyze_expr(
                file, fn_name, callee, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
            for a in args {
                analyze_expr(
                    file, fn_name, a, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
            }
        }
        Expr::SafeCall { object, args, .. } => {
            analyze_expr(
                file, fn_name, object, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
            for a in args {
                analyze_expr(
                    file, fn_name, a, loop_depth, is_draw_fn, is_main_thread,
                    fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
                );
            }
        }
        Expr::SafeMemberAccess { object, .. } => {
            analyze_expr(
                file, fn_name, object, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
        }
        Expr::CatchError { expr: inner, fallback, .. } => {
            analyze_expr(
                file, fn_name, inner, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
            );
            analyze_expr(
                file, fn_name, fallback, loop_depth, is_draw_fn, is_main_thread,
                fn_arities, null_vars, array_lengths, closed_resources, used_idents, diags,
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
    fn_name: &str,
    array: &Expr,
    index: &Expr,
    array_lengths: &HashMap<String, usize>,
    diags: &mut Vec<Diagnostic>,
) {
    let idx_val = match index {
        Expr::Literal(Literal::Int(v)) => Some(*v),
        Expr::Unary { op: UnaryOp::Neg, expr } => match expr.as_ref() {
            Expr::Literal(Literal::Int(v)) => Some(-v),
            _ => None,
        },
        _ => None,
    };
    if let Some(i) = idx_val {
        if i < 0 {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "SAFE002".to_string(),
                category: "bounds".to_string(),
                file: file.to_string(),
                line: 1,
                col: 1,
                message: format!("Negative array index [{}] in '{}' will throw ArrayIndexOutOfBoundsException", i, fn_name),
                hint: Some("Use a non-negative index >= 0.".to_string()),
                snippet: None,
            });
            return;
        }
        let known_len = match array {
            Expr::ArrayLit(elems) => Some(elems.len()),
            Expr::Ident(name) => array_lengths.get(name).copied(),
            _ => None,
        };
        if let Some(len) = known_len {
            if (i as usize) >= len {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "SAFE002".to_string(),
                    category: "bounds".to_string(),
                    file: file.to_string(),
                    line: 1,
                    col: 1,
                    message: format!(
                        "Static out-of-bounds array index [{}] for array of length {} in '{}'",
                        i, len, fn_name
                    ),
                    hint: Some(format!("Valid indices are 0..{}.", len)),
                    snippet: None,
                });
            }
        }
    }
}

fn check_constant_condition(
    file: &str,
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
            line: 1,
            col: 1,
            message: m,
            hint: Some("Verify whether this branch condition was intended or is a logic typo.".to_string()),
            snippet: None,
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

fn stmts_definitely_return(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Return(_) | Stmt::Throw(_) => return true,
            Stmt::If { then_branch, else_branch: Some(eb), .. } => {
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

fn has_unconditional_self_call(stmts: &[Stmt], fn_name: &str) -> bool {
    for s in stmts {
        match s {
            Stmt::If { .. } | Stmt::Guard { .. } | Stmt::GuardLet { .. } | Stmt::ExhaustiveWhen { .. } => {
                // Base case branch exists before unconditional recursion
                return false;
            }
            Stmt::Return(Some(e)) | Stmt::Expr(e) | Stmt::Assign { value: e, .. } => {
                if expr_calls_ident(e, fn_name) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn expr_calls_ident(expr: &Expr, name: &str) -> bool {
    match expr {
        Expr::Call { callee, args } => {
            if matches!(callee.as_ref(), Expr::Ident(n) if n == name) {
                return true;
            }
            args.iter().any(|a| expr_calls_ident(a, name))
        }
        Expr::Binary { left, right, .. } | Expr::Logical { left, right, .. } => {
            expr_calls_ident(left, name) || expr_calls_ident(right, name)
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
                                snippet: None,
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

/// Continuously watches a directory for `.syn` / `.synvra` edits (200ms responsive polling)
/// and immediately updates `.synvra/diagnostics.json`, `.synvra/preview.txt`, `.synvra/preview.png`,
/// and `.synvra/status.txt`.
pub fn watch_directory(dir: &Path, stubs: &[PathBuf], allow_unused_imports: bool) -> Result<(), String> {
    println!(
        "Synvra live verifier watching '{}' -> .synvra/{{diagnostics.json,preview.txt,preview.png,status.txt}} (Ctrl+C to stop)",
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
