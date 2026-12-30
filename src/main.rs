mod ast;
mod checker;
mod codegen;
mod dex;
mod lexer;
mod native;
mod native_aot;
mod parser;
mod pkg;
mod runtime;
mod sdk;
mod stdlib;
mod ui;
mod updater;
mod verifier;

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use ast::{ContractPolicy, FunctionDef, Module, Stmt};
use checker::{BorrowChecker, SharedModuleSymbols};
use codegen::Codegen;
use lexer::Lexer;
use parser::Parser as SynvraParser;
use sdk::{export_sstub, SdkIndex};

fn parse_contract_policy(mode: &str) -> Result<ContractPolicy, String> {
    match mode.to_ascii_lowercase().as_str() {
        "enforce" => Ok(ContractPolicy::Enforce),
        "observe" => Ok(ContractPolicy::Observe),
        "guard" => Ok(ContractPolicy::Guard),
        "quick" | "quick-enforce" => Ok(ContractPolicy::Quick),
        "ignore" | "off" => Ok(ContractPolicy::Ignore),
        other => Err(format!(
            "Unknown contract policy '{}'. Expected one of: enforce, observe, guard, quick, ignore",
            other
        )),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BuildTarget {
    Dex,
    Bundle,
    Native,
}

fn parse_build_target(t: &str) -> Result<BuildTarget, String> {
    match t.to_ascii_lowercase().as_str() {
        "dex" => Ok(BuildTarget::Dex),
        "bundle" | "synpkg" => Ok(BuildTarget::Bundle),
        "native" | "exe" => Ok(BuildTarget::Native),
        other => Err(format!(
            "Unknown build target '{}'. Expected one of: dex, bundle, native",
            other
        )),
    }
}

#[derive(Parser)]
#[command(name = "synvra")]
#[command(version = updater::CURRENT_VERSION)]
#[command(about = "Synvra - Designed for intelligence. Compiled for speed.", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Compile one or more .syn/.synvra source files directly into a .dex binary, .synpkg bundle, or native AOT executable
    Build {
        /// Input .syn / .synvra source file(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Output .dex (or .synpkg when --target bundle, or executable when --target native) path
        #[arg(short, long, default_value = "classes.dex")]
        output: PathBuf,
        /// Build target: dex (default), bundle (.synpkg with classes.dex + native libs/*.so), or native (standalone AOT executable)
        #[arg(long, default_value = "dex")]
        target: String,
        /// Optional target triple for `--target native` cross-compilation (e.g. aarch64-linux-gnu, x86_64-pc-windows-gnu)
        #[arg(long)]
        triple: Option<String>,
        /// Default target Java class name
        #[arg(short, long, default_value = "Main")]
        class_name: String,
        /// External stub source (.sstub, .apk, .dex, or .jar), repeatable
        #[arg(short = 's', long = "stub")]
        stubs: Vec<PathBuf>,
        /// Contract evaluation policy: enforce (default), observe, guard, quick, ignore
        #[arg(long, default_value = "enforce")]
        contracts: String,
        /// Allow unused imports instead of reporting an error
        #[arg(long, default_value_t = false)]
        allow_unused_imports: bool,
        /// Enable instant incremental compilation caching (.synvra_cache)
        #[arg(long, default_value_t = false)]
        incremental: bool,
    },
    /// Instant zero-compilation self-verification (syntax, semantics, paths, SDK, native .so symbols, UI/panels)
    Verify {
        /// Input .syn / .synvra source file(s) or directory
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// External stub source (.sstub, .apk, .dex, or .jar), repeatable
        #[arg(short = 's', long = "stub")]
        stubs: Vec<PathBuf>,
        /// Allow unused imports instead of reporting an error
        #[arg(long, default_value_t = false)]
        allow_unused_imports: bool,
        /// Emit machine-readable JSON diagnostics and UI layout trees
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Treat warnings as errors
        #[arg(long, default_value_t = false)]
        strict: bool,
        /// Skip PNG preview rendering for fastest diagnostics
        #[arg(long, default_value_t = false)]
        no_preview: bool,
        /// Check compatibility for a specific target backend (dex or native)
        #[arg(long)]
        target: Option<String>,
        /// Check compatibility across ALL backends (DEX + Native AOT) simultaneously
        #[arg(long, default_value_t = false)]
        all_targets: bool,
        /// Print per-pass timing breakdown (including PNG/I/O)
        #[arg(long, default_value_t = false)]
        profile: bool,
    },
    /// Render 100% accurate pre-compilation previews or screenshots (ascii, json, svg, png) of panels/menus
    Preview {
        /// Input .syn / .synvra source file(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Output format: ascii (default), json, svg, or png
        #[arg(short, long, default_value = "ascii")]
        format: String,
        /// Output file path (required for png, optional for svg/json/ascii)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Interactively click buttons, toggle switches, drag sliders, and test routes BEFORE compilation
    UiTest {
        /// Input .syn / .synvra source file(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Actions to execute (e.g. -a click:btn_apply -a toggle:t_turbo -a slide:s_fps=90 or -a all)
        #[arg(short = 'a', long = "action")]
        actions: Vec<String>,
        /// Device preset(s): default (declared size) or all (phone 360x800, tablet 768x1024, landscape 800x360)
        #[arg(long, default_value = "default")]
        devices: String,
        /// Run N deterministic randomized fuzz actions across interactive widgets
        #[arg(long)]
        random_actions: Option<usize>,
        /// Seed for `--random-actions` deterministic fuzzing
        #[arg(long, default_value_t = 12345)]
        seed: u64,
        /// Emit machine-readable JSON report
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Automatically fix common UI/panel typos, camelCase props, and duplicate IDs in .syn files (token-safe)
    Fix {
        /// Input .syn / .synvra source file(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Write fixed files back to disk (without --write, prints dry-run summary)
        #[arg(long, default_value_t = false)]
        write: bool,
        /// Emit structured JSON edit list with line/column coordinates
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Compile via Native AOT (-O3) and execute immediately at C/Rust native speed
    Run {
        /// Input .syn / .synvra source file(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Contract evaluation policy: enforce (default), observe, guard, quick, ignore
        #[arg(long, default_value = "enforce")]
        contracts: String,
    },
    /// Watch a directory and continuously update .synvra/diagnostics.json, preview.txt, preview.png, status.txt
    Watch {
        /// Directory to watch (defaults to current directory)
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// External stub source (.sstub, .apk, .dex, or .jar), repeatable
        #[arg(short = 's', long = "stub")]
        stubs: Vec<PathBuf>,
        /// Allow unused imports
        #[arg(long, default_value_t = false)]
        allow_unused_imports: bool,
        /// Treat warnings as errors
        #[arg(long, default_value_t = false)]
        strict: bool,
        /// Skip PNG rendering on watch updates
        #[arg(long, default_value_t = false)]
        no_preview: bool,
    },
    /// Execute unit test blocks defined with `test "name":` in .syn files (isolated Native AOT execution + DEX verification)
    Test {
        /// Input .syn / .synvra source file(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// External stub source (.sstub, .apk, .dex, or .jar), repeatable
        #[arg(short = 's', long = "stub")]
        stubs: Vec<PathBuf>,
        /// Filter tests by substring
        #[arg(short, long)]
        filter: Option<String>,
        /// Contract evaluation policy: enforce (default), observe, guard, quick, ignore
        #[arg(long, default_value = "enforce")]
        contracts: String,
        /// Fail on empty selection or any test that could not execute
        #[arg(long, default_value_t = false)]
        require_execution: bool,
        /// Allow JVM-only compile-only tests to exit with status 0 instead of failing
        #[arg(long, default_value_t = false)]
        allow_compile_only: bool,
        /// Execute DEX via dalvikvm/ART and compare stdout and pass/fail with Native AOT (+ UI simulator)
        #[arg(long, default_value_t = false)]
        differential: bool,
        /// Compare Native AOT execution against the built-in UI/AST Simulator (works without dalvikvm)
        #[arg(long, default_value_t = false)]
        differential_ui: bool,
    },
    /// Run unified static verification (Lexer, Parser, BorrowChecker, Types, UI) on .syn source file(s)
    Check {
        /// Input .syn / .synvra source file(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Contract evaluation policy: enforce (default), observe, guard, quick, ignore
        #[arg(long, default_value = "enforce")]
        contracts: String,
        /// Allow unused imports instead of reporting an error
        #[arg(long, default_value_t = false)]
        allow_unused_imports: bool,
        /// Treat warnings as errors
        #[arg(long, default_value_t = false)]
        strict: bool,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Explain a Synvra diagnostic error/warning code (e.g. `synvra explain SAFE002`)
    Explain {
        /// Diagnostic code (e.g. SAFE002, TYPE001, TYPE008, DEX001, DEX002, UI032)
        code: String,
    },
    /// Inspect local toolchain, compilers, cross-compilers, JVM, and SDK environment
    Doctor,
    /// Inspect or clear `.synvra_cache/` incremental build cache entries
    Cache {
        #[command(subcommand)]
        action: CacheCommands,
    },
    /// Inspect or build native .so libraries (C, C++, Rust, Python C-ext, Rattle, etc.)
    Native {
        #[command(subcommand)]
        action: NativeCommands,
    },
    /// Extract a Synvra external stub (.sstub) index from an .apk, .dex, .jar, or .sstub
    Stubs {
        /// Input .apk, .dex, .jar, or .sstub archive
        input: PathBuf,
        /// Output .sstub file path
        #[arg(short, long)]
        output: PathBuf,
        /// Package or class prefix filter (repeatable, e.g. -f org/telegram/)
        #[arg(short, long)]
        filter: Vec<String>,
    },
    /// Manage Synvra packages and dependencies (init, add, install, publish)
    Pkg {
        #[command(subcommand)]
        action: PkgCommands,
    },
    /// Check GitHub Releases and update the Synvra compiler binary to the latest version
    SelfUpdate,
}

#[derive(Subcommand)]
enum CacheCommands {
    /// Inspect all cached incremental build entries in `.synvra_cache/`
    Inspect,
    /// Clear `.synvra_cache/`
    Clear,
}

#[derive(Subcommand)]
enum NativeCommands {
    /// Inspect exported ELF symbols and architecture of a .so shared library
    Inspect {
        /// Path to .so shared library
        lib: PathBuf,
        /// Filter symbol names by substring
        #[arg(short, long)]
        filter: Option<String>,
    },
    /// Compile a C, C++, or Rust source/crate into a shared .so library under libs/
    Build {
        /// Source file (.c, .cpp, .rs) or Cargo.toml
        source: PathBuf,
        /// Output directory (default: libs/arm64-v8a)
        #[arg(short, long, default_value = "libs/arm64-v8a")]
        output_dir: PathBuf,
        /// Optional cross-compilation target triple (e.g. aarch64-linux-android, x86_64-unknown-linux-gnu)
        #[arg(long)]
        target: Option<String>,
    },
}

#[derive(Subcommand)]
enum PkgCommands {
    /// Initialize a new synvra.kdl manifest in the current directory
    Init {
        /// Initialize as a library (includes package metadata block)
        #[arg(long, default_value_t = false)]
        lib: bool,
        /// Package name (defaults to current folder name)
        #[arg(long)]
        name: Option<String>,
    },
    /// Add a dependency to synvra.kdl
    Add {
        /// Dependency name
        name: String,
        /// Registry version requirement (e.g. "1.0.0")
        #[arg(long)]
        version: Option<String>,
        /// Git repository URL
        #[arg(long)]
        git: Option<String>,
        /// Git branch
        #[arg(long)]
        branch: Option<String>,
        /// Git tag
        #[arg(long)]
        tag: Option<String>,
        /// Git commit revision
        #[arg(long)]
        rev: Option<String>,
        /// Local filesystem path
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Download and cache all dependencies declared in synvra.kdl
    Install,
    /// Publish the library package to the Synvra Package Manager registry
    Publish {
        /// Registry base URL
        #[arg(long, default_value = pkg::DEFAULT_REGISTRY_URL)]
        registry: String,
        /// API authentication bearer token
        #[arg(long)]
        token: Option<String>,
    },
}

fn expand_inputs(inputs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in inputs {
        if p.is_dir() {
            out.extend(verifier::collect_syn_files(p));
        } else {
            out.push(p.clone());
        }
    }
    out
}

fn parse_source_file(path: &Path) -> Result<Module, Box<dyn std::error::Error>> {
    let raw = fs::read(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    let source = String::from_utf8(raw)
        .map_err(|e| format!("SYN001: Invalid UTF-8 in {}: {}", path.display(), e))?;
    let module_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Main");
    let tokens = Lexer::new(&source).tokenize()?;
    let mut module = SynvraParser::new(tokens).parse_module(module_name)?;
    module.source_dir = path.parent().map(|p| p.to_path_buf());
    Ok(module)
}

fn lower_high_level_decls(module: &mut Module) {
    for u in &module.ui_decls {
        if !module.types.iter().any(|t| t.name == u.name) {
            module.types.push(ui::lower_ui_decl_to_type(u));
        }
    }
    for n in &module.native_libs {
        if !module.types.iter().any(|t| t.name == n.alias) {
            module.types.push(native::lower_native_decl_to_type(n));
        }
    }
}

fn resolve_manifest_deps(
    inputs: &[PathBuf],
) -> Result<(Vec<PathBuf>, Option<PathBuf>), Box<dyn std::error::Error>> {
    let manifest_path = if Path::new(pkg::MANIFEST_FILENAME).exists() {
        Some(PathBuf::from(pkg::MANIFEST_FILENAME))
    } else if let Some(parent) = inputs.first().and_then(|p| p.parent()) {
        let p = parent.join(pkg::MANIFEST_FILENAME);
        if p.exists() { Some(p) } else { None }
    } else {
        None
    };

    let mut dep_paths = Vec::new();
    if let Some(ref mp) = manifest_path {
        let manifest = pkg::SynvraManifest::from_file(mp)
            .map_err(|e| format!("Invalid {}: {}", mp.display(), e))?;
        let cache = pkg::GlobalCache::new();
        let dep_sources = cache.resolve_dependencies(mp, &manifest)?;
        for (_qual_name, dep_path) in dep_sources {
            if !inputs.contains(&dep_path) && !dep_paths.contains(&dep_path) {
                dep_paths.push(dep_path);
            }
        }
    }
    Ok((dep_paths, manifest_path))
}

fn check_source_files_with_deps(
    user_paths: &[PathBuf],
    dep_paths: &[PathBuf],
    allow_unused_imports: bool,
) -> Result<(Vec<PathBuf>, Vec<Module>), Box<dyn std::error::Error>> {
    let mut all_paths = Vec::with_capacity(user_paths.len() + dep_paths.len());
    all_paths.extend(user_paths.iter().cloned());
    all_paths.extend(dep_paths.iter().cloned());
    let user_count = user_paths.len();

    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(8)
        .min(all_paths.len().max(1));

    let mut modules: Vec<Module> = if all_paths.len() > 1 && worker_count > 1 {
        let chunk_size = all_paths.len().div_ceil(worker_count);
        let parsed: Vec<Result<Module, String>> = std::thread::scope(|s| {
            let handles: Vec<_> = all_paths
                .chunks(chunk_size)
                .map(|chunk| {
                    s.spawn(move || {
                        let mut local = Vec::with_capacity(chunk.len());
                        for path in chunk {
                            local.push(
                                parse_source_file(path)
                                    .map(|mut m| {
                                        lower_high_level_decls(&mut m);
                                        m
                                    })
                                    .map_err(|e| e.to_string()),
                            );
                        }
                        local
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(all_paths.len());
            for h in handles {
                match h.join() {
                    Ok(chunk_res) => all.extend(chunk_res),
                    Err(_) => all.push(Err("Parser thread panicked".to_string())),
                }
            }
            all
        });
        let mut out = Vec::with_capacity(parsed.len());
        for res in parsed {
            out.push(res?);
        }
        out
    } else {
        let mut out = Vec::with_capacity(all_paths.len());
        for path in &all_paths {
            let mut m = parse_source_file(path)?;
            lower_high_level_decls(&mut m);
            out.push(m);
        }
        out
    };

    for m in modules.iter_mut().skip(user_count) {
        m.is_library = true;
    }

    // TRUE O(N) cross-module BorrowChecker via SharedModuleSymbols (includes local `synvra.kdl` deps!)
    let shared_symbols = SharedModuleSymbols::from_modules(&modules);
    for (idx, (path, m)) in all_paths.iter().zip(modules.iter()).enumerate() {
        let allow_unused = allow_unused_imports || idx >= user_count;
        let mut checker = BorrowChecker::with_shared_symbols(&shared_symbols, allow_unused);
        if let Err(errors) = checker.check_module(m) {
            let src_lines: Vec<String> = fs::read_to_string(path)
                .map(|s| s.lines().map(|l| l.to_string()).collect())
                .unwrap_or_default();
            for err in &errors {
                let line = verifier::locate_checker_error_line(&src_lines, err);
                eprintln!("Error ({}:{}): {}", path.display(), line, err);
            }
            return Err(format!("BorrowChecker failed with {} errors", errors.len()).into());
        }
    }
    Ok((all_paths, modules))
}

fn run_static_safety_gate(
    all_paths: &[PathBuf],
    modules: &[Module],
    is_native: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut safety_errs = verifier::check_parsed_modules_safety(all_paths, modules);
    if is_native {
        safety_errs.retain(|d| !d.code.starts_with("DEX"));
    }
    if !safety_errs.is_empty() {
        for d in &safety_errs {
            eprintln!("Error [{}] ({}:{}): {}", d.code, d.file, d.line, d.message);
        }
        return Err(format!(
            "Aborted: {} static safety error(s) detected",
            safety_errs.len()
        )
        .into());
    }
    Ok(())
}

fn rewrite_ident_calls_in_expr(expr: &mut ast::Expr, from: &str, to: &str) {
    use ast::Expr;
    match expr {
        Expr::Call { callee, args } => {
            match callee.as_mut() {
                Expr::Ident(n) if n == from => *n = to.to_string(),
                Expr::MemberAccess { object, member } if member == from => {
                    rewrite_ident_calls_in_expr(object, from, to);
                    *member = to.to_string();
                }
                other => rewrite_ident_calls_in_expr(other, from, to),
            }
            for a in args {
                rewrite_ident_calls_in_expr(a, from, to);
            }
        }
        Expr::SafeCall { object, args, .. } => {
            rewrite_ident_calls_in_expr(object, from, to);
            for a in args {
                rewrite_ident_calls_in_expr(a, from, to);
            }
        }
        Expr::Unary { expr: e, .. }
        | Expr::Cast { expr: e, .. }
        | Expr::SafeCast { expr: e, .. }
        | Expr::IsType { expr: e, .. }
        | Expr::MemberAccess { object: e, .. }
        | Expr::SafeMemberAccess { object: e, .. }
        | Expr::NewArray { size: e, .. }
        | Expr::Deref(e)
        | Expr::Borrow { expr: e, .. }
        | Expr::Old(e)
        | Expr::Await(e)
        | Expr::TryPropagate(e)
        | Expr::Comptime(e) => rewrite_ident_calls_in_expr(e, from, to),
        Expr::Binary { left, right, .. }
        | Expr::Logical { left, right, .. }
        | Expr::NullCoalesce { left, right }
        | Expr::ArrayAccess { array: left, index: right }
        | Expr::CatchError { expr: left, fallback: right, .. } => {
            rewrite_ident_calls_in_expr(left, from, to);
            rewrite_ident_calls_in_expr(right, from, to);
        }
        Expr::Ternary { cond, then_expr, else_expr } => {
            rewrite_ident_calls_in_expr(cond, from, to);
            rewrite_ident_calls_in_expr(then_expr, from, to);
            rewrite_ident_calls_in_expr(else_expr, from, to);
        }
        Expr::ArrayLit(items) => {
            for e in items {
                rewrite_ident_calls_in_expr(e, from, to);
            }
        }
        Expr::StringInterp(parts) => {
            for p in parts {
                if let ast::StringPart::Expr(e) = p {
                    rewrite_ident_calls_in_expr(e, from, to);
                }
            }
        }
        _ => {}
    }
}

fn rewrite_ident_calls_in_stmts(stmts: &mut [Stmt], from: &str, to: &str) {
    for s in stmts {
        match s {
            Stmt::Assign { value, .. }
            | Stmt::Destructure { value, .. }
            | Stmt::Expr(value)
            | Stmt::Throw(value)
            | Stmt::ContractAssert { cond: value, .. } => {
                rewrite_ident_calls_in_expr(value, from, to);
            }
            Stmt::MemberAssign { object, value, .. } => {
                rewrite_ident_calls_in_expr(object, from, to);
                rewrite_ident_calls_in_expr(value, from, to);
            }
            Stmt::ArrayAssign { array, index, value } => {
                rewrite_ident_calls_in_expr(array, from, to);
                rewrite_ident_calls_in_expr(index, from, to);
                rewrite_ident_calls_in_expr(value, from, to);
            }
            Stmt::Return(Some(e)) => rewrite_ident_calls_in_expr(e, from, to),
            Stmt::If { cond, then_branch, else_branch } => {
                rewrite_ident_calls_in_expr(cond, from, to);
                rewrite_ident_calls_in_stmts(then_branch, from, to);
                if let Some(eb) = else_branch {
                    rewrite_ident_calls_in_stmts(eb, from, to);
                }
            }
            Stmt::IfChain { parts, then_branch, else_branch } => {
                for p in parts {
                    match p {
                        ast::IfCondPart::Expr(e) | ast::IfCondPart::Let { value: e, .. } => {
                            rewrite_ident_calls_in_expr(e, from, to);
                        }
                    }
                }
                rewrite_ident_calls_in_stmts(then_branch, from, to);
                if let Some(eb) = else_branch {
                    rewrite_ident_calls_in_stmts(eb, from, to);
                }
            }
            Stmt::While { cond, body } => {
                rewrite_ident_calls_in_expr(cond, from, to);
                rewrite_ident_calls_in_stmts(body, from, to);
            }
            Stmt::For { start, end, body, .. } => {
                rewrite_ident_calls_in_expr(start, from, to);
                rewrite_ident_calls_in_expr(end, from, to);
                rewrite_ident_calls_in_stmts(body, from, to);
            }
            Stmt::ForEach { iterable, body, .. } => {
                rewrite_ident_calls_in_expr(iterable, from, to);
                rewrite_ident_calls_in_stmts(body, from, to);
            }
            Stmt::Guard { cond, else_branch } => {
                rewrite_ident_calls_in_expr(cond, from, to);
                rewrite_ident_calls_in_stmts(else_branch, from, to);
            }
            Stmt::GuardLet { value, else_branch, .. } => {
                rewrite_ident_calls_in_expr(value, from, to);
                rewrite_ident_calls_in_stmts(else_branch, from, to);
            }
            Stmt::Lock { obj, body } => {
                rewrite_ident_calls_in_expr(obj, from, to);
                rewrite_ident_calls_in_stmts(body, from, to);
            }
            Stmt::With { target, body } => {
                rewrite_ident_calls_in_expr(target, from, to);
                rewrite_ident_calls_in_stmts(body, from, to);
            }
            Stmt::Arena { body, .. } | Stmt::Block(body) | Stmt::ComptimeFor { body, .. } => {
                rewrite_ident_calls_in_stmts(body, from, to);
            }
            Stmt::TryCatch { try_body, catch_body, .. } => {
                rewrite_ident_calls_in_stmts(try_body, from, to);
                rewrite_ident_calls_in_stmts(catch_body, from, to);
            }
            Stmt::Defer(inner) | Stmt::ErrDefer(inner) => {
                rewrite_ident_calls_in_stmts(std::slice::from_mut(inner.as_mut()), from, to);
            }
            Stmt::ExhaustiveWhen { subject, desugared, .. } => {
                rewrite_ident_calls_in_expr(subject, from, to);
                rewrite_ident_calls_in_stmts(std::slice::from_mut(desugared.as_mut()), from, to);
            }
            _ => {}
        }
    }
}

fn rewrite_main_calls_in_module(m: &mut Module, to: &str) {
    for g in &mut m.globals {
        rewrite_ident_calls_in_expr(&mut g.value, "main", to);
    }
    rewrite_ident_calls_in_stmts(&mut m.init_stmts, "main", to);
    for f in &mut m.functions {
        rewrite_ident_calls_in_stmts(&mut f.body, "main", to);
    }
    for t in &mut m.types {
        for meth in &mut t.methods {
            rewrite_ident_calls_in_stmts(&mut meth.body, "main", to);
        }
    }
}

fn run_dex_with_dalvikvm(dex_path: &Path, entry_class: &str) -> Result<std::process::Output, String> {
    for bin in ["dalvikvm", "dalvikvm64", "/apex/com.android.art/bin/dalvikvm64"] {
        if let Ok(out) = std::process::Command::new(bin)
            .arg("-cp")
            .arg(dex_path)
            .arg(entry_class)
            .output()
        {
            return Ok(out);
        }
    }
    Err("dalvikvm / dalvikvm64 not found in PATH or /apex/com.android.art/bin".to_string())
}

fn write_bundle_package(
    output: &Path,
    dex_bytes: &[u8],
    modules: &[Module],
) -> Result<usize, Box<dyn std::error::Error>> {
    // Pre-validate every referenced native library exists (NEVER silently omit missing .so!)
    let mut resolved_libs: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_entry_names: HashSet<String> = HashSet::new();
    let mut seen_canon_paths: HashSet<PathBuf> = HashSet::new();

    for m in modules {
        for lib in &m.native_libs {
            let Some(resolved) = native::resolve_native_lib_path(&lib.lib_path, m.source_dir.as_deref()) else {
                return Err(format!(
                    "FFI005: Native library '{}' (alias '{}') not found on disk for --target bundle",
                    lib.lib_path, lib.alias
                )
                .into());
            };
            let canon = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
            if !seen_canon_paths.insert(canon) {
                continue;
            }
            let fname = resolved
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("libnative.so");
            // Preserve parent directory/ABI or alias to avoid overwriting two different `libfoo.so`!
            let mut entry_name = if let Some(parent_name) = resolved
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
            {
                if parent_name != "libs" && !parent_name.is_empty() && parent_name != "." {
                    format!("libs/{}/{}", parent_name, fname)
                } else {
                    format!("libs/{}", fname)
                }
            } else {
                format!("libs/{}", fname)
            };
            if !seen_entry_names.insert(entry_name.clone()) {
                entry_name = format!("libs/{}_{}", lib.alias, fname);
                seen_entry_names.insert(entry_name.clone());
            }
            resolved_libs.push((entry_name, resolved));
        }
    }

    let file = fs::File::create(output)?;
    let mut zip_writer = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    zip_writer.start_file("classes.dex", opts)?;
    zip_writer.write_all(dex_bytes)?;

    let mut native_count = 0usize;
    for (entry_name, resolved) in resolved_libs {
        let bytes = fs::read(&resolved)?;
        zip_writer.start_file(&entry_name, opts)?;
        zip_writer.write_all(&bytes)?;
        native_count += 1;
    }

    let manifest = format!(
        "{{\n  \"compiler\": \"synvra\",\n  \"version\": \"{}\",\n  \"dex_bytes\": {},\n  \"native_libs\": {}\n}}\n",
        updater::CURRENT_VERSION,
        dex_bytes.len(),
        native_count
    );
    zip_writer.start_file("synvra-manifest.json", opts)?;
    zip_writer.write_all(manifest.as_bytes())?;
    zip_writer.finish()?;
    Ok(native_count)
}

// ============================================================================
// Bulletproof Per-Output Incremental Build Cache (Tracks files, embeds, missing .so, & output integrity)
// ============================================================================

struct BuildCacheKey<'a> {
    output: &'a Path,
    target: &'a str,
    triple: Option<&'a str>,
    class_name: &'a str,
    contracts: &'a str,
    allow_unused_imports: bool,
    inputs: &'a [PathBuf],
    cli_stubs: &'a [PathBuf],
}

impl<'a> BuildCacheKey<'a> {
    fn cache_file_path(&self) -> PathBuf {
        let abs_out = fs::canonicalize(self.output).unwrap_or_else(|_| {
            std::env::current_dir()
                .map(|d| d.join(self.output))
                .unwrap_or_else(|_| self.output.to_path_buf())
        });
        let key_hash = verifier::fnv1a_64(abs_out.to_string_lossy().as_bytes());
        PathBuf::from(".synvra_cache").join(format!("build_{:016x}.cache", key_hash))
    }

    fn meta_fingerprint(&self) -> String {
        let mut buf = String::new();
        buf.push_str("cache2|v=");
        if let Some(dir) = self.inputs.first().and_then(|p| p.parent()) {
            buf.push(if dir.join(pkg::MANIFEST_FILENAME).exists() {
                '1'
            } else {
                '0'
            });
        }
        buf.push_str(updater::CURRENT_VERSION);
        buf.push_str("|t=");
        buf.push_str(&self.target.to_ascii_lowercase());
        buf.push_str("|tr=");
        buf.push_str(self.triple.unwrap_or(""));
        buf.push_str("|cn=");
        buf.push_str(self.class_name);
        buf.push_str("|ct=");
        buf.push_str(&self.contracts.to_ascii_lowercase());
        buf.push_str("|ui=");
        buf.push_str(if self.allow_unused_imports { "1" } else { "0" });

        let mut sorted_inputs: Vec<String> = self
            .inputs
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        sorted_inputs.sort();
        buf.push_str("|in=");
        buf.push_str(&sorted_inputs.join(";"));

        let mut sorted_stubs: Vec<String> = self
            .cli_stubs
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        sorted_stubs.sort();
        buf.push_str("|st=");
        buf.push_str(&sorted_stubs.join(";"));

        for extra in ["android.jar", "libs/android.jar", pkg::MANIFEST_FILENAME] {
            let p = Path::new(extra);
            buf.push_str("|x=");
            buf.push_str(extra);
            buf.push(':');
            buf.push(if p.exists() { '1' } else { '0' });
        }

        format!("{:016x}", verifier::fnv1a_64(buf.as_bytes()))
    }

    fn is_up_to_date(&self) -> bool {
        if !self.output.exists() {
            return false;
        }
        let cache_path = self.cache_file_path();
        let Ok(txt) = fs::read_to_string(&cache_path) else {
            return false;
        };
        let expected_meta = self.meta_fingerprint();
        let mut cached_meta: Option<&str> = None;
        let mut cached_out: Option<&str> = None;
        let mut tracked_files: Vec<(&str, &str)> = Vec::new();
        let mut watched_missing: Vec<&str> = Vec::new();

        for line in txt.lines() {
            if let Some(m) = line.strip_prefix("meta ") {
                cached_meta = Some(m.trim());
            } else if let Some(o) = line.strip_prefix("out ") {
                cached_out = Some(o.trim());
            } else if let Some(rest) = line.strip_prefix("file ") {
                if let Some((h, p)) = rest.split_once(' ') {
                    tracked_files.push((h.trim(), p.trim()));
                }
            } else if let Some(mp) = line.strip_prefix("missing ") {
                watched_missing.push(mp.trim());
            }
        }

        if cached_meta != Some(expected_meta.as_str()) {
            return false;
        }
        let Some(expected_out_hash) = cached_out else {
            return false;
        };
        let Ok(out_bytes) = fs::read(self.output) else {
            return false;
        };
        let actual_out_hash = format!("{:016x}", verifier::fnv1a_64(&out_bytes));
        if actual_out_hash != expected_out_hash {
            return false;
        }
        if tracked_files.is_empty() {
            return false;
        }

        // If a previously-absent .so or asset now exists, invalidate immediately!
        for mp in watched_missing {
            if Path::new(mp).exists() {
                return false;
            }
        }

        for (expected_hash, path_str) in tracked_files {
            let Ok(bytes) = fs::read(path_str) else {
                return false;
            };
            let actual_hash = format!("{:016x}", verifier::fnv1a_64(&bytes));
            if actual_hash != expected_hash {
                return false;
            }
        }
        true
    }

    fn write_entry(&self, tracked_paths: &[PathBuf], missing_paths: &[PathBuf]) {
        let Ok(out_bytes) = fs::read(self.output) else {
            return;
        };
        let out_hash = format!("{:016x}", verifier::fnv1a_64(&out_bytes));
        let mut unique: BTreeSet<PathBuf> = BTreeSet::new();
        for p in self.inputs {
            unique.insert(p.clone());
        }
        for p in self.cli_stubs {
            if p.exists() {
                unique.insert(p.clone());
            }
        }
        for p in tracked_paths {
            if p.exists() {
                unique.insert(p.clone());
            }
        }
        for extra in ["android.jar", "libs/android.jar", pkg::MANIFEST_FILENAME] {
            let p = PathBuf::from(extra);
            if p.exists() {
                unique.insert(p);
            }
        }

        let mut content = String::new();
        content.push_str(&format!("meta {}\n", self.meta_fingerprint()));
        content.push_str(&format!("target {}\n", self.target));
        content.push_str(&format!("output {}\n", self.output.display()));
        content.push_str(&format!("out {}\n", out_hash));
        for p in unique {
            if let Ok(bytes) = fs::read(&p) {
                let h = format!("{:016x}", verifier::fnv1a_64(&bytes));
                content.push_str(&format!("file {} {}\n", h, p.display()));
            }
        }
        let mut unique_missing: BTreeSet<PathBuf> = BTreeSet::new();
        for mp in missing_paths {
            if !mp.exists() {
                unique_missing.insert(mp.clone());
            }
        }
        for mp in unique_missing {
            content.push_str(&format!("missing {}\n", mp.display()));
        }

        let cache_path = self.cache_file_path();
        if let Some(parent) = cache_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(cache_path, content);
    }
}

fn collect_all_tracked_deps(
    modules: &[Module],
    all_stubs: &[PathBuf],
    dep_paths: &[PathBuf],
    manifest_path: Option<&Path>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut tracked = Vec::new();
    let mut missing = Vec::new();
    tracked.extend(all_stubs.iter().cloned());
    tracked.extend(dep_paths.iter().cloned());
    if let Some(mp) = manifest_path {
        tracked.push(mp.to_path_buf());
    }
    for m in modules {
        for ep in verifier::collect_embed_paths(m, m.source_dir.as_deref()) {
            if ep.exists() {
                tracked.push(ep);
            } else {
                missing.push(ep);
            }
        }
        for lib in &m.native_libs {
            if let Some(resolved) = native::resolve_native_lib_path(&lib.lib_path, m.source_dir.as_deref()) {
                tracked.push(resolved);
            } else {
                missing.push(PathBuf::from(&lib.lib_path));
                if let Some(dir) = m.source_dir.as_deref() {
                    missing.push(dir.join(&lib.lib_path));
                }
            }
        }
    }
    (tracked, missing)
}

fn make_test_fn(name: String, body: Vec<Stmt>) -> FunctionDef {
    FunctionDef {
        name,
        receiver: None,
        params: vec![],
        return_type: ast::Type::Void,
        is_async: false,
        is_static: true,
        is_inline: false,
        takes_self: false,
        consumes_self: false,
        preconditions: vec![],
        postconditions: vec![],
        body,
        thread_affinity: None,
        deleted_reason: None,
        deprecated_reason: None,
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Build {
            inputs,
            output,
            target,
            triple,
            class_name,
            stubs,
            contracts,
            allow_unused_imports,
            incremental,
        } => {
            let start = std::time::Instant::now();
            let build_target = parse_build_target(&target)?;
            let inputs = expand_inputs(&inputs);
            if inputs.is_empty() {
                return Err("No .syn / .synvra input files found".into());
            }

            let cache_key = BuildCacheKey {
                output: &output,
                target: &target,
                triple: triple.as_deref(),
                class_name: &class_name,
                contracts: &contracts,
                allow_unused_imports,
                inputs: &inputs,
                cli_stubs: &stubs,
            };

            if incremental && cache_key.is_up_to_date() {
                let label = if inputs.len() == 1 {
                    inputs[0].display().to_string()
                } else {
                    format!("{} file(s)", inputs.len())
                };
                println!(
                    "[incremental] Up-to-date: {} -> {} (verified in {:.2?})",
                    label,
                    output.display(),
                    start.elapsed()
                );
                return Ok(());
            }

            let contract_policy = parse_contract_policy(&contracts)?;
            let (dep_paths, manifest_path) = resolve_manifest_deps(&inputs)?;
            let (all_paths, modules) =
                check_source_files_with_deps(&inputs, &dep_paths, allow_unused_imports)?;

            // Build/Verify static safety parity (zero-reparse O(N) check with lazy exact line numbers!)
            run_static_safety_gate(&all_paths, &modules, build_target == BuildTarget::Native)?;

            // Run instant UI verification before codegen so UI bugs never silently slip into DEX/Native
            let known_fns = ui::collect_known_functions(&modules);
            let known_fn_sigs = ui::collect_known_function_sigs(&modules);
            let known_ui_targets = ui::collect_known_ui_targets(&modules);
            let mut ui_errors = 0usize;
            for (path, m) in inputs.iter().zip(modules.iter()) {
                for ud in ui::verify_module_ui_with_sigs(m, &known_fns, &known_fn_sigs, &known_ui_targets) {
                    if ud.severity == ui::UiSeverity::Error {
                        eprintln!(
                            "UI Error [{}] ({}:{}:{}): {}",
                            ud.code,
                            path.display(),
                            ud.line,
                            ud.col,
                            ud.message
                        );
                        if let Some(ref h) = ud.hint {
                            eprintln!("  hint: {}", h);
                        }
                        ui_errors += 1;
                    }
                }
            }
            if ui_errors > 0 {
                return Err(format!("Build aborted: {} UI error(s) detected", ui_errors).into());
            }

            // Native AOT standalone executable target (`--target native`)
            if build_target == BuildTarget::Native {
                native_aot::compile_native_executable(
                    &modules,
                    &output,
                    triple.as_deref(),
                    contract_policy,
                    true,
                )?;
                if incremental {
                    let (tracked, missing) =
                        collect_all_tracked_deps(&modules, &stubs, &dep_paths, manifest_path.as_deref());
                    cache_key.write_entry(&tracked, &missing);
                }
                println!(
                    "Compiled {} -> native executable {} in {:.2?}",
                    inputs.len(),
                    output.display(),
                    start.elapsed()
                );
                return Ok(());
            }

            let mut all_stubs = stubs.clone();
            for (path, m) in inputs.iter().zip(modules.iter()) {
                for hint in &m.stub_hints {
                    let p = Path::new(hint);
                    let resolved = if p.exists() {
                        p.to_path_buf()
                    } else if let Some(parent) = path.parent() {
                        parent.join(p)
                    } else {
                        p.to_path_buf()
                    };
                    if resolved.exists() && !all_stubs.contains(&resolved) {
                        all_stubs.push(resolved);
                    }
                }
            }

            let sdk = SdkIndex::load_with_stubs(&all_stubs);
            let codegen = Codegen::with_sdk_and_contracts(&class_name, sdk, contract_policy);
            let dex_builder = codegen.compile_modules(&modules)?;
            let dex_bytes = dex_builder.build()?;

            if build_target == BuildTarget::Bundle {
                let bundled_libs = write_bundle_package(&output, &dex_bytes, &modules)?;
                println!(
                    "Bundled {} -> {} (DEX {} bytes, {} native .so lib(s)) in {:.2?}",
                    inputs.len(),
                    output.display(),
                    dex_bytes.len(),
                    bundled_libs,
                    start.elapsed()
                );
            } else {
                fs::write(&output, &dex_bytes)?;
                let label = if inputs.len() == 1 {
                    inputs[0].display().to_string()
                } else {
                    format!("{} file(s)", inputs.len())
                };
                println!(
                    "Compiled {} -> {} ({} bytes) in {:.2?}",
                    label,
                    output.display(),
                    dex_bytes.len(),
                    start.elapsed()
                );
            }

            if incremental {
                let (tracked, missing) = collect_all_tracked_deps(
                    &modules,
                    &all_stubs,
                    &dep_paths,
                    manifest_path.as_deref(),
                );
                cache_key.write_entry(&tracked, &missing);
            }
        }
        Commands::Verify {
            inputs,
            stubs,
            allow_unused_imports,
            json,
            strict,
            no_preview,
            target,
            all_targets,
            profile,
        } => {
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found to verify".into());
            }
            let opts = verifier::VerifyOptions {
                allow_unused_imports,
                strict,
                no_preview,
                target,
                all_targets,
                profile,
            };
            let mut expanded = expanded;
            for path in [
                PathBuf::from(pkg::MANIFEST_FILENAME),
                expanded[0]
                    .parent()
                    .unwrap_or(Path::new("."))
                    .join(pkg::MANIFEST_FILENAME),
            ] {
                if path.exists() {
                    for (_, dep) in
                        pkg::GlobalCache::new().resolve_dependencies(&path, &pkg::SynvraManifest::from_file(&path)?)?
                    {
                        if !expanded.contains(&dep) {
                            expanded.push(dep);
                        }
                    }
                    break;
                }
            }
            let mut report = verifier::verify_files(&expanded, &stubs, &opts);
            let workspace_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            if let Err(e) = report.write_live_artifacts(&workspace_root, no_preview) {
                eprintln!("[synvra verify warning] {}", e);
            }

            if json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.render_human(profile));
            }
            if !report.is_ok() {
                return Err(format!(
                    "Verification failed with {} error(s), {} warning(s)",
                    report.error_count(),
                    report.warning_count()
                )
                .into());
            }
        }
        Commands::Preview {
            inputs,
            format,
            output,
        } => {
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found to preview".into());
            }
            let opts = verifier::VerifyOptions {
                allow_unused_imports: true,
                strict: false,
                no_preview: true,
                target: None,
                all_targets: false,
                profile: false,
            };
            let report = verifier::verify_files(&expanded, &[], &opts);

            let syntax_errors: Vec<_> = report
                .diagnostics
                .iter()
                .filter(|d| d.code == "SYN001" || d.category == "syntax")
                .collect();
            if !syntax_errors.is_empty() {
                for d in &syntax_errors {
                    eprintln!("[ERROR {}] {}:{}:{} — {}", d.code, d.file, d.line, d.col, d.message);
                }
                return Err(format!(
                    "Preview aborted: {} syntax error(s) in input",
                    syntax_errors.len()
                )
                .into());
            }

            let err_ids = verifier::collect_error_widget_ids(&report.diagnostics);
            let trees = report.previews;
            if trees.is_empty() && !format.eq_ignore_ascii_case("json") {
                println!("No panel, menu, screen, dialog, or component declarations found.");
                return Ok(());
            }

            match format.to_ascii_lowercase().as_str() {
                "json" => {
                    let text = ui::render_json_preview(&trees);
                    if let Some(out_path) = output {
                        fs::write(&out_path, &text)?;
                        println!("Wrote JSON preview -> {}", out_path.display());
                    } else {
                        println!("{}", text);
                    }
                }
                "svg" => {
                    let svg = ui::render::render_svg_preview(&trees, &err_ids);
                    if let Some(out_path) = output {
                        fs::write(&out_path, &svg)?;
                        println!(
                            "Wrote SVG screenshot ({} panel(s)) -> {} ({} bytes)",
                            trees.len(),
                            out_path.display(),
                            svg.len()
                        );
                    } else {
                        println!("{}", svg);
                    }
                }
                "png" => {
                    let png = ui::render::render_png_screenshot(&trees, &err_ids);
                    if png.is_empty() {
                        return Err("PNG exceeds 64 megapixels".into());
                    }
                    let out_path = output.unwrap_or_else(|| PathBuf::from("preview.png"));
                    fs::write(&out_path, &png)?;
                    println!(
                        "Wrote PNG screenshot ({} panel(s)) -> {} ({} bytes)",
                        trees.len(),
                        out_path.display(),
                        png.len()
                    );
                }
                _ => {
                    let mut rendered = String::new();
                    for t in &trees {
                        rendered.push_str(&ui::render_ascii_preview(t));
                        rendered.push('\n');
                    }
                    if let Some(out_path) = output {
                        fs::write(&out_path, &rendered)?;
                        println!("Wrote ASCII preview -> {}", out_path.display());
                    } else {
                        print!("{}", rendered);
                    }
                }
            }
        }
        Commands::UiTest {
            inputs,
            actions,
            devices,
            random_actions,
            seed,
            json,
        } => {
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found for UI simulation".into());
            }
            let (dep_paths, _) = resolve_manifest_deps(&expanded)?;
            let mut modules = Vec::new();
            for p in expanded.iter().chain(dep_paths.iter()) {
                modules.push(parse_source_file(p)?);
            }

            let profiles: Vec<(&str, Option<(i32, i32)>)> = if devices.eq_ignore_ascii_case("all") {
                vec![
                    ("phone", Some((360, 800))),
                    ("tablet", Some((768, 1024))),
                    ("landscape", Some((800, 360))),
                ]
            } else {
                vec![("default", None)]
            };

            let mut reports = Vec::with_capacity(profiles.len());
            let mut total_failed = 0usize;
            for (dev_label, vp) in profiles {
                let sim = if let Some(rcount) = random_actions {
                    ui::sim::run_ui_simulation_random(&modules, rcount, seed, dev_label, vp)
                } else {
                    ui::sim::run_ui_simulation(&modules, &actions, dev_label, vp)
                };
                total_failed += sim.failed;
                reports.push(sim);
            }

            if json {
                if reports.len() == 1 {
                    println!("{}", reports[0].to_json());
                } else {
                    let items: Vec<String> = reports.iter().map(|r| r.to_json()).collect();
                    println!("[\n{}\n]", items.join(",\n"));
                }
            } else {
                for r in &reports {
                    print!("{}", r.render_human());
                }
            }

            if total_failed > 0 {
                return Err(format!("UI simulation failed: {} action(s) failed", total_failed).into());
            }
        }
        Commands::Fix {
            inputs,
            write,
            json,
        } => {
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found to fix".into());
            }
            let mut total_fixes = 0usize;
            let mut json_entries = Vec::new();

            for p in &expanded {
                let raw = fs::read(p)?;
                let src = String::from_utf8(raw)
                    .map_err(|e| format!("SYN001: Invalid UTF-8 in {}: {}", p.display(), e))?;
                let (fixed, edits) = ui::sim::auto_fix_source(&src);
                total_fixes += edits.len();

                if json {
                    for ed in &edits {
                        json_entries.push(format!(
                            "  {{\"file\": \"{}\", \"line\": {}, \"col\": {}, \"old\": \"{}\", \"new\": \"{}\", \"reason\": \"{}\"}}",
                            ui::escape_json(&p.display().to_string()),
                            ed.line,
                            ed.col,
                            ui::escape_json(&ed.old_text),
                            ui::escape_json(&ed.new_text),
                            ui::escape_json(&ed.reason)
                        ));
                    }
                } else if edits.is_empty() {
                    println!("No auto-fixes needed for {}", p.display());
                } else {
                    for ed in &edits {
                        println!(
                            "[fix] {}:{}:{}: {}",
                            p.display(),
                            ed.line,
                            ed.col,
                            ed.reason
                        );
                    }
                    if write {
                        println!("Applied {} fix(es) to {}", edits.len(), p.display());
                    } else {
                        println!(
                            "Dry-run: pass `--write` to apply {} fix(es) to {}",
                            edits.len(),
                            p.display()
                        );
                    }
                }

                if write && !edits.is_empty() {
                    fs::write(p, fixed)?;
                }
            }

            if json {
                println!("[\n{}\n]", json_entries.join(",\n"));
            }

            if write {
                let opts = verifier::VerifyOptions {
                    allow_unused_imports: true,
                    strict: false,
                    no_preview: false,
                    target: None,
                    all_targets: false,
                    profile: false,
                };
                let mut report = verifier::verify_files(&expanded, &[], &opts);
                let workspace_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                if let Err(e) = report.write_live_artifacts(&workspace_root, false) {
                    eprintln!("[synvra fix warning] {}", e);
                }
                if !json && total_fixes > 0 {
                    print!("{}", report.render_human(false));
                }
                if !report.is_ok() {
                    return Err(format!(
                        "Auto-fix completed ({} edit(s)), but {} error(s) still remain",
                        total_fixes,
                        report.error_count()
                    )
                    .into());
                }
            }
        }
        Commands::Run { inputs, contracts } => {
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found to run".into());
            }
            let contract_policy = parse_contract_policy(&contracts)?;
            // Unified project loading: resolves `synvra.kdl` deps AND runs full static safety gate (Fixes #8 & #10!)
            let (dep_paths, _) = resolve_manifest_deps(&expanded)?;
            let (all_paths, modules) = check_source_files_with_deps(&expanded, &dep_paths, true)?;
            run_static_safety_gate(&all_paths, &modules, true)?;
            let tmp_bin = std::env::temp_dir().join(format!(
                "synvra_run_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0)
            ));
            native_aot::compile_native_executable(&modules, &tmp_bin, None, contract_policy, true)?;
            let status = std::process::Command::new(&tmp_bin).status()?;
            let _ = fs::remove_file(&tmp_bin);
            if !status.success() {
                return Err(format!("Synvra native program exited with status {}", status).into());
            }
        }
        Commands::Watch {
            dir,
            stubs,
            allow_unused_imports,
            strict,
            no_preview,
        } => {
            let opts = verifier::VerifyOptions {
                allow_unused_imports,
                strict,
                no_preview,
                target: None,
                all_targets: false,
                profile: false,
            };
            verifier::watch_directory(&dir, &stubs, &opts)?;
        }
        Commands::Test {
            inputs,
            stubs,
            filter,
            contracts,
            require_execution,
            allow_compile_only,
            differential,
            differential_ui,
        } => {
            let contract_policy = parse_contract_policy(&contracts)?;
            let start = std::time::Instant::now();
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found for test".into());
            }

            let mut all_stubs = stubs.clone();
            if let Ok(env_stubs) = std::env::var("SYNVRA_STUBS") {
                for s in env_stubs.split(';') {
                    let p = PathBuf::from(s.trim());
                    if p.exists() && !all_stubs.contains(&p) {
                        all_stubs.push(p);
                    }
                }
            }

            // Unified project loading: resolves `synvra.kdl` deps AND runs static safety checks (Fixes #9!)
            let (dep_paths, _) = resolve_manifest_deps(&expanded)?;
            let (all_paths, all_modules) = check_source_files_with_deps(&expanded, &dep_paths, true)?;
            run_static_safety_gate(&all_paths, &all_modules, false)?;

            let mut selected_tests: Vec<(usize, String, Vec<Stmt>)> = Vec::new();
            for (mod_idx, module) in all_modules.iter().enumerate() {
                if module.is_library {
                    continue;
                }
                for test in &module.tests {
                    if let Some(ref f) = filter {
                        if !test.name.contains(f) {
                            continue;
                        }
                    }
                    selected_tests.push((mod_idx, test.name.clone(), test.body.clone()));
                }
            }

            if selected_tests.is_empty() {
                if differential || differential_ui || require_execution {
                    return Err("No tests selected for execution".into());
                }
                println!("No test blocks found in specified input(s).");
                return Ok(());
            }

            let mut passed_tests = 0usize;
            let mut failed_tests = 0usize;
            let mut compile_only_tests = 0usize;
            // One executable, one fresh process per test. stdout is solely user data.
            // When renaming user `main()` -> `__synvra_orig_user_main`, rewrite ALL calls to `main()` too (Fixes #11!)
            let mut modules = all_modules;
            let mut renamed_main = false;
            for m in &mut modules {
                for f in &mut m.functions {
                    if f.name == "main" {
                        f.name = "__synvra_orig_user_main".into();
                        renamed_main = true;
                    }
                }
            }
            if renamed_main {
                for m in &mut modules {
                    rewrite_main_calls_in_module(m, "__synvra_orig_user_main");
                }
                for (_, _, body) in &mut selected_tests {
                    rewrite_ident_calls_in_stmts(body, "main", "__synvra_orig_user_main");
                }
            }
            for (i, (owner, _, body)) in selected_tests.iter().enumerate() {
                modules[*owner]
                    .functions
                    .push(make_test_fn(format!("__synvra_test_{i}"), body.clone()));
            }
            let codegen = || {
                Codegen::with_sdk_and_contracts("TestRunner", SdkIndex::load_with_stubs(&all_stubs), contract_policy)
            };
            if !differential {
                codegen().compile_modules(&modules)?.build()?;
            }
            struct TestFiles(PathBuf);
            impl Drop for TestFiles {
                fn drop(&mut self) {
                    let _ = fs::remove_dir_all(&self.0);
                }
            }
            let dir = std::env::temp_dir().join(format!(
                "synvra_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
            ));
            fs::create_dir(&dir)?;
            let workspace = TestFiles(dir);
            let bin = workspace.0.join("runner");
            native_aot::compile_native_executable_ex(
                &modules,
                &bin,
                None,
                contract_policy,
                false,
                selected_tests.len(),
            )?;
            for (idx, (owner, name, body)) in selected_tests.iter().enumerate() {
                print!("test \"{name}\" ... ");
                let output = std::process::Command::new(&bin).arg(idx.to_string()).output()?;
                let passed = output.status.code() == Some(76);
                let err = String::from_utf8_lossy(&output.stderr);
                if differential {
                    let cg = codegen();
                    let entry = cg
                        .compute_module_internal_name(
                            &modules[*owner],
                            modules.iter().filter(|m| !m.is_library).count() <= 1,
                        )
                        .replace("/", ".");
                    modules[*owner]
                        .functions
                        .push(make_test_fn("main".into(), body.clone()));
                    let dex = cg.compile_modules(&modules)?.build()?;
                    modules[*owner].functions.pop();
                    let path = workspace.0.join(format!("test_{idx}.dex"));
                    fs::write(&path, dex)?;
                    let mut permissions = fs::metadata(&path)?.permissions();
                    permissions.set_readonly(true);
                    fs::set_permissions(&path, permissions)?;
                    let other = run_dex_with_dalvikvm(&path, &entry)
                        .map_err(|e| format!("--differential requires dalvikvm: {e}"))?;
                    if other.stdout != output.stdout || other.status.success() != passed {
                        println!(
                            "FAILED (DEX {}, AOT passed={}, stdout equal={}, DEX stderr={}, AOT stderr={})",
                            other.status,
                            passed,
                            other.stdout == output.stdout,
                            String::from_utf8_lossy(&other.stderr),
                            err.trim()
                        );
                        failed_tests += 1;
                        continue;
                    }
                }
                if differential_ui {
                    let (ui_ok, ui_stdout, ui_err) =
                        ui::sim::run_differential_function(&modules, &format!("__synvra_test_{idx}"));
                    let aot_stdout = String::from_utf8_lossy(&output.stdout);
                    if ui_ok != passed || ui_stdout != aot_stdout {
                        println!(
                            "FAILED (UI passed={} vs AOT passed={}, stdout equal={}, UI err={})",
                            ui_ok,
                            passed,
                            ui_stdout == aot_stdout,
                            ui_err.unwrap_or_default()
                        );
                        failed_tests += 1;
                        continue;
                    }
                }
                if passed {
                    passed_tests += 1;
                    println!("ok");
                } else if output.status.code() == Some(77) && err.starts_with(native_aot::INTERNAL_JVM_STUB_MARKER) {
                    compile_only_tests += 1;
                    println!("COMPILE_ONLY (JVM-only API)");
                } else {
                    failed_tests += 1;
                    println!("FAILED ({} {})", output.status, err.trim());
                }
            }

            // Fail by default on unexecuted COMPILE_ONLY tests unless `--allow-compile-only` is explicitly passed (Fixes #1!)
            let forbid_compile_only = !allow_compile_only || require_execution || differential || differential_ui;
            if failed_tests > 0 || (forbid_compile_only && compile_only_tests > 0) {
                println!(
                    "\ntest result: FAILED. {} passed; {} failed; {} compile-only (finished in {:.2?})",
                    passed_tests,
                    failed_tests,
                    compile_only_tests,
                    start.elapsed()
                );
                if failed_tests > 0 {
                    return Err(format!("{} test(s) failed", failed_tests).into());
                } else {
                    return Err(format!(
                        "TEST011: {} test(s) were compile-only (pass `--allow-compile-only` to permit unexecuted JVM-only tests)",
                        compile_only_tests
                    )
                    .into());
                }
            } else {
                println!(
                    "\ntest result: ok. {} passed; 0 failed; {} compile-only (finished in {:.2?})",
                    passed_tests,
                    compile_only_tests,
                    start.elapsed()
                );
            }
        }
        Commands::Check {
            inputs,
            contracts,
            allow_unused_imports,
            strict,
            json,
        } => {
            let _ = parse_contract_policy(&contracts)?;
            let mut expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found to check".into());
            }
            let (dep_paths, _) = resolve_manifest_deps(&expanded)?;
            for dep in dep_paths {
                if !expanded.contains(&dep) {
                    expanded.push(dep);
                }
            }
            let opts = verifier::VerifyOptions {
                allow_unused_imports,
                strict,
                no_preview: true,
                target: None,
                all_targets: false,
                profile: false,
            };
            let mut report = verifier::verify_files(&expanded, &[], &opts);
            let workspace_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            if let Err(e) = report.write_live_artifacts(&workspace_root, true) {
                eprintln!("[synvra check warning] {}", e);
            }
            if json {
                println!("{}", report.to_json());
            } else if !report.is_ok() {
                eprint!("{}", report.render_human(false));
            } else {
                print!("{}", report.render_human(false));
            }
            if !report.is_ok() {
                return Err(format!(
                    "Check failed with {} error(s), {} warning(s)",
                    report.error_count(),
                    report.warning_count()
                )
                .into());
            }
        }
        Commands::Explain { code } => {
            println!("{}", verifier::explain_code(&code));
        }
        Commands::Doctor => {
            print!("{}", verifier::run_doctor());
        }
        Commands::Cache { action } => match action {
            CacheCommands::Inspect => {
                let cache_dir = Path::new(".synvra_cache");
                if !cache_dir.exists() {
                    println!("No .synvra_cache directory found in current workspace.");
                } else {
                    let mut count = 0usize;
                    if let Ok(entries) = fs::read_dir(cache_dir) {
                        for e in entries.flatten() {
                            let p = e.path();
                            if let Ok(txt) = fs::read_to_string(&p) {
                                count += 1;
                                let mut target = "?";
                                let mut output = "?";
                                let mut files = 0usize;
                                let mut missing = 0usize;
                                for line in txt.lines() {
                                    if let Some(t) = line.strip_prefix("target ") { target = t.trim(); }
                                    else if let Some(o) = line.strip_prefix("output ") { output = o.trim(); }
                                    else if line.starts_with("file ") { files += 1; }
                                    else if line.starts_with("missing ") { missing += 1; }
                                }
                                println!(
                                    "  {} -> target={} output={} tracked_files={} missing_watched={}",
                                    p.display(),
                                    target,
                                    output,
                                    files,
                                    missing
                                );
                            }
                        }
                    }
                    println!("Total cache entries: {}", count);
                }
            }
            CacheCommands::Clear => {
                let cache_dir = Path::new(".synvra_cache");
                if cache_dir.exists() {
                    fs::remove_dir_all(cache_dir)?;
                    println!("Cleared .synvra_cache/");
                } else {
                    println!(".synvra_cache/ does not exist.");
                }
            }
        },
        Commands::Native { action } => match action {
            NativeCommands::Inspect { lib, filter } => {
                let info = native::inspect_elf_so(&lib)?;
                println!(
                    "ELF{}-bit {} — {} ({} exported symbols)",
                    info.bits,
                    info.arch,
                    lib.display(),
                    info.exported_symbols.len()
                );
                let mut syms: Vec<&String> = info.exported_symbols.iter().collect();
                syms.sort();
                for sym in syms {
                    if let Some(ref f) = filter {
                        if !sym.contains(f) {
                            continue;
                        }
                    }
                    println!("  {}", sym);
                }
            }
            NativeCommands::Build {
                source,
                output_dir,
                target,
            } => {
                let out = native::build_native_library(&source, &output_dir, target.as_deref())?;
                println!("Built native library -> {}", out.display());
            }
        },
        Commands::Stubs {
            input,
            output,
            filter,
        } => {
            let start = std::time::Instant::now();
            let count = export_sstub(&input, &filter, &output)?;
            println!(
                "Exported {} classes from {} -> {} in {:.2?}",
                count,
                input.display(),
                output.display(),
                start.elapsed()
            );
        }
        Commands::Pkg { action } => match action {
            PkgCommands::Init { lib, name } => {
                let manifest_path = Path::new(pkg::MANIFEST_FILENAME);
                if manifest_path.exists() {
                    return Err(format!("'{}' already exists in current directory", pkg::MANIFEST_FILENAME).into());
                }
                let manifest = if lib {
                    let pkg_name = name.unwrap_or_else(|| {
                        std::env::current_dir()
                            .ok()
                            .and_then(|d| d.file_name().map(|n| n.to_string_lossy().to_string()))
                            .unwrap_or_else(|| "my-lib".to_string())
                    });
                    pkg::SynvraManifest {
                        package: Some(pkg::PackageMeta {
                            name: pkg_name,
                            version: "0.1.0".to_string(),
                            authors: vec![],
                            description: None,
                            license: Some("MIT".to_string()),
                        }),
                        dependencies: vec![],
                    }
                } else {
                    pkg::SynvraManifest {
                        package: None,
                        dependencies: vec![],
                    }
                };

                fs::write(manifest_path, manifest.to_kdl_string())?;
                if lib {
                    println!("Initialized library manifest in {}", pkg::MANIFEST_FILENAME);
                } else {
                    println!("Initialized application manifest in {}", pkg::MANIFEST_FILENAME);
                }
            }
            PkgCommands::Add {
                name,
                version,
                git,
                branch,
                tag,
                rev,
                path,
            } => {
                let manifest_path = Path::new(pkg::MANIFEST_FILENAME);
                let mut manifest = if manifest_path.exists() {
                    pkg::SynvraManifest::from_file(manifest_path)?
                } else {
                    pkg::SynvraManifest {
                        package: None,
                        dependencies: vec![],
                    }
                };

                let source = if let Some(p) = path {
                    pkg::DependencySource::Path { path: p }
                } else if let Some(url) = git {
                    pkg::DependencySource::Git {
                        url,
                        branch,
                        tag,
                        rev,
                    }
                } else {
                    pkg::DependencySource::Registry {
                        version: version.unwrap_or_else(|| "*".to_string()),
                    }
                };

                if let Some(existing) = manifest.dependencies.iter_mut().find(|d| d.name == name) {
                    existing.source = source;
                } else {
                    manifest.dependencies.push(pkg::Dependency { name: name.clone(), source });
                }

                fs::write(manifest_path, manifest.to_kdl_string())?;
                println!("Added dependency '{}' to {}", name, pkg::MANIFEST_FILENAME);
            }
            PkgCommands::Install => {
                let manifest_path = Path::new(pkg::MANIFEST_FILENAME);
                if !manifest_path.exists() {
                    return Err(format!("'{}' not found in current directory", pkg::MANIFEST_FILENAME).into());
                }
                let manifest = pkg::SynvraManifest::from_file(manifest_path)?;
                let cache = pkg::GlobalCache::new();
                let sources = cache.resolve_dependencies(manifest_path, &manifest)?;
                println!(
                    "Installed {} dependency source(s) into global cache ({})",
                    sources.len(),
                    pkg::GlobalCache::default_dir().display()
                );
            }
            PkgCommands::Publish { registry, token } => {
                pkg::publish_package(&registry, token.as_deref(), Path::new("."))?;
            }
        },
        Commands::SelfUpdate => {
            updater::run_self_update()?;
        }
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let res = run();
    updater::maybe_print_update_banner();
    res
}
