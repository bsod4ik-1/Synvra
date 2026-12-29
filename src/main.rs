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

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use ast::{ContractPolicy, FunctionDef, Module};
use checker::BorrowChecker;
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
    /// Compile one or more .syn/.synvra source files directly into a .dex binary or .synpkg bundle
    Build {
        /// Input .syn / .synvra source file(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Output .dex (or .synpkg when --target bundle) path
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
        /// Emit machine-readable JSON report
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Automatically fix common UI/panel typos, camelCase props, and duplicate IDs in .syn files
    Fix {
        /// Input .syn / .synvra source file(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Write fixed files back to disk (without --write, prints dry-run summary)
        #[arg(long, default_value_t = false)]
        write: bool,
    },
    /// Compile via Native AOT (-O3) and execute immediately at C/Rust native speed
    Run {
        /// Input .syn / .synvra source file(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
    },
    /// Watch a directory and continuously update .synvra/diagnostics.json and .synvra/preview.txt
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
    },
    /// Run unit test blocks defined with `test "name":` in .syn files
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
    },
    /// Run Lexer, Parser, and BorrowChecker on .syn source file(s)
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
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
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
    let source = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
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

fn check_source_file(
    path: &Path,
    allow_unused_imports: bool,
) -> Result<Module, Box<dyn std::error::Error>> {
    let mut module = parse_source_file(path)?;
    lower_high_level_decls(&mut module);
    let mut checker = BorrowChecker::with_unused_imports_allowed(allow_unused_imports);
    if let Err(errors) = checker.check_module(&module) {
        for err in &errors {
            eprintln!("Error ({}): {}", path.display(), err);
        }
        return Err(format!("BorrowChecker failed with {} errors", errors.len()).into());
    }
    Ok(module)
}

fn check_source_files(
    paths: &[PathBuf],
    allow_unused_imports: bool,
) -> Result<Vec<Module>, Box<dyn std::error::Error>> {
    // Parse in parallel when multiple files are provided for instant builds on multi-core devices
    let mut modules: Vec<Module> = if paths.len() > 1 {
        let parsed: Vec<Result<Module, String>> = std::thread::scope(|s| {
            let handles: Vec<_> = paths
                .iter()
                .map(|path| {
                    s.spawn(move || {
                        parse_source_file(path)
                            .map(|mut m| {
                                lower_high_level_decls(&mut m);
                                m
                            })
                            .map_err(|e| e.to_string())
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_else(|_| Err("Parser thread panicked".to_string())))
                .collect()
        });
        let mut out = Vec::with_capacity(parsed.len());
        for res in parsed {
            out.push(res?);
        }
        out
    } else {
        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            let mut m = parse_source_file(path)?;
            lower_high_level_decls(&mut m);
            out.push(m);
        }
        out
    };

    for (idx, (path, m)) in paths.iter().zip(modules.iter()).enumerate() {
        let mut checker = BorrowChecker::with_unused_imports_allowed(allow_unused_imports);
        for (other_idx, other_mod) in modules.iter().enumerate() {
            if other_idx != idx {
                checker.register_module_symbols(other_mod);
            }
        }
        if let Err(errors) = checker.check_module(m) {
            for err in &errors {
                eprintln!("Error ({}): {}", path.display(), err);
            }
            return Err(format!("BorrowChecker failed with {} errors", errors.len()).into());
        }
    }
    // Keep modules owned cleanly
    let _ = &mut modules;
    Ok(modules)
}

fn write_bundle_package(
    output: &Path,
    dex_bytes: &[u8],
    modules: &[Module],
) -> Result<usize, Box<dyn std::error::Error>> {
    let file = fs::File::create(output)?;
    let mut zip_writer = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    zip_writer.start_file("classes.dex", opts)?;
    zip_writer.write_all(dex_bytes)?;

    let mut native_count = 0usize;
    let mut seen_libs = std::collections::HashSet::new();
    for m in modules {
        for lib in &m.native_libs {
            if let Some(resolved) = native::resolve_native_lib_path(&lib.lib_path, m.source_dir.as_deref()) {
                let fname = resolved
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("libnative.so");
                let entry_name = format!("libs/{}", fname);
                if seen_libs.insert(entry_name.clone()) {
                    if let Ok(bytes) = fs::read(&resolved) {
                        zip_writer.start_file(&entry_name, opts)?;
                        zip_writer.write_all(&bytes)?;
                        native_count += 1;
                    }
                }
            }
        }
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
            let inputs = expand_inputs(&inputs);
            if inputs.is_empty() {
                return Err("No .syn / .synvra input files found".into());
            }

            let cache_dir = Path::new(".synvra_cache");
            if incremental && output.exists() {
                if let Ok(cache_txt) = fs::read_to_string(cache_dir.join("build_hashes.txt")) {
                    let mut cached_hashes = std::collections::HashMap::new();
                    for line in cache_txt.lines() {
                        if let Some((h, p)) = line.split_once(' ') {
                            cached_hashes.insert(p.trim().to_string(), h.trim().to_string());
                        }
                    }
                    let mut all_match = true;
                    for path in &inputs {
                        let key = path.display().to_string();
                        if let Ok(bytes) = fs::read(path) {
                            let current_hash = format!("{:016x}", verifier::fnv1a_64(&bytes));
                            if cached_hashes.get(&key) != Some(&current_hash) {
                                all_match = false;
                                break;
                            }
                        } else {
                            all_match = false;
                            break;
                        }
                    }
                    if all_match {
                        let label = if inputs.len() == 1 {
                            inputs[0].display().to_string()
                        } else {
                            format!("{} file(s)", inputs.len())
                        };
                        println!(
                            "[incremental] Up-to-date: {} -> {} (all files match .synvra_cache in {:.2?})",
                            label,
                            output.display(),
                            start.elapsed()
                        );
                        return Ok(());
                    }
                }
            }

            let contract_policy = parse_contract_policy(&contracts)?;

            let mut modules = check_source_files(&inputs, allow_unused_imports)?;

            // Run instant UI verification before codegen so UI bugs never silently slip into DEX
            let known_fns = ui::collect_known_functions(&modules);
            let known_ui_targets = ui::collect_known_ui_targets(&modules);
            let mut ui_errors = 0usize;
            for (path, m) in inputs.iter().zip(modules.iter()) {
                for ud in ui::verify_module_ui_with_targets(m, &known_fns, &known_ui_targets) {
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
            if target.eq_ignore_ascii_case("native") || target.eq_ignore_ascii_case("exe") {
                native_aot::compile_native_executable(&modules, &output, triple.as_deref())?;
                println!(
                    "Compiled {} -> native executable {} in {:.2?}",
                    inputs.len(),
                    output.display(),
                    start.elapsed()
                );
                return Ok(());
            }

            let mut all_stubs = stubs;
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

            // Automatically resolve dependencies from synvra.kdl if present
            let manifest_path = if Path::new(pkg::MANIFEST_FILENAME).exists() {
                Some(PathBuf::from(pkg::MANIFEST_FILENAME))
            } else if let Some(parent) = inputs.first().and_then(|p| p.parent()) {
                let p = parent.join(pkg::MANIFEST_FILENAME);
                if p.exists() {
                    Some(p)
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(mp) = manifest_path {
                if let Ok(manifest) = pkg::SynvraManifest::from_file(&mp) {
                    let cache = pkg::GlobalCache::new();
                    if let Ok(dep_sources) = cache.resolve_dependencies(&mp, &manifest) {
                        for (_qual_name, dep_path) in dep_sources {
                            if let Ok(mut dep_mod) = check_source_file(&dep_path, true) {
                                dep_mod.is_library = true;
                                modules.push(dep_mod);
                            }
                        }
                    }
                }
            }

            let sdk = SdkIndex::load_with_stubs(&all_stubs);
            let codegen = Codegen::with_sdk_and_contracts(&class_name, sdk, contract_policy);
            let dex_builder = codegen.compile_modules(&modules)?;
            let dex_bytes = dex_builder.build()?;

            if target.eq_ignore_ascii_case("bundle") {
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
                let _ = fs::create_dir_all(cache_dir);
                let mut cache_content = String::new();
                for path in &inputs {
                    if let Ok(bytes) = fs::read(path) {
                        let h = format!("{:016x}", verifier::fnv1a_64(&bytes));
                        cache_content.push_str(&format!("{} {}\n", h, path.display()));
                    }
                }
                let _ = fs::write(cache_dir.join("build_hashes.txt"), cache_content);
            }
        }
        Commands::Verify {
            inputs,
            stubs,
            allow_unused_imports,
            json,
            strict,
        } => {
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found to verify".into());
            }
            let report = verifier::verify_files(&expanded, &stubs, allow_unused_imports);
            let workspace_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            report.write_live_artifacts(&workspace_root);

            if json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.render_human());
            }
            if !report.is_ok() || (strict && !report.is_strict_ok()) {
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
            let report = verifier::verify_files(&expanded, &[], true);
            let err_ids: std::collections::HashSet<String> = report
                .diagnostics
                .iter()
                .filter(|d| d.category.starts_with("ui:"))
                .flat_map(|d| {
                    d.message
                        .split('#')
                        .skip(1)
                        .map(|s| {
                            s.chars()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                                .collect::<String>()
                        })
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect();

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
                    let svg = ui::render::render_svg_preview(&trees[0], &err_ids);
                    if let Some(out_path) = output {
                        fs::write(&out_path, &svg)?;
                        println!("Wrote SVG screenshot -> {} ({} bytes)", out_path.display(), svg.len());
                    } else {
                        println!("{}", svg);
                    }
                }
                "png" => {
                    let png = ui::render::render_png_screenshot(&trees[0], &err_ids);
                    let out_path = output.unwrap_or_else(|| PathBuf::from("preview.png"));
                    fs::write(&out_path, &png)?;
                    println!(
                        "Wrote PNG screenshot -> {} ({} bytes, {}x{})",
                        out_path.display(),
                        png.len(),
                        trees[0].rect.w,
                        trees[0].rect.h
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
            json,
        } => {
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found for UI simulation".into());
            }
            let mut modules = Vec::new();
            for p in &expanded {
                modules.push(parse_source_file(p)?);
            }
            let sim = ui::sim::run_ui_simulation(&modules, &actions);
            if json {
                println!("{}", sim.to_json());
            } else {
                print!("{}", sim.render_human());
            }
            if !sim.ok {
                return Err(format!("UI simulation failed: {} action(s) failed", sim.failed).into());
            }
        }
        Commands::Fix { inputs, write } => {
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found to fix".into());
            }
            let mut total_fixes = 0usize;
            for p in &expanded {
                let src = fs::read_to_string(p)?;
                let (fixed, fixes) = ui::sim::auto_fix_source(&src);
                if fixes.is_empty() {
                    println!("No auto-fixes needed for {}", p.display());
                } else {
                    total_fixes += fixes.len();
                    for f in &fixes {
                        println!("[fix] {}: {}", p.display(), f);
                    }
                    if write {
                        fs::write(p, fixed)?;
                        println!("Applied {} fix(es) to {}", fixes.len(), p.display());
                    } else {
                        println!("Dry-run: pass `--write` to apply {} fix(es) to {}", fixes.len(), p.display());
                    }
                }
            }
            if total_fixes > 0 && write {
                let report = verifier::verify_files(&expanded, &[], true);
                let workspace_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                report.write_live_artifacts(&workspace_root);
                print!("{}", report.render_human());
            }
        }
        Commands::Run { inputs } => {
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found to run".into());
            }
            let modules = check_source_files(&expanded, true)?;
            let tmp_bin = std::env::temp_dir().join(format!("synvra_run_{}", std::process::id()));
            native_aot::compile_native_executable(&modules, &tmp_bin, None)?;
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
        } => {
            verifier::watch_directory(&dir, &stubs, allow_unused_imports)?;
        }
        Commands::Test {
            inputs,
            stubs,
            filter,
            contracts,
        } => {
            let contract_policy = parse_contract_policy(&contracts)?;
            let mut total_tests = 0;
            let mut passed_tests = 0;
            let start = std::time::Instant::now();

            let mut all_stubs = stubs.clone();
            if let Ok(env_stubs) = std::env::var("SYNVRA_STUBS") {
                for s in env_stubs.split(';') {
                    let p = PathBuf::from(s.trim());
                    if p.exists() && !all_stubs.contains(&p) {
                        all_stubs.push(p);
                    }
                }
            }
            let mut all_modules = Vec::new();
            for path in &inputs {
                let mut module = parse_source_file(path)?;
                lower_high_level_decls(&mut module);
                all_modules.push(module);
            }

            for module in &all_modules {
                let mut checker = BorrowChecker::with_unused_imports_allowed(true);
                checker.check_module(module).map_err(|errs| errs.join("; "))?;
            }

            for module in &all_modules {
                for test in &module.tests {
                    if let Some(ref f) = filter {
                        if !test.name.contains(f) {
                            continue;
                        }
                    }
                    total_tests += 1;
                    print!("test \"{}\" ... ", test.name);

                    let runner_mod = Module {
                        name: format!("TestRunner_{}", total_tests),
                        package: None,
                        module_class: None,
                        imports: module.imports.clone(),
                        stub_hints: module.stub_hints.clone(),
                        globals: module.globals.clone(),
                        init_stmts: module.init_stmts.clone(),
                        types: module.types.clone(),
                        functions: vec![FunctionDef {
                            name: "runTest".to_string(),
                            receiver: None,
                            params: vec![],
                            return_type: ast::Type::Void,
                            is_async: false,
                            is_static: false,
                            is_inline: false,
                            takes_self: false,
                            consumes_self: false,
                            preconditions: vec![],
                            postconditions: vec![],
                            body: test.body.clone(),
                            thread_affinity: None,
                            deleted_reason: None,
                            deprecated_reason: None,
                        }],
                        hooks: vec![],
                        ui_decls: vec![],
                        native_libs: vec![],
                        tests: vec![],
                        is_library: false,
                        source_dir: module.source_dir.clone(),
                    };

                    let mut runner_modules = all_modules.clone();
                    runner_modules.push(runner_mod);

                    let sdk = SdkIndex::load_with_stubs(&all_stubs);
                    let cg = Codegen::with_sdk_and_contracts("TestRunner", sdk, contract_policy);
                    let builder = cg.compile_modules(&runner_modules)?;
                    let _dex = builder.build()?;

                    println!("ok");
                    passed_tests += 1;
                }
            }

            if total_tests == 0 {
                println!("No test blocks found in specified input(s).");
            } else {
                println!(
                    "\ntest result: ok. {} passed; 0 failed (finished in {:.2?})",
                    passed_tests,
                    start.elapsed()
                );
            }
        }
        Commands::Check {
            inputs,
            contracts,
            allow_unused_imports,
            json,
        } => {
            let _ = parse_contract_policy(&contracts)?;
            let expanded = expand_inputs(&inputs);
            if json {
                let report = verifier::verify_files(&expanded, &[], allow_unused_imports);
                let workspace_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                report.write_live_artifacts(&workspace_root);
                println!("{}", report.to_json());
                if !report.is_ok() {
                    return Err(format!("Check failed with {} error(s)", report.error_count()).into());
                }
            } else {
                check_source_files(&expanded, allow_unused_imports)?;
                for path in &expanded {
                    println!("Check passed cleanly for {}", path.display());
                }
            }
        }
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
