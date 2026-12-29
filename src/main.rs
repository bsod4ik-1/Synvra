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

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use ast::{ContractPolicy, Expr, FunctionDef, Literal, Module, Stmt, StringPart};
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
        /// Fail if any test is compile-only instead of genuinely executed
        #[arg(long, default_value_t = false)]
        require_execution: bool,
        /// Require both DEX compilation and Native AOT execution parity
        #[arg(long, default_value_t = false)]
        differential: bool,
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
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(8)
        .min(paths.len().max(1));

    let modules: Vec<Module> = if paths.len() > 1 && worker_count > 1 {
        let chunk_size = paths.len().div_ceil(worker_count);
        let parsed: Vec<Result<Module, String>> = std::thread::scope(|s| {
            let handles: Vec<_> = paths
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
            let mut all = Vec::with_capacity(paths.len());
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
        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            let mut m = parse_source_file(path)?;
            lower_high_level_decls(&mut m);
            out.push(m);
        }
        out
    };

    // TRUE O(N) cross-module BorrowChecker via SharedModuleSymbols (zero O(N^2) blowup at 800+ files!)
    let shared_symbols = SharedModuleSymbols::from_modules(&modules);
    for (path, m) in paths.iter().zip(modules.iter()) {
        let mut checker = BorrowChecker::with_shared_symbols(&shared_symbols, allow_unused_imports);
        if let Err(errors) = checker.check_module(m) {
            for err in &errors {
                eprintln!("Error ({}): {}", path.display(), err);
            }
            return Err(format!("BorrowChecker failed with {} errors", errors.len()).into());
        }
    }
    Ok(modules)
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
        buf.push_str("v=");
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
        is_static: false,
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

fn build_native_test_runner_modules(
    all_modules: &[Module],
    tests: &[(String, Vec<Stmt>)],
) -> Vec<Module> {
    let mut cloned: Vec<Module> = all_modules.to_vec();
    for m in &mut cloned {
        for f in &mut m.functions {
            if f.name == "main" {
                f.name = "__synvra_orig_user_main".to_string();
            }
        }
    }

    let mut runner_fns = Vec::with_capacity(tests.len() + 1);
    let mut main_body = Vec::with_capacity(tests.len());

    for (idx, (_tname, tbody)) in tests.iter().enumerate() {
        let fn_name = format!("__synvra_test_{}", idx);
        runner_fns.push(make_test_fn(fn_name.clone(), tbody.clone()));

        let pass_marker = format!("__SYNVRA_TEST_PASS__:{}", idx);
        let fail_prefix = format!("__SYNVRA_TEST_FAIL__:{}:", idx);

        // Reset globals/init BEFORE every single test for 100% test isolation (Fixes #21!)
        main_body.push(Stmt::TryCatch {
            try_body: vec![
                Stmt::Expr(Expr::Call {
                    callee: Box::new(Expr::Ident("__synvra_reset_globals".to_string())),
                    args: vec![],
                }),
                Stmt::Expr(Expr::Call {
                    callee: Box::new(Expr::Ident(fn_name)),
                    args: vec![],
                }),
                Stmt::Expr(Expr::Call {
                    callee: Box::new(Expr::Ident("print".to_string())),
                    args: vec![Expr::Literal(Literal::String(pass_marker))],
                }),
            ],
            catch_var: Some("_syn_err".to_string()),
            catch_type: None,
            catch_body: vec![Stmt::Expr(Expr::Call {
                callee: Box::new(Expr::Ident("print".to_string())),
                args: vec![Expr::StringInterp(vec![
                    StringPart::Literal(fail_prefix),
                    StringPart::Expr(Expr::Ident("_syn_err".to_string())),
                ])],
            })],
        });
    }

    runner_fns.push(make_test_fn("main".to_string(), main_body));

    cloned.push(Module {
        name: "SynvraTestRunner".to_string(),
        package: None,
        module_class: None,
        imports: vec![],
        stub_hints: vec![],
        globals: vec![],
        init_stmts: vec![],
        types: vec![],
        functions: runner_fns,
        hooks: vec![],
        ui_decls: vec![],
        native_libs: vec![],
        tests: vec![],
        is_library: false,
        source_dir: all_modules.first().and_then(|m| m.source_dir.clone()),
    });

    cloned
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
            let mut modules = check_source_files(&inputs, allow_unused_imports)?;

            // Build/Verify static safety parity (zero-reparse O(N) check: catches SAFE001/SAFE002/FLOW005/DEX001/DEX002!)
            let safety_errs = verifier::check_parsed_modules_safety(&inputs, &modules);
            if !safety_errs.is_empty() {
                for d in &safety_errs {
                    eprintln!("Error [{}] ({}:{}): {}", d.code, d.file, d.line, d.message);
                }
                return Err(format!(
                    "Build aborted: {} static safety error(s) detected",
                    safety_errs.len()
                )
                .into());
            }

            // Run instant UI verification before codegen so UI bugs never silently slip into DEX/Native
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
            if build_target == BuildTarget::Native {
                native_aot::compile_native_executable(
                    &modules,
                    &output,
                    triple.as_deref(),
                    contract_policy,
                    true,
                )?;
                if incremental {
                    let (tracked, missing) = collect_all_tracked_deps(&modules, &stubs, &[], None);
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

            // Automatically resolve dependencies from synvra.kdl (report invalid manifests instead of ignoring!)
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

            let mut dep_paths = Vec::new();
            if let Some(ref mp) = manifest_path {
                let manifest = pkg::SynvraManifest::from_file(mp)
                    .map_err(|e| format!("Invalid {}: {}", mp.display(), e))?;
                let cache = pkg::GlobalCache::new();
                if let Ok(dep_sources) = cache.resolve_dependencies(mp, &manifest) {
                    for (_qual_name, dep_path) in dep_sources {
                        dep_paths.push(dep_path.clone());
                        let mut dep_mod = check_source_file(&dep_path, true)?;
                        dep_mod.is_library = true;
                        modules.push(dep_mod);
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
            let mut modules = Vec::new();
            for p in &expanded {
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
            let modules = check_source_files(&expanded, true)?;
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
            differential,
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

            let all_modules = check_source_files(&expanded, true)?;
            let mut selected_tests: Vec<(usize, String, Vec<Stmt>)> = Vec::new();
            for (mod_idx, module) in all_modules.iter().enumerate() {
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
                println!("No test blocks found in specified input(s).");
                return Ok(());
            }

            // Step 1: Verify DEX compilation ONCE by attaching each test to its owning module
            let mut dex_modules = all_modules.clone();
            for (idx, (mod_idx, _, body)) in selected_tests.iter().enumerate() {
                dex_modules[*mod_idx]
                    .functions
                    .push(make_test_fn(format!("__synvra_dex_test_{}", idx), body.clone()));
            }
            let sdk = SdkIndex::load_with_stubs(&all_stubs);
            let cg = Codegen::with_sdk_and_contracts("TestRunner", sdk, contract_policy);
            let builder = cg.compile_modules(&dex_modules)?;
            let _dex = builder.build()?;

            // Step 2: Execute every test via isolated Native AOT shared runner (Fixes #19, #20, #21!)
            let test_pairs: Vec<(String, Vec<Stmt>)> = selected_tests
                .iter()
                .map(|(_, n, b)| (n.clone(), b.clone()))
                .collect();
            let native_modules = build_native_test_runner_modules(&all_modules, &test_pairs);
            let tmp_bin = std::env::temp_dir().join(format!(
                "synvra_test_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0)
            ));

            let mut passed_tests = 0usize;
            let mut failed_tests = 0usize;
            let mut compile_only_tests = 0usize;
            let mut results: BTreeMap<usize, Result<(), String>> = BTreeMap::new();

            match native_aot::compile_native_executable_ex(
                &native_modules,
                &tmp_bin,
                None,
                contract_policy,
                true,
                true,
            ) {
                Ok(()) => {
                    let output = std::process::Command::new(&tmp_bin).output()?;
                    let _ = fs::remove_file(&tmp_bin);
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let stderr = String::from_utf8_lossy(&output.stderr);

                    for line in stdout.lines() {
                        if let Some(rest) = line.strip_prefix("__SYNVRA_TEST_PASS__:") {
                            if let Ok(idx) = rest.trim().parse::<usize>() {
                                results.insert(idx, Ok(()));
                            }
                        } else if let Some(rest) = line.strip_prefix("__SYNVRA_TEST_FAIL__:") {
                            if let Some((idx_s, msg)) = rest.split_once(':') {
                                if let Ok(idx) = idx_s.trim().parse::<usize>() {
                                    results.insert(idx, Err(msg.trim().to_string()));
                                }
                            }
                        }
                    }

                    for (idx, (_, tname, _)) in selected_tests.iter().enumerate() {
                        print!("test \"{}\" ... ", tname);
                        match results.get(&idx) {
                            Some(Ok(())) => {
                                println!("ok");
                                passed_tests += 1;
                            }
                            // Only trust compiler-internal stub marker (NEVER user assertion text containing "AOT001"!)
                            Some(Err(msg)) if msg.starts_with(native_aot::INTERNAL_JVM_STUB_MARKER) => {
                                println!("COMPILE_ONLY (JVM-only API; not executed on host)");
                                compile_only_tests += 1;
                            }
                            Some(Err(msg)) => {
                                println!("FAILED ({})", msg);
                                failed_tests += 1;
                            }
                            None => {
                                let detail = stderr.trim();
                                if detail.is_empty() {
                                    println!("FAILED (process exited with {})", output.status);
                                } else {
                                    println!("FAILED ({})", detail);
                                }
                                failed_tests += 1;
                            }
                        }
                    }
                }
                Err(batch_err) => {
                    for (idx, (_, tname, tbody)) in selected_tests.iter().enumerate() {
                        print!("test \"{}\" ... ", tname);
                        let single_mods = build_native_test_runner_modules(
                            &all_modules,
                            &[(tname.clone(), tbody.clone())],
                        );
                        let single_bin = tmp_bin.with_extension(format!("t{}", idx));
                        match native_aot::compile_native_executable_ex(
                            &single_mods,
                            &single_bin,
                            None,
                            contract_policy,
                            true,
                            true,
                        ) {
                            Ok(()) => {
                                let output = std::process::Command::new(&single_bin).output()?;
                                let _ = fs::remove_file(&single_bin);
                                let stdout = String::from_utf8_lossy(&output.stdout);
                                if stdout.lines().any(|l| l.trim() == "__SYNVRA_TEST_PASS__:0") {
                                    println!("ok");
                                    passed_tests += 1;
                                } else if let Some(fail_line) = stdout
                                    .lines()
                                    .find_map(|l| l.strip_prefix("__SYNVRA_TEST_FAIL__:0:"))
                                {
                                    let msg = fail_line.trim();
                                    if msg.starts_with(native_aot::INTERNAL_JVM_STUB_MARKER) {
                                        println!("COMPILE_ONLY (JVM-only API; not executed on host)");
                                        compile_only_tests += 1;
                                    } else {
                                        println!("FAILED ({})", msg);
                                        failed_tests += 1;
                                    }
                                } else {
                                    let stderr = String::from_utf8_lossy(&output.stderr);
                                    println!("FAILED ({})", stderr.trim());
                                    failed_tests += 1;
                                }
                            }
                            Err(e) if e.starts_with("AOT001:") => {
                                println!("COMPILE_ONLY (JVM-only API; not executed on host)");
                                compile_only_tests += 1;
                            }
                            Err(e) => {
                                println!("FAILED (native test runner error: {}; batch: {})", e, batch_err);
                                failed_tests += 1;
                            }
                        }
                    }
                }
            }

            let must_exec = require_execution || differential;
            if failed_tests > 0 || (must_exec && compile_only_tests > 0) {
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
                        "{} test(s) were compile-only (--require-execution / --differential forbids unexecuted tests)",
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
            let expanded = expand_inputs(&inputs);
            if expanded.is_empty() {
                return Err("No .syn / .synvra files found to check".into());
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
