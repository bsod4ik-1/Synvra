//! Native Library & Multi-Language FFI Support for Synvra.
//!
//! Supports `.so` / `.dylib` / `.dll` libraries compiled from C, C++, Rust,
//! Python C-API / Cython, Rattle, Zig, Go, and any C-ABI native toolchain.
//! Includes a pure-Rust ELF64/ELF32 dynamic symbol inspector so `synvra verify`
//! can verify exported native symbols inside `.so` binaries before compilation.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::ast::{NativeLibDecl, Type};

#[derive(Clone, Debug)]
pub struct ElfInfo {
    pub arch: String,
    pub bits: u8,
    pub exported_symbols: HashSet<String>,
}

/// Resolves a native library path relative to source file, project root, `libs/`, or `libs/<abi>/`.
pub fn resolve_native_lib_path(lib_path: &str, source_dir: Option<&Path>) -> Option<PathBuf> {
    let p = Path::new(lib_path);
    if p.exists() {
        return Some(p.to_path_buf());
    }
    if let Some(dir) = source_dir {
        let rel = dir.join(p);
        if rel.exists() {
            return Some(rel);
        }
        let in_libs = dir.join("libs").join(p);
        if in_libs.exists() {
            return Some(in_libs);
        }
        for abi in ["arm64-v8a", "aarch64", "armeabi-v7a", "x86_64", "x86"] {
            let candidate = dir.join("libs").join(abi).join(p.file_name().unwrap_or_default());
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    for abi in ["arm64-v8a", "aarch64", "armeabi-v7a", "x86_64", "x86"] {
        let candidate = Path::new("libs").join(abi).join(p.file_name().unwrap_or_default());
        if candidate.exists() {
            return Some(candidate);
        }
    }
    let in_cwd_libs = Path::new("libs").join(p);
    if in_cwd_libs.exists() {
        return Some(in_cwd_libs);
    }
    None
}

/// Pure-Rust ELF64/ELF32 `.dynsym` + `.dynstr` inspector for `.so` libraries.
pub fn inspect_elf_so(path: &Path) -> Result<ElfInfo, String> {
    let data = fs::read(path).map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err(format!("{} is not a valid ELF shared object", path.display()));
    }

    let ei_class = data[4]; // 1 = 32-bit, 2 = 64-bit
    let ei_data = data[5]; // 1 = little-endian
    if ei_data != 1 {
        return Err("Only little-endian ELF binaries are supported".to_string());
    }

    let read_u16 = |off: usize| -> u16 {
        u16::from_le_bytes([data[off], data[off + 1]])
    };
    let read_u32 = |off: usize| -> u32 {
        u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
    };
    let read_u64 = |off: usize| -> u64 {
        u64::from_le_bytes([
            data[off], data[off + 1], data[off + 2], data[off + 3],
            data[off + 4], data[off + 5], data[off + 6], data[off + 7],
        ])
    };

    let e_machine = read_u16(18);
    let arch = match e_machine {
        183 => "aarch64 (arm64-v8a)".to_string(),
        62 => "x86_64".to_string(),
        40 => "arm (armeabi-v7a)".to_string(),
        3 => "x86".to_string(),
        243 => "riscv64".to_string(),
        other => format!("machine({})", other),
    };

    let mut exported = HashSet::new();

    if ei_class == 2 {
        // ELF64
        let e_shoff = read_u64(40) as usize;
        let e_shentsize = read_u16(58) as usize;
        let e_shnum = read_u16(60) as usize;

        if e_shoff > 0 && e_shentsize >= 64 && e_shoff + e_shentsize * e_shnum <= data.len() {
            for i in 0..e_shnum {
                let sh = e_shoff + i * e_shentsize;
                let sh_type = read_u32(sh + 4);
                // SHT_DYNSYM = 11, SHT_SYMTAB = 2
                if sh_type == 11 || sh_type == 2 {
                    let sh_offset = read_u64(sh + 24) as usize;
                    let sh_size = read_u64(sh + 32) as usize;
                    let sh_link = read_u32(sh + 40) as usize;
                    let sh_entsize = (read_u64(sh + 56) as usize).max(24);
                    if sh_link >= e_shnum {
                        continue;
                    }
                    let str_sh = e_shoff + sh_link * e_shentsize;
                    let str_off = read_u64(str_sh + 24) as usize;
                    let str_size = read_u64(str_sh + 32) as usize;
                    if str_off + str_size > data.len() || sh_offset + sh_size > data.len() {
                        continue;
                    }
                    let count = sh_size / sh_entsize;
                    for s in 0..count {
                        let sym = sh_offset + s * sh_entsize;
                        let st_name = read_u32(sym) as usize;
                        let st_info = data[sym + 4];
                        let st_shndx = read_u16(sym + 6);
                        let bind = st_info >> 4;
                        // STB_GLOBAL (1) or STB_WEAK (2), defined section (st_shndx != 0)
                        if (bind == 1 || bind == 2) && st_shndx != 0 && st_name < str_size {
                            if let Some(name) = read_cstr(&data[str_off + st_name..str_off + str_size]) {
                                if !name.is_empty() {
                                    exported.insert(name);
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(ElfInfo {
            arch,
            bits: 64,
            exported_symbols: exported,
        })
    } else if ei_class == 1 {
        // ELF32
        let e_shoff = read_u32(32) as usize;
        let e_shentsize = read_u16(46) as usize;
        let e_shnum = read_u16(48) as usize;

        if e_shoff > 0 && e_shentsize >= 40 && e_shoff + e_shentsize * e_shnum <= data.len() {
            for i in 0..e_shnum {
                let sh = e_shoff + i * e_shentsize;
                let sh_type = read_u32(sh + 4);
                if sh_type == 11 || sh_type == 2 {
                    let sh_offset = read_u32(sh + 16) as usize;
                    let sh_size = read_u32(sh + 20) as usize;
                    let sh_link = read_u32(sh + 24) as usize;
                    let sh_entsize = (read_u32(sh + 36) as usize).max(16);
                    if sh_link >= e_shnum {
                        continue;
                    }
                    let str_sh = e_shoff + sh_link * e_shentsize;
                    let str_off = read_u32(str_sh + 16) as usize;
                    let str_size = read_u32(str_sh + 20) as usize;
                    if str_off + str_size > data.len() || sh_offset + sh_size > data.len() {
                        continue;
                    }
                    let count = sh_size / sh_entsize;
                    for s in 0..count {
                        let sym = sh_offset + s * sh_entsize;
                        let st_name = read_u32(sym) as usize;
                        let st_info = data[sym + 12];
                        let st_shndx = read_u16(sym + 14);
                        let bind = st_info >> 4;
                        if (bind == 1 || bind == 2) && st_shndx != 0 && st_name < str_size {
                            if let Some(name) = read_cstr(&data[str_off + st_name..str_off + str_size]) {
                                if !name.is_empty() {
                                    exported.insert(name);
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(ElfInfo {
            arch,
            bits: 32,
            exported_symbols: exported,
        })
    } else {
        Err(format!("Unsupported ELF class {}", ei_class))
    }
}

fn read_cstr(slice: &[u8]) -> Option<String> {
    let end = slice.iter().position(|&b| b == 0)?;
    String::from_utf8(slice[..end].to_vec()).ok()
}

pub fn is_ffi_safe_type(ty: &Type) -> bool {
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
        Type::Array(inner) => matches!(
            inner.as_ref(),
            Type::I8 | Type::U8 | Type::I16 | Type::I32 | Type::I64 | Type::F32 | Type::F64
        ),
        Type::Custom(s) if s == "String" || s == "Object" => true,
        _ => false,
    }
}

/// Converts a `NativeLibDecl` into a synthetic Synvra `TypeDecl` object so calls like
/// `fast_crypto.hash_bytes(...)` typecheck and lower cleanly into DEX (`System.load` + bridge).
pub fn lower_native_decl_to_type(decl: &NativeLibDecl) -> crate::ast::TypeDecl {
    use crate::ast::*;

    let mut methods = Vec::new();

    // Helper: `<alias>.libraryPath() -> str`
    methods.push(FunctionDef {
        name: "libraryPath".to_string(),
        receiver: None,
        params: vec![],
        return_type: Type::Str,
        preconditions: vec![],
        postconditions: vec![],
        body: vec![Stmt::Return(Some(Expr::Literal(Literal::String(
            decl.lib_path.clone(),
        ))))],
        is_async: false,
        is_static: true,
        is_inline: false,
        takes_self: false,
        consumes_self: false,
        thread_affinity: None,
        deleted_reason: None,
        deprecated_reason: None,
    });

    // Helper: `<alias>.load() -> bool` calls `java.lang.System.load(path)` safely
    methods.push(FunctionDef {
        name: "load".to_string(),
        receiver: None,
        params: vec![],
        return_type: Type::Bool,
        preconditions: vec![],
        postconditions: vec![],
        body: vec![
            Stmt::TryCatch {
                try_body: vec![
                    Stmt::Expr(Expr::Call {
                        callee: Box::new(Expr::MemberAccess {
                            object: Box::new(Expr::Ident("System".to_string())),
                            member: "load".to_string(),
                        }),
                        args: vec![Expr::Literal(Literal::String(decl.lib_path.clone()))],
                    }),
                    Stmt::Return(Some(Expr::Literal(Literal::Bool(true)))),
                ],
                catch_var: Some("_err".to_string()),
                catch_type: None,
                catch_body: vec![Stmt::Return(Some(Expr::Literal(Literal::Bool(false))))],
            },
        ],
        is_async: false,
        is_static: true,
        is_inline: false,
        takes_self: false,
        consumes_self: false,
        thread_affinity: None,
        deleted_reason: None,
        deprecated_reason: None,
    });

    // Each declared native function emits a real `ACC_NATIVE` JNI static method in DEX
    // (code_off = 0, ZERO fake `return 0` stub!), while Native AOT lowers it to real `dlopen`/`dlsym`.
    for nf in &decl.functions {
        methods.push(FunctionDef {
            name: nf.name.clone(),
            receiver: None,
            params: nf.params.clone(),
            return_type: nf.return_type.clone(),
            preconditions: vec![],
            postconditions: vec![],
            body: vec![],
            is_async: false,
            is_static: true,
            is_inline: false,
            takes_self: false,
            consumes_self: false,
            thread_affinity: None,
            deleted_reason: None,
            deprecated_reason: None,
        });
    }

    // Automatically attempt loading the native library in `<clinit>`
    let static_init_stmts = vec![Stmt::Expr(Expr::Call {
        callee: Box::new(Expr::Ident("load".to_string())),
        args: vec![],
    })];

    TypeDecl {
        kind: TypeDeclKind::Object,
        name: decl.alias.clone(),
        type_params: vec![],
        is_no_gc: false,
        is_value: false,
        is_linear: false,
        is_sendable: true,
        variants: vec![],
        invariants: vec![],
        fields: vec![],
        properties: vec![],
        static_init_stmts,
        constructors: vec![],
        methods,
        hooks: vec![],
    }
}

/// Builds a C, C++, or Rust native library into `libs/<abi>/lib<name>.so`.
pub fn build_native_library(source: &Path, out_dir: &Path, target: Option<&str>) -> Result<PathBuf, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("Failed to create output directory {}: {}", out_dir.display(), e))?;

    let file_name = source
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("native");
    let stem = source
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("native");
    let ext = source
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if file_name == "Cargo.toml" || ext == "rs" {
        if file_name == "Cargo.toml" {
            let mut cmd = Command::new("cargo");
            cmd.args(["build", "--release", "--manifest-path"]).arg(source);
            if let Some(t) = target {
                cmd.args(["--target", t]);
            }
            let status = cmd
                .status()
                .map_err(|e| format!("Failed to invoke cargo: {}", e))?;
            if !status.success() {
                return Err("cargo build --release failed for native Rust library".to_string());
            }
            return Ok(out_dir.to_path_buf());
        } else {
            let out_so = out_dir.join(format!("lib{}.so", stem));
            let mut cmd = Command::new("rustc");
            cmd.args(["--crate-type", "cdylib", "-C", "opt-level=3"])
                .arg(source)
                .arg("-o")
                .arg(&out_so);
            if let Some(t) = target {
                cmd.args(["--target", t]);
            }
            let status = cmd
                .status()
                .map_err(|e| format!("Failed to invoke rustc: {}", e))?;
            if !status.success() {
                return Err(format!("rustc failed to compile {}", source.display()));
            }
            return Ok(out_so);
        }
    }

    if matches!(ext.as_str(), "c" | "cc" | "cpp" | "cxx") {
        let is_cpp = ext != "c";
        let (compiler, extra_args): (String, Vec<String>) = if let Some(t) = target {
            let cross = format!("{}-{}", t, if is_cpp { "g++" } else { "gcc" });
            if Command::new(&cross).arg("--version").output().is_ok() {
                (cross, vec![])
            } else {
                let cl = if is_cpp { "clang++" } else { "clang" };
                if Command::new(cl).arg("--version").output().is_ok() {
                    (cl.to_string(), vec!["--target".to_string(), t.to_string()])
                } else {
                    return Err(format!(
                        "FFI006: Cross-compiler for target '{}' not found (checked '{}' and '{}'). Install `{}`.",
                        t, cross, cl, cross
                    ));
                }
            }
        } else if !is_cpp {
            if Command::new("clang").arg("--version").output().is_ok() {
                ("clang".to_string(), vec![])
            } else {
                ("gcc".to_string(), vec![])
            }
        } else if Command::new("clang++").arg("--version").output().is_ok() {
            ("clang++".to_string(), vec![])
        } else {
            ("g++".to_string(), vec![])
        };

        let out_so = out_dir.join(format!("lib{}.so", stem));
        let mut cmd = Command::new(&compiler);
        cmd.args(["-shared", "-fPIC", "-O3"])
            .args(&extra_args)
            .arg(source)
            .arg("-o")
            .arg(&out_so);
        let status = cmd
            .status()
            .map_err(|e| format!("Failed to invoke {}: {}", compiler, e))?;
        if !status.success() {
            return Err(format!("{} failed to compile {}", compiler, source.display()));
        }
        // Verify produced ELF architecture matches requested target triple!
        if let Some(t) = target {
            if let Ok(elf) = inspect_elf_so(&out_so) {
                let tl = t.to_ascii_lowercase();
                let arch_l = elf.arch.to_ascii_lowercase();
                let mismatch = (tl.contains("aarch64") && !arch_l.contains("aarch64"))
                    || (tl.contains("x86_64") && !arch_l.contains("x86_64"))
                    || (tl.contains("riscv64") && !arch_l.contains("riscv64"));
                if mismatch {
                    let _ = fs::remove_file(&out_so);
                    return Err(format!(
                        "FFI006: Built library architecture '{}' does not match requested target '{}'",
                        elf.arch, t
                    ));
                }
            }
        }
        return Ok(out_so);
    }

    Err(format!(
        "Unsupported native library source '{}'. Expected .c, .cpp, .rs, or Cargo.toml",
        source.display()
    ))
}
