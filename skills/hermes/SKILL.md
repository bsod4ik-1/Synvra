---
name: synvra
description: Autonomous Synvra (.syn / .synvra) language engineering for Hermes Agent — instant self-verification, pre-compilation UI preview, native .so FFI, and direct DEX compilation.
---

# Synvra Skill (Hermes Agent)

Reference the complete language and CLI specification in `skills/synvra/SKILL.md`.

## Hermes Agent Autonomous Checklist
- **Compiler binary**: Always pull the latest release from `https://github.com/bsod4ik-1/Synvra/releases/latest`. If a command outputs the Synvra update banner, run `synvra self-update`.
- **Zero-compile self-check**: Run `synvra verify <path> --json` or watch `.synvra/diagnostics.json` (updated continuously by `synvra watch .`). Resolve all `SYN*`, `SEM*`, `PATH*`, `IMP*`, `HOOK*`, `FFI*`, and `UI*` errors before building.
- **Exact UI preview**: Read `.synvra/preview.txt` or execute `synvra preview <file.syn> --format json` to verify every panel, menu, widget ID, dimension, and callback before compilation.
- **Native `.so` interoperability**: Use `native "libs/arm64-v8a/libname.so" as alias:` to bind C, C++, Rust, Python, Rattle, Zig, or Go shared libraries; verify exported symbols with `synvra native inspect <lib.so>`.
- **Build**: Compile to DEX with `synvra build <files> --incremental -o classes.dex` or package DEX + `.so` libs with `synvra build <files> --target bundle -o plugin.synpkg`.
