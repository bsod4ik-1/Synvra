---
description: Synvra programming language engineering, instant self-verification, pre-compilation UI preview, and native .so FFI for OpenCode.
---

# OpenCode Synvra Skill

Follow `skills/synvra/SKILL.md` for the full Synvra specification.

## Core OpenCode Loop
1. **Install/Update Compiler**: Fetch latest release from `https://github.com/bsod4ik-1/Synvra/releases/latest` (`synvra-linux-aarch64`, `synvra-linux-x86_64`, or `synvra-windows-x86_64.exe`). If any command prints an update banner, run `synvra self-update`.
2. **Instant Self-Verification**: Run `synvra verify <target> --json` or read `.synvra/diagnostics.json` (kept live by `synvra watch .`). Fix every diagnostic using its `code`, `line`, `col`, and `hint`.
3. **100% UI Preview Before Compile**: Run `synvra preview <file.syn> --format ascii` (or read `.synvra/preview.txt`) to verify every panel, menu, button, toggle, slider, and handler binding before generating DEX.
4. **Native `.so` Libraries**: Inspect any C/C++/Rust/Python/Rattle `.so` via `synvra native inspect <lib.so>` or build C/C++/Rust libs via `synvra native build <src> -o libs/arm64-v8a`.
5. **Fast Incremental Compile**: Run `synvra build <files> --incremental -o classes.dex` (or `--target bundle -o out.synpkg`).
