# Synvra

**Synvra - Designed for intelligence. Compiled for speed.**

Synvra is a statically verified, AI-native systems and UI programming language written in Rust. It compiles directly from AST to Android DEX v039 bytecode (no `javac`, `kotlinc`, `d8`, or Gradle overhead), supports declarative panels/menus with 100% deterministic pre-compilation previews, verifies code/paths/UI/native `.so` symbols instantaneously without compiling, and interoperates natively with shared libraries compiled from C, C++, Rust, Python, Rattle, Zig, and Go.

## Key Capabilities

- **Instant Zero-Compilation Self-Verification (`synvra verify`, `synvra watch`)**: Checks syntax, types, borrow/linear ownership, thread safety, contracts, SDK/import compatibility, filesystem asset/stub paths, ELF `.so` exported symbols, and UI/panel/menu correctness in milliseconds. Continuously writes live machine-readable reports to `.synvra/diagnostics.json` and `.synvra/preview.txt`.
- **100% Accurate Pre-Compilation UI Preview (`synvra preview`)**: Inspect exact computed bounding boxes, hierarchy, widgets, states, and ASCII wireframes / JSON trees of every `panel`, `menu`, `screen`, and `dialog` before compiling.
- **Native Multi-Language `.so` FFI (`native "libs/..." as alias:`)**: Call C, C++, Rust, Python C-API/Cython, Rattle, Zig, or Go shared libraries directly. Includes pure-Rust ELF symbol inspection (`synvra native inspect`) and a built-in native builder (`synvra native build`).
- **Lightning-Fast Direct-to-DEX Builder (`synvra build`)**: Parallel parsing, content-addressed incremental caching (`.synvra_cache`), zero-GC packed value types, stackless `async`/`await`, `@hook`/`@before`/`@after` interception, hidden API unsealing, and `.synpkg` bundle packaging (`--target bundle`).
- **Built for Every AI Agent**: Ready-to-use English skills in [`skills/`](skills/) for **OpenCode**, **Claude Code**, **Codex**, **Antigravity**, and **Hermes Agent** — engineered so even 8B parameter models write valid, optimized Synvra code on the first try.
- **Automatic Update Notifications**: Every CLI invocation checks for newer GitHub Releases (cached, non-blocking) and supports one-command upgrades via `synvra self-update`.

## Quick Start

Download the latest prebuilt compiler binary from [GitHub Releases](https://github.com/bsod4ik-1/Synvra/releases/latest) (`linux-aarch64`, `linux-x86_64`, `windows-x86_64.exe`), or build from source:

```bash
cargo build --release
```

### Common Commands

```bash
# Instant self-verification (all backends, JSON output + pass profiling, skip PNG with --no-preview)
synvra verify examples/ui_panel.syn --json --profile
synvra verify examples/ui_panel.syn --all-targets --no-preview

# Explain any diagnostic code, inspect build cache, or check local environment/toolchains
synvra explain TYPE008
synvra cache inspect
synvra doctor

# 100% accurate pre-compilation UI wireframe, SVG, or compressed Cyrillic-ready PNG screenshot
synvra preview examples/ui_panel.syn --format ascii
synvra preview examples/ui_panel.syn --format png -o preview.png

# Interactive pre-compilation UI simulation with real AST handler execution + randomized fuzzing
synvra ui-test examples/ui_panel.syn -a all --devices all --json
synvra ui-test examples/ui_panel.syn --random-actions 100 --seed 12345

# Token-safe UI auto-fixer (never modifies strings or comments; supports --json edit list)
synvra fix examples/ui_panel.syn --write --json

# Continuous background self-verification (.synvra/diagnostics.json, preview.txt, preview.png, status.txt)
synvra watch .

# Execute `test "name":` unit tests with per-test global isolation (fails on COMPILE_ONLY unless --allow-compile-only)
synvra test tests.syn
synvra test tests.syn --allow-compile-only
# Differential testing across Native AOT, DEX (dalvikvm/dalvikvm64), and AST/UI Simulator
synvra test tests.syn --differential
synvra test tests.syn --differential-ui

# Instant incremental build to DEX v039, .synpkg bundle, or Native AOT (-O3) executable
synvra build examples/ui_panel.syn --incremental -o classes.dex
synvra build examples/native_ffi.syn --target bundle -o plugin.synpkg
synvra build app.syn --target native -o app_bin
synvra run app.syn

# Inspect exported symbols or compile a C/C++/Rust native .so library
synvra native inspect libs/arm64-v8a/libfastmath.so
synvra native build native/fastmath.c -o libs/arm64-v8a

# Update compiler to latest GitHub Release
synvra self-update
```

## AI Agent Skills

See [`skills/synvra/SKILL.md`](skills/synvra/SKILL.md) for the complete universal specification and agent-specific adapters in `skills/claude-code/`, `skills/codex/`, `skills/opencode/`, `skills/antigravity/`, and `skills/hermes/`.
