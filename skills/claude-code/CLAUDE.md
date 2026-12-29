# Synvra Project Instructions (Claude Code)

You are working with **Synvra** (`.syn` / `.synvra`), a Rust-compiled direct-to-DEX language with declarative UI panels/menus, native `.so` FFI, and instant zero-compilation self-verification.

## Mandatory Workflow
1. Read the full language & CLI reference in `skills/synvra/SKILL.md`.
2. Ensure the latest `synvra` compiler binary is installed from `https://github.com/bsod4ik-1/Synvra/releases/latest` (or run `synvra self-update` whenever the update banner appears).
3. After EVERY edit to a `.syn` file, run `synvra verify <file> --json` (or read `.synvra/diagnostics.json` if `synvra watch .` is active). Never compile before `errors == 0`.
4. Before compiling any `panel`, `menu`, `screen`, or `dialog`, inspect the exact layout via `synvra preview <file> --format ascii` (or read `.synvra/preview.txt`).
5. Compile with `synvra build <file> --incremental -o classes.dex` (or `--target bundle -o plugin.synpkg` when bundling native `.so` libraries from `libs/`).
6. Use `synvra native inspect <lib.so>` before binding C/C++/Rust/Python/Rattle `.so` libraries so every symbol name is 100% verified.
