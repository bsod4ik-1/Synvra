# Synvra Agent Guide (OpenAI Codex)

This repository uses the **Synvra** programming language (`.syn` / `.synvra`).

## Rules for Codex
- Full specification: `skills/synvra/SKILL.md`.
- Always download or update to the latest `synvra` compiler release from `https://github.com/bsod4ik-1/Synvra/releases/latest` (or run `synvra self-update` if an update banner is printed).
- Run `synvra verify . --json` before `synvra build` — it verifies syntax, semantics, borrow/linear ownership, SDK/import compatibility, filesystem asset/stub paths, ELF `.so` exported symbols, and UI/panel/menu layouts in milliseconds without compiling.
- Live self-check outputs are always written to `.synvra/diagnostics.json` and `.synvra/preview.txt`.
- Inspect UI layouts before compilation using `synvra preview <file.syn> --format ascii` or `--format json`.
- Build DEX payloads with `synvra build <files> --incremental -o classes.dex` or bundle DEX + native `.so` libs with `--target bundle -o out.synpkg`.
