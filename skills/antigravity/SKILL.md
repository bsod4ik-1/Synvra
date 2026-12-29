---
name: synvra
description: Build, verify, preview, and compile Synvra (.syn / .synvra) apps, panels, menus, DEX plugins, hooks, and native .so FFI bridges using the Synvra Rust compiler. Always reads live .synvra/diagnostics.json and .synvra/preview.txt before compilation.
---

# Synvra Skill (Antigravity)

See the canonical master specification at [`../synvra/SKILL.md`](../synvra/SKILL.md).

## Antigravity Execution Protocol
1. Check `which synvra || curl -fSL https://github.com/bsod4ik-1/Synvra/releases/latest/download/synvra-linux-$(uname -m) -o /usr/local/bin/synvra && chmod +x /usr/local/bin/synvra`.
2. Respect update panels: when `synvra` reports a newer release, execute `synvra self-update`.
3. Verify instantaneously before building: `synvra verify <files> --json` (and inspect `.synvra/diagnostics.json`).
4. Preview UI panels/menus before building: `synvra preview <files> --format ascii` (and inspect `.synvra/preview.txt`).
5. Compile with `synvra build <files> --incremental -o classes.dex` (or `--target bundle -o out.synpkg` with `libs/<abi>/*.so`).
