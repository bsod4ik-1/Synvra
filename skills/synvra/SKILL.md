---
name: synvra
description: Complete engineering guide for the Synvra programming language (.syn / .synvra) — direct-to-DEX compiler, declarative UI/panel/menu DSL with 100% pre-compilation preview, native .so FFI (C/C++/Rust/Python/Rattle), and Rattle-grade instant self-verification. Use whenever creating, editing, verifying, previewing, or compiling Synvra apps, plugins, modules, panels, or native bridges.
---

# Synvra — Universal AI Agent Skill

**Synvra — Designed for intelligence. Compiled for speed.**

This skill is written so ANY AI model (from 8B local models to frontier models across OpenCode, Claude Code, Codex, Antigravity, and Hermes Agent) can write, verify, preview, and compile bug-free Synvra code on the first try.

---

## 1. When to Use This Skill

Activate this skill whenever the user asks to:
- Create, edit, debug, or optimize `.syn` or `.synvra` source files.
- Build fast Android DEX modules, APK payloads, plugins, hooks, overlays, or standalone panels/menus.
- Preview or verify UI panels, menus, screens, or dialogs before compilation.
- Bind or compile native `.so` libraries (written in C, C++, Rust, Python C-API/Cython, Rattle, Zig, or Go) into Synvra code.
- Read live self-verification diagnostics from `.synvra/diagnostics.json` or `.synvra/preview.txt`.

---

## 2. Installing & Updating the Synvra Compiler

Always use the **latest** compiler binary from GitHub Releases:
- **Latest Releases URL:** `https://github.com/bsod4ik-1/Synvra/releases/latest`
- **Assets:**
  - Linux / Android ARM64 (`aarch64`): `synvra-linux-aarch64`
  - Linux x86_64: `synvra-linux-x86_64`
  - Windows x86_64: `synvra-windows-x86_64.exe`

### Quick Install (Linux / Android Termux / PRoot aarch64 or x86_64)
```bash
ARCH=$(uname -m)
ASSET="synvra-linux-x86_64"
[ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ] && ASSET="synvra-linux-aarch64"
curl -fSL "https://github.com/bsod4ik-1/Synvra/releases/latest/download/${ASSET}" -o /usr/local/bin/synvra
chmod +x /usr/local/bin/synvra
synvra --version
```

### Automatic Update Banner & Self-Update
Every `synvra` CLI command checks for newer compiler/language releases (cached, non-blocking). If a newer release exists, `synvra` prints an update panel banner to `stderr`:
```text
┌───────────────────────────────────────────────────────────────────┐
│  SYNVRA UPDATE AVAILABLE: vX.Y.Z     (installed: vA.B.C)          │
│  Download: https://github.com/bsod4ik-1/Synvra/releases/latest  │
│  Run:      synvra self-update                                     │
└───────────────────────────────────────────────────────────────────┘
```
When you see this banner, run `synvra self-update` (or download the latest binary from the URL above) so you always have the latest language features and verifier checks.

---

## 3. Instant Self-Verification & Live Diagnostics (Read Before Compiling!)

Synvra verifies your entire project in **1–5 milliseconds WITHOUT compiling DEX**.

### Live Self-Check Files (Always Check These!)
Whenever `synvra watch .` is running in the background (or after any `synvra verify` / `synvra check --json` call), Synvra automatically writes four live files in the workspace root:
1. **`.synvra/status.txt`** — Instant one-line summary (`OK errors=0 warnings=0 ...` or `FAIL errors=N ...`).
2. **`.synvra/diagnostics.json`** — Machine-readable JSON with `{ ok, errors, warnings, elapsed_ms, files, diagnostics[], ui_previews[] }`. Every diagnostic includes `severity`, `code`, `category`, `file`, `line`, `col`, `message`, `snippet`, and `hint`.
3. **`.synvra/preview.txt`** — 100% deterministic Unicode wireframe previews of every `panel`, `menu`, `screen`, and `dialog`.
4. **`.synvra/preview.png`** — 100% deterministic visual PNG screenshot of the primary UI panel/menu (overlapping/broken widgets outlined in red!).

### Mandatory AI Agent Self-Healing Loop
1. Start live background verification once per workspace (optional): `synvra watch . &`
2. After writing/editing `.syn` files, check `.synvra/diagnostics.json` OR run `synvra verify <file> --json` (add `--strict` to forbid warnings).
3. Auto-fix common UI/prop/ID typos in 1 command: `synvra fix <file> --write`.
4. Inspect visual layout BEFORE compilation:
   ```bash
   synvra preview <file.syn> --format ascii
   synvra preview <file.syn> --format png -o preview.png
   synvra preview <file.syn> --format svg -o preview.svg
   ```
5. Interactively test clicking EVERY button, toggling switches, dragging sliders, filling inputs, and following screen routes BEFORE compilation:
   ```bash
   synvra ui-test <file.syn> -a all --json
   # or targeted script:
   synvra ui-test <file.syn> -a toggle:t_turbo -a slide:s_fps=90 -a click:btn_apply --json
   ```
6. Compile instantaneously:
   ```bash
   synvra build <file.syn> --incremental -o classes.dex          # Android DEX v039
   synvra build <file.syn> --target bundle -o plugin.synpkg      # DEX + native libs/*.so
   synvra build <file.syn> --target native -o app_bin            # Native AOT (-O3) binary / .exe
   synvra run <file.syn>                                         # Instant Native AOT compile + execute
   ```

### Complete Real-Time Self-Verification Codes (45+ Passes)
| Code | Category | What It Catches Before Compilation |
| :--- | :--- | :--- |
| `SYN001` | `syntax` | Invalid UTF-8 or lexer/parser errors with source snippet, caret, and fix hint |
| `TYPE001`–`TYPE015` | `types` | Incompatible return/assign/argument types (`TYPE001`/`TYPE008`/`TYPE009`), narrowing declaration & reassignment (`TYPE002`/`TYPE015`), undefined variables (`TYPE006`), incompatible branch types (`TYPE007`) |
| `SEM001` | `semantic` | Borrow/conditional move-after-use, linear ownership leaks, `await` in `sync fn`, contracts, `@main_thread`/`@worker` races, `@delete`, unused imports, full type/borrow analysis inside `test` blocks |
| `DEX001`–`DEX002` / `AOT001`–`AOT012` | `backend` | DEX local (`>=200`) & param (`>55`) register limits, unsupported Native AOT constructs (`--target native`), single-eval `??` (`AOT010`), left-to-right arg sequencing (`AOT011`), selective `volatile` (`AOT012`) |
| `CALL001`–`CALL004` | `call` | Unknown function calls (`CALL001`), wrong argument count (`min..=max`), direct unconditional infinite recursion (short-circuit aware), `@deprecated`/`@delete` calls |
| `FLOW001`–`FLOW010` | `control-flow` | Unreachable dead code, non-void missing `return`, constant conditions (`if true`/`x == x`), infinite `while true`, constant-folded div/mod by `0`, empty `catch`, unused locals, global shadowing, post-branch nullable state (`FLOW010`) |
| `SAFE001`–`SAFE010` | `safety` | Definite/branch-merged `null` dereference (`SAFE001`), static & conditional-branch min-length array bounds (`SAFE002`/`SAFE010`), empty/inverted ranges (`SAFE003`), empty `asm:` |
| `MEM001`–`MEM011` | `memory` | Unclosed resources, static Android `Context`/`Activity` leaks, draw-loop allocs, double-close (`MEM006`), single-branch close (`MEM007`), linear loop allocs without `arena` (`MEM010`), O(1) stack+scratch non-escaping loop strings (`MEM011`) |
| `TEST010`–`TEST011` | `test` | JVM-only APIs inside native tests (`TEST010`), compile-only tests failing by default unless `--allow-compile-only` (`TEST011`) |
| `PERF001`–`PERF010` | `perf` | Deep nested loops (`>= 3`), string concat in loops, loop-invariant array literals, blocking file I/O on `@main_thread` |
| `SEC001`–`SEC003` | `security` | Hardcoded API keys/tokens in plaintext (suggests `comptime encrypt(...)`), blocking I/O or `Thread.sleep` on `@main_thread` (Android ANR), duplicate functions/types/globals |
| `PATH001`–`PATH002` | `path` | Missing CLI `-s` stub, `stub "..."`, or `comptime embed("...")` / `embedBytes("...")` files on disk |
| `IMP001`–`IMP002` | `import` | Missing sibling `.Module` file or unknown JVM/Android class in loaded stubs |
| `HOOK001` | `hook` | `@hook`/`@before`/`@after` target method missing in loaded SDK/stubs |
| `FFI001`–`FFI006` | `native` | Non-FFI-safe types, missing `.so` library, exported ELF symbol mismatch, cross-compilation arch mismatch |
| `UI001`–`UI051` | `ui:<Name>` | Duplicate names/IDs, unknown widgets/props with typo hints, invalid colors, alpha-composited WCAG 2.1 contrast (`UI032`), missing handlers/broken routes, incompatible callback signatures (`UI040`), simulator expression checks (`UI041`/`UI042`), unreachable slider max (`UI043`), slider bounds/step (`UI051`), overlaps (`UI029`), clipping (`UI031`/`UI034`), recursive overflow (`UI020`/`UI021`/`UI035`) |

---

## 4. Complete Synvra Language Reference (Designed for 100% Accuracy by Any Model)

### 4.1 File Extensions & Block Style
- File extension: `.syn` (or `.synvra`).
- Comments: `# comment` or `// comment`.
- Blocks: Use EITHER Python-style indentation (`:`) OR Rust/C-style braces (`{ ... }`). Both are first-class and interchangeable.

### 4.2 Module Header, Stubs & Imports
```synvra
module MyPlugin alias com.example.myplugin
stub "stubs/target_app.sstub"

import std.sys
import std.gfx
import std.col
import android.util.Log
import android.graphics: Canvas, Paint, Path
import .SiblingModule
```
Built-in standard library modules (auto-injected and tree-shaken):
- `std.sys` — `Sys.nowMs()`, `Sys.nanoTime()`, `Sys.env(k)`, `Sys.prop(k)`, `Sys.cpus()`, `Sys.gc()`, `Sys.unsealHiddenApi()`, `Sys.loadNative(name)`, `Sys.loadNativePath(path)`
- `std.io` — `Fs.readText(path)`, `Fs.writeText(path, text)`, `Fs.exists(path)`, `Fs.mkdirs(path)`, `Fs.delete(path)`
- `std.net` — `Http.get(url, timeoutMs)`
- `std.json` — `Json.escape(s)`, `Json.kvStr(k, v)`, `Json.kvInt(k, v)`, `Json.kvBool(k, v)`
- `std.android` — `AndroidUi.dpToPx(dp, density)`, `AndroidUi.clampAlpha(a)`, `AndroidUi.isDarkColor(argb)`
- `std.gfx` — `ColorUtils`, `MD3Components`, `Path`, `Shader` helpers
- `std.col` — Zero-boxing `IntList`, `FloatList`, `IntIntMap`, `IntObjMap`, `LruCache`
- `std.reflect` — Fast cached Java/Android reflection helpers
- `std.bench` — High-resolution `Bench.measure("label"):` profiling

### 4.3 Primitive Types, Arrays & Variables
- Primitives: `void`, `bool`, `i8`, `u8`, `i16`, `u16`, `i32`, `i64`, `f32`, `f64`, `str` (or `String`).
- Arrays: `[i32]`, `[f32]`, `[u8]`, `[String]`, `[Object]`.
  - Literal: `[1, 2, 3]`
  - Fixed-size allocation: `[f32; 9]` or `newIntArray(n)`, `newFloatArray(n)`, `newObjectArray(n)`
  - Length: `arr.length`
- Variables: `val x = 10`, `let y: f32 = 1.5f`, `mut z = 0`, `const MAX: i32 = 100`.
- String interpolation: `f"Hello {name}, score={score}"`.
- Null safety: `obj?.field`, `obj?.method()`, `nullable ?? fallback`, `expr as? Type`, `expr is Type`.

### 4.4 Conditional Expressions & Control Flow
Both `if` expressions AND ternary `? :` work everywhere:
```synvra
val a = if count > 0: "yes" else: "no"
val b = if count > 0 { 10 } else if count == 0 { 0 } else { -1 }
val c = count > 0 ? 10 : -1

for i in 0..10:
    print(i)

for item in items:
    process(item)

while running:
    tick()

guard obj != null else: return false

when code:
    200 -> return "OK"
    404 -> return "Not Found"
    else -> return "Error"

try:
    riskyOperation()
catch e:
    Log.e("Synvra", f"Caught: {e}")
```

### 4.5 Functions, Contracts, Async & Ownership
- Use `sync fn` for normal fast synchronous functions.
- Use `fn` (or `async fn`) when using `await` (compiles to stackless Dalvik state machine).
- Single-expression shorthand: `sync fn double(x: i32) -> i32 = x * 2`.
- Contracts: `pre cond, "msg"`, `post r: cond, "msg"`, `assert cond, "msg"`.
- Cleanup: `defer cleanup()`, `errdefer rollback()`.
- Thread safety annotations: `@main_thread`, `@worker`, `@sendable`, `lock LOCK_OBJ:`.
- Zero-GC value structs: `value struct Vec2:` (1-2 fields packed directly into registers / 64-bit `long`).
- Linear resources: `linear struct FileHandle:` (must be consumed via `consume self`).

### 4.6 Declarative UI / Panels / Menus / Screens DSL
Declare any UI directly at top-level with `panel`, `menu`, `screen`, `dialog`, or `component`:
```synvra
sync fn onSave():
    print("saved")

sync fn onToggle():
    print("toggled")

panel MainPanel(title: "Control Panel", width: 360, height: 640, bg: "#121316"):
    header(id: "hdr", text: "Control Panel", color: "#FFFFFF")
    section(id: "sec_1", title: "General"):
        toggle(id: "t_auto", label: "Auto Sync", key: "auto_sync", default: true, on_change: onToggle)
        slider(id: "s_speed", label: "Speed", min: 1, max: 10, value: 5, on_change: onToggle)
        input(id: "in_host", label: "Host", placeholder: "127.0.0.1", key: "host")
    divider(id: "div_1")
    row(id: "actions", gap: 12):
        button(id: "btn_save", text: "Save", style: "primary", on_click: onSave)
```
**Supported Widgets:**
- Containers: `panel`, `menu`, `screen`, `dialog`, `component`, `toolbar`, `nav`, `tabs`, `tab`, `row`, `column`, `grid`, `card`, `section`, `scroll`, `list`
- Display: `header`, `text`, `label`, `subtitle`, `divider`, `spacer`, `image`, `icon`, `badge`, `progress`, `webview`, `canvas`, `custom`
- Interactive: `button`, `icon_button`, `fab`, `menu_item`, `item`, `toggle`, `switch`, `checkbox`, `radio`, `slider`, `input`, `textarea`, `dropdown`

**Compiled DEX Methods on Every UI Declaration:**
Every `panel Name` compiles to an object `Name` with `Name.title() -> String`, `Name.preview() -> String`, `Name.layoutJson() -> String`, and `Name.widgetCount() -> i32`.

### 4.7 Native `.so` Libraries (C, C++, Rust, Python, Rattle, Zig, Go)
Drop any compiled `.so` into `libs/arm64-v8a/` (or `libs/<abi>/` or `libs/`) and declare it in Synvra:
```synvra
native "libs/arm64-v8a/libfastmath.so" as fastmath:
    fn fast_add(a: i32, b: i32) -> i32
    @symbol("c_custom_mul")
    fn mul(a: i64, b: i64) -> i64

sync fn initNative() -> bool:
    return fastmath.load()
```
- **Inspect any existing `.so` (including Python C-extensions, Rattle libs, C/C++/Rust libs):**
  ```bash
  synvra native inspect libs/arm64-v8a/libfastmath.so
  ```
- **Compile a C, C++, or Rust library directly into `libs/arm64-v8a/`:**
  ```bash
  synvra native build my_lib.c -o libs/arm64-v8a
  synvra native build my_lib.rs -o libs/arm64-v8a
  ```
- **Bundle DEX + all referenced `.so` libraries into a single `.synpkg`:**
  ```bash
  synvra build main.syn --target bundle -o app.synpkg
  ```

### 4.8 Full DEX Power: Hooks, Hidden APIs & Reflection
```synvra
import android.util.Log
import synvra.hook.MethodHookParam
import synvra.hook.SynvraBridge

@before(android.app.Activity.onCreate, 100)
sync fn onActivityCreate(param: MethodHookParam):
    SynvraBridge.unsealHiddenApi()
    Log.i("Synvra", "Activity created")
```
- `@hook`, `@before`, `@after` intercept any target method in the host Android process.
- `SynvraBridge.unsealHiddenApi()` unseals hidden Android APIs.
- `SynvraBridge.getField(obj, "privateField")` / `setField` / `callMethod` give full access to private/hidden runtime members.
- Use `synvra stubs target.apk -f com/target/ -o stubs/target.sstub` to index any APK/JAR/DEX for compile-time method & hook verification.

---

## 5. CLI Cheat Sheet

```bash
synvra verify <files|dir> [--json] [--strict] [--no-preview] [--profile] [--target dex|native] [--all-targets] [-s app.sstub]
synvra explain <CODE>                                   # Detailed manual for any diagnostic code (e.g. SAFE002, TYPE008, DEX002)
synvra doctor                                           # Check local compilers, cross-compilers, JVM, and SDK
synvra cache inspect | clear                            # Inspect or clear `.synvra_cache/` incremental cache entries
synvra preview <files> [--format ascii|json|svg|png] [-o out]   # 100% accurate multi-panel Cyrillic-ready UI preview
synvra ui-test <files> [-a all] [--devices default|all] [--random-actions N --seed S] [--json]
synvra fix <files> [--write] [--json]                   # Token-safe UI auto-fixer (never touches strings/comments)
synvra watch [dir] [-s app.sstub] [--no-preview]        # Live background self-verifier (tracks embeds & stubs too)
synvra build <files> -o classes.dex [--incremental]     # Direct AST-to-DEX v039 compile (content-addressed cache)
synvra build <files> --target bundle -o out.synpkg      # Bundle DEX + native libs/*.so
synvra build <files> --target native [--triple T] -o bin # Standalone C11 -O3 Native AOT executable (with real dlopen FFI)
synvra run <files>                                      # Compile via Native AOT and execute immediately
synvra test <files> [--filter name] [--allow-compile-only] [--differential] [--differential-ui]  # Isolated Native AOT execution + DEX/UI parity
synvra native inspect <lib.so> [--filter sym]           # Inspect ELF .so exported symbols
synvra native build <src.c|cpp|rs> [--target T] -o libs/arm64-v8a  # Compile native .so library
synvra stubs <app.apk> -f pkg/ -o app.sstub             # Extract APK/JAR/DEX stub index
synvra self-update                                      # Upgrade to latest GitHub Release
```
