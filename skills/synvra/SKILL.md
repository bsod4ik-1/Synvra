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
Whenever `synvra watch .` is running in the background (or after any `synvra verify` / `synvra check --json` call), Synvra automatically writes two live files in the workspace root:
1. **`.synvra/diagnostics.json`** — Machine-readable JSON with `{ ok, errors, warnings, elapsed_ms, files, diagnostics[], ui_previews[] }`. Every diagnostic includes `severity`, `code`, `category`, `file`, `line`, `col`, `message`, and `hint`.
2. **`.synvra/preview.txt`** — 100% deterministic Unicode wireframe previews of every `panel`, `menu`, `screen`, and `dialog` in the project.

### Mandatory AI Agent Loop
1. Start live background verification once per workspace (optional but recommended):
   ```bash
   synvra watch . &
   ```
2. After writing or editing any `.syn` file, either read `.synvra/diagnostics.json` OR run:
   ```bash
   synvra verify path/to/file.syn --json
   ```
3. Before compiling any UI/panel/menu, inspect the exact layout:
   ```bash
   synvra preview path/to/file.syn --format ascii
   # or machine-readable coordinates:
   synvra preview path/to/file.syn --format json
   ```
4. Fix ALL diagnostics (`errors == 0`), then compile instantaneously:
   ```bash
   synvra build path/to/file.syn --incremental -o classes.dex
   ```

### What `synvra verify` Checks Automatically
| Code | Category | What It Catches Before Compilation |
| :--- | :--- | :--- |
| `SYN001` | `syntax` | Lexer / parser errors with exact line, column, and fix hint |
| `SEM001` | `semantic` | Borrow/move-after-use, linear ownership leaks, `await` in `sync fn`, type/contract errors, `@main_thread`/`@worker` data races, `@delete` calls, unused imports |
| `PATH001` | `path` | Missing `stub "..."` file on disk |
| `PATH002` | `path` | Missing `comptime embed("...")` or `comptime embedBytes("...")` asset file on disk |
| `IMP001` | `import` | Missing sibling `.Module` file |
| `IMP002` | `import` | Imported JVM/Android class missing from loaded SDK/stubs |
| `HOOK001` | `hook` | `@hook`/`@before`/`@after` target method missing in loaded SDK/stubs |
| `FFI001`–`FFI002` | `native` | Non-FFI-safe parameter or return type in `native` block |
| `FFI003` | `native` | Declared C symbol NOT exported by the actual `.so` ELF binary on disk |
| `FFI004`–`FFI005` | `native` | Missing or invalid `.so` library in `libs/` / `libs/<abi>/` |
| `UI001`–`UI021` | `ui:<Name>` | Duplicate UI names/IDs, unknown widgets (with typo suggestion), invalid hex colors, negative dimensions, missing `on_click`/`action` on buttons, undefined handler function names, slider `min >= max` or value out of bounds, leaf widgets with children, empty containers, and layout overflow |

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
- `std.gfx` — `ColorUtils`, `MD3Components`, `Path`, `Shader` helpers
- `std.col` — Zero-boxing `IntList`, `FloatList`, `IntIntMap`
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
synvra verify <files|dir> [--json] [-s app.sstub]       # Instant zero-compile full check
synvra preview <files> [--format ascii|json]            # 100% accurate UI layout preview
synvra watch [dir] [-s app.sstub]                       # Live background self-verifier
synvra build <files> -o classes.dex [--incremental]     # Direct AST-to-DEX v039 compile
synvra build <files> --target bundle -o out.synpkg      # Bundle DEX + native libs/*.so
synvra test <files> [--filter name]                     # Run inline `test "name":` blocks
synvra native inspect <lib.so> [--filter sym]           # Inspect ELF .so exported symbols
synvra native build <src.c|cpp|rs> -o libs/arm64-v8a    # Compile native .so library
synvra stubs <app.apk> -f pkg/ -o app.sstub             # Extract APK/JAR/DEX stub index
synvra self-update                                      # Upgrade to latest GitHub Release
```
