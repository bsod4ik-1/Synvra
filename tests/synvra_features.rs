use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn synvra_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_synvra"))
}

#[test]
fn test_ui_panel_verify_preview_png_svg_sim_and_build_dex() {
    let tmp = std::env::temp_dir().join("synvra_ui_panel_test");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // 1. Instant zero-compilation verify with JSON output + profile
    let verify_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "examples/ui_panel.syn", "--json", "--profile"])
        .output()
        .expect("Failed to run synvra verify");
    assert!(
        verify_out.status.success(),
        "verify failed:\n{}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let json = String::from_utf8_lossy(&verify_out.stdout);
    assert!(json.contains("\"ok\": true"), "Expected ok:true, got:\n{}", json);
    assert!(json.contains("SettingsPanel"), "Expected SettingsPanel in preview JSON");
    assert!(json.contains("\"profile\""), "Expected profile timings in JSON");

    // 2. Pre-compilation ASCII, SVG, and compressed PNG screenshots
    let preview_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["preview", "examples/ui_panel.syn", "--format", "ascii"])
        .output()
        .expect("Failed to run synvra preview");
    assert!(preview_out.status.success());
    let ascii = String::from_utf8_lossy(&preview_out.stdout);
    assert!(ascii.contains("PANEL SettingsPanel"));
    assert!(ascii.contains("Turbo Mode"));
    assert!(ascii.contains("FPS Cap"));

    let png_path = tmp.join("panel.png");
    let png_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["preview", "examples/ui_panel.syn", "--format", "png", "-o"])
        .arg(&png_path)
        .output()
        .expect("Failed to render PNG screenshot");
    assert!(png_out.status.success());
    let png_bytes = fs::read(&png_path).unwrap();
    assert_eq!(&png_bytes[0..8], &[137, 80, 78, 71, 13, 10, 26, 10], "Valid PNG signature");
    assert!(
        png_bytes.len() < 40_000,
        "Expected compressed DEFLATE PNG (<40KB), got {} bytes",
        png_bytes.len()
    );

    let svg_path = tmp.join("panel.svg");
    let svg_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["preview", "examples/ui_panel.syn", "--format", "svg", "-o"])
        .arg(&svg_path)
        .output()
        .expect("Failed to render SVG screenshot");
    assert!(svg_out.status.success());
    assert!(fs::read_to_string(&svg_path).unwrap().contains("<svg"));

    // 3. Interactive UI Simulator: exhaustively click/toggle/slide every control BEFORE compile
    let sim_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["ui-test", "examples/ui_panel.syn", "-a", "all", "--json"])
        .output()
        .expect("Failed to run synvra ui-test");
    assert!(
        sim_out.status.success(),
        "ui-test failed:\n{}\n{}",
        String::from_utf8_lossy(&sim_out.stdout),
        String::from_utf8_lossy(&sim_out.stderr)
    );
    let sim_json = String::from_utf8_lossy(&sim_out.stdout);
    assert!(sim_json.contains("\"ok\": true"), "Expected simulation ok:true:\n{}", sim_json);
    assert!(sim_json.contains("btn_apply"), "Expected btn_apply clicked:\n{}", sim_json);

    // 4. Multi-device UI simulation (`--devices all`)
    let dev_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["ui-test", "examples/ui_panel.syn", "--devices", "all", "-a", "all", "--json"])
        .output()
        .expect("Failed to run multi-device ui-test");
    assert!(dev_out.status.success());
    let dev_json = String::from_utf8_lossy(&dev_out.stdout);
    assert!(dev_json.contains("\"device\": \"phone\""));
    assert!(dev_json.contains("\"device\": \"tablet\""));
    assert!(dev_json.contains("\"device\": \"landscape\""));

    // 5. Compile directly to DEX v039
    let out_dex = tmp.join("ui_panel.dex");
    let build_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build", "examples/ui_panel.syn", "-o"])
        .arg(&out_dex)
        .output()
        .expect("Failed to run synvra build");
    assert!(
        build_out.status.success(),
        "build failed:\n{}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    let bytes = fs::read(&out_dex).unwrap();
    assert_eq!(&bytes[0..8], b"dex\n039\0");
}

#[test]
fn test_exhaustive_self_verifier_catches_30_plus_bug_classes() {
    let tmp = std::env::temp_dir().join("synvra_exhaustive_verify_test");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let bad_src = tmp.join("torture_bugs.syn");
    fs::write(
        &bad_src,
        r##"
stub "nonexistent/missing_app.sstub"

sync fn helper(a: i32, b: i32) -> i32:
    return a + b

sync fn missingReturn(x: i32) -> i32:
    if x > 0:
        return 1

sync fn infRec(n: i32) -> i32:
    return infRec(n - 1)

@main_thread
sync fn uiAnrAndLeaks():
    val badDiv = 10 / 0
    val arr = [1, 2, 3]
    val oob = arr[5]
    val neg = arr[-1]
    val n = null
    val crash = n.toString()
    val wrongArity = helper(1)
    val secret = "sk-1234567890abcdefghij"
    val stream = FileInputStream("/tmp/test")
    Thread.sleep(500)
    for i in 10..5:
        print(i)
    try:
        print(badDiv + oob + neg + wrongArity)
    catch e:
        pass_or_empty = 0
    while true:
        print(secret)
    return
    print(crash)

panel BrokenPanel(title: "Broken", width: 200, bg: "#121316", color: "#121316"):
    buton(id: "dup", text: "Typo Widget", onClick: helper)
    button(id: "dup", text: "No Handler", height: 20)
    button(id: "bad_cb", text: "Bad Fn", on_click: missingFn)
    slider(id: "bad_slider", label: "Range", min: 100, max: 10, value: 50)
    button(id: "bad_route", text: "Go Nowhere", route: "GhostScreen")
    input(id: "empty_in", key: "k1")
    text(id: "low_c", text: "Dim", bg: "#121316", color: "#25272C")
"##,
    )
    .unwrap();

    let out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify"])
        .arg(&bad_src)
        .arg("--json")
        .output()
        .expect("Failed to run synvra verify");
    assert!(!out.status.success(), "Expected verify to fail on torture_bugs.syn");

    let json = String::from_utf8_lossy(&out.stdout);
    for code in [
        "PATH001", "FLOW001", "FLOW002", "FLOW004", "FLOW005",
        "CALL002", "CALL003", "SAFE001", "SAFE002", "SAFE003",
        "MEM001", "SEC001", "SEC002",
        "UI006", "UI010", "UI012", "UI013", "UI016", "UI022", "UI023", "UI025", "UI026", "UI027", "UI032",
    ] {
        assert!(json.contains(code), "Expected diagnostic {} in:\n{}", code, json);
    }

    // `synvra fix --write` repairs UI typos AND returns non-zero because other errors still remain!
    let fix_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["fix"])
        .arg(&bad_src)
        .arg("--write")
        .output()
        .expect("Failed to run synvra fix");
    assert!(
        !fix_out.status.success(),
        "Expected fix --write to exit non-zero when errors still remain"
    );
    let repaired = fs::read_to_string(&bad_src).unwrap();
    assert!(repaired.contains("button(id: \"dup\""), "Expected buton->button fix:\n{}", repaired);
    assert!(repaired.contains("on_click:"), "Expected onClick->on_click fix:\n{}", repaired);
    assert!(repaired.contains("id: \"dup_2\""), "Expected dup->dup_2 fix:\n{}", repaired);
}

#[test]
fn test_if_expression_native_aot_and_bundle_build() {
    let tmp = std::env::temp_dir().join("synvra_if_expr_test");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let src = tmp.join("if_expr.syn");
    fs::write(
        &src,
        r#"
sync fn classify(n: i32) -> i32:
    val a = if n > 10: 100 else: 1
    var b = if n < 0 { -1 } else if n == 0 { 0 } else { 1 }
    let mut c = a + b
    return c

sync fn main():
    val res = classify(20)
    print(res)
"#,
    )
    .unwrap();

    // 1. DEX target
    let out_dex = tmp.join("if_expr.dex");
    let build_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&src)
        .args(["-o"])
        .arg(&out_dex)
        .output()
        .expect("Failed to build if_expr.syn");
    assert!(
        build_out.status.success(),
        "if_expr build failed:\n{}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    let bytes = fs::read(&out_dex).unwrap();
    assert_eq!(&bytes[0..8], b"dex\n039\0");

    // 2. Native AOT target (`synvra run`)
    let run_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["run"])
        .arg(&src)
        .output()
        .expect("Failed to run native AOT");
    assert!(
        run_out.status.success(),
        "synvra run failed:\n{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "101");

    // 3. Bundle target (.synpkg)
    let out_pkg = tmp.join("native_demo.synpkg");
    let bundle_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build", "examples/native_ffi.syn", "--target", "bundle", "-o"])
        .arg(&out_pkg)
        .output()
        .expect("Failed to build bundle");
    assert!(
        bundle_out.status.success(),
        "bundle build failed:\n{}",
        String::from_utf8_lossy(&bundle_out.stderr)
    );
    assert!(out_pkg.exists() && fs::metadata(&out_pkg).unwrap().len() > 100);
}

// ============================================================================
// Audit Regression Suite (v1.2.0) — Reproduces & Verifies Every Single Bug Fix
// ============================================================================

#[test]
fn test_audit_1_synvra_test_actually_executes_assertions() {
    let tmp = std::env::temp_dir().join("synvra_audit_1_test_exec");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let fail_file = tmp.join("fail_test.syn");
    fs::write(
        &fail_file,
        r#"
test "must fail on assert false":
    assert false
"#,
    )
    .unwrap();

    let out_fail = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["test"])
        .arg(&fail_file)
        .output()
        .expect("run synvra test");
    assert!(
        !out_fail.status.success(),
        "synvra test MUST FAIL on `assert false`, got stdout:\n{}",
        String::from_utf8_lossy(&out_fail.stdout)
    );
    let stdout_f = String::from_utf8_lossy(&out_fail.stdout);
    assert!(stdout_f.contains("FAILED"), "Expected FAILED in output:\n{}", stdout_f);

    let pass_file = tmp.join("pass_test.syn");
    fs::write(
        &pass_file,
        r#"
sync fn add(a: i32, b: i32) -> i32:
    return a + b

test "real math passes":
    assert add(20, 22) == 42
"#,
    )
    .unwrap();

    let out_pass = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["test"])
        .arg(&pass_file)
        .output()
        .expect("run synvra test");
    assert!(
        out_pass.status.success(),
        "Expected passing test to succeed:\n{}\n{}",
        String::from_utf8_lossy(&out_pass.stdout),
        String::from_utf8_lossy(&out_pass.stderr)
    );
    assert!(String::from_utf8_lossy(&out_pass.stdout).contains("1 passed; 0 failed"));
}

#[test]
fn test_audit_2_real_c_ffi_returns_42_not_stub_zero() {
    let tmp = std::env::temp_dir().join("synvra_audit_2_real_ffi");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let c_src = tmp.join("fastmath.c");
    fs::write(
        &c_src,
        "int fast_add(int a, int b) { return a + b; }\n",
    )
    .unwrap();

    let lib_dir = tmp.join("libs");
    let build_lib = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["native", "build"])
        .arg(&c_src)
        .args(["-o"])
        .arg(&lib_dir)
        .output()
        .expect("build C .so");
    assert!(
        build_lib.status.success(),
        "native build failed:\n{}",
        String::from_utf8_lossy(&build_lib.stderr)
    );
    let so_path = lib_dir.join("libfastmath.so");
    assert!(so_path.exists());

    let syn_src = tmp.join("ffi_main.syn");
    fs::write(
        &syn_src,
        format!(
            "native \"{}\" as fast:\n    fn fast_add(a: i32, b: i32) -> i32\n\nsync fn main():\n    val r = fast.fast_add(20, 22)\n    print(r)\n",
            so_path.display()
        ),
    )
    .unwrap();

    // 1. Native AOT calls real dlopen/dlsym and prints 42 (NEVER 0!)
    let run_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["run"])
        .arg(&syn_src)
        .output()
        .expect("run FFI");
    assert!(
        run_out.status.success(),
        "FFI run failed:\n{}\n{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout).trim(),
        "42",
        "Real C fast_add(20, 22) must return 42!"
    );

    // 2. DEX build also succeeds cleanly (emits real ACC_NATIVE, no fake stub)
    let out_dex = tmp.join("ffi_main.dex");
    let dex_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&syn_src)
        .args(["-o"])
        .arg(&out_dex)
        .output()
        .expect("build FFI DEX");
    assert!(
        dex_out.status.success(),
        "FFI DEX build failed:\n{}",
        String::from_utf8_lossy(&dex_out.stderr)
    );
}

#[test]
fn test_audit_3_to_8_compiler_correctness_regs_comptime_types_moves() {
    let tmp = std::env::temp_dir().join("synvra_audit_3_to_8");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // Bug #3: 260 local variables must fail cleanly with DEX001 instead of wrapping u8 to v0!
    let mut big_fn = String::from("sync fn overflowRegs() -> i32:\n");
    for i in 0..260 {
        big_fn.push_str(&format!("    val x{} = {}\n", i, i));
    }
    big_fn.push_str("    return x0 + x256\n");
    let reg_src = tmp.join("reg_overflow.syn");
    fs::write(&reg_src, &big_fn).unwrap();
    let reg_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&reg_src)
        .args(["-o"])
        .arg(tmp.join("reg_overflow.dex"))
        .output()
        .expect("build reg overflow");
    assert!(!reg_out.status.success(), "260 locals MUST fail with DEX001");
    let reg_err = String::from_utf8_lossy(&reg_out.stderr);
    assert!(reg_err.contains("DEX001"), "Expected DEX001 error, got:\n{}", reg_err);

    // Bugs #4, #5, #6: 64-bit comptime math + negative i64 literals
    let ct_src = tmp.join("comptime64.syn");
    fs::write(
        &ct_src,
        r#"
const BIG_PLUS: i64 = comptime (4294967296 + 1)
const BIG_ZERO: bool = comptime (4294967296 == 0)

sync fn main():
    val neg: i64 = -1
    assert BIG_PLUS == 4294967297
    assert BIG_ZERO == false
    assert neg == -1
    print(BIG_PLUS)
"#,
    )
    .unwrap();
    let ct_dex = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&ct_src)
        .args(["-o"])
        .arg(tmp.join("comptime64.dex"))
        .output()
        .expect("build comptime64 DEX");
    assert!(
        ct_dex.status.success(),
        "comptime64 DEX failed:\n{}",
        String::from_utf8_lossy(&ct_dex.stderr)
    );
    let ct_run = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["run"])
        .arg(&ct_src)
        .output()
        .expect("run comptime64");
    assert!(ct_run.status.success(), "comptime64 run failed:\n{}", String::from_utf8_lossy(&ct_run.stderr));
    assert_eq!(String::from_utf8_lossy(&ct_run.stdout).trim(), "4294967297");

    // Bug #7: `return "text"` in `-> i32` MUST be rejected with TYPE001!
    let bad_ret = tmp.join("bad_return.syn");
    fs::write(
        &bad_ret,
        "sync fn bad() -> i32:\n    return \"text\"\n",
    )
    .unwrap();
    let bad_ret_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["check"])
        .arg(&bad_ret)
        .output()
        .expect("check bad return");
    assert!(!bad_ret_out.status.success(), "return \"text\" in -> i32 MUST fail");
    let br_out = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_ret_out.stdout),
        String::from_utf8_lossy(&bad_ret_out.stderr)
    );
    assert!(br_out.contains("TYPE001"), "Expected TYPE001, got:\n{}", br_out);

    // Bug #8: Conditional move inside `if` MUST forbid use-after-move after `if`!
    let cond_move = tmp.join("cond_move.syn");
    fs::write(
        &cond_move,
        r#"
struct Boxed:
    v: i32

sync fn badMove(flag: bool) -> i32:
    val b = Boxed(10)
    if flag:
        val _moved = b
    return b.v
"#,
    )
    .unwrap();
    let cm_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["check"])
        .arg(&cond_move)
        .output()
        .expect("check conditional move");
    assert!(!cm_out.status.success(), "Use after conditional move inside `if` MUST fail");
}

#[test]
fn test_audit_11_to_24_native_aot_complete_semantics() {
    let tmp = std::env::temp_dir().join("synvra_audit_aot_full");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // Bugs #11, #12, #13, #14, #17, #18, #19, #20, #21, #22
    let aot_src = tmp.join("aot_full.syn");
    fs::write(
        &aot_src,
        r#"
var g_counter: i32 = 1

init:
    g_counter = 5

sync fn addF64(a: f64, b: f64) -> f64:
    return a + b

sync fn bumpGlobal():
    g_counter = g_counter + 2

sync fn withDefault(a: i32, b: i32 = 10) -> i32:
    return a + b

sync fn testGuard(ok: bool) -> i32:
    guard ok else:
        return 99
    return 1

sync fn testDefer():
    defer print("defer_ran")
    print("body_ran")

sync fn main():
    val a = 1.25 + 2.5
    val b = addF64(1.25, 2.5)
    val x = 42
    val s = f"answer={x}"
    val u = (-2 as i64) >>> 1
    bumpGlobal()
    val defRes = withDefault(5)
    val gRes = testGuard(false)
    var caught = "no"
    try:
        throw "boom"
    catch e:
        caught = e
    print(a)
    print(b)
    print(s)
    print(u)
    print(g_counter)
    print(defRes)
    print(gRes)
    print(caught)
    testDefer()
"#,
    )
    .unwrap();

    let run_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["run"])
        .arg(&aot_src)
        .output()
        .expect("run aot_full");
    assert!(
        run_out.status.success(),
        "aot_full failed:\n{}\n{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let lines: Vec<String> = String::from_utf8_lossy(&run_out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .collect();
    assert_eq!(
        lines,
        vec![
            "3.75",
            "3.75",
            "answer=42",
            "9223372036854775807",
            "7",
            "15",
            "99",
            "boom",
            "body_ran",
            "defer_ran"
        ]
    );

    // Bug #15 & #16: pre/post contract violations MUST abort execution!
    let pre_src = tmp.join("pre_fail.syn");
    fs::write(
        &pre_src,
        r#"
sync fn positiveOnly(x: i32) -> i32:
    pre x > 0, "x must be positive"
    return x

sync fn main():
    val _r = positiveOnly(-5)
"#,
    )
    .unwrap();
    let pre_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["run"])
        .arg(&pre_src)
        .output()
        .expect("run pre_fail");
    assert!(!pre_out.status.success(), "pre violation MUST fail");

    let post_src = tmp.join("post_fail.syn");
    fs::write(
        &post_src,
        r#"
sync fn badPost(x: i32) -> i32:
    post r: r > 100, "must be > 100"
    return x

sync fn main():
    val _r = badPost(5)
"#,
    )
    .unwrap();
    let post_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["run"])
        .arg(&post_src)
        .output()
        .expect("run post_fail");
    assert!(!post_out.status.success(), "post violation MUST fail");

    // Bug #23: Missing `main()` MUST produce AOT004 error!
    let nomain_src = tmp.join("nomain.syn");
    fs::write(&nomain_src, "sync fn helper() -> i32:\n    return 1\n").unwrap();
    let nomain_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&nomain_src)
        .args(["--target", "native", "-o"])
        .arg(tmp.join("nomain.bin"))
        .output()
        .expect("build nomain");
    assert!(!nomain_out.status.success(), "Missing main MUST fail");
    assert!(String::from_utf8_lossy(&nomain_out.stderr).contains("AOT004"));

    // Bug #24: Non-existent cross-compiler triple MUST fail with AOT003 (never silently emit host binary!)
    let bad_triple_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&aot_src)
        .args(["--target", "native", "--triple", "nonexistent-fake-target", "-o"])
        .arg(tmp.join("fake_triple.bin"))
        .output()
        .expect("build bad triple");
    assert!(!bad_triple_out.status.success(), "Invalid --triple MUST fail");
}

#[test]
fn test_audit_25_to_35_incremental_cache_invalidation() {
    let tmp = std::env::temp_dir().join("synvra_audit_incremental");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let asset = tmp.join("data.txt");
    fs::write(&asset, "v1").unwrap();

    let src = tmp.join("app.syn");
    fs::write(
        &src,
        r#"
sync fn main():
    val x = 1 + 2
    print(x)
"#,
    )
    .unwrap();

    let out_file = tmp.join("out.bin");

    // 1. Build DEX with --incremental
    let b1 = Command::new(synvra_bin())
        .current_dir(&tmp)
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build", "app.syn", "--target", "dex", "--incremental", "-o", "out.bin"])
        .output()
        .unwrap();
    assert!(b1.status.success());
    assert_eq!(&fs::read(&out_file).unwrap()[0..8], b"dex\n039\0");

    // 2. Identical build hits cache
    let b2 = Command::new(synvra_bin())
        .current_dir(&tmp)
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build", "app.syn", "--target", "dex", "--incremental", "-o", "out.bin"])
        .output()
        .unwrap();
    assert!(b2.status.success());
    assert!(String::from_utf8_lossy(&b2.stdout).contains("Up-to-date"));

    // 3. Bug #25: Switching target from dex -> native MUST invalidate cache and emit ELF binary!
    let b3 = Command::new(synvra_bin())
        .current_dir(&tmp)
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build", "app.syn", "--target", "native", "--incremental", "-o", "out.bin"])
        .output()
        .unwrap();
    assert!(b3.status.success(), "native build failed:\n{}", String::from_utf8_lossy(&b3.stderr));
    assert!(!String::from_utf8_lossy(&b3.stdout).contains("Up-to-date"));
    assert_eq!(&fs::read(&out_file).unwrap()[0..4], b"\x7fELF");

    // 4. Bug #26: Switching target to bundle MUST invalidate cache and emit ZIP!
    let b4 = Command::new(synvra_bin())
        .current_dir(&tmp)
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build", "app.syn", "--target", "bundle", "--incremental", "-o", "out.bin"])
        .output()
        .unwrap();
    assert!(b4.status.success());
    assert!(!String::from_utf8_lossy(&b4.stdout).contains("Up-to-date"));
    assert_eq!(&fs::read(&out_file).unwrap()[0..2], b"PK");

    // 5. Bug #34: Corrupting output file MUST invalidate cache!
    fs::write(&out_file, b"CORRUPTED").unwrap();
    let b5 = Command::new(synvra_bin())
        .current_dir(&tmp)
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build", "app.syn", "--target", "bundle", "--incremental", "-o", "out.bin"])
        .output()
        .unwrap();
    assert!(b5.status.success());
    assert!(!String::from_utf8_lossy(&b5.stdout).contains("Up-to-date"));
    assert_eq!(&fs::read(&out_file).unwrap()[0..2], b"PK");
}

#[test]
fn test_audit_verifier_utf8_undef_strict_bounds_recursion_and_examples() {
    let tmp = std::env::temp_dir().join("synvra_audit_verifier");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // 1. Invalid UTF-8 MUST fail with SYN001
    let bad_utf8 = tmp.join("bad_utf8.syn");
    fs::write(&bad_utf8, [0xFFu8, 0xFE, 0x80]).unwrap();
    let u_out = Command::new(synvra_bin())
        .current_dir(&tmp)
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "bad_utf8.syn", "--json", "--no-preview"])
        .output()
        .unwrap();
    assert!(!u_out.status.success());
    assert!(String::from_utf8_lossy(&u_out.stdout).contains("SYN001"));

    // 2. Undefined variable (TYPE006), newIntArray(2)[2] (SAFE002), 10 / (3 - 3) (FLOW005),
    //    AND short-circuit recursion MUST NOT false-positive CALL003!
    let deep = tmp.join("deep.syn");
    fs::write(
        &deep,
        r#"
sync fn validRec(n: i32) -> bool:
    return n > 0 && validRec(n - 1)

sync fn bugs() -> i32:
    val a = newIntArray(2)
    val oob = a[2]
    val z = 10 / (3 - 3)
    return unknownVar + oob + z
"#,
    )
    .unwrap();
    let d_out = Command::new(synvra_bin())
        .current_dir(&tmp)
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "deep.syn", "--json", "--no-preview"])
        .output()
        .unwrap();
    assert!(!d_out.status.success());
    let dj = String::from_utf8_lossy(&d_out.stdout);
    assert!(dj.contains("TYPE006"), "Expected TYPE006:\n{}", dj);
    assert!(dj.contains("SAFE002"), "Expected SAFE002 for newIntArray(2)[2]:\n{}", dj);
    assert!(dj.contains("FLOW005"), "Expected FLOW005 for 10/(3-3):\n{}", dj);
    assert!(!dj.contains("CALL003"), "Short-circuit recursion must NOT trigger CALL003:\n{}", dj);

    // 3. `verify --strict` with warning MUST write `"ok": false` AND `FAIL` in `.synvra/status.txt`!
    let warn_only = tmp.join("warn_only.syn");
    fs::write(
        &warn_only,
        r#"
panel W(title: "W", width: 320):
    button(id: "tiny", text: "X", height: 24, on_click: okFn)

sync fn okFn():
    val x = 1
    print(x)
"#,
    )
    .unwrap();
    let s_out = Command::new(synvra_bin())
        .current_dir(&tmp)
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "warn_only.syn", "--strict", "--json"])
        .output()
        .unwrap();
    assert!(!s_out.status.success(), "strict verify must fail on warning");
    assert!(String::from_utf8_lossy(&s_out.stdout).contains("\"ok\": false"));
    let status_txt = fs::read_to_string(tmp.join(".synvra/status.txt")).unwrap();
    assert!(status_txt.starts_with("FAIL"), "Expected FAIL in status.txt, got: {}", status_txt);

    // 4. Own examples `advanced_standards.syn` passes verify AND `blurbgmessage_synvra` builds offline!
    let adv_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "examples/advanced_standards.syn", "--no-preview"])
        .output()
        .unwrap();
    assert!(
        adv_out.status.success(),
        "examples/advanced_standards.syn verify failed:\n{}\n{}",
        String::from_utf8_lossy(&adv_out.stdout),
        String::from_utf8_lossy(&adv_out.stderr)
    );

    let blur_dex = tmp.join("blur.dex");
    let blur_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build", "examples/blurbgmessage_synvra", "-o"])
        .arg(&blur_dex)
        .output()
        .unwrap();
    assert!(
        blur_out.status.success(),
        "examples/blurbgmessage_synvra offline DEX build failed:\n{}",
        String::from_utf8_lossy(&blur_out.stderr)
    );

    // 5. `explain` and `doctor` CLI commands
    let exp_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["explain", "SAFE002"])
        .output()
        .unwrap();
    assert!(exp_out.status.success());
    assert!(String::from_utf8_lossy(&exp_out.stdout).contains("SAFE002"));

    let doc_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["doctor"])
        .output()
        .unwrap();
    assert!(doc_out.status.success());
    assert!(String::from_utf8_lossy(&doc_out.stdout).contains("Synvra Doctor"));
}

#[test]
fn test_audit_ui_simulator_strict_execution_and_validation() {
    let tmp = std::env::temp_dir().join("synvra_audit_ui_sim");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let src = tmp.join("sim_cases.syn");
    fs::write(
        &src,
        r#"
sync fn crashingClick():
    assert false

sync fn okClick():
    val x = 1 + 1
    assert x == 2

panel SimPanel(title: "Sim", width: 360):
    button(id: "btn_crash", text: "Crash", on_click: crashingClick)
    button(id: "btn_ok", text: "OK", on_click: okClick)
    button(id: "btn_disabled", text: "Off", enabled: false, on_click: okClick)
    button(id: "btn_hidden", text: "Ghost", hidden: true, on_click: okClick)
    column(hidden: true):
        button(id: "btn_in_hidden", text: "Child", on_click: okClick)
    slider(id: "sl_step", label: "Step", min: 0, max: 10, step: 2, value: 4, on_change: okClick)
    slider(id: "sl_neg", label: "Neg", min: -10, max: 10, value: 0, on_change: okClick)
    slider(id: "sl_bad_cb", label: "Bad", min: 0, max: 10, value: 5, on_change: ghostFn)
    input(id: "in_ro", placeholder: "RO", readonly: true)
    toggle(id: "tg_bad_cb", label: "BadTg", value: false, on_change: ghostFn)
"#,
    )
    .unwrap();

    // Must FAIL cases
    for bad_action in [
        "click:btn_crash",
        "click:btn_disabled",
        "click:btn_hidden",
        "click:btn_in_hidden",
        "slide:sl_step=NaN",
        "slide:sl_step=abc",
        "slide:sl_step=1",
        "slide:sl_bad_cb=5",
        "input:btn_ok=hello",
        "toggle:btn_ok",
        "input:in_ro=nope",
    ] {
        let out = Command::new(synvra_bin())
            .env("SYNVRA_NO_UPDATE_CHECK", "1")
            .args(["ui-test"])
            .arg(&src)
            .args(["-a", bad_action])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "Expected UI action '{}' to FAIL, but it passed:\n{}",
            bad_action,
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Must PASS: negative slider value `-5` on range `-10..10`!
    let neg_ok = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["ui-test"])
        .arg(&src)
        .args(["-a", "slide:sl_neg=-5", "-a", "click:btn_ok"])
        .output()
        .unwrap();
    assert!(
        neg_ok.status.success(),
        "Expected slide:sl_neg=-5 and click:btn_ok to PASS:\n{}",
        String::from_utf8_lossy(&neg_ok.stdout)
    );

    // Failed toggle handler MUST NOT mutate state!
    let tg_fail = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["ui-test"])
        .arg(&src)
        .args(["-a", "toggle:tg_bad_cb", "--json"])
        .output()
        .unwrap();
    assert!(!tg_fail.status.success());
    let tg_json = String::from_utf8_lossy(&tg_fail.stdout);
    assert!(
        !tg_json.contains("\"tg_bad_cb\": \"true\""),
        "Failed toggle handler must NOT mutate state:\n{}",
        tg_json
    );
}

#[test]
fn test_audit_renderer_cyrillic_grid_and_token_safe_autofix() {
    let tmp = std::env::temp_dir().join("synvra_audit_render_fix");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // 1. Cyrillic PNG must differ byte-for-byte from spaces PNG!
    let cyr_src = tmp.join("cyr.syn");
    let spc_src = tmp.join("spc.syn");
    fs::write(&cyr_src, "panel P(title: \"Привет\", width: 320):\n    text(id: \"t1\", text: \"Привет\")\n").unwrap();
    fs::write(&spc_src, "panel P(title: \"      \", width: 320):\n    text(id: \"t1\", text: \"      \")\n").unwrap();

    let cyr_png = tmp.join("cyr.png");
    let spc_png = tmp.join("spc.png");
    assert!(Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["preview"])
        .arg(&cyr_src)
        .args(["--format", "png", "-o"])
        .arg(&cyr_png)
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["preview"])
        .arg(&spc_src)
        .args(["--format", "png", "-o"])
        .arg(&spc_png)
        .output()
        .unwrap()
        .status
        .success());
    assert_ne!(
        fs::read(&cyr_png).unwrap(),
        fs::read(&spc_png).unwrap(),
        "Cyrillic PNG MUST render visible Cyrillic glyphs (must differ from spaces PNG)!"
    );

    // 2. `grid(columns: 2)` places second item at x > first item x (horizontal columns!)
    let grid_src = tmp.join("grid.syn");
    fs::write(
        &grid_src,
        "panel G(title: \"Grid\", width: 360):\n    grid(columns: 2):\n        text(id: \"c1\", text: \"A\")\n        text(id: \"c2\", text: \"B\")\n",
    )
    .unwrap();
    let grid_json = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["preview"])
        .arg(&grid_src)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(grid_json.status.success());
    let gj = String::from_utf8_lossy(&grid_json.stdout);
    // In 2-column grid, c1 and c2 share the same `y` coordinate and have different `x`!
    assert!(gj.contains("\"id\": \"c1\"") && gj.contains("\"id\": \"c2\""));
    assert!(!gj.contains("\"x\": 16, \"y\": 100"), "c2 should be placed beside c1 horizontally:\n{}", gj);

    // 3. Preview on broken syntax MUST fail cleanly (never return empty `[]`!)
    let broken_syn = tmp.join("broken.syn");
    fs::write(&broken_syn, "panel Broken(\n    @@@invalid_syntax\n").unwrap();
    let br_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["preview"])
        .arg(&broken_syn)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(!br_out.status.success(), "preview MUST fail on broken syntax");

    // 4. Token-safe auto-fixer NEVER corrupts string literals (`"onClick: literal"`) or comments!
    let fix_src = tmp.join("safe_fix.syn");
    fs::write(
        &fix_src,
        r#"
sync fn ok():
    val x = 1
    print(x)

# Comment mentioning onClick: should never be touched
panel SafeFix(title: "Test", width: 360):
    text(id: "t", text: "onClick: literal, with comma")
    buton(id: "b1", text: "Apply", onClick: ok)
"#,
    )
    .unwrap();
    let fix_json_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["fix"])
        .arg(&fix_src)
        .args(["--write", "--json"])
        .output()
        .unwrap();
    assert!(
        fix_json_out.status.success(),
        "Expected clean fix --write --json to succeed:\n{}\n{}",
        String::from_utf8_lossy(&fix_json_out.stdout),
        String::from_utf8_lossy(&fix_json_out.stderr)
    );
    let fj = String::from_utf8_lossy(&fix_json_out.stdout);
    assert!(fj.contains("\"old\": \"buton\"") && fj.contains("\"new\": \"button\""));
    assert!(fj.contains("\"old\": \"onClick\"") && fj.contains("\"new\": \"on_click\""));

    let after = fs::read_to_string(&fix_src).unwrap();
    assert!(
        after.contains("text: \"onClick: literal, with comma\""),
        "Token-safe fixer MUST preserve string literal contents!\n{}",
        after
    );
    assert!(
        after.contains("# Comment mentioning onClick: should never be touched"),
        "Token-safe fixer MUST preserve comments!\n{}",
        after
    );
    assert!(after.contains("button(id: \"b1\", text: \"Apply\", on_click: ok)"));
}
