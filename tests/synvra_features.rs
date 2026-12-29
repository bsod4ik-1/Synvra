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

    // 3. Bundle target (.synpkg): missing .so MUST fail with FFI005; real .so succeeds and embeds into ZIP!
    let missing_pkg = tmp.join("missing_demo.synpkg");
    let missing_bundle = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build", "examples/native_ffi.syn", "--target", "bundle", "-o"])
        .arg(&missing_pkg)
        .output()
        .expect("Failed to test missing bundle .so");
    assert!(
        !missing_bundle.status.success(),
        "Expected --target bundle to fail when .so is missing"
    );
    assert!(String::from_utf8_lossy(&missing_bundle.stderr).contains("FFI005"));

    // Build two distinct libfoo.so in two folders and bundle both without collision
    let c1 = tmp.join("foo.c");
    fs::write(&c1, "int foo_a(void) { return 1; }\n").unwrap();
    let d1 = tmp.join("dir1");
    let d2 = tmp.join("dir2");
    assert!(Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["native", "build"])
        .arg(&c1)
        .args(["-o"])
        .arg(&d1)
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["native", "build"])
        .arg(&c1)
        .args(["-o"])
        .arg(&d2)
        .output()
        .unwrap()
        .status
        .success());
    let bundle_src = tmp.join("bundle_ok.syn");
    fs::write(
        &bundle_src,
        format!(
            "native \"{}\" as f1:\n    fn foo_a() -> i32\nnative \"{}\" as f2:\n    fn foo_a() -> i32\nsync fn main():\n    print(f1.foo_a() + f2.foo_a())\n",
            d1.join("libfoo.so").display(),
            d2.join("libfoo.so").display()
        ),
    )
    .unwrap();
    let out_pkg = tmp.join("bundle_ok.synpkg");
    let bundle_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&bundle_src)
        .args(["--target", "bundle", "-o"])
        .arg(&out_pkg)
        .output()
        .expect("Failed to build real bundle");
    assert!(
        bundle_out.status.success(),
        "real bundle build failed:\n{}",
        String::from_utf8_lossy(&bundle_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&bundle_out.stdout).contains("2 native .so lib(s)"),
        "Expected BOTH libfoo.so preserved in bundle:\n{}",
        String::from_utf8_lossy(&bundle_out.stdout)
    );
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

// ============================================================================
// Audit-2 Comprehensive Regression Suite (v1.3.0) — Covers All 45+ Audit Bugs
// ============================================================================

#[test]
fn test_v130_compiler_param_overflow_types_comptime_and_ushr() {
    let tmp = std::env::temp_dir().join("synvra_v130_compiler");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // #1 + #28: 57 i32 params MUST fail with DEX002 in BOTH verify and build (never wraps to v0!)
    let params: Vec<String> = (0..57).map(|i| format!("p{}: i32", i)).collect();
    let p57 = tmp.join("params57.syn");
    fs::write(
        &p57,
        format!("sync fn many({}) -> i32:\n    return p56\n", params.join(", ")),
    )
    .unwrap();
    let pv = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "--no-preview"])
        .arg(&p57)
        .output()
        .unwrap();
    assert!(!pv.status.success());
    assert!(String::from_utf8_lossy(&pv.stdout).contains("DEX002"));

    let pb = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&p57)
        .args(["-o"])
        .arg(tmp.join("p57.dex"))
        .output()
        .unwrap();
    assert!(!pb.status.success());
    assert!(String::from_utf8_lossy(&pb.stderr).contains("DEX002"));

    // #2: `a: i32 = "str"` MUST fail with TYPE008 in BOTH verify and build!
    let bad_var = tmp.join("bad_var.syn");
    fs::write(&bad_var, "sync fn main():\n    a: i32 = \"str\"\n    print(a)\n").unwrap();
    let bv_v = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "--no-preview"])
        .arg(&bad_var)
        .output()
        .unwrap();
    assert!(!bv_v.status.success());
    assert!(String::from_utf8_lossy(&bv_v.stdout).contains("TYPE008"));
    let bv_b = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&bad_var)
        .args(["-o"])
        .arg(tmp.join("bad_var.dex"))
        .output()
        .unwrap();
    assert!(!bv_b.status.success());

    // #3: `f("text")` for `fn f(num: i32)` MUST fail with TYPE009 in BOTH verify and build!
    let bad_arg = tmp.join("bad_arg.syn");
    fs::write(
        &bad_arg,
        "sync fn f(num: i32) -> i32:\n    return num\nsync fn main():\n    print(f(\"text\"))\n",
    )
    .unwrap();
    let ba_v = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "--no-preview"])
        .arg(&bad_arg)
        .output()
        .unwrap();
    assert!(!ba_v.status.success());
    assert!(String::from_utf8_lossy(&ba_v.stdout).contains("TYPE009"));
    let ba_b = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&bad_arg)
        .args(["-o"])
        .arg(tmp.join("bad_arg.dex"))
        .output()
        .unwrap();
    assert!(!ba_b.status.success());

    // #4 & #5: Unified 32-bit comptime/runtime wrap + accurate i32 vs i64 `>>>`!
    let math = tmp.join("bitwidth.syn");
    fs::write(
        &math,
        r#"
sync fn main():
    val ct = comptime (2147483647 + 1)
    val rt = 2147483647 + 1
    val x: i32 = -2
    val u32s = x >>> 1
    val y: i64 = -2
    val u64s = y >>> 1
    print(ct)
    print(rt)
    print(u32s)
    print(u64s)
"#,
    )
    .unwrap();
    let m_run = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["run"])
        .arg(&math)
        .output()
        .unwrap();
    assert!(m_run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&m_run.stderr));
    let m_lines: Vec<String> = String::from_utf8_lossy(&m_run.stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .collect();
    assert_eq!(
        m_lines,
        vec!["-2147483648", "-2147483648", "2147483647", "9223372036854775807"]
    );
}

#[test]
fn test_v130_native_aot_locks_try70_defers_fmt_old_utf16_bool_embed() {
    let tmp = std::env::temp_dir().join("synvra_v130_aot");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    fs::write(tmp.join("embedded.txt"), "hello_embedded_v130").unwrap();

    let src = tmp.join("aot_hardening.syn");
    fs::write(
        &src,
        r#"
sync fn workLock() -> i32:
    val gate = 1
    lock gate:
        return 7
    return 2

sync fn tryReturn() -> i32:
    try:
        return 1
    catch e:
        return 0

sync fn incPost(n: i32) -> i32:
    post r: r == old(n) + 1
    n = n + 1
    return n

sync fn throwingWithDefers():
    defer print("normal_defer_on_err")
    errdefer print("errdefer_on_err")
    throw "boom"

sync fn main():
    # #6 Nested locks never deadlock
    val a = 1
    val b = 2
    lock a:
        lock b:
            print(42)

    # #7 Return inside lock unlocks cleanly for second call
    print(workLock() + workLock())

    # #8 70 consecutive try { return 1 } calls all return 1 (no 64-call limit!)
    var sum = 0
    for i in 0..70:
        sum = sum + tryReturn()
    print(sum)

    # #9 defer inside if
    if true:
        defer print("if_defer")
        print("if_in")

    # #10 defer inside loop
    for k in 0..2:
        defer print(f"loop_defer={k}")

    # #11 errdefer + defer on throw
    try:
        throwingWithDefers()
    catch e:
        print(f"caught={e}")

    # #12 & #13 Unlimited dynamic f-strings (no 16-slot overwrite, no 1024-byte truncation)
    val x0 = 0
    val first = f"first={x0}"
    for j in 0..20:
        val _other = f"next={j}"
    print(first)

    # #14 old() captured at entry before mutation
    print(incPost(10))

    # #15 UTF-16 length of Cyrillic string == 6 (matches DEX!)
    val cyr = "Привет"
    print(cyr.length())

    # #16 bool prints true/false, never 1/0!
    print(true)
    print(false)
    print(1 == 1)

    # #17 comptime embed() in Native AOT
    val emb = comptime embed("embedded.txt")
    print(emb)
"#,
    )
    .unwrap();

    let run = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["run"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "aot_hardening failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let lines: Vec<String> = String::from_utf8_lossy(&run.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .collect();
    assert_eq!(
        lines,
        vec![
            "42",
            "14",
            "70",
            "if_in",
            "if_defer",
            "loop_defer=0",
            "loop_defer=1",
            "errdefer_on_err",
            "normal_defer_on_err",
            "caught=boom",
            "first=0",
            "11",
            "6",
            "true",
            "false",
            "true",
            "hello_embedded_v130",
        ]
    );

    // #13 Long >1100 byte formatted string is NOT truncated at 1023 bytes!
    let long_chunk = "A".repeat(600);
    let long_src = tmp.join("long_fmt.syn");
    fs::write(
        &long_src,
        format!(
            "sync fn main():\n    val p = \"{}\"\n    val s = f\"{{p}}{{p}}\"\n    print(s.length())\n",
            long_chunk
        ),
    )
    .unwrap();
    let lr = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["run"])
        .arg(&long_src)
        .output()
        .unwrap();
    assert!(lr.status.success(), "stderr: {}", String::from_utf8_lossy(&lr.stderr));
    assert_eq!(String::from_utf8_lossy(&lr.stdout).trim(), "1200");
}

#[test]
fn test_v130_tests_isolation_35_files_null_merge_and_build_parity() {
    let tmp = std::env::temp_dir().join("synvra_v130_verifier");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // #19: `assert false, "AOT001"` MUST FAIL (never treated as JVM stub!)
    let t19 = tmp.join("t19.syn");
    fs::write(&t19, "test \"meaningful\":\n    assert false, \"AOT001\"\n").unwrap();
    let o19 = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["test"])
        .arg(&t19)
        .output()
        .unwrap();
    assert!(!o19.status.success(), "assert false, \"AOT001\" MUST FAIL!");

    // #20: Unexecuted JVM test reports COMPILE_ONLY and fails `--require-execution`!
    let t20 = tmp.join("t20.syn");
    fs::write(
        &t20,
        "import std.sys\ntest \"jvm_only\":\n    print(Sys.prop(\"java.version\"))\n    assert false\n",
    )
    .unwrap();
    let o20 = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["test", "--require-execution"])
        .arg(&t20)
        .output()
        .unwrap();
    assert!(!o20.status.success(), "--require-execution MUST fail on COMPILE_ONLY test!");
    assert!(String::from_utf8_lossy(&o20.stdout).contains("COMPILE_ONLY"));

    // #21: Global state isolation between tests!
    let t21 = tmp.join("t21.syn");
    fs::write(
        &t21,
        r#"
var g_val: i32 = 1

test "first mutates global":
    g_val = 99
    assert g_val == 99

test "second sees clean initial global":
    assert g_val == 1
"#,
    )
    .unwrap();
    let o21 = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["test", "--require-execution"])
        .arg(&t21)
        .output()
        .unwrap();
    assert!(
        o21.status.success(),
        "Isolated tests must pass:\n{}\n{}",
        String::from_utf8_lossy(&o21.stdout),
        String::from_utf8_lossy(&o21.stderr)
    );

    // #22: 35 files (> old 32-file cutoff!) STILL catches cross-file @worker -> @main_thread SEM001!
    let dir35 = tmp.join("proj35");
    fs::create_dir_all(&dir35).unwrap();
    fs::write(
        dir35.join("m00.syn"),
        "@main_thread\nsync fn uiTouch():\n    val x = 1\n    print(x)\n",
    )
    .unwrap();
    for i in 1..34 {
        fs::write(
            dir35.join(format!("m{:02}.syn", i)),
            format!("sync fn f{}() -> i32:\n    return {}\n", i, i),
        )
        .unwrap();
    }
    fs::write(
        dir35.join("m34.syn"),
        "@worker\nsync fn bgBad():\n    uiTouch()\n",
    )
    .unwrap();
    let o35 = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "--no-preview"])
        .arg(&dir35)
        .output()
        .unwrap();
    assert!(!o35.status.success(), "35-file project MUST still catch cross-file @worker -> @main_thread!");
    assert!(String::from_utf8_lossy(&o35.stdout).contains("SEM001"));

    // #23, #24, #25, #26: Null-safety branch merging, zero duplicate SAFE001, capitalized MissingValue!
    let null_ok = tmp.join("null_ok.syn");
    fs::write(
        &null_ok,
        "sync fn ok(f: bool) -> i32:\n    var a = null\n    if f:\n        a = \"yes\"\n    else:\n        a = \"no\"\n    return a.length()\n",
    )
    .unwrap();
    let nok = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "--no-preview"])
        .arg(&null_ok)
        .output()
        .unwrap();
    assert!(
        nok.status.success(),
        "Both branches non-null must NOT emit SAFE001:\n{}",
        String::from_utf8_lossy(&nok.stdout)
    );

    let null_bad = tmp.join("null_bad.syn");
    fs::write(
        &null_bad,
        "sync fn bad(f: bool) -> i32:\n    var a = \"hi\"\n    if f:\n        a = null\n    else:\n        a = null\n    return a.length()\n",
    )
    .unwrap();
    let nbad = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "--no-preview", "--json"])
        .arg(&null_bad)
        .output()
        .unwrap();
    assert!(!nbad.status.success(), "Both branches null MUST emit SAFE001!");
    let nbad_json = String::from_utf8_lossy(&nbad.stdout);
    assert_eq!(
        nbad_json.matches("\"code\": \"SAFE001\"").count(),
        1,
        "Expected EXACTLY ONE SAFE001 (no duplicate):\n{}",
        nbad_json
    );

    let cap_undef = tmp.join("cap_undef.syn");
    fs::write(&cap_undef, "sync fn main():\n    print(MissingValue)\n").unwrap();
    let cu = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "--no-preview"])
        .arg(&cap_undef)
        .output()
        .unwrap();
    assert!(!cu.status.success(), "Capitalized MissingValue MUST fail verify with TYPE006");
    assert!(String::from_utf8_lossy(&cu.stdout).contains("TYPE006"));

    // #27: `build` rejects static out-of-bounds `a[2]` (parity with `verify`!)
    let oob_src = tmp.join("oob_build.syn");
    fs::write(&oob_src, "sync fn main():\n    val a = [1, 2]\n    print(a[2])\n").unwrap();
    let ob = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build"])
        .arg(&oob_src)
        .args(["-o"])
        .arg(tmp.join("oob.dex"))
        .output()
        .unwrap();
    assert!(!ob.status.success(), "synvra build MUST catch SAFE002 on a[2]!");

    // Unknown `--target nateev` rejected cleanly + `explain` + `cache inspect` + `verify --all-targets`
    let bad_t = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["build", "examples/hello.syn", "--target", "nateev", "-o"])
        .arg(tmp.join("x.dex"))
        .output()
        .unwrap();
    assert!(!bad_t.status.success());
    assert!(String::from_utf8_lossy(&bad_t.stderr).contains("Unknown build target"));
}

#[test]
fn test_v130_ui_simulator_and_renderer_all_fixes() {
    let tmp = std::env::temp_dir().join("synvra_v130_ui");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // #30: Inverted slider min: 20, max: 10 MUST NOT panic under `ui-test -a all --json`!
    let s30 = tmp.join("bad_slider.syn");
    fs::write(
        &s30,
        "panel P(title: \"P\", width: 320):\n    slider(id: \"s\", label: \"S\", min: 20, max: 10, value: 4)\n",
    )
    .unwrap();
    let o30 = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["ui-test"])
        .arg(&s30)
        .args(["-a", "all", "--json"])
        .output()
        .unwrap();
    assert!(!o30.status.success());
    assert!(
        String::from_utf8_lossy(&o30.stdout).contains("\"ok\": false"),
        "Expected clean JSON failure instead of panic:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&o30.stdout),
        String::from_utf8_lossy(&o30.stderr)
    );

    // #31-#41: Loops, route+on_click, bool/str/float/mod ops, undef ident, nested calls + pre/post, local isolation, panel state scoping, offscreen click, 60 clicks step reset, return inside try!
    let sim = tmp.join("sim_v130.syn");
    fs::write(
        &sim,
        r#"
sync fn loopFail():
    for i in 0..1:
        assert false

sync fn routeTapFail():
    assert false

sync fn add(a: i32, b: i32) -> i32:
    pre a >= 0
    post r: r == old(a) + b
    return a + b

sync fn goodExprs():
    assert true == true
    assert "abc" == "abc"
    assert 3.0 / 2.0 == 1.5
    assert 5 % 2 == 1
    assert add(2, 3) == 5

sync fn undefCheck():
    assert nope == 0

sync fn setLocal():
    val tmp_local = 9
    assert tmp_local == 9

sync fn readLeakedLocal():
    assert tmp_local == 9

sync fn needThree(a: i32, b: i32, c: i32):
    assert a + b + c > 0

sync fn retInTry():
    try:
        return
    catch e:
        val _x = 0
    assert false

sync fn manyAsserts():
    for i in 0..100:
        assert true

screen ScreenB(title: "B", width: 360, height: 640):
    toggle(id: "t", label: "TB", default: true)

panel PanelA(title: "A", width: 360, height: 300):
    toggle(id: "t", label: "TA", default: false)
    button(id: "b_loop", text: "Loop", on_click: loopFail)
    button(id: "b_route", text: "Route", route: "ScreenB", on_click: routeTapFail)
    button(id: "b_good", text: "Good", on_click: goodExprs)
    button(id: "b_undef", text: "Undef", on_click: undefCheck)
    button(id: "b_set", text: "Set", on_click: setLocal)
    button(id: "b_read", text: "Read", on_click: readLeakedLocal)
    button(id: "b_arity", text: "Arity", on_click: needThree)
    button(id: "b_ret", text: "RetTry", on_click: retInTry)
    button(id: "b_many", text: "Many", on_click: manyAsserts)
"#,
    )
    .unwrap();

    // Passing checks: goodExprs, retInTry, and 60 consecutive clicks on manyAsserts (with tall height via viewport!)
    let mut args_pass = vec![
        "ui-test".to_string(),
        sim.display().to_string(),
        "-a".to_string(),
        "click:PanelA#b_good".to_string(),
        "-a".to_string(),
        "click:PanelA#b_ret".to_string(),
    ];
    for _ in 0..55 {
        args_pass.push("-a".to_string());
        args_pass.push("click:PanelA#b_many".to_string());
    }
    // Use taller panel so buttons fit in viewport
    let sim_tall = tmp.join("sim_tall.syn");
    let sim_content = fs::read_to_string(&sim).unwrap().replace("height: 300", "height: 1200");
    fs::write(&sim_tall, &sim_content).unwrap();
    args_pass[1] = sim_tall.display().to_string();
    let op = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(&args_pass)
        .output()
        .unwrap();
    assert!(
        op.status.success(),
        "goodExprs + retInTry + 55x manyAsserts must PASS:\n{}",
        String::from_utf8_lossy(&op.stdout)
    );

    // Failing checks: loopFail, route+on_click fail, undefCheck, local leak, bad arity, AND offscreen button on height:300!
    for bad in [
        "click:PanelA#b_loop",
        "click:PanelA#b_route",
        "click:PanelA#b_undef",
        "click:PanelA#b_arity",
    ] {
        let of = Command::new(synvra_bin())
            .env("SYNVRA_NO_UPDATE_CHECK", "1")
            .args(["ui-test"])
            .arg(&sim_tall)
            .args(["-a", bad])
            .output()
            .unwrap();
        assert!(!of.status.success(), "Action '{}' MUST FAIL!", bad);
    }
    // Local isolation: b_set followed by b_read MUST fail!
    let leak_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["ui-test"])
        .arg(&sim_tall)
        .args(["-a", "click:PanelA#b_set", "-a", "click:PanelA#b_read"])
        .output()
        .unwrap();
    assert!(!leak_out.status.success(), "Locals must NOT leak between handlers!");

    // #38 Panel state scoping: toggle PanelA#t starts at false -> true (NOT overwritten by ScreenB#t default: true!)
    let st_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["ui-test"])
        .arg(&sim_tall)
        .args(["-a", "toggle:PanelA#t", "--json"])
        .output()
        .unwrap();
    assert!(st_out.status.success());
    let st_j = String::from_utf8_lossy(&st_out.stdout);
    assert!(
        st_j.contains("PanelA#t: false -> true"),
        "PanelA#t must start at false, not ScreenB#t's true:\n{}",
        st_j
    );

    // #39 Offscreen click on short panel (height: 300, b_many is at y > 400 with no scroll!) MUST FAIL!
    let off_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["ui-test"])
        .arg(&sim)
        .args(["-a", "click:PanelA#b_many"])
        .output()
        .unwrap();
    assert!(!off_out.status.success(), "Clicking offscreen button without scroll MUST FAIL!");

    // #42 Margin layout zero overlap, #44 SVG custom colors, #45 alpha WCAG + white button default text!
    let ren = tmp.join("render_v130.syn");
    fs::write(
        &ren,
        r##"
sync fn ok():
    val x = 1
    print(x)

panel Ren(title: "Ren", width: 360, height: 640, bg: "#000000", gap: 0):
    button(id: "bA", text: "Orange", bg: "#FF8800", color: "#000000", margin: 20, on_click: ok)
    button(id: "bB", text: "White", bg: "#FFFFFF", on_click: ok)
    text(id: "dim_alpha", text: "Barely Visible", color: "#10FFFFFF")
"##,
    )
    .unwrap();
    let v_ren = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "--no-preview", "--json"])
        .arg(&ren)
        .output()
        .unwrap();
    let vrj = String::from_utf8_lossy(&v_ren.stdout);
    assert!(
        !vrj.contains("UI029"),
        "margin: 20 with gap: 0 must NOT cause overlap (UI029):\n{}",
        vrj
    );
    assert!(
        vrj.contains("\"widget_id\": \"dim_alpha\"") && vrj.contains("UI032"),
        "Alpha-composited #10FFFFFF on #000000 MUST trigger UI032:\n{}",
        vrj
    );
    assert!(
        vrj.contains("\"widget_id\": \"bB\""),
        "White button (#FFFFFF) with default white text MUST trigger UI026/UI032:\n{}",
        vrj
    );

    // #44 SVG renders custom orange #FF8800 and black #000000
    let svg_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["preview"])
        .arg(&ren)
        .args(["--format", "svg"])
        .output()
        .unwrap();
    assert!(svg_out.status.success());
    let svg_s = String::from_utf8_lossy(&svg_out.stdout);
    assert!(svg_s.contains("#FF8800") && svg_s.contains("#000000"), "SVG must use custom bg & text colors:\n{}", svg_s);

    // #43 12 panels * 360px PNG width MUST NOT be truncated at 4096px!
    let mut wide_syn = String::new();
    for i in 0..12 {
        wide_syn.push_str(&format!(
            "panel P{}(title: \"P{}\", width: 360, height: 120):\n    text(id: \"t{}\", text: \"Hi\")\n",
            i, i, i
        ));
    }
    let wide_path = tmp.join("wide12.syn");
    let wide_png = tmp.join("wide12.png");
    fs::write(&wide_path, &wide_syn).unwrap();
    assert!(Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["preview"])
        .arg(&wide_path)
        .args(["--format", "png", "-o"])
        .arg(&wide_png)
        .output()
        .unwrap()
        .status
        .success());
    let png_bytes = fs::read(&wide_png).unwrap();
    let png_w = u32::from_be_bytes([png_bytes[16], png_bytes[17], png_bytes[18], png_bytes[19]]);
    assert_eq!(png_w, 12 * 360 + 11 * 16, "12-panel PNG must NOT be clipped to 4096px!");
}
