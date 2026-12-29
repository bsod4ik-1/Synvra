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

    // 1. Instant zero-compilation verify with JSON output
    let verify_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["verify", "examples/ui_panel.syn", "--json"])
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

    // 2. Pre-compilation ASCII, SVG, and PNG screenshots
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

    // 4. Compile directly to DEX v039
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
        "UI006", "UI010", "UI012", "UI013", "UI016", "UI022", "UI023", "UI025", "UI026", "UI027",
    ] {
        assert!(json.contains(code), "Expected diagnostic {} in:\n{}", code, json);
    }

    // Also test `synvra fix --write` repairs typos (`buton`->`button`, `onClick`->`on_click`, duplicate `dup`->`dup_2`)
    let fix_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["fix"])
        .arg(&bad_src)
        .arg("--write")
        .output()
        .expect("Failed to run synvra fix");
    assert!(fix_out.status.success());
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
