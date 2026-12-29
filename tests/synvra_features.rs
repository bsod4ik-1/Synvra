use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn synvra_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_synvra"))
}

#[test]
fn test_ui_panel_verify_preview_and_build_dex() {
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

    // 2. Pre-compilation ASCII wireframe preview
    let preview_out = Command::new(synvra_bin())
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["preview", "examples/ui_panel.syn", "--format", "ascii"])
        .output()
        .expect("Failed to run synvra preview");
    assert!(preview_out.status.success());
    let ascii = String::from_utf8_lossy(&preview_out.stdout);
    assert!(ascii.contains("PANEL SettingsPanel"), "Missing panel header:\n{}", ascii);
    assert!(ascii.contains("Turbo Mode"), "Missing toggle label:\n{}", ascii);
    assert!(ascii.contains("FPS Cap"), "Missing slider label:\n{}", ascii);

    // 3. Compile directly to DEX v039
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
fn test_instant_ui_and_path_error_detection_before_compile() {
    let tmp = std::env::temp_dir().join("synvra_bad_ui_test");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let bad_src = tmp.join("broken_panel.syn");
    fs::write(
        &bad_src,
        r##"
stub "nonexistent/missing_app.sstub"

panel BrokenPanel(title: "Broken", bg: "#ZZZZZZ"):
    buton(id: "dup", text: "Typo Widget")
    button(id: "dup", text: "No Handler")
    slider(id: "bad_slider", label: "Range", min: 100, max: 10, value: 50)
    button(id: "bad_cb", text: "Missing Fn", on_click: ghostHandler)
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
    assert!(!out.status.success(), "Expected verify to fail on broken panel");

    let json = String::from_utf8_lossy(&out.stdout);
    assert!(json.contains("PATH001"), "Expected missing stub PATH001:\n{}", json);
    assert!(json.contains("UI004"), "Expected invalid hex color UI004:\n{}", json);
    assert!(json.contains("UI010"), "Expected unknown widget UI010:\n{}", json);
    assert!(json.contains("UI012"), "Expected duplicate id UI012:\n{}", json);
    assert!(json.contains("UI013"), "Expected missing handler UI013:\n{}", json);
    assert!(json.contains("UI016"), "Expected slider min>=max UI016:\n{}", json);
    assert!(json.contains("UI006"), "Expected undefined handler UI006:\n{}", json);
}

#[test]
fn test_if_expression_and_native_bundle_build() {
    let tmp = std::env::temp_dir().join("synvra_if_expr_test");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let src = tmp.join("if_expr.syn");
    fs::write(
        &src,
        r#"
sync fn classify(n: i32) -> i32:
    val a = if n > 10: 100 else: 1
    val b = if n < 0 { -1 } else if n == 0 { 0 } else { 1 }
    return a + b
"#,
    )
    .unwrap();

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

    // Test bundle target (.synpkg)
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
