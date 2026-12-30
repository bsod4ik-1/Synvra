use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn synvra_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_synvra"))
}

fn find_android_tool(name: &str) -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for suffix in ["", ".bat", ".exe"] {
                let cand = dir.join(format!("{}{}", name, suffix));
                if cand.exists() {
                    return Some(cand);
                }
            }
        }
    }
    for env_key in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Ok(sdk) = std::env::var(env_key) {
            let bt = PathBuf::from(&sdk).join("build-tools");
            if let Ok(entries) = fs::read_dir(bt) {
                for e in entries.flatten() {
                    for suffix in ["", ".bat", ".exe"] {
                        let cand = e.path().join(format!("{}{}", name, suffix));
                        if cand.exists() {
                            return Some(cand);
                        }
                    }
                }
            }
        }
    }
    None
}

fn find_d8_tool() -> Option<PathBuf> {
    find_android_tool("d8")
}

fn find_dexdump_tool() -> Option<PathBuf> {
    find_android_tool("dexdump")
}

fn verify_dex_with_d8(dex_path: &std::path::Path, out_dir: &std::path::Path) {
    if let Some(d8) = find_d8_tool() {
        fs::create_dir_all(out_dir).unwrap();
        let mut cmd = if d8.extension().and_then(|s| s.to_str()) == Some("bat") {
            let mut c = Command::new("cmd");
            c.args(["/C"]).arg(&d8);
            c
        } else {
            Command::new(&d8)
        };
        cmd.args(["--min-api", "31", "--output"]).arg(out_dir);
        if std::path::Path::new("android.jar").exists() {
            cmd.args(["--lib", "android.jar"]);
        }
        let d8_out = cmd.arg(dex_path).output().expect("Failed to execute d8");
        assert!(
            d8_out.status.success(),
            "d8 rejected {}:\n{}",
            dex_path.display(),
            String::from_utf8_lossy(&d8_out.stderr)
        );
    }
}

fn verify_dex_magic_and_dexdump(dex_path: &std::path::Path) {
    let bytes = fs::read(dex_path).expect("DEX file must exist");
    assert!(bytes.len() > 112, "DEX file too small");
    assert_eq!(&bytes[0..8], b"dex\n039\0", "Invalid DEX v039 magic");
    let file_size = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]) as usize;
    assert_eq!(file_size, bytes.len(), "DEX header file_size mismatch");
    let header_size = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
    assert_eq!(header_size, 0x70, "DEX header_size must be 0x70");
    let endian_tag = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
    assert_eq!(endian_tag, 0x12345678, "Invalid DEX endian tag");
    let stored_adler = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let (mut s1, mut s2): (u32, u32) = (1, 0);
    for &b in &bytes[12..] {
        s1 = (s1 + b as u32) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    assert_eq!(stored_adler, (s2 << 16) | s1, "DEX Adler-32 checksum corrupted!");

    if let Some(dexdump) = find_dexdump_tool() {
        let out = Command::new(&dexdump)
            .args(["-d", "-f"])
            .arg(dex_path)
            .output()
            .expect("Failed to execute dexdump");
        assert!(
            out.status.success(),
            "dexdump failed on {}:\n{}",
            dex_path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn test_build_examples_and_verify_dex() {
    let tmp_dir = std::env::temp_dir().join("synvra_e2e_tests");
    let _ = fs::create_dir_all(&tmp_dir);

    for (src, out_name) in [
        ("examples/hello.syn", "hello.dex"),
        ("examples/hook_vector.syn", "hook_vector.dex"),
        ("examples/async_interop.syn", "async_interop.dex"),
        ("examples/contracts_vector17.syn", "contracts_vector17.dex"),
    ] {
        let out_dex = tmp_dir.join(out_name);
        let status = Command::new(synvra_bin())
            .args(["build", src, "-o"])
            .arg(&out_dex)
            .status()
            .expect("Failed to run synvra build");
        assert!(status.success(), "synvra build failed on {}", src);
        verify_dex_magic_and_dexdump(&out_dex);
    }
}

#[test]
fn test_borrow_checker_and_sync_await_rejections() {
    let invalid = Command::new(synvra_bin())
        .args(["check", "examples/invalid_borrow.syn"])
        .output()
        .expect("Failed to run synvra check");
    assert!(!invalid.status.success(), "Expected BorrowChecker failure");
    let stderr = String::from_utf8_lossy(&invalid.stderr);
    assert!(
        stderr.contains("moved"),
        "Expected move error in stderr, got: {}",
        stderr
    );

    let tmp_file = std::env::temp_dir().join("synvra_sync_await_err.syn");
    fs::write(
        &tmp_file,
        "sync fn bad():\n    x = await compute()\n",
    )
    .unwrap();
    let sync_err = Command::new(synvra_bin())
        .args(["check"])
        .arg(&tmp_file)
        .output()
        .expect("Failed to run synvra check on sync await test");
    assert!(!sync_err.status.success(), "Expected sync+await failure");
}

#[test]
fn test_bidirectional_java_interop_dex_generation() {
    let tmp_dir = std::env::temp_dir().join("synvra_java_interop_test");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    // 1. Always compile Synvra module directly to DEX and validate header/checksum
    let synvra_dex = tmp_dir.join("async_interop.dex");
    let status = Command::new(synvra_bin())
        .args(["build", "examples/async_interop.syn", "-o"])
        .arg(&synvra_dex)
        .status()
        .expect("synvra build failed");
    assert!(status.success());
    verify_dex_magic_and_dexdump(&synvra_dex);

    let Some(d8_bat) = find_d8_tool() else {
        return;
    };

    // 2. Compile JavaHost against compile-only stubs representing Synvra's generated classes
    let stub_dir = tmp_dir.join("stubs");
    fs::create_dir_all(stub_dir.join("synvra/hook")).unwrap();
    fs::write(
        stub_dir.join("Main.java"),
        "public class Main {\n\
         public static int compute_sync(int x) { return 0; }\n\
         public static int async_pipeline(int s) { return 0; }\n\
         }\n",
    )
    .unwrap();
    fs::write(
        stub_dir.join("Packet.java"),
        "public class Packet {\n\
         public int seq; public int payload; public boolean active;\n\
         public Packet(int a, int b, boolean c) {}\n\
         }\n",
    )
    .unwrap();
    fs::write(
        stub_dir.join("synvra/hook/SynvraBridge.java"),
        "package synvra.hook;\n\
         public class SynvraBridge {\n\
         public static boolean unsealHiddenApi() { return false; }\n\
         public static Object getField(Object o, String n) { return null; }\n\
         public static boolean setField(Object o, String n, Object v) { return false; }\n\
         }\n",
    )
    .unwrap();

    let host_src = tmp_dir.join("JavaHost.java");
    fs::write(
        &host_src,
        "import synvra.hook.SynvraBridge;\n\
         public class JavaHost {\n\
           private int secretPin = 1337;\n\
           public static void main(String[] args) {\n\
             int syncRes = Main.compute_sync(21);\n\
             int asyncRes = Main.async_pipeline(10);\n\
             Packet pkt = new Packet(asyncRes, 77, true);\n\
             JavaHost host = new JavaHost();\n\
             boolean unsealed = SynvraBridge.unsealHiddenApi();\n\
             Object before = SynvraBridge.getField(host, \"secretPin\");\n\
             SynvraBridge.setField(host, \"secretPin\", 9999);\n\
             System.out.println(\"JAVA_INTEROP sync=\" + syncRes + \" async=\" + asyncRes + \" pkt.seq=\" + pkt.seq + \" unsealed=\" + unsealed + \" secret_before=\" + before + \" secret_after=\" + host.secretPin);\n\
           }\n\
         }\n",
    )
    .unwrap();

    let classes_dir = tmp_dir.join("classes");
    fs::create_dir_all(&classes_dir).unwrap();
    let javac_stubs = Command::new("javac")
        .args(["-d"])
        .arg(&classes_dir)
        .arg(stub_dir.join("Main.java"))
        .arg(stub_dir.join("Packet.java"))
        .arg(stub_dir.join("synvra/hook/SynvraBridge.java"))
        .status()
        .expect("javac stubs failed");
    assert!(javac_stubs.success());

    let host_out = tmp_dir.join("host_out");
    fs::create_dir_all(&host_out).unwrap();
    let javac_host = Command::new("javac")
        .args(["-cp"])
        .arg(&classes_dir)
        .arg("-d")
        .arg(&host_out)
        .arg(&host_src)
        .status()
        .expect("javac JavaHost failed");
    assert!(javac_host.success());

    let mut command = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(&d8_bat);
        c
    } else {
        Command::new(&d8_bat)
    };
    let d8_status = command
        .args(["--min-api", "31", "--output"])
        .arg(&tmp_dir)
        .arg(host_out.join("JavaHost.class"))
        .status()
        .expect("d8 failed");
    assert!(d8_status.success());

    let host_dex = tmp_dir.join("classes.dex");
    assert!(host_dex.exists(), "d8 must produce classes.dex");
    verify_dex_magic_and_dexdump(&host_dex);
}

#[test]
fn test_contracts_policies_and_d8_verification() {
    let tmp_dir = std::env::temp_dir().join("synvra_contracts_e2e");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let mut sizes = Vec::new();
    for policy in ["enforce", "observe", "guard", "quick", "ignore"] {
        let out_dex = tmp_dir.join(format!("cv_{}.dex", policy));
        let out = Command::new(synvra_bin())
            .args([
                "build",
                "examples/contracts_vector17.syn",
                "--contracts",
                policy,
                "-o",
            ])
            .arg(&out_dex)
            .output()
            .expect("Failed to run synvra build --contracts");
        assert!(
            out.status.success(),
            "synvra build failed for policy {}: {}",
            policy,
            String::from_utf8_lossy(&out.stderr)
        );
        verify_dex_magic_and_dexdump(&out_dex);
        sizes.push((policy, fs::metadata(&out_dex).unwrap().len()));
    }

    let enforce_sz = sizes.iter().find(|(p, _)| *p == "enforce").unwrap().1;
    let ignore_sz = sizes.iter().find(|(p, _)| *p == "ignore").unwrap().1;
    assert!(
        enforce_sz > ignore_sz,
        "enforce dex ({}) should exceed ignore dex ({}) due to contract checks",
        enforce_sz,
        ignore_sz
    );

    verify_dex_with_d8(&tmp_dir.join("cv_enforce.dex"), &tmp_dir.join("d8_out"));

    let bad_policy = Command::new(synvra_bin())
        .args([
            "check",
            "examples/contracts_vector17.syn",
            "--contracts",
            "invalid_mode",
        ])
        .output()
        .expect("Failed to run synvra check with invalid policy");
    assert!(!bad_policy.status.success(), "Expected invalid contract policy error");
}

#[test]
fn test_borrow_checker_scoped_and_loop_rules() {
    let tmp_dir = std::env::temp_dir().join("synvra_checker_rules");
    fs::create_dir_all(&tmp_dir).unwrap();

    // 1. Scoped immutable borrow released when inner `if` scope exits
    let scoped_ok = tmp_dir.join("scoped_ok.syn");
    fs::write(
        &scoped_ok,
        "struct Item:\n    v: i32\n\nsync fn ok():\n    x = Item(10)\n    if true:\n        r = &x\n    mr = &mut x\n",
    )
    .unwrap();
    let ok_out = Command::new(synvra_bin())
        .args(["check"])
        .arg(&scoped_ok)
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "Expected scoped borrow to release after if block, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // 2. `break` outside loop rejected
    let bad_break = tmp_dir.join("bad_break.syn");
    fs::write(&bad_break, "sync fn bad():\n    break\n").unwrap();
    let brk_out = Command::new(synvra_bin())
        .args(["check"])
        .arg(&bad_break)
        .output()
        .unwrap();
    assert!(!brk_out.status.success(), "Expected error on break outside loop");

    // 3. `await` inside `try/catch` rejected cleanly during build
    let bad_try_await = tmp_dir.join("bad_try_await.syn");
    fs::write(
        &bad_try_await,
        "async fn helper() -> i32:\n    return 1\n\nasync fn bad() -> i32:\n    try:\n        x = await helper()\n        return x\n    catch e:\n        return 0\n",
    )
    .unwrap();
    let try_out = Command::new(synvra_bin())
        .args(["build"])
        .arg(&bad_try_await)
        .args(["-o"])
        .arg(tmp_dir.join("bad_try_await.dex"))
        .output()
        .unwrap();
    assert!(!try_out.status.success(), "Expected rejection of await inside try/catch");
}

#[test]
fn test_new_synvra_features_build_and_d8() {
    let tmp_dir = std::env::temp_dir().join("synvra_new_features_e2e");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let stub_file = tmp_dir.join("custom_api.sstub");
    fs::write(
        &stub_file,
        "\
C com/ext/HostWidget : java/lang/Object
  F S+ FLAG I
  F + hiddenVal I
  M S+ make (FI)Lcom/ext/HostWidget;
  M + score (F)I
",
    )
    .unwrap();

    let mod_a = tmp_dir.join("state_mod.syn");
    fs::write(
        &mod_a,
        r#"package com.e2e
module StateMod

volatile active: bool = true
buf: [f32] = [f32; 9]
lockObj: Object = null

init:
    lockObj = Object()
    buf[0] = 2.5

sync fn getSum() -> f32:
    lock lockObj:
        s = 0.0
        for x in buf:
            s = s + x
        return s
"#,
    )
    .unwrap();

    let mod_b = tmp_dir.join("hook_mod.syn");
    fs::write(
        &mod_b,
        r#"package com.e2e
module HookMod

import synvra.hook.SynvraBridge
import java.util.ArrayList
import com.ext.HostWidget

@before("com.ext.HostWidget", "score", "(F)I", 10)
sync fn onBeforeScore(param):
    w = param.thisObject as? HostWidget
    if w != null and param.arg(0) is Number:
        f = (param.arg(0) as? Number) ?? 0
        if f > 0:
            param.setResult(HostWidget.FLAG)

@after("com.ext.HostWidget", "score", "(F)I", 20)
sync fn onAfterScore(param):
    res = (param.getResult() as? Integer) ?? 0
    param.setResult(res + 1)

sync fn runCheck(self, host: Object = null, customBridge: Object = null) -> bool:
    cl = host != null ? host.getClass().getClassLoader() : self.getClass().getClassLoader()
    w = HostWidget.make(StateMod.getSum(), HostWidget.FLAG)
    directScore = w.score(StateMod.active ? 1.5 : 0.5)
    list = ArrayList()
    list.add(HookMod.class)
    count = 0
    for _cls in list:
        count = count + 1
    SynvraBridge.installHooks()
    attached = SynvraBridge.attachHooks(cl, customBridge)
    wasAttached = SynvraBridge.isHooksAttached()
    SynvraBridge.unhookAll()
    try:
        return directScore >= 0 and count == 1 and (attached >= 0 or !wasAttached)
    catch _e as Throwable:
        return false
"#,
    )
    .unwrap();

    let out_dex = tmp_dir.join("new_features.dex");
    let build = Command::new(synvra_bin())
        .args(["build"])
        .arg(&mod_a)
        .arg(&mod_b)
        .args(["-s"])
        .arg(&stub_file)
        .args(["-o"])
        .arg(&out_dex)
        .output()
        .expect("Failed to run synvra build for new features");
    assert!(
        build.status.success(),
        "New features build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    verify_dex_magic_and_dexdump(&out_dex);
    verify_dex_with_d8(&out_dex, &tmp_dir.join("d8_out"));
}

#[test]
fn test_blurbgmessage_synvra_build_sstub_apk_and_d8() {
    let stub_path = PathBuf::from("stubs/exteragram.sstub");
    if !stub_path.exists() {
        return;
    }

    let tmp_dir = std::env::temp_dir().join("synvra_blurbg_e2e");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let files = [
        "examples/blurbgmessage_synvra/blur_config.syn",
        "examples/blurbgmessage_synvra/blur_drawer.syn",
        "examples/blurbgmessage_synvra/blur_hook_bridge.syn",
    ];

    let chk = Command::new(synvra_bin())
        .arg("check")
        .args(files)
        .output()
        .expect("synvra check failed");
    assert!(
        chk.status.success(),
        "synvra check failed:\n{}",
        String::from_utf8_lossy(&chk.stderr)
    );

    let sstub_dex = tmp_dir.join("blur_sstub.dex");
    let build_sstub = Command::new(synvra_bin())
        .arg("build")
        .args(files)
        .args(["-s"])
        .arg(&stub_path)
        .args(["-o"])
        .arg(&sstub_dex)
        .output()
        .expect("synvra build with sstub failed");
    assert!(
        build_sstub.status.success(),
        "synvra build with sstub failed:\n{}",
        String::from_utf8_lossy(&build_sstub.stderr)
    );
    verify_dex_magic_and_dexdump(&sstub_dex);
    verify_dex_with_d8(&sstub_dex, &tmp_dir.join("d8_sstub"));
    if let Some(dexdump) = find_dexdump_tool() {
        let disasm = Command::new(&dexdump)
            .args(["-d", sstub_dex.to_str().unwrap()])
            .output()
            .expect("dexdump -d failed");
        let disasm_txt = String::from_utf8_lossy(&disasm.stdout);
        assert!(
            disasm_txt.contains("Landroid/graphics/Paint;.setShader:(Landroid/graphics/Shader;)Landroid/graphics/Shader;"),
            "Paint.setShader must resolve to Shader superclass signature"
        );
        assert!(
            disasm_txt.contains("Landroid/graphics/Paint;.setColorFilter:(Landroid/graphics/ColorFilter;)Landroid/graphics/ColorFilter;"),
            "Paint.setColorFilter must resolve to ColorFilter superclass signature"
        );
        assert!(
            !disasm_txt.contains("setShader:(Landroid/graphics/BitmapShader;)V")
                && !disasm_txt.contains("setShader:(Landroid/graphics/LinearGradient;)V")
                && !disasm_txt.contains("setColorFilter:(Landroid/graphics/PorterDuffColorFilter;)V"),
            "Must not emit unlinked subclass method signatures"
        );
        assert!(
            disasm_txt.contains("dispatchDirectHook") && disasm_txt.contains("packed-switch"),
            "BlurBGMessage runtime must include direct packed-switch hook dispatcher"
        );
        assert!(
            !disasm_txt.contains("Lsynvra/hook/HookInvocationHandler;"),
            "Unused HookInvocationHandler should be pruned from BlurBGMessage DEX"
        );
        if let Some(draw_glass) = disasm_txt.split("name          : 'drawGlass'").nth(1) {
            let regs: u32 = draw_glass
                .split("registers     : ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse().ok())
                .expect("drawGlass registers line missing");
            let insn_units: u32 = draw_glass
                .split("insns size    : ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse().ok())
                .expect("drawGlass insns size line missing");
            assert!(
                regs <= 16,
                "Expected drawGlass register compaction <= 16, got {regs}"
            );
            assert!(
                insn_units <= 320,
                "Expected drawGlass code size <= 320 units, got {insn_units}"
            );
        } else {
            panic!("drawGlass method missing in dexdump disassembly");
        }
        for meth_name in ["SynvraBridge.lookupField:", "SynvraBridge.lookupMethods:"] {
            let block = disasm_txt
                .split(meth_name)
                .nth(1)
                .and_then(|s| s.split("catches").next())
                .unwrap_or_else(|| panic!("{meth_name} missing in dexdump disassembly"));
            let lines: Vec<&str> = block.lines().collect();
            let put_idxs: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter_map(|(i, l)| {
                    if l.contains("ConcurrentHashMap;.putIfAbsent:") {
                        Some(i)
                    } else {
                        None
                    }
                })
                .collect();
            assert_eq!(
                put_idxs.len(),
                2,
                "{meth_name} expected 2 putIfAbsent calls, got {put_idxs:?}"
            );
            let inner_put_idx = put_idxs[1];
            assert!(
                inner_put_idx > 0
                    && lines[inner_put_idx - 1]
                        .contains("check-cast v1, Ljava/util/concurrent/ConcurrentHashMap;"),
                "{meth_name} must check-cast v1 immediately before inner putIfAbsent (after branch merge):\n{block}"
            );
            let inner_put_pc = lines[inner_put_idx]
                .split('|')
                .nth(1)
                .and_then(|rhs| rhs.split(':').next())
                .map(str::trim)
                .expect("putIfAbsent PC missing");
            let jumps_over_cast = lines.iter().take(inner_put_idx).any(|l| {
                (l.contains("if-") || l.contains("goto")) && l.contains(&format!(", {inner_put_pc} "))
            });
            assert!(
                !jumps_over_cast,
                "{meth_name} must not branch over check-cast directly to inner putIfAbsent at {inner_put_pc}:\n{block}"
            );
        }
    }

    let apk_path = PathBuf::from("exteraGram-full-universal-20261102.apk");
    if apk_path.exists() {
        // Test `synvra stubs` CLI subcommand
        let exported_stub = tmp_dir.join("cli_exported.sstub");
        let stubs_cmd = Command::new(synvra_bin())
            .args([
                "stubs",
                apk_path.to_str().unwrap(),
                "-f",
                "org/telegram/ui/ActionBar/MessageDrawable",
                "-o",
            ])
            .arg(&exported_stub)
            .output()
            .expect("synvra stubs failed");
        assert!(
            stubs_cmd.status.success(),
            "synvra stubs failed:\n{}",
            String::from_utf8_lossy(&stubs_cmd.stderr)
        );
        let exported_txt = fs::read_to_string(&exported_stub).unwrap();
        assert!(exported_txt.contains("org/telegram/ui/ActionBar/MessageDrawable"));

        // Verify APK direct stub build matches sstub build byte-for-byte
        let apk_dex = tmp_dir.join("blur_apk.dex");
        let build_apk = Command::new(synvra_bin())
            .arg("build")
            .args(files)
            .args(["-s"])
            .arg(&apk_path)
            .args(["-o"])
            .arg(&apk_dex)
            .output()
            .expect("synvra build with APK failed");
        assert!(
            build_apk.status.success(),
            "synvra build with APK failed:\n{}",
            String::from_utf8_lossy(&build_apk.stderr)
        );
        assert_eq!(
            fs::read(&sstub_dex).unwrap(),
            fs::read(&apk_dex).unwrap(),
            "DEX compiled with stubs/exteragram.sstub and direct APK must match byte-for-byte"
        );
        verify_dex_with_d8(&apk_dex, &tmp_dir.join("d8_apk"));
    }
}

#[test]
fn test_structured_imports_oop_and_d8_verification() {
    let tmp_dir = std::env::temp_dir().join("synvra_modern_features_e2e");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let unused_src = tmp_dir.join("unused_probe.syn");
    fs::write(
        &unused_src,
        "module UnusedCheck alias com.test.modern\n\nimport android.util.Log\nimport java.util.ArrayList\n\nsync fn ping() -> void: Log.d(\"Probe\", \"ok\")\n",
    )
    .unwrap();

    let reject = Command::new(synvra_bin())
        .args(["check", unused_src.to_str().unwrap()])
        .output()
        .expect("Failed to run synvra check");
    assert!(
        !reject.status.success(),
        "Expected synvra check to fail on unused import"
    );
    let reject_err = String::from_utf8_lossy(&reject.stderr);
    assert!(
        reject_err.contains("Unused import 'java.util.ArrayList'"),
        "Unexpected error output:\n{reject_err}"
    );

    let allowed = Command::new(synvra_bin())
        .args([
            "check",
            unused_src.to_str().unwrap(),
            "--allow-unused-imports",
        ])
        .output()
        .expect("Failed to run synvra check --allow-unused-imports");
    assert!(
        allowed.status.success(),
        "Expected --allow-unused-imports to succeed:\n{}",
        String::from_utf8_lossy(&allowed.stderr)
    );

    let modern_src = tmp_dir.join("modern_features.syn");
    fs::write(
        &modern_src,
        r#"module ModernProbe alias com.test.ModernApp

import android:
    graphics.drawable: ColorDrawable, Drawable
    util.Log
import java.lang.StringBuilder

const BASE_TAG: String = "Modern"

struct Point:
    x: i32
    y: i32 = 2
    fn dot() -> i32 = x * x + y * y

class Session:
    name: String
    hits: i32 = 0

    fn record(delta: i32 = 1) -> i32:
        hits += delta
        return hits

    static fn open(name: String) -> Session = Session(name)

object Runner:
    sync fn run(d: Drawable, sb: StringBuilder, mode: String) -> i32:
        sb?.append(BASE_TAG)
        s = Session.open(mode)
        total = s.record()
        when d:
            is ColorDrawable -> total += (d.getColor() & 0xFF)
            else -> total += 1
        if mode == "fast":
            total *= 2
        pt = Point(3)
        Log.d(BASE_TAG, f"mode={mode}, len={sb?.length() ?? 0}, dot={pt.dot()}")
        return total + pt.dot()
"#,
    )
    .unwrap();

    let out_dex = tmp_dir.join("modern_features.dex");
    let build = Command::new(synvra_bin())
        .args(["build", modern_src.to_str().unwrap(), "-o"])
        .arg(&out_dex)
        .output()
        .expect("Failed to run synvra build on modern_features.syn");
    assert!(
        build.status.success(),
        "synvra build modern_features failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    verify_dex_magic_and_dexdump(&out_dex);
    verify_dex_with_d8(&out_dex, &tmp_dir.join("d8_modern"));

    if let Some(dexdump) = find_dexdump_tool() {
        let disasm = Command::new(&dexdump)
            .args(["-d", out_dex.to_str().unwrap()])
            .output()
            .expect("dexdump -d failed");
        let disasm_txt = String::from_utf8_lossy(&disasm.stdout);
        assert!(
            disasm_txt.contains("Ljava/util/Objects;.equals:(Ljava/lang/Object;Ljava/lang/Object;)Z"),
            "Expected String == String to compile to Objects.equals:\n{disasm_txt}"
        );
        assert!(
            disasm_txt.contains("Lcom/test/ModernApp$Runner;"),
            "Expected nested object class Lcom/test/ModernApp$Runner; in DEX"
        );
    }
}

#[test]
fn test_synvra_pkg_cli_and_tree_shaking_build() {
    let tmp_root = std::env::temp_dir().join(format!("synvra_pkg_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root).unwrap();

    let app_dir = tmp_root.join("my_app");
    fs::create_dir_all(&app_dir).unwrap();

    // 1. synvra pkg init in app directory (should NOT contain a package block)
    let init_out = Command::new(synvra_bin())
        .current_dir(&app_dir)
        .args(["pkg", "init"])
        .output()
        .expect("pkg init failed");
    assert!(init_out.status.success());
    let manifest_content = fs::read_to_string(app_dir.join("synvra.kdl")).unwrap();
    assert!(!manifest_content.contains("package {"));
    assert!(manifest_content.contains("dependencies {"));

    // 2. Create library in a sibling directory
    let lib_dir = tmp_root.join("math_lib");
    let lib_src = lib_dir.join("src");
    fs::create_dir_all(&lib_src).unwrap();
    fs::write(
        lib_dir.join("synvra.kdl"),
        r#"package {
    name "math-lib"
    version "1.0.0"
}
dependencies {
}
"#,
    )
    .unwrap();

    fs::write(
        lib_src.join("math.syn"),
        r#"
fn fast_calc(x: i32) -> i32:
    return x * 2

fn unused_complex_algorithm(x: i32) -> i32:
    return x * 100
"#,
    )
    .unwrap();

    // 3. synvra pkg add in app directory
    let add_out = Command::new(synvra_bin())
        .current_dir(&app_dir)
        .args(["pkg", "add", "math-lib", "--path", lib_dir.to_str().unwrap()])
        .output()
        .expect("pkg add failed");
    assert!(add_out.status.success());

    // 4. Create app code calling fast_calc
    let app_src = app_dir.join("main.syn");
    fs::write(
        &app_src,
        r#"
fn main_entry() -> i32:
    return fast_calc(21)
"#,
    )
    .unwrap();

    // 5. synvra build
    let out_dex = app_dir.join("classes.dex");
    let build_out = Command::new(synvra_bin())
        .current_dir(&app_dir)
        .args(["build", "main.syn", "-o", "classes.dex"])
        .output()
        .expect("build failed");
    assert!(
        build_out.status.success(),
        "synvra build failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    verify_dex_magic_and_dexdump(&out_dex);
    verify_dex_with_d8(&out_dex, &app_dir.join("d8_out"));

    // 6. Verify tree-shaking in pure Rust (always runs!) + optional dexdump
    let dex_raw = fs::read(&out_dex).unwrap();
    let dex_lossy = String::from_utf8_lossy(&dex_raw);
    assert!(dex_lossy.contains("fast_calc"), "fast_calc must be in DEX");
    assert!(!dex_lossy.contains("unused_complex_algorithm"), "unused_complex_algorithm must be tree-shaken away!");
    if let Some(dexdump) = find_dexdump_tool() {
        let disasm = Command::new(&dexdump)
            .args(["-d", out_dex.to_str().unwrap()])
            .output()
            .expect("dexdump failed");
        let txt = String::from_utf8_lossy(&disasm.stdout);
        assert!(txt.contains("fast_calc"), "fast_calc must be in DEX");
        assert!(!txt.contains("unused_complex_algorithm"), "unused_complex_algorithm must be tree-shaken away!");
    }

    let _ = fs::remove_dir_all(&tmp_root);
}

#[test]
fn test_advanced_standards_and_incremental_test_cli() {
    let tmp_dir = std::env::temp_dir().join("synvra_advanced_standards_test");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let example_path = std::env::current_dir().unwrap().join("examples/advanced_standards.syn");

    // 1. synvra test command
    let test_out = Command::new(synvra_bin())
        .args(["test", example_path.to_str().unwrap()])
        .output()
        .expect("synvra test failed");
    assert!(
        test_out.status.success(),
        "synvra test stderr: {}",
        String::from_utf8_lossy(&test_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(stdout.contains("test result: ok. 3 passed; 0 failed"));

    // 2. synvra build with --incremental
    let out_dex = tmp_dir.join("advanced.dex");
    let b1 = Command::new(synvra_bin())
        .current_dir(&tmp_dir)
        .args(["build", example_path.to_str().unwrap(), "-o", out_dex.to_str().unwrap(), "--incremental"])
        .output()
        .expect("synvra build failed");
    assert!(b1.status.success(), "b1 failed: {}", String::from_utf8_lossy(&b1.stderr));
    assert!(out_dex.exists());
    verify_dex_magic_and_dexdump(&out_dex);

    // 3. Second build should hit incremental cache
    let b2 = Command::new(synvra_bin())
        .current_dir(&tmp_dir)
        .args(["build", example_path.to_str().unwrap(), "-o", out_dex.to_str().unwrap(), "--incremental"])
        .output()
        .expect("synvra build second run failed");
    assert!(b2.status.success(), "b2 failed: {}", String::from_utf8_lossy(&b2.stderr));
    let b2_out = String::from_utf8_lossy(&b2.stdout);
    assert!(b2_out.contains("[incremental] Up-to-date"));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_stdlib_gfx_md3_col_reflect_bench_and_d8() {
    let tmp_dir = std::env::temp_dir().join("synvra_stdlib_gfx_md3_e2e");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let src_path = tmp_dir.join("gfx_md3_showcase.syn");
    fs::write(
        &src_path,
        r#"
package com.test.md3
module GfxMd3Showcase

import std.gfx
import std.col
import std.reflect
import std.bench
import android.graphics: Canvas, Paint, Path, Matrix
import org.telegram.ui.ActionBar.MessageDrawable

struct BoxedPair<A, B>:
    let a: A
    let b: B

inline sync fn blendChannelFast(a: i32, b: i32) -> i32:
    return (a + b) / 2

sync fn renderShowcase(canvas: Canvas, paint: Paint, path: Path, matrix: Matrix, target: Object) -> i32:
    let seed = comptime ColorUtils.rgb(103, 80, 164)
    let secretTag = comptime encrypt("SynvraMD3GlassSecret")
    let pair = BoxedPair<i32, f32>(seed, 16.0)
    let intList = List<i32>(8)
    intList.add(blendChannelFast(100, 200))
    let intMap = Map<i32, i32>(16)
    intMap.put(seed, intList.get(0))

    let scheme = MD3Tokens.dynamicDarkScheme(pair.a)
    let glassColor = ColorUtils.tintForGlass(scheme.surfaceContainerHigh, scheme.primary, 92)
    let borderColor = ColorUtils.adaptiveStrokeFor(scheme.surfaceContainerHigh, 48)

    Bench.measure("md3_showcase"):
        canvas.withSave:
            canvas.withTranslation(12.0, 16.0):
                PathKit.bubblePath(path, 0.0, 0.0, 240.0, 88.0, pair.b, true)
                let shader = ShaderKit.linearDiagonal(0.0, 0.0, 240.0, 88.0, glassColor, scheme.primaryContainer)
                ShaderKit.fitCoverMatrix(matrix, 180, 280, 240, 88)
                MD3Components.drawGlassPath(canvas, path, paint, paint, shader, glassColor, borderColor, 1.5)
                MD3Components.drawPillChip(canvas, paint, 16.0, 16.0, 120.0, 48.0, scheme.secondaryContainer, scheme.outline, true, MD3Tokens.STATE_HOVER_ALPHA)
                MD3Components.drawSwitch(canvas, paint, 140.0, 16.0, 52.0, 32.0, 0.75, scheme)
                MD3Components.drawBadgeDot(canvas, paint, 210.0, 24.0, 6.0, scheme.error, scheme.surface, 2.0)

    let r = Reflect.getInt(target, "alpha", 255)
    if secretTag.length() > 0:
        return intMap.get(seed, 0) + r
    return 0

@before(MessageDrawable.draw, 10)
sync fn hookDraw(param: MethodHookParam, canvas: Canvas, paint: Paint):
    if canvas != null:
        let _ = canvas.getWidth()
"#,
    )
    .unwrap();

    let out_dex = tmp_dir.join("gfx_md3.dex");
    let build_out = Command::new(synvra_bin())
        .args([
            "build",
            src_path.to_str().unwrap(),
            "-o",
            out_dex.to_str().unwrap(),
        ])
        .output()
        .expect("synvra build failed");
    assert!(
        build_out.status.success(),
        "synvra build failed:\n{}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    verify_dex_magic_and_dexdump(&out_dex);
    verify_dex_with_d8(&out_dex, &tmp_dir.join("d8_out"));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v2_seven_modern_features_embed_and_d8() {
    let tmp_dir = std::env::temp_dir().join("synvra_v2_modern_features_e2e");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    fs::write(tmp_dir.join("payload.txt"), "SynvraV2SecretPayload").unwrap();
    let src_path = tmp_dir.join("v2_app.syn");
    fs::write(
        &src_path,
        r#"
package com.test.v2e2e
module V2App

error IoErr:
    Missing
    Corrupt

sync fn loadNum(ok: bool) -> i32 ! IoErr:
    if !ok:
        return IoErr.Missing
    return 42

sync fn runTyped(ok: bool) -> i32 ! IoErr:
    val n = try loadNum(ok)
    return n * 2

enum State:
    Idle
    Busy

value struct Vec2:
    x: f32
    y: f32
    fn dot(o: Vec2) -> f32 = x * o.x + y * o.y

linear struct Token:
    id: i32
    fn release(consume self) -> i32 = self.id

struct Item:
    code: i32
    label: str

object Store:
    volatile prop limit: i32 = 10:
        get() = field
        set(v):
            field = v < 0 ? 0 : v

@sendable
struct Event:
    id: i32
    tag: str

sync fn entry(st: State, maybe: str) -> i32:
    val a = runTyped(true) catch -1
    val b = runTyped(false) catch |e| (e == IoErr.Missing ? 5 : 0)
    val stateScore = 0
    match st:
        case State.Idle if a > 0 -> stateScore = 10
        case State.Idle -> stateScore = 1
        case State.Busy -> stateScore = 2
    val chainScore = 0
    if let s = maybe and s.length() > 1:
        chainScore = s.length()
    val v = Vec2(2.0, 3.0)
    val t = Token(7)
    val tid = t.release()
    val embedded = comptime embed("payload.txt")
    val encrypted = comptime encrypt(embed("payload.txt"))
    val raw = comptime embedBytes("payload.txt")
    val item = Item(3, "ok")
    val log = ""
    comptime for f in fieldsOf(Item):
        log = log + f"{f.name}={item.[f]};"
    Store.limit = 25
    val ev = Event(1, comptime typeName(Item))
    return a + b + stateScore + chainScore + (v.dot(v) as i32) + tid + embedded.length() + encrypted.length() + raw.length + log.length() + Store.limit + ev.id
"#,
    )
    .unwrap();

    let out_dex = tmp_dir.join("v2_app.dex");
    let build_out = Command::new(synvra_bin())
        .args(["build", src_path.to_str().unwrap(), "-o", out_dex.to_str().unwrap()])
        .output()
        .expect("synvra build v2_app failed");
    assert!(
        build_out.status.success(),
        "synvra build v2_app failed:\n{}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    verify_dex_magic_and_dexdump(&out_dex);
    verify_dex_with_d8(&out_dex, &tmp_dir.join("d8_out"));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v2_multimodule_torture_regressions_and_d8() {
    let tmp_dir = std::env::temp_dir().join("synvra_v2_torture_e2e");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let lib_path = tmp_dir.join("torture_lib.syn");
    fs::write(
        &lib_path,
        r#"
module TortureLib alias com.test.torture.TortureLib

error NetErr:
    Timeout
    BadPayload

enum OpMode:
    Idle
    Active
    Burst

value struct Vec2:
    x: f32
    y: f32
    fn add(other: Vec2) -> Vec2 = Vec2(x + other.x, y + other.y)
    fn scale(k: f32) -> Vec2 = Vec2(x * k, y * k)
    fn dot(other: Vec2) -> f32 = x * other.x + y * other.y

value struct Size:
    w: i32
    h: i32 = 10
    fn area() -> i32 = w * h
    fn expand(dw: i32, dh: i32) -> Size = Size(w + dw, h + dh)

struct Sprite:
    pos: Vec2
    size: Size

linear struct Lease:
    id: i32
    fn close(consume self) -> i32 = self.id * 3

sync fn openLease(id: i32) -> Lease = Lease(id)
sync fn finishLease(consume l: Lease) -> i32 = l.close() + 1

class Account:
    prop balance: i32 = 50:
        get() = field
        set(v):
            field = v
"#,
    )
    .unwrap();

    let main_path = tmp_dir.join("torture_main.syn");
    fs::write(
        &main_path,
        r#"
module TortureMain alias com.test.torture.TortureMain

import .TortureLib

volatile trace: i32 = 0
gate: Object = null

init:
    gate = Object()

sync fn makeVec(x: f32, y: f32, fail: bool) -> Vec2 ! NetErr:
    if fail:
        return NetErr.Timeout
    return Vec2(x, y)

sync fn pipeVec(x: f32, y: f32, fail: bool) -> i32 ! NetErr:
    lock gate:
        defer trace = trace + 1
        errdefer trace = trace + 100
        val v = try makeVec(x, y, fail)
        val sc = v.scale(2.0)
        return (sc.x + sc.y) as i32

sync fn evalMode(m: OpMode, w: i32) -> i32:
    match m:
        case OpMode.Active | OpMode.Burst if w > 10 -> return 1
        case OpMode.Active -> return 2
        case OpMode.Burst -> return 3
        case OpMode.Idle -> return 4

sync fn runAll(flag: bool) -> i32:
    val ok = pipeVec(3.0, 4.0, false) catch -1
    val err = pipeVec(3.0, 4.0, true) catch |e| (e == NetErr.Timeout ? -11 : -99)
    val va = Vec2(1.0, 2.0).add(Vec2(3.0, 4.0)).scale(2.0)
    val picked = (flag ? va : Vec2(0.0, 0.0))
    val sp = Sprite(va, Size(6))
    val (ew, eh) = sp.size.expand(2, 3)
    val l = TortureLib.openLease(5)
    val lr = flag ? l.close() : TortureLib.finishLease(l)
    val acc = Account()
    with acc:
        balance += 5
    return ok + err + evalMode(OpMode.Burst, 20) + (picked.dot(sp.pos) as i32) + sp.size.area() + ew + eh + lr + acc.balance
"#,
    )
    .unwrap();

    let out_dex = tmp_dir.join("torture.dex");
    let build_out = Command::new(synvra_bin())
        .args([
            "build",
            lib_path.to_str().unwrap(),
            main_path.to_str().unwrap(),
            "-o",
            out_dex.to_str().unwrap(),
        ])
        .output()
        .expect("synvra build torture failed");
    assert!(
        build_out.status.success(),
        "synvra build torture failed:\n{}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    verify_dex_magic_and_dexdump(&out_dex);
    verify_dex_with_d8(&out_dex, &tmp_dir.join("d8_out"));

    // Cross-module linear resource leak must be rejected by BorrowChecker!
    let leak_path = tmp_dir.join("torture_leak.syn");
    fs::write(
        &leak_path,
        r#"
module TortureLeak alias com.test.torture.TortureLeak
import .TortureLib
sync fn leak() -> void:
    val _l = TortureLib.openLease(1)
"#,
    )
    .unwrap();
    let leak_out = Command::new(synvra_bin())
        .args(["check", lib_path.to_str().unwrap(), leak_path.to_str().unwrap()])
        .output()
        .expect("synvra check leak failed");
    assert!(
        !leak_out.status.success(),
        "Cross-module unconsumed linear struct should fail check"
    );
    let leak_err = String::from_utf8_lossy(&leak_out.stderr);
    assert!(
        leak_err.contains("not consumed"),
        "Expected linear resource error, got:\n{}",
        leak_err
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}
