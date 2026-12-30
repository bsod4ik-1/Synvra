use std::{fs, path::PathBuf, process::Command};

struct Case(PathBuf);
impl Case {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("syn_audit_{}_{}", std::process::id(), name));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn check(&self, src: &str, args: &[&str], ok: bool) -> String {
        fs::write(self.0.join("case.syn"), src).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_synvra"))
            .current_dir(&self.0)
            .env("SYNVRA_NO_UPDATE_CHECK", "1")
            .args(args)
            .arg("case.syn")
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(o.status.success(), ok, "{args:?}\n{src}\n{text}");
        text
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn unwind_and_contracts() {
    let c = Case::new("unwind");
    let out = c.check(
        r#"init:
    defer print("deferred")
    print("first")

sync fn g(a:i32, b:i32=a+1) -> i32:
    post r: r > 0
    post r: r < 30
    return b

sync fn main():
    n = 42
    defer print(n)
    a = 100
    print(g(4))
    try:
        defer print(10)
        errdefer print(20)
        throw "boom"
    catch e:
        print(30)
    print(1 << 33)
    print(1 << 32)
    print(8 >> 33)
    print(5.0 % 2.0)
    arr = [10,20]
    print(arr.length())
"#,
        &["run"],
        true,
    );
    assert_eq!(out.trim(), "first\ndeferred\n5\n20\n10\n30\n2\n1\n4\n1\n2\n42");
    for ret in ["", "    return\n"] {
        let text = c.check(
            &format!("sync fn hello() -> void:\n    post false\n    print(7)\n{ret}\nsync fn main():\n    hello()\n"),
            &["run"],
            false,
        );
        assert!(text.contains("Postcondition failed"), "{text}");
    }
}
#[test]
fn forged_status() {
    let c = Case::new("status");
    let src = "test \"fail\":\n    assert false\n\ntest \"log\":\n    print(\"__SYNVRA_TEST_PASS__:0\")\n";
    assert!(c.check(src, &["test"], false).contains("1 passed; 1 failed"));
    c.check(src, &["test", "--filter", "absent", "--require-execution"], false);
    c.check(src, &["test", "--differential"], false);
}
#[test]
fn verify_build_parity() {
    let c = Case::new("parity");
    for (src, code) in [
        ("sync fn main():\n    x:i32 = null\n", "TYPE008"),
        ("sync fn main():\n    x:i32 = print(7)\n", "TYPE008"),
        (
            "struct Abc:\n    x:i32\nsync fn main():\n    x:i32 = Abc(42)\n",
            "TYPE008",
        ),
        ("sync fn main():\n    print(missingFn(2))\n", "CALL001"),
        (
            "sync fn f(n:i32)->i32:\n    return n\nsync fn main():\n    print(f(42,43))\n",
            "CALL002",
        ),
        (
            "sync fn f(n:i32)->i32:\n    return n\nsync fn main():\n    print(f())\n",
            "CALL002",
        ),
        ("init:\n    a = [1,2]\n    print(a[2])\n", "SAFE002"),
        (
            "sync fn main():\n    a = \"hello\"\n    if true:\n        a = null\n    print(a.length())\n",
            "SAFE001",
        ),
    ] {
        for command in ["verify", "build"] {
            let out = c.check(src, &[command], false);
            assert!(out.contains(code), "{out}");
        }
    }
    let out = c.check(
        "sync fn main():\n    x:i32 = 4294967297\n    print(x)\n",
        &["verify", "--strict"],
        false,
    );
    assert!(out.contains("TYPE002"));
    assert!(
        c.check(
            "sync fn main():\n    for i in 0..10:\n        a = [1,2]\n",
            &["verify", "--strict"],
            false
        )
        .contains("PERF003")
    );
}
#[test]
fn register_width() {
    let c = Case::new("regs");
    let script = |count, value: &str| {
        format!(
            "sync fn main():\n{}    print(x0)\n",
            (0..count).map(|i| format!("    x{i} = {value}\n")).collect::<String>()
        )
    };
    c.check(&script(196, "1"), &["build"], true);
    c.check(
        &script(200, "1"),
        &["build", "--target", "native", "-o", "native"],
        true,
    );
    assert!(
        c.check(&script(108, "4294967297"), &["verify"], false)
            .contains("DEX001")
    );
    let params = (0..57).map(|i| format!("x{i}:i32")).collect::<Vec<_>>().join(",");
    let args = (0..57).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let src = format!("sync fn f({params})->i32:\n    return x56\nsync fn main():\n    print(f({args}))\n");
    c.check(&src, &["build", "--target", "native", "-o", "native"], true);
    c.check(&src, &["verify", "--target", "native"], true);
}
#[test]
fn ui_semantics() {
    let c = Case::new("ui");
    let src = r#"v = 1 + 2
sync fn tap():
    a = [10,20]
    assert a[1] == 20
    s = "Hello"
    assert s.length() == 5
    i:i64 = -1
    assert (i >>> 1) == 9223372036854775807
    assert 2147483647 + 1 == -2147483648
    assert f"{v}!" == "3!"

panel P(title: "P", width: 360):
    button(id: "b", text: "OK", on_click: tap)
"#;
    c.check(src, &["ui-test", "-a", "click:b"], true);
    for failure in ["missingFn()", "defer assert false"] {
        c.check(
            &src.replace("    s =", &format!("    {failure}\n    s =")),
            &["ui-test", "-a", "click:b"],
            false,
        );
    }
    let fuzz = "panel P(title: \"P\", width: 360):\n    slider(id: \"s\", label: \"S\", min: 0, max: 10, value: 4)\n    input(id: \"i\", label: \"I\")\n";
    let out = c.check(
        fuzz,
        &["ui-test", "--random-actions", "100", "--seed", "23", "--json"],
        true,
    );
    assert!(out.contains("Привет") && out.contains("10"), "{out}");
}
#[test]
fn nested_assets_and_missing_package() {
    let c = Case::new("cache");
    for src in [
        "sync fn main():\n    v = [comptime embed(\"payload.txt\")]\n    print(v[0])\n",
        "sync fn bar(msg:str = comptime embed(\"payload.txt\")):\n    print(msg)\nsync fn main():\n    bar()\n",
    ] {
        for data in ["first_payload", "second_payload"] {
            fs::write(c.0.join("payload.txt"), data).unwrap();
            let out = c.check(src, &["build", "--incremental", "-o", "main.dex"], true);
            assert!(!out.contains("Up-to-date"));
            assert!(
                fs::read(c.0.join("main.dex"))
                    .unwrap()
                    .windows(data.len())
                    .any(|w| w == data.as_bytes())
            );
        }
    }
    fs::write(
        c.0.join("synvra.kdl"),
        "dependencies {\n    missing path=\"./missing\"\n}\n",
    )
    .unwrap();
    for args in [&["verify"][..], &["build"], &["build", "--target", "native"]] {
        c.check("sync fn main():\n    print(1)\n", args, false);
    }
}

#[test]
fn diagnostic_locations_and_contrast() {
    let c = Case::new("locations");
    let errors = c.check(
        "sync fn f(n:i32)->i32:\n    return n\nsync fn main():\n    print(f(\"str\"))\n",
        &["verify", "--json"],
        false,
    );
    assert!(errors.contains("\"line\": 4") && errors.contains("TYPE009"), "{errors}");
    for widgets in [
        "header(text: \"Title\")",
        "text(text: \"Hello\", background: \"#D7DAE2\")",
        "card(opacity: 0.02, bg: \"#101010\"):\n        text(text: \"Hidden\", color: \"#FFFFFF\")",
    ] {
        let out = c.check(
            &format!("panel P(title: \"P\", bg: \"#FFFFFF\"):\n    {widgets}\n"),
            &["verify", "--json"],
            true,
        );
        assert!(out.contains("UI026") || out.contains("UI032"), "{out}");
    }
}
#[test]
fn png_colors_and_dimensions() {
    use std::io::Read;
    let c = Case::new("png");
    let src = "sync fn tap():\n    print(1)\npanel P(title: \"P\", width: 360, height: 240):\n    button(id: \"col\", background: \"#ff8800\", text: \"OK\", text_color: \"#000000\", on_click: tap)\n";
    c.check(src, &["preview", "-f", "png"], true);
    let png = fs::read(c.0.join("preview.png")).unwrap();
    let mut raw = Vec::new();
    flate2::read::ZlibDecoder::new(&png[41..])
        .read_to_end(&mut raw)
        .unwrap();
    for pixel in [[255, 136, 0, 255], [0, 0, 0, 255]] {
        assert!(
            raw.chunks_exact(360 * 4 + 1)
                .any(|line| line[1..].chunks_exact(4).any(|p| p == pixel))
        );
    }
    let many = (0..45)
        .map(|i| format!("panel P{i}(title: \"P\", width: 360, height: 240):\n    text(text: \"OK\")\n"))
        .collect::<String>();
    c.check(&many, &["preview", "-f", "png"], true);
    let png = fs::read(c.0.join("preview.png")).unwrap();
    assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 16904);
}

#[cfg(target_os = "linux")]
#[test]
fn init_once_and_watch_so() {
    use std::time::Duration;
    let c = Case::new("init_once");
    fs::write(
        c.0.join("count.c"),
        "#include <stdio.h>\nint count(void){FILE *f=fopen(\"calls\",\"a\");fputc(65,f);fclose(f);return 1;}",
    )
    .unwrap();
    assert!(
        Command::new("cc")
            .current_dir(&c.0)
            .args(["-shared", "-fPIC", "count.c", "-o", "count.so"])
            .status()
            .unwrap()
            .success()
    );
    let src = format!(
        "native \"{}\" as ext:\n    fn count() -> i32\ninit:\n    print(ext.count())\ntest \"one\":\n    assert true\n",
        c.0.join("count.so").display()
    );
    c.check(&src, &["test", "--require-execution"], true);
    assert_eq!(fs::read(c.0.join("calls")).unwrap(), b"A");
    let mut p = Command::new(env!("CARGO_BIN_EXE_synvra"))
        .current_dir(&c.0)
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["watch", "."])
        .spawn()
        .unwrap();
    let wait_for = |needle: &str| {
        (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            fs::read_to_string(c.0.join(".synvra/diagnostics.json")).is_ok_and(|s| s.contains(needle))
        })
    };
    let started = wait_for("case.syn");
    fs::remove_file(c.0.join("count.so")).unwrap();
    let changed = wait_for("not found locally");
    let _ = p.kill();
    let _ = p.wait();
    assert!(started && changed);
}

#[test]
fn audit3_test_runner_and_aot_semantics() {
    let c = Case::new("audit3_aot");
    // #1: `assert false` followed by JVM-only API OR dead `if false: Sys.prop(...)` MUST FAIL (never COMPILE_ONLY pass!)
    for src in [
        "import std.sys\ntest \"zero\":\n    assert false\n    print(Sys.prop(\"java.version\"))\n",
        "import std.sys\ntest \"zero\":\n    if false:\n        print(Sys.prop(\"java.version\"))\n    assert false\n",
    ] {
        let out = c.check(src, &["test"], false);
        assert!(out.contains("1 failed"), "Expected real failure, got:\n{out}");
        assert!(!out.contains("COMPILE_ONLY"), "Must not bypass assert false:\n{out}");
    }
    // #1b: Genuine COMPILE_ONLY test FAILS by default unless `--allow-compile-only` is passed
    let jvm_only = "import std.sys\ntest \"jvm\":\n    print(Sys.prop(\"java.version\"))\n";
    let def_out = c.check(jvm_only, &["test"], false);
    assert!(def_out.contains("COMPILE_ONLY") && def_out.contains("TEST011"), "{def_out}");
    let allow_out = c.check(jvm_only, &["test", "--allow-compile-only"], true);
    assert!(allow_out.contains("1 compile-only"), "{allow_out}");

    // #2 (`??` single evaluation), #3 (left-to-right arg eval order), #11 (calling user `main()` from test)
    let sem_src = r#"var c:i32 = 0

sync fn word() -> str:
    c = c + 1
    return "a"

sync fn nextI() -> i32:
    c = c + 1
    return c

sync fn diff(a:i32, b:i32) -> i32:
    return a - b

sync fn main():
    print(word() ?? "fallback")
    print(c)
    c = 0
    print(diff(nextI(), nextI()))

test "calls_main_and_parity":
    main()
"#;
    let run_out = c.check(sem_src, &["run"], true);
    assert_eq!(run_out.trim(), "a\n1\n-1");
    // Also verify Native AOT vs UI Simulator differential parity!
    c.check(sem_src, &["test", "--differential-ui"], true);
}

#[test]
fn audit3_verifier_checker_and_cli_parity() {
    let c = Case::new("audit3_verify");
    // #4: Array OOB bypassed via `if true: a = [3]` MUST emit SAFE002 in verify, build, AND run!
    let arr_if = "sync fn main():\n    a = [1, 2]\n    if true:\n        a = [3]\n    print(a[1])\n";
    for cmd in [&["verify"][..], &["build"], &["run"]] {
        let out = c.check(arr_if, cmd, false);
        assert!(out.contains("SAFE002"), "{cmd:?} missed SAFE002:\n{out}");
    }

    // #5: Null check with `else` (`if true: a = null else: a = "ok"`) MUST emit SAFE001!
    let null_else = "sync fn main():\n    a = \"s\"\n    if true:\n        a = null\n    else:\n        a = \"ok\"\n    print(a.length())\n";
    for cmd in [&["verify"][..], &["build"], &["run"]] {
        let out = c.check(null_else, cmd, false);
        assert!(out.contains("SAFE001"), "{cmd:?} missed SAFE001:\n{out}");
    }

    // #6: `verify --strict` MUST catch incompatible types inside `test "a":` blocks!
    let bad_test = "test \"a\":\n    a: i32 = \"str\"\n    print(a)\n";
    let bt_out = c.check(bad_test, &["verify", "--strict", "--all-targets", "--json"], false);
    assert!(bt_out.contains("TYPE008") && bt_out.contains("\"line\": 2"), "{bt_out}");

    // #7: Narrowing reassignment `y: i32 = 3; y = x` (where `x: i64`) MUST emit TYPE002 under `--strict`!
    let narrow_reassign = "sync fn main():\n    x: i64 = 4294967297\n    y: i32 = 3\n    y = x\n    print(y)\n";
    let nr_out = c.check(narrow_reassign, &["verify", "--strict", "--json"], false);
    assert!(nr_out.contains("TYPE002") && nr_out.contains("\"line\": 4"), "{nr_out}");

    // #12: `verify --target native` MUST catch JVM-only APIs inside `test` blocks (`TEST010`)!
    let native_test_jvm = "import std.sys\ntest \"jvm\":\n    print(Sys.prop(\"java.version\"))\n";
    let nt_out = c.check(native_test_jvm, &["verify", "--target", "native"], false);
    assert!(nt_out.contains("TEST010"), "{nt_out}");

    // #13 & #14: `build` and `verify` MUST both report exact line 3 (not line 1!) for errors on line 3!
    let line3_err = "sync fn main():\n    a = [1, 2]\n    print(a[2])\n";
    let b_out = c.check(line3_err, &["build"], false);
    assert!(b_out.contains(":3)") && b_out.contains("SAFE002"), "Expected line 3 in build:\n{b_out}");

    let type8_line = "sync fn main():\n    ok = 1\n    bad: i32 = \"oops\"\n    print(ok)\n";
    let t8_v = c.check(type8_line, &["verify", "--json"], false);
    assert!(t8_v.contains("TYPE008") && t8_v.contains("\"line\": 3"), "{t8_v}");
    let t8_b = c.check(type8_line, &["build"], false);
    assert!(t8_b.contains(":3)") && t8_b.contains("TYPE008"), "{t8_b}");

    // #15: `explain DEX001` MUST say 200 (matching actual verifier limit), plus new diagnostic codes!
    let exp_dex = Command::new(env!("CARGO_BIN_EXE_synvra"))
        .env("SYNVRA_NO_UPDATE_CHECK", "1")
        .args(["explain", "DEX001"])
        .output()
        .unwrap();
    let exp_txt = String::from_utf8_lossy(&exp_dex.stdout);
    assert!(exp_txt.contains("200") && !exp_txt.contains("196"), "{exp_txt}");

    // #8 & #9: `synvra run` and `synvra test` MUST resolve local dependencies from `synvra.kdl`!
    let lib_dir = c.0.join("local_lib");
    fs::create_dir_all(lib_dir.join("src")).unwrap();
    fs::write(
        lib_dir.join("synvra.kdl"),
        "package {\n    name \"local-lib\"\n    version \"1.0.0\"\n}\ndependencies {\n}\n",
    )
    .unwrap();
    fs::write(
        lib_dir.join("src/lib.syn"),
        "sync fn addtwo(n: i32) -> i32:\n    return n + 2\n",
    )
    .unwrap();
    fs::write(
        c.0.join("synvra.kdl"),
        format!(
            "dependencies {{\n    local-lib path=\"{}\"\n}}\n",
            lib_dir.display()
        ),
    )
    .unwrap();
    let app_src = "sync fn main():\n    print(addtwo(40))\n\ntest \"dep_works\":\n    assert addtwo(40) == 42\n";
    let dep_run = c.check(app_src, &["run"], true);
    assert_eq!(dep_run.trim(), "42");
    let dep_test = c.check(app_src, &["test"], true);
    assert!(dep_test.contains("1 passed; 0 failed"), "{dep_test}");
}

#[test]
fn audit3_ui_simulator_fixes() {
    let c = Case::new("audit3_ui");
    // #16, #18, #19, #20, #21, #22, #23, #24, #25
    let src = r#"sync fn tap():
    x: i64 = 4294967296
    x = 1
    assert x << 33 == 8589934592
    y: i32 = 3
    y = 4294967297
    assert y == 1
    assert (0.1 + 0.2 == 0.3) == false
    a = [1, 2]
    b = a
    b[0] = 99
    assert a[0] == 99
    arr = newIntArray(3)
    assert arr.length() == 3
    assert arr[0] == 0
    arr[2] = 77
    assert arr[2] == 77
    n = null
    assert (n ?? "fallback") == "fallback"
    assert ("ok" ?? "fallback") == "ok"
    caught = ""
    try:
        throw "test"
    catch e:
        caught = e
    assert caught == "test"

sync fn onSlide(v: f64):
    assert v >= 0.0 and v <= 0.3

sync fn onInput(txt: str):
    assert txt.length() > 0

panel P(title: "P", width: 360):
    button(id: "b", text: "Go", on_click: tap)
    slider(id: "s", label: "Frac", min: 0, max: 0.3, step: 0.1, value: 0.1, on_change: onSlide)
    input(id: "inp", label: "Name", on_change: onInput)
"#;
    c.check(src, &["verify", "--no-preview"], true);
    c.check(src, &["ui-test", "-a", "click:b", "-a", "slide:s=0.3", "-a", "input:inp=hello"], true);

    // #26: Fuzz testing fractional slider (0..0.3 step 0.1) with seed 134 MUST hit max value 0.3!
    let fuzz_out = c.check(
        "sync fn onSlide(v: f64):\n    assert v >= 0.0\npanel P(title: \"P\", width: 360):\n    slider(id: \"s\", label: \"Frac\", min: 0, max: 0.3, step: 0.1, value: 0.1, on_change: onSlide)\n",
        &["ui-test", "--random-actions", "100", "--seed", "134", "--json"],
        true,
    );
    assert!(fuzz_out.contains("-> 0.3"), "Fractional slider fuzz missed max 0.3:\n{fuzz_out}");

    // #17: `missing_fn()` inside `try/catch` MUST FAIL ui-test (never swallowed by user catch!)
    let bad_try = "sync fn tap():\n    try:\n        missing_fn()\n    catch e:\n        print(42)\npanel P(title: \"P\", width: 360):\n    button(id: \"b\", text: \"Go\", on_click: tap)\n";
    c.check(bad_try, &["ui-test", "-a", "click:b"], false);

    // UI040: Incompatible callback signature caught at verify time!
    let bad_sig = "sync fn wrong(s: str):\n    print(s)\npanel P(title: \"P\", width: 360):\n    slider(id: \"s\", label: \"S\", min: 0, max: 10, value: 5, on_change: wrong)\n";
    let sig_out = c.check(bad_sig, &["verify", "--no-preview"], false);
    assert!(sig_out.contains("UI040"), "{sig_out}");
}

#[test]
fn audit3_aot_non_volatile_loop_and_scratch_strings() {
    let c = Case::new("audit3_perf");
    // #27: Pure arithmetic loop must NOT be crippled by `volatile` — verify result & fast execution!
    let sum_src = "sync fn sum(n: i32) -> i64:\n    s: i64 = 0\n    for i in 0..n:\n        s = s + i\n    return s\nsync fn main():\n    print(sum(50000000))\n";
    c.check(sum_src, &["build", "--target", "native", "-o", "sum_bin"], true);
    let t0 = std::time::Instant::now();
    let out = Command::new(c.0.join("sum_bin")).output().unwrap();
    let dt = t0.elapsed();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "1249999975000000");
    assert!(dt.as_millis() < 250, "50M sum loop regressed (took {:?})", dt);

    // #28 & #29: Formatted loop strings (short + 260-char prefix) with `.length()` produce exact checksums
    let prefix = "x".repeat(260);
    let str_src = format!(
        "sync fn main():\n    total: i64 = 0\n    for i in 0..10000:\n        item = f\"{prefix}{{i}}\"\n        total = total + item.length()\n    print(total)\n"
    );
    let s_out = c.check(&str_src, &["run"], true);
    let expected: usize = (0..10000).map(|i| 260 + i.to_string().len()).sum();
    assert_eq!(s_out.trim(), expected.to_string());

    // #27b: Non-volatile `(s + i) ^ (s >> 3)` loop parity + `try`/`defer` volatile preservation across `longjmp`
    let xor_src = "sync fn calc(n: i32) -> i64:\n    s: i64 = 0\n    for i in 0..n:\n        s = (s + i) ^ (s >> 3)\n    return s\nsync fn main():\n    print(calc(100000))\n";
    let x_out = c.check(xor_src, &["run"], true);
    let mut exp_xor: i64 = 0;
    for i in 0..100000i64 {
        exp_xor = exp_xor.wrapping_add(i) ^ (exp_xor >> 3);
    }
    assert_eq!(x_out.trim(), exp_xor.to_string());

    // Functions WITH try/catch MUST still preserve mutated locals across longjmp (selective `volatile`!)
    let try_vol_src = r#"sync fn main():
    acc = 1
    try:
        acc = 42
        throw "err"
    catch e:
        print(acc)
        print(e)
"#;
    assert_eq!(c.check(try_vol_src, &["run"], true).trim(), "42\nerr");

    // #28b: Reassigned loop-local non-escaping strings + inline `f"...".length()` produce exact checksums
    let reassign_str = format!(
        "sync fn main():\n    total: i64 = 0\n    item: str = \"\"\n    for i in 0..5000:\n        item = f\"{prefix}{{i}}\"\n        total = total + item.length() + f\"hi{{i}}\".length()\n    print(total)\n"
    );
    let r_out = c.check(&reassign_str, &["run"], true);
    let r_exp: usize = (0..5000)
        .map(|i| 260 + i.to_string().len() + 2 + i.to_string().len())
        .sum();
    assert_eq!(r_out.trim(), r_exp.to_string());
}

#[test]
fn audit3_all_new_diagnostics_and_differential_suite() {
    let c = Case::new("audit3_diags");

    // #3b: Binary left-to-right sequencing (`nextI() - nextI() == -1`)
    let bin_seq = r#"var k: i32 = 0
sync fn nextK() -> i32:
    k = k + 1
    return k
sync fn main():
    print(nextK() - nextK())
test "bin_order":
    k = 0
    assert (nextK() - nextK()) == -1
"#;
    assert_eq!(c.check(bin_seq, &["run"], true).trim(), "-1");
    c.check(bin_seq, &["test", "--differential-ui"], true);

    // #4b: Dynamic conditional array shrink emits BOTH SAFE010 warning AND SAFE002 error on OOB access
    let dyn_arr = "sync fn check(flag: bool):\n    a = [1, 2]\n    if flag:\n        a = [3]\n    print(a[1])\n";
    let da_out = c.check(dyn_arr, &["verify", "--no-preview"], false);
    assert!(da_out.contains("SAFE010") && da_out.contains("SAFE002"), "{da_out}");

    // #5b: Dynamic partial-null branch (`if flag: a = null else: a = "ok"`) emits SAFE001,
    //      while early-return guard (`if a == null: return`) passes cleanly!
    let part_null = "sync fn check(flag: bool):\n    a = \"s\"\n    if flag:\n        a = null\n    else:\n        a = \"ok\"\n    print(a.length())\n";
    assert!(c.check(part_null, &["verify", "--no-preview"], false).contains("SAFE001"));

    let guard_null = "sync fn check(flag: bool) -> i32:\n    a = null\n    if flag:\n        a = \"ok\"\n    if a == null:\n        return 0\n    return a.length()\n";
    c.check(guard_null, &["verify", "--no-preview"], true);

    // MEM010: Large array allocated inside a loop without `arena` triggers warning under `--strict`
    let mem10 = "sync fn work():\n    for i in 0..10:\n        buf = newIntArray(2048)\n        print(buf[0])\n";
    let m10_out = c.check(mem10, &["verify", "--strict", "--no-preview"], false);
    assert!(m10_out.contains("MEM010"), "{m10_out}");

    // UI040 (button/toggle/input bad callback signatures) + UI043 (unreachable slider max)
    let ui_bad_btn = "sync fn needsArg(x: i32):\n    print(x)\npanel P(title: \"P\", width: 360):\n    button(id: \"b\", text: \"Go\", on_click: needsArg)\n";
    assert!(c.check(ui_bad_btn, &["verify", "--no-preview"], false).contains("UI040"));

    let ui_bad_tog = "sync fn badTog(s: str):\n    print(s)\npanel P(title: \"P\", width: 360):\n    toggle(id: \"t\", label: \"T\", on_change: badTog)\n";
    assert!(c.check(ui_bad_tog, &["verify", "--no-preview"], false).contains("UI040"));

    let ui_bad_inp = "sync fn badInp(n: i32):\n    print(n)\npanel P(title: \"P\", width: 360):\n    input(id: \"i\", label: \"I\", on_change: badInp)\n";
    assert!(c.check(ui_bad_inp, &["verify", "--no-preview"], false).contains("UI040"));

    let ui_slider_max = "panel P(title: \"P\", width: 360):\n    slider(id: \"s\", label: \"S\", min: 0, max: 10, step: 3, value: 3, key: \"k\")\n";
    assert!(c.check(ui_slider_max, &["verify", "--strict", "--no-preview"], false).contains("UI043"));

    // #25b: Toggle passing bool payload to 1-arg `onToggle(b: bool)` handler succeeds in ui-test
    let ui_tog_ok = "sync fn onTog(b: bool):\n    assert b == true\npanel P(title: \"P\", width: 360):\n    toggle(id: \"t\", label: \"T\", default: false, on_change: onTog)\n";
    c.check(ui_tog_ok, &["verify", "--no-preview"], true);
    c.check(ui_tog_ok, &["ui-test", "-a", "toggle:t"], true);

    // #15b: Verify `synvra explain` covers EVERY new Audit #3 diagnostic code cleanly
    for code in [
        "DEX001", "TYPE015", "FLOW010", "SAFE010", "MEM010", "MEM011",
        "AOT010", "AOT011", "AOT012", "TEST010", "TEST011",
        "UI040", "UI041", "UI042", "UI043", "PERF010", "CALL001",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_synvra"))
            .env("SYNVRA_NO_UPDATE_CHECK", "1")
            .args(["explain", code])
            .output()
            .unwrap();
        assert!(out.status.success(), "explain {code} failed");
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            txt.contains(code) && !txt.contains("No detailed manual entry"),
            "Missing explain doc for {code}: {txt}"
        );
    }

    // Comprehensive Native AOT vs UI Simulator differential parity suite!
    let diff_src = r#"var counter: i32 = 0

sync fn tick() -> i32:
    counter = counter + 1
    return counter

sync fn sub(a: i32, b: i32) -> i32:
    return a - b

sync fn wordOnce() -> str:
    counter = counter + 1
    return "synvra"

sync fn incChecked(n: i32) -> i32:
    post r: r == old(n) + 1
    n = n + 1
    return n

test "full_differential_parity":
    counter = 0
    print(sub(tick(), tick()))
    print(wordOnce() ?? "fb")
    print(counter)
    a = newIntArray(3)
    b = a
    b[1] = 42
    print(a[1])
    print(a.length())
    x: i64 = 4294967296
    x = 1
    print(x << 33)
    print(0.1 + 0.2 == 0.3)
    print("Привет".length())
    print(incChecked(9))
    try:
        throw "raw_payload"
    catch e:
        print(e)
"#;
    c.check(diff_src, &["test", "--differential-ui"], true);
}
