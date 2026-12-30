"""Linux standalone memory & loop benchmark. Run with: python3 tests/bench_memory.py target/release/synvra"""
from pathlib import Path
import os, subprocess, sys, tempfile, time, statistics

compiler = Path(sys.argv[1]).resolve()
LONG_PREFIX = "p" * 260

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for mode in ("plain", "plain_long", "print", "arena", "continue", "break"):
        counts = (100_000, 500_000) if mode == "plain_long" else (100_000, 500_000, 1_000_000)
        for count in counts:
            if mode == "plain":
                src = (
                    f"sync fn main():\n"
                    f"    total:i64 = 0\n"
                    f"    for i in 0..{count}:\n"
                    f'        item = f"hello{{i}}"\n'
                    f"        total = total + item.length()\n"
                    f"    print(total)\n"
                )
            elif mode == "plain_long":
                src = (
                    f"sync fn main():\n"
                    f"    total:i64 = 0\n"
                    f"    for i in 0..{count}:\n"
                    f'        item = f"{LONG_PREFIX}{{i}}"\n'
                    f"        total = total + item.length()\n"
                    f"    print(total)\n"
                )
            else:
                body = 'item = f"hello{i}"'
                if mode == "print":
                    body += "\n        print(item)"
                else:
                    body = "arena pool:\n            " + body
                if mode == "continue":
                    body += "\n            continue"
                if mode == "break":
                    body = 'while true:\n            arena pool:\n                item = f"hello{i}"\n                break'
                src = f"sync fn main():\n    for i in 0..{count}:\n        {body}\n"

            Path("bench.syn").write_text(src)
            subprocess.run(
                [compiler, "build", "--target", "native", "bench.syn", "-o", "bench"],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            times, rss = [], []
            capture_out = mode in ("plain", "plain_long")
            for _ in range(5):
                start = time.perf_counter()
                p = subprocess.Popen(
                    ["./bench"],
                    stdout=subprocess.PIPE if capture_out else subprocess.DEVNULL,
                    text=True,
                )
                peak = 0
                while p.poll() is None:
                    try:
                        for line in Path(f"/proc/{p.pid}/status").read_text().splitlines():
                            if line.startswith("VmHWM:"):
                                peak = max(peak, int(line.split()[1]))
                    except (FileNotFoundError, ProcessLookupError):
                        pass
                    time.sleep(0.001)
                stdout_txt = p.stdout.read().strip() if (capture_out and p.stdout) else ""
                assert p.returncode == 0
                if mode == "plain":
                    expected = sum(len(f"hello{i}") for i in range(count))
                    assert int(stdout_txt) == expected, f"checksum mismatch: {stdout_txt} != {expected}"
                elif mode == "plain_long":
                    expected = sum(len(f"{LONG_PREFIX}{i}") for i in range(count))
                    assert int(stdout_txt) == expected, f"long checksum mismatch: {stdout_txt} != {expected}"
                times.append(1000 * (time.perf_counter() - start))
                rss.append(peak)
            print(mode, count, round(statistics.median(times), 2), "ms", max(rss), "KiB", flush=True)
            assert max(rss) < 16384, f"unexpected memory growth in {mode} ({count}): {max(rss)} KiB"
