"""Check the shared Bash capture helper. --cancel also runs a slow real libtest."""
from pathlib import Path
import argparse
import os
import subprocess
import tempfile
import time

HELPER = Path(__file__).with_name("capture.sh").resolve()
BASH = ["bash", "-euo", "pipefail", "-c"]


def check(directory):
    producer = """
source "$1"
produce() { printf 'test example ... ok\\n'; printf 'diagnostic\\n' >&2; return 101; }
run_captured group produce
"""
    result = subprocess.run([*BASH, producer, "test", HELPER], cwd=directory, capture_output=True)
    assert result.returncode == 101, result
    out = directory / "group.log"
    err = directory / "group.stderr.log"
    assert result.stdout == out.read_bytes() == b"test example ... ok\n"
    assert result.stderr.endswith(err.read_bytes()) and err.read_bytes() == b"diagnostic\n"
    for flag, count in [("--append", 2), ("", 1)]:
        command = producer.replace("return 101", "return 0").replace("captured group", f"captured {flag} group")
        subprocess.run([*BASH, command, "test", HELPER], cwd=directory, check=True, capture_output=True)
        assert out.read_bytes() == result.stdout * count
        assert err.read_bytes() == b"diagnostic\n" * count
    print("PASS producer status, separate streams, append and truncate")


def cancel(directory):
    (directory / "example.rs").write_text("""
#[test] fn completed() {}
#[test] fn still_running() { std::thread::sleep(std::time::Duration::from_secs(180)); }
""")
    subprocess.run(["rustc", "--test", "example.rs"], cwd=directory, check=True)
    script = 'source "$1"; run_captured tests ./example --test-threads=4'
    expected = (b"test completed ... ok", b"test still_running has been running for over 60 seconds")
    log = directory / "tests.log"
    console = directory / "console"
    with console.open("wb") as output:
        proc = subprocess.Popen(["timeout", "75", *BASH, script, "test", HELPER],
                                cwd=directory, stdout=output, env={**os.environ, "TMPDIR": str(directory)})
        observed = False
        while proc.poll() is None:
            if log.exists() and all(line in file.read_bytes() for line in expected for file in (log, console)):
                observed = True
                break
            time.sleep(0.2)
        assert proc.wait(timeout=85) == 124
    assert observed, "missing live completion or running-case warning"
    assert all(line in log.read_bytes() for line in expected)
    print("PASS live console and partial artifact retained both cases across cancellation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cancel", action="store_true", help="Linux, GNU timeout and rustc, 75 seconds")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp))
        if args.cancel:
            cancel(Path(tmp))
