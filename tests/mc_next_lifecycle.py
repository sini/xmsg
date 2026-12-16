"""Run real browser-loss controls in disposable, supervised drivers."""

import os
import signal
import sys
import time
import tempfile
from pathlib import Path

from browser_run import supervise


def run_fault(fault, chromium, tmp):
    import mc_next_browser as harness

    def interrupt(run):
        context, page = run.page()
        print(f"interrupting {fault} mid-cell", flush=True)
        try:
            if fault == "browser":
                os.kill(int(pid_file.read_text()), signal.SIGKILL)
                page.wait_for_timeout(3000)
            else:
                run.browser._impl_obj._connection._transport._proc.kill()
                page.wait_for_timeout(3000)
        finally:
            context.close()

    harness.CELLS["interrupt"] = interrupt
    # Capture the PID before exec, without searching the process table.
    pid_file = Path(tmp) / "pid"
    launcher = Path(tmp) / "chromium"
    launcher.write_text(
        f"#!{sys.executable}\nimport os, sys\n"
        f"with open({str(pid_file)!r}, 'w') as f: f.write(str(os.getpid()))\n"
        f"os.execv({chromium!r}, [{chromium!r}, *sys.argv[1:]])\n"
    )
    launcher.chmod(0o700)
    sys.argv = [sys.argv[0], "--chromium", str(launcher), "--cells", "interrupt,bodies"]
    harness.main()


def check(chromium):
    for fault in ("browser", "driver"):
        started = time.monotonic()
        with tempfile.TemporaryDirectory() as tmp:
            rc = supervise([sys.executable, __file__, fault, chromium, tmp], seconds=30)
        elapsed = time.monotonic() - started
        assert rc == 70 and elapsed < 30, (fault, rc, elapsed)
        print(f"PASS {fault} loss stopped the driver in {elapsed:.2f}s", flush=True)
    sleeper = "import os, time; os.fork(); time.sleep(60)"
    rc = supervise([sys.executable, "-c", sleeper], seconds=0.25)
    assert rc == 124, rc
    try:
        os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        print("PASS overall deadline and no remaining children", flush=True)
    else:
        raise AssertionError("a child survived the run")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        check(sys.argv[1])
    else:
        run_fault(*sys.argv[1:])
