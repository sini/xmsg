#!/usr/bin/env python3
"""Bound a browser test and clean up only its own process group.

Linux also adopts and reaps orphaned descendants through the subreaper.
Other platforms provide process-group cleanup only.
"""

import ctypes
import os
import signal
import subprocess
import sys
import time


def stop(signum, _frame):
    raise SystemExit(128 + signum)


def supervise(command, seconds=1800):
    # On Linux reap grandchildren orphaned if the Playwright driver dies first.
    if sys.platform == "linux":
        if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
            raise OSError(ctypes.get_errno(), "cannot supervise browser children")
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop)
    parent = os.getppid()
    deadline = time.monotonic() + seconds
    child = subprocess.Popen(command, start_new_session=True)
    try:
        while os.getppid() == parent:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print(f"Browser run timed out after {seconds}s", file=sys.stderr, flush=True)
                return 124
            try:
                return child.wait(timeout=min(remaining, 1))
            except subprocess.TimeoutExpired:
                pass
        print("Browser run lost its parent", file=sys.stderr, flush=True)
        return 125
    finally:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(child.pid, sig)
            except ProcessLookupError:
                pass
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                continue
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    pid, _ = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    break
                if not pid:
                    time.sleep(0.05)
            else:
                continue
            break
        else:
            raise RuntimeError("browser children did not exit after shutdown")


if __name__ == "__main__":
    sys.exit(supervise([sys.executable, *sys.argv[1:]]))
