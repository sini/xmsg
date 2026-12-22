"""Run one mutant family with two private Cargo targets and an isolated source per slot."""

import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Empty, SimpleQueue
import subprocess
import sys
import time


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def main(script, count, scratch):
    start = time.monotonic()
    jobs = max(1, min(4, int(os.environ["CARGO_BUILD_JOBS"])))
    env = dict(os.environ, CARGO_BUILD_JOBS=str(jobs))
    env.pop("CARGO_BUILD_BUILD_DIR", None)
    source = scratch / "tree-0"
    target = scratch / "target-0"
    source.mkdir()
    # Pairing edits files in place. Include local tracked edits without touching the checkout.
    tracked = subprocess.check_output(["git", "ls-files", "-z"])
    run("tar", "--null", "-T", "-", "-cf", scratch / "src.tar", input=tracked)
    run("tar", "-xf", scratch / "src.tar", "-C", source)
    seed = dict(env, CARGO_TARGET_DIR=str(target))
    run("cargo", "test", "--locked", "--lib", "--no-run", cwd=source, env=seed)
    # Reuse only dependencies. Each worker must compile its own xmsg source.
    run("cargo", "clean", "--locked", "-p", "xmsg", cwd=source, env=seed)
    run("cp", "-a", "--reflink=auto", target, scratch / "target-1")
    run("cp", "-a", "--reflink=auto", source, scratch / "tree-1")
    print(
        f"{script}: seed ready in {time.monotonic() - start:.2f}s, 2 slots × {jobs} Cargo jobs",
        flush=True,
    )
    pending = SimpleQueue()
    for index in range(count):
        pending.put(index)

    def worker(slot):
        tree = scratch / f"tree-{slot}"
        worker_env = dict(env, CARGO_TARGET_DIR=str(scratch / f"target-{slot}"))
        while True:
            try:
                index = pending.get_nowait()
            except Empty:
                return
            shard = (
                str(index)
                if script == "tailnet-discovery-mutants"
                else f"{index}/{count}"
            )
            print(f"{script}: slot {slot} starting shard {index}", flush=True)
            run(
                sys.executable,
                f"scripts/{script}.py",
                "--shard",
                shard,
                "--manifest-out",
                scratch / f"{index}.json",
                cwd=tree,
                env=worker_env,
            )
            print(
                f"{script}: slot {slot} finished shard {index} at {time.monotonic() - start:.2f}s",
                flush=True,
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(worker, range(2)))


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), Path(sys.argv[3]).resolve())
