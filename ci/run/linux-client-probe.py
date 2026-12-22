"""Measure native release-profile client and daemon feature mutant arms."""

import runpy
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path("scripts").resolve()))
runner = runpy.run_path("scripts/client-mutants.py")
root = runner["ROOT"]
run = runner["run"]
require = runner["require"]
wanted = {"bounded-read", "self-dev-default-leak"}
for name, filename, old, new, test in runner["CASES"]:
    if name not in wanted:
        continue
    wanted.remove(name)
    with tempfile.TemporaryDirectory(prefix="client-build-probe-") as temp:
        dest = Path(temp)
        for file in ("Cargo.toml", "Cargo.lock", "build.rs"):
            shutil.copyfile(root / file, dest / file)
        for folder in (
            "src",
            "tests",
            "scripts",
            "ci",
            "assets",
            "web",
            "proto/generated/rust",
            "proto/xmsg",
        ):
            shutil.copytree(root / folder, dest / folder, copy_function=shutil.copyfile)
        green = run(dest, test, changed_source=filename, label=f"{name}:baseline")
        require(
            green.returncode == 0 and "1 passed; 0 failed; 0 ignored" in green.stdout,
            (name, "baseline", green.stdout, green.stderr),
        )
        source = dest / filename
        text = source.read_text()
        require(text.count(old) == 1, "mutant anchor mismatch")
        source.write_text(text.replace(old, new, 1))
        red = run(dest, test, changed_source=filename, label=f"{name}:mutant")
        selected = "client::feature_tests::no_daemon" if test == "@feature" else test
        require(
            red.returncode == 101 and f"test {selected} ... FAILED" in red.stdout,
            (name, "wrong red", red.stdout, red.stderr),
        )
require(not wanted, f"missing probe cases: {wanted}")
print("client-build-probe:2/2 GREEN baseline / RED intended")
