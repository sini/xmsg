"""Keep the executor on the public client dependency, including optional build paths."""
from pathlib import Path
import sys
import tomllib


def verify(root, executor):
    client = executor["dependencies"]["xmsg"]
    if client != {"path": "../..", "default-features": False, "features": ["client"]}:
        raise ValueError("extensions/executor must use only client with xmsg defaults off")

    # Cargo can unify features requested through another dependency table.
    for scope in [executor, *executor.get("target", {}).values()]:
        for table in ("dependencies", "dev-dependencies", "build-dependencies",
                      "dev_dependencies", "build_dependencies"):
            for name, spec in scope.get(table, {}).items():
                if scope is executor and table == "dependencies" and name == "xmsg":
                    continue
                if name == "xmsg" or (isinstance(spec, dict) and spec.get("package") == "xmsg"):
                    raise ValueError(f"extra xmsg edge in {table}.{name}")

    for feature, enables in executor.get("features", {}).items():
        for item in enables:
            if item.startswith(("xmsg/", "xmsg?/")) and item.split("/")[1] != "client":
                raise ValueError(f"executor feature {feature} enables {item}")

    features = root["features"]
    pending = list(features["client"])
    seen = set()
    while pending:
        item = pending.pop()
        if item in {"daemon", "default", "mdns", "test-hooks"}:
            raise ValueError(f"xmsg client enables {item}")
        if item not in seen:
            seen.add(item)
            pending.extend(features.get(item, []))


def controls():
    root = {"features": {"client": [], "daemon": ["client"]}}
    client = {"path": "../..", "default-features": False, "features": ["client"]}
    good = {"dependencies": {"xmsg": client}}
    verify(root, good)
    alias = {"package": "xmsg", "path": "../..", "features": ["daemon"]}
    target = {"cfg(unix)": {"dev-dependencies": {"bus": alias}}}
    for label, manifest, package in [
        ("implicit defaults", root, {"dependencies": {"xmsg": {"path": "../..", "features": ["client"]}}}),
        ("target alias", root, {**good, "target": target}),
        ("forwarded daemon", root, {**good, "features": {"extra": ["xmsg/daemon"]}}),
        ("indirect daemon", {"features": {"client": ["helper"], "helper": ["daemon"]}}, good),
    ]:
        try:
            verify(manifest, package)
        except ValueError:
            continue
        raise ValueError(f"negative control passed: {label}")


if __name__ == "__main__":
    try:
        repo = Path(__file__).resolve().parents[1]
        controls()
        verify(*(tomllib.loads((repo / name).read_text(encoding="utf-8"))
                 for name in ("Cargo.toml", "extensions/executor/Cargo.toml")))
    except (KeyError, OSError, TypeError, ValueError) as error:
        sys.exit(f"executor-client guard: {error}")
    print("PASS executor uses only the xmsg client feature (negative controls passed)")
