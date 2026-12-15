#!/usr/bin/env python3
"""Render the chart's collector mode and check the collector pod invariants.

usage: check-chart-collector.py <chart-dir>
"""
import os
import stat
import subprocess
import sys
import tempfile

import yaml

failures = []
BASE = [
    "mode=collector",
    "tls.existingSecret=fed-client",
    "collector.configSecret=collector-config",
    "collector.secrets={web-tls,oidc}",
]


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}{': ' + detail if detail and not ok else ''}")
    if not ok:
        failures.append(name)


def helm(chart, sets):
    cmd = ["helm", "template", "t", chart]
    for s in sets:
        cmd.extend(["--set", s])
    return subprocess.run(cmd, capture_output=True, text=True)


def render(chart, sets=()):
    out = helm(chart, BASE + list(sets))
    if out.returncode != 0:
        sys.exit(f"FAIL collector render: {out.stderr.strip()}")
    return [d for d in yaml.safe_load_all(out.stdout) if d]


def kinds(docs, kind):
    return [d for d in docs if d["kind"] == kind]


def arg(args, flag):
    return args[args.index(flag) + 1] if flag in args else None


def run_prepare(init, files):
    """Run the prepare script with every mount moved under a scratch root (GNU sh/coreutils).

    The state directory already exists with group bits and holds an authority file with the
    wrong mode. Where the host allows it, the volume is setgid, as an fsGroup volume is; the
    Nix build sandbox refuses setgid, so there that arm is reported SKIP, never PASS, and the
    render-level 00700 check carries it. Returns the scratch root.
    """
    root = tempfile.mkdtemp()
    script = init["command"][2]
    mounts = sorted((m["mountPath"] for m in init["volumeMounts"]), key=len, reverse=True)
    for m in mounts:
        os.makedirs(root + m, exist_ok=True)
        script = script.replace(m, root + m)
    for m in mounts:
        if m.startswith("/secrets/"):
            # A Secret volume: each key is a symlink to ..data/<key>, the file mode 0644.
            data = os.path.join(root + m, "..data")
            os.makedirs(data)
            for key, body in files.get(m, {}).items():
                with open(os.path.join(data, key), "w") as f:
                    f.write(body)
                os.chmod(os.path.join(data, key), 0o644)
                os.symlink(os.path.join("..data", key), os.path.join(root + m, key))
    state_mount = root + "/var/lib/xmsg"
    try:
        os.chmod(state_mount, 0o2775)
        setgid = bool(os.stat(state_mount).st_mode & stat.S_ISGID)
    except PermissionError:
        setgid = False
    if not setgid:
        print("SKIP setgid volume arm: this host refuses setgid (the Nix sandbox does); "
              "run this script outside the sandbox to measure it")
    os.makedirs(state_mount + "/collector")
    with open(state_mount + "/collector/authority.sqlite", "w") as f:
        f.write("x")
    os.chmod(state_mount + "/collector/authority.sqlite", 0o644)
    os.chmod(state_mount + "/collector", 0o2770 if setgid else 0o770)
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
    check("prepare: script exits 0", out.returncode == 0, out.stderr.strip())
    return root


def main():
    chart = sys.argv[1]
    docs = render(chart)
    uid = os.geteuid()

    # replicas: fixed at one in the template, and the schema refuses a replicas value.
    sts = kinds(docs, "StatefulSet")
    check("exactly one StatefulSet with replicas: 1",
          len(sts) == 1 and sts[0]["spec"].get("replicas") == 1,
          str([s["spec"].get("replicas") for s in sts]))
    refused = helm(chart, BASE + ["replicas=2"])
    check("--set replicas=2 refused by the schema",
          refused.returncode != 0
          and "additional properties 'replicas' not allowed" in refused.stderr,
          f"rc={refused.returncode} stdout-replicas={'replicas: 2' in refused.stdout}")
    other_modes = {
        "node": ["mode=node", "canonicalNodeName=n1", "tls.existingSecret=s"],
        "leaf": ["mode=leaf", "tls.existingSecret=s", "leaf.principal=app",
                 "leaf.hubs[0].name=hub", "leaf.hubs[0].address=hub:7788",
                 "leaf.hubs[0].identity=hub"],
    }
    for mode, sets in other_modes.items():
        control = helm(chart, sets)
        refused = helm(chart, sets + ["replicas=2"])
        check(f"{mode}: --set replicas=2 refused by the schema (control renders rc 0)",
              control.returncode == 0 and refused.returncode != 0
              and "additional properties 'replicas' not allowed" in refused.stderr,
              f"control rc={control.returncode} {control.stderr.strip()[:200]} "
              f"refused rc={refused.returncode}")
    if len(sts) != 1:
        sys.exit(f"{len(failures)} collector invariant(s) failed: {failures}")
    sset = sts[0]
    pod = sset["spec"]["template"]["spec"]
    name = sset["metadata"]["name"]

    # Retained state volume.
    vct = sset["spec"].get("volumeClaimTemplates", [])
    retention = sset["spec"].get("persistentVolumeClaimRetentionPolicy", {})
    check("state PVC from volumeClaimTemplates, retained on delete and scale",
          [v["metadata"]["name"] for v in vct] == ["state"]
          and retention == {"whenDeleted": "Retain", "whenScaled": "Retain"},
          f"vct={[v['metadata']['name'] for v in vct]} retention={retention}")

    # no token on the collector pod.
    check("collector pod automountServiceAccountToken false",
          pod.get("automountServiceAccountToken") is False,
          str(pod.get("automountServiceAccountToken")))
    check("collector pod mounts no projected token volume",
          not any("projected" in v for v in pod.get("volumes", [])))

    containers = pod["containers"]
    inits = pod.get("initContainers", [])
    col = next((c for c in containers if c["name"] == "collector"), None)
    prep = next((c for c in inits if c["name"] == "prepare"), None)
    if col is None or prep is None:
        sys.exit(f"FAIL collector or prepare container missing: "
                 f"{[c['name'] for c in containers + inits]}")
    args = col["args"]
    state = arg(args, "--state-dir")
    config = arg(args, "--config")
    check("collector entrypoint: observe-collector on 0.0.0.0:9428",
          args[:1] == ["observe-collector"] and arg(args, "--listen") == "0.0.0.0:9428",
          str(args))

    # The embedded leaf's runtime directory: a memory emptyDir at /run, named by XDG_RUNTIME_DIR,
    # since the root filesystem is read-only.
    runtime = [v for v in pod.get("volumes", []) if v["name"] == "runtime"]
    run_mounts = [m for m in col.get("volumeMounts", []) if m.get("mountPath") == "/run"]
    check("collector: /run is a memory emptyDir",
          len(runtime) == 1 and runtime[0].get("emptyDir") == {"medium": "Memory"}
          and [m["name"] for m in run_mounts] == ["runtime"] and not run_mounts[0].get("readOnly"),
          f"volumes={runtime} mounts={run_mounts}")
    check("collector: XDG_RUNTIME_DIR=/run",
          {"name": "XDG_RUNTIME_DIR", "value": "/run"} in col.get("env", []),
          str(col.get("env")))

    # HTTPS liveness and readiness are separate while the issuer starts.
    for kind, path in (("readinessProbe", "/readyz"), ("livenessProbe", "/healthz")):
        probe = col.get(kind, {}).get("httpGet", {})
        check(f"{kind}: GET {path} over HTTPS on the collector port",
              probe.get("path") == path and probe.get("scheme") == "HTTPS"
              and probe.get("port") in ("https", 9428),
              str(col.get(kind)))

    # Hardened, one UID for prepare and the collector.
    psc = pod.get("securityContext", {})
    check("pod: runAsNonRoot, seccomp RuntimeDefault, fsGroupChangePolicy OnRootMismatch",
          psc.get("runAsNonRoot") is True
          and psc.get("seccompProfile", {}).get("type") == "RuntimeDefault"
          and psc.get("fsGroupChangePolicy") == "OnRootMismatch", str(psc))
    for c in inits + containers:
        sc = c.get("securityContext", {})
        check(f"{c['name']}: readOnlyRootFilesystem, drop ALL, no escalation",
              sc.get("readOnlyRootFilesystem") is True
              and "ALL" in sc.get("capabilities", {}).get("drop", [])
              and sc.get("allowPrivilegeEscalation") is False)
    check("prepare and collector run as one UID",
          prep["securityContext"].get("runAsUser") == col["securityContext"].get("runAsUser")
          == psc.get("runAsUser"))

    # file modes and ownership: render-level, then the script run for real.
    script = prep["command"][2] if len(prep.get("command", [])) == 3 else ""
    check(f"prepare sets the state dir with the five-digit mode 00700 ({state})",
          f"chmod 00700 {state}\n" in script, script)
    files = {
        "/secrets/config": {"collector.json": "{}", "ignored": "no"},
        "/secrets/tls": {"tls.crt": "crt", "tls.key": "key", "ca.crt": "ca"},
        "/secrets/extra-0": {"tls.crt": "web", "tls.key": "webkey"},
        "/secrets/extra-1": {"client-secret": "s"},
    }
    root = run_prepare(prep, files)
    sdir = os.stat(root + state)
    check("prepared state dir is exactly 0700 (setgid cleared), owned by the pod user",
          stat.S_IMODE(sdir.st_mode) == 0o700 and sdir.st_uid == uid,
          f"mode={oct(stat.S_IMODE(sdir.st_mode))} uid={sdir.st_uid}")
    auth = os.stat(root + state + "/authority.sqlite")
    check("existing authority file reset to exactly 0600",
          stat.S_IMODE(auth.st_mode) == 0o600,
          oct(stat.S_IMODE(auth.st_mode)))
    keys = root + "/etc/xmsg-collector"
    expected = ["collector.json", "tls/tls.crt", "tls/tls.key", "tls/ca.crt",
                "web-tls/tls.crt", "web-tls/tls.key", "oidc/client-secret"]
    modes = {}
    for rel in expected:
        p = os.path.join(keys, rel)
        st = os.lstat(p) if os.path.lexists(p) else None
        modes[rel] = (None if st is None else
                      (oct(stat.S_IMODE(st.st_mode)), st.st_uid, stat.S_ISREG(st.st_mode)))
    check("every copied secret is a regular file 0600 owned by the pod user",
          all(m == (oct(0o600), uid, True) for m in modes.values()), str(modes))
    check("only collector.json is taken from the config Secret",
          not os.path.lexists(os.path.join(keys, "ignored")))
    check("--config is the copied collector.json",
          config == "/etc/xmsg-collector/collector.json"
          and os.path.isfile(root + config), str(config))

    # CronJob RBAC: one CronJob, its own ServiceAccount, a Role scoped to this StatefulSet.
    cjs = kinds(docs, "CronJob")
    check("one restart CronJob", len(cjs) == 1, str(len(cjs)))
    roles = kinds(docs, "Role")
    bindings = kinds(docs, "RoleBinding")
    check("no ClusterRole or ClusterRoleBinding",
          not kinds(docs, "ClusterRole") and not kinds(docs, "ClusterRoleBinding"))
    if len(cjs) == 1 and len(roles) == 1 and len(bindings) == 1:
        job = cjs[0]["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        sa = job.get("serviceAccountName")
        b = bindings[0]
        check("RoleBinding binds the CronJob's ServiceAccount to the Role",
              b["roleRef"] == {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role",
                               "name": roles[0]["metadata"]["name"]}
              and [(s["kind"], s["name"]) for s in b["subjects"]] == [("ServiceAccount", sa)],
              str(b))
        check("CronJob ServiceAccount is not the collector pod's",
              sa and sa != pod.get("serviceAccountName"), str(sa))
        rules = roles[0]["rules"]
        check("Role: get and patch on exactly this StatefulSet by resourceNames",
              len(rules) == 1 and rules[0].get("apiGroups") == ["apps"]
              and rules[0].get("resources") == ["statefulsets"]
              and rules[0].get("resourceNames") == [name]
              and set(rules[0].get("verbs", [])) <= {"get", "patch"}, str(rules))
        rc = job["containers"]
        check("CronJob runs kubectl rollout restart on this StatefulSet",
              len(rc) == 1 and rc[0].get("command", [])[-3:] == ["rollout", "restart",
                                                               f"statefulset/{name}"],
              str([c.get("command") for c in rc]))
        check("CronJob image pinned by digest", "@sha256:" in rc[0].get("image", ""),
              rc[0].get("image"))
    else:
        check("one CronJob, one Role and one RoleBinding", False, f"{len(cjs)} {len(roles)} {len(bindings)}")
    tagged = helm(chart, BASE + ["collector.restartImage=registry.k8s.io/kubectl:v1.36.7"])
    check("a restart image without a digest is refused by the schema",
          tagged.returncode != 0, f"rc={tagged.returncode}")

    # A config-only change rolls the pod: the Secrets are external, so the annotation hashes
    # their names and collector.configChecksum; an unrelated value leaves it alone.
    def config_sum(sets=()):
        sset = kinds(render(chart, sets), "StatefulSet")[0]
        return sset["spec"]["template"]["metadata"].get("annotations", {}).get("checksum/config")
    base_sum = config_sum()
    check("pod template carries checksum/config", bool(base_sum), str(base_sum))
    for label, sets in [("collector.configChecksum", ["collector.configChecksum=abc"]),
                        ("collector.configSecret", ["collector.configSecret=other"]),
                        ("collector.secrets", ["collector.secrets={web-tls}"]),
                        ("tls.existingSecret", ["tls.existingSecret=other"])]:
        check(f"changing {label} changes checksum/config", config_sum(sets) != base_sum)
    check("changing collector.restartSchedule leaves checksum/config unchanged",
          config_sum(["collector.restartSchedule=0 0 * * 0"]) == base_sum)

    check("Service exposes 9428", any(
        p.get("port") == 9428 for s in kinds(docs, "Service") for p in s["spec"]["ports"]))
    check("no peers ConfigMap in collector mode", not kinds(docs, "ConfigMap"))

    if failures:
        sys.exit(f"{len(failures)} collector invariant(s) failed: {failures}")
    print("collector: all invariants hold")


main()
