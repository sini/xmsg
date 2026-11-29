#!/usr/bin/env python3
"""Verify tailnet source faults against exact tests in an isolated checkout."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
FILES = {
    "table": "src/discovery/mod.rs",
    "source": "src/discovery/tailnet.rs",
    "dial": "src/discovery/dial.rs",
    "state": "src/discovery/state.rs",
    "doctor": "src/doctor.rs",
}
CONFIG = "discovery::tailnet::tests::t1_requires_explicit_ports_scope_provider_and_bounded_interval"
FILTER = "discovery::tailnet::tests::t3_socket_snapshot_filters_exact_tags_and_provider_prefixes_and_caps_each_family"
DIAL = "discovery::dial::tests::"
TABLE = "discovery::tests::"
ERRORS = DIAL + "tailnet_poll_errors_preserve_existing_ttl_and_report_the_failure"
POLL_CLOSE = """    });
    if changed == Some(true) {"""


CASES = {
    "a-disabled-source": (
        TABLE + "tailnet_only_permits_exact_address_omission",
        "tailnet-only configuration had no discovery source",
        [("table", "Source::Tailnet => self.configured(source),", "Source::Tailnet => false,")],
    ),
    "b-wide-prefix": (
        CONFIG, "passed validation",
        [("source", "!prefixes.iter().all(provider_subset)", "!prefixes.iter().all(|prefix| provider_subset(prefix) || *prefix == IpCidr::V4 { net: 0, mask: 0 })")],
    ),
    "b-empty-tags": (
        CONFIG, "passed validation",
        [("source", "self.tailscale.tags.is_empty()\n            || self", "self")],
    ),
    "b-wildcard-tags": (
        CONFIG, "passed validation",
        [("source", "tag.trim().is_empty() || tag.contains('*')", "tag.trim().is_empty()")],
    ),
    "b-poll-at-ttl": (
        CONFIG, "passed validation",
        [("source", "self.poll_interval_secs >= ttl_secs", "self.poll_interval_secs > ttl_secs")],
    ),
    "c-mdns-only-sweep": (
        DIAL + "tailnet_only_sweep_verifies_ca_and_pin_without_sending",
        "tailnet-only sweep did not publish verified presence without SEND",
        [("dial", "!policy.discovery.any_source_enabled()", "!policy.discovery.source_enabled(super::Source::Mdns)")],
    ),
    "d-old-poll-commit": (
        DIAL + "late_tailnet_poll_cannot_publish_under_replaced_policy",
        "late old-policy poll published a tailnet candidate",
        [
            ("table", "let changed = fs.with_discovery_policy(policy, || {", "let changed = Some((|| {"),
            ("table", POLL_CLOSE, POLL_CLOSE.replace("});", "})());")),
        ],
    ),
    "d-skip-pre-record": (
        DIAL + "tailnet_post_proof_fence_rejects_remove_reinsert_and_reload_but_allows_refresh",
        "post-proof result for",
        [("dial", "table.is_current(&row.candidate, now)\n            && fs", "fs")],
    ),
    "d-global-generation": (
        TABLE + "tailnet_copied_row_survives_a_refresh_poll",
        "global poll generation invalidated a refreshed row",
        [("table", "live.insertion_gen == copied.insertion_gen", "self.tailnet_snapshot_gen == copied.insertion_gen")],
    ),
    "d-relock-candidate-table": (
        "discovery::state::tests::record_with_held_candidates_never_reacquires_the_lock",
        "verified record re-locks the held candidate table",
        [("state", "let active = address_set(candidates, now);", "let active = self.active_addresses(now);")],
    ),
    "e-skip-provider-prefix": (
        FILTER, "out-of-scope peers reached tailnet candidates",
        [("source", "        let provider = match ip {\n            IpAddr::V4(_) => &IPV4_PREFIX,\n            IpAddr::V6(_) => &IPV6_PREFIX,\n        };\n", ""),
         ("source", "            && provider.contains(&ip)\n", "")],
    ),
    "f-skip-tag-match": (
        FILTER, "out-of-scope peers reached tailnet candidates",
        [("source", "if !peer.online\n            || !peer\n                .tags\n                .iter()\n                .any(|tag| config.tailscale.tags.contains(tag))\n        {", "if !peer.online {")],
    ),
    "g-global-oldest-eviction": (
        TABLE + "sources_reclaim_only_borrowed_slots_in_both_directions",
        "a flood evicted protected slots",
        [("table", "                .filter(|entry| (entry.source != c.source) == reclaim)\n", "")],
    ),
    "h-drop-counters": (
        TABLE + "tailnet_snapshot_reports_deterministic_truncation_and_keeps_stamps",
        "tailnet truncation counters diverged",
        [("table", "dropped: count - kept,", "dropped: 0,")],
    ),
    "h-pass-on-truncation": (
        "tailnet_doctor_warns_on_truncation_and_reports_version",
        "tailnet truncation did not warn",
        [("doctor", '"active" if dropped == 0 => Status::Pass,', '"active" => Status::Pass,')],
    ),
    "i-renew-on-error": (
        ERRORS, "tailnet error changed candidate TTL, created candidates or altered mDNS",
        [("table", "                use tailnet::TailnetError;\n", """                use tailnet::TailnetError;
                let mut table = fs.discovery.candidates.write().unwrap();
                for row in table.entries.values_mut().filter(|row| row.source == Source::Tailnet) {
                    row.expires_at = now + std::time::Duration::from_secs(policy.discovery.ttl_secs);
                }
                drop(table);
""")],
    ),
    "j-hide-denial": (
        ERRORS, "tailnet error status was hidden",
        [("table", "TailnetError::Denied => TailnetState::Denied,", "TailnetError::Denied => TailnetState::Disabled,")],
    ),
    "j-hide-timeout": (
        ERRORS, "tailnet error status was hidden",
        [("table", "TailnetError::Unavailable => TailnetState::Unavailable,", "TailnetError::Unavailable => TailnetState::Disabled,")],
    ),
    "k-raise-body-cap": (
        "discovery::tailnet::tests::t5_valid_oversized_body_and_peer_count_fail_separately",
        "oversized valid body was accepted",
        [("source", "const BODY_CAP: usize = 4 * 1024 * 1024;", "const BODY_CAP: usize = 8 * 1024 * 1024;")],
    ),
    "l-shutdown-masks-complete-reply": (
        "discovery::tailnet::tests::t5_close_preserves_complete_replies_and_rejects_partial_frames",
        "fixture frame was misclassified at close",
        [
            ("source", "        let connection = connection.without_shutdown();\n", ""),
            ("source", "_ = &mut connection => {}", "result = &mut connection => { result.map_err(malformed)?; }"),
        ],
    ),
}


def run(tree, logs, name, test, reason=None):
    target = ["--lib"] if "::" in test else ["--test", "doctor"]
    result = subprocess.run(
        ["cargo", "test", "--locked", "--color", "never", *target, test, "--", "--exact"],
        cwd=tree,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=900,
        check=False,
    )
    output = result.stdout
    (logs / f"{name}.log").write_text(output)
    if reason is None:
        if result.returncode != 0 or "test result: ok. 1 passed; 0 failed;" not in output:
            raise RuntimeError(f"{name}: GREEN control failed\n{output[-4000:]}")
        print(f"{name}: GREEN", flush=True)
    else:
        if (result.returncode != 101 or f"test {test} ... FAILED" not in output
                or "test result: FAILED. 0 passed; 1 failed;" not in output or reason not in output):
            raise RuntimeError(f"{name}: expected assertion did not kill the fault\n{output[-4000:]}")
        print(f"{name}: RED {reason}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    select = parser.add_mutually_exclusive_group()
    select.add_argument("--case", choices=tuple(CASES), action="append")
    select.add_argument("--shard", type=int, choices=range(4))
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    names = args.case or tuple(CASES)
    if args.shard is not None:
        names = names[args.shard::4]
    logs = ROOT / ".artifacts" / "tailnet-discovery-mutants" / (
        "all" if args.shard is None else f"shard-{args.shard}"
    )
    logs.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("CARGO_BUILD_JOBS", "8")
    os.environ.setdefault("CARGO_PROFILE_TEST_DEBUG", "0")
    os.environ.setdefault("CARGO_PROFILE_DEV_DEBUG", "0")
    with tempfile.TemporaryDirectory(prefix="tailnet-discovery-mutants-") as directory:
        tree = Path(directory)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / name, tree / name)
        for name in ("src", "tests", "assets"):
            shutil.copytree(ROOT / name, tree / name)
        for name in names:
            test, reason, edits = CASES[name]
            originals = {tree / FILES[file]: (tree / FILES[file]).read_text() for file, _, _ in edits}
            if not args.preflight:
                run(tree, logs, f"{name}-baseline", test)
            try:
                for file, old, new in edits:
                    path = tree / FILES[file]
                    before = path.read_text()
                    if before.count(old) != 1:
                        raise RuntimeError(f"{name}: expected one source anchor in {file}")
                    path.write_text(before.replace(old, new, 1))
                if not args.preflight:
                    run(tree, logs, name, test, reason)
            finally:
                for path, original in originals.items():
                    path.write_text(original)
            if not args.preflight:
                run(tree, logs, f"{name}-restored", test)
    print(f"tailnet-discovery-mutants: {len(names)}/{len(CASES)} {'anchors' if args.preflight else 'verified'}")


if __name__ == "__main__":
    main()
