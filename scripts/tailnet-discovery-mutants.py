#!/usr/bin/env python3
"""Verify tailnet source faults against exact tests in an isolated checkout."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


from mutant_anchors import check_anchors

ROOT = Path(__file__).resolve().parents[1]
FILES = {
    "table": "src/discovery/mod.rs",
    "source": "src/discovery/tailnet.rs",
    "dial": "src/discovery/dial.rs",
    "state": "src/discovery/state.rs",
    "doctor": "src/doctor.rs",
    "fed": "src/fed.rs",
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
    "m22-stuck-threshold-in-milliseconds": (
        "tailnet_doctor_warns_when_starting_is_stuck",
        "tailnet starting beyond 15 seconds did not warn",
        [("doctor", "now.saturating_sub(since) > 15);\n    let status", "now.saturating_sub(since) > 15_000);\n    let status")],
    ),
    "m01-ignore-certificate-expiry": (
        DIAL + "tailnet_ca_presence_expires_with_the_authenticated_certificate",
        "tailnet presence lost the authenticated CA certificate expiry",
        [("dial", "verified_at: now,\n        not_after,",
          "verified_at: now,\n        not_after: if candidate_source == super::Source::Tailnet { not_after.saturating_add(600) } else { not_after },"),
         ("dial", "    let row = Presence {\n        uri: verified_uri,",
          "    let candidate_source = candidate.source;\n    let row = Presence {\n        uri: verified_uri,")],
    ),
    "m15-relock-policy-during-selection": (
        DIAL + "candidate_selection_uses_supplied_policy_without_relocking_tls",
        "dial candidate selection acquired dynamic TLS under a candidate read",
        [("dial", "    if peer.pin.is_some() {\n        // A pin names no CA root",
          "    let _ = fs.current_peers();\n    if peer.pin.is_some() {\n        // A pin names no CA root")],
    ),
    "m19-status-leaks-peer-addresses": (
        DIAL + "tailnet_health_reports_only_the_provider_version_and_counts",
        "tailnet version diagnostic did not preserve the reported version",
        [("table", "version: snapshot.version,", 'version: Some(format!("{retained:?}")),')],
    ),
    "m24-poll-interval-in-milliseconds": (
        DIAL + "tailnet_poll_loop_uses_seconds_between_real_socket_queries",
        "tailnet polled before four of the configured five seconds elapsed",
        [("table", "let interval = Duration::from_secs(config.poll_interval_secs);",
          "let interval = Duration::from_millis(config.poll_interval_secs);")],
    ),
    "m20-log-peer-inventory": (
        TABLE + "tailnet_snapshot_reconciler_does_not_log_peer_inventory",
        "tailnet reconciliation logged private peer inventory",
        [("table", "let (addresses, out_of_scope) = tailnet::expand_snapshot(&snapshot, config);",
          'let (addresses, out_of_scope) = tailnet::expand_snapshot(&snapshot, config);\n'
          '        eprintln!("tailnet peers {addresses:?} tags {:?}", snapshot.peers.iter().map(|p| &p.tags).collect::<Vec<_>>());')],
    ),
    "m25-no-reclaim-on-snapshot": (
        TABLE + "tailnet_snapshot_reclaims_its_share_from_a_full_mdns_table",
        "tailnet snapshot failed to reclaim its protected share",
        [("table", "GLOBAL_CANDIDATE_CAP - occupied.min(GLOBAL_CANDIDATE_CAP / 2)",
          "GLOBAL_CANDIDATE_CAP - occupied")],
    ),
    "m26-show-disabled-source-state": (
        DIAL + "tailnet_disabled_health_hides_stale_poll_diagnostics",
        "disabled health exposed stale tailnet state",
        [("table", '                if !policy.discovery.source_enabled(Source::Tailnet) {\n'
                   '                    return TailnetStatus::default();\n'
                   '                }\n', "")],
    ),
    "m28-disabled-poller-not-woken": (
        DIAL + "real_tailnet_policy_reload_resets_enabled_status_and_wakes_poller",
        "enabled tailnet policy reload did not reset poll status",
        [("fed", "if changed {\n                    fs.discovery.reset_tailnet_status();",
          "if false {\n                    fs.discovery.reset_tailnet_status();")],
    ),
    "n1-relock-through-ufcs": (
        "discovery::state::tests::record_with_held_candidates_never_reacquires_the_lock",
        "verified record re-locks the held candidate table",
        [("state", "let active = address_set(candidates, now);", "let active = State::active_addresses(self, now);")],
    ),
    "x15b-preconnect-relocks-policy": (
        DIAL + "tailnet_preconnect_finishes_with_a_policy_writer_queued",
        "pre-connect re-entered policy read behind a queued writer",
        [("dial", "        table.is_current(&candidate, Instant::now())",
          "        let _ = fs.current_peers();\n        table.is_current(&candidate, Instant::now())")],
    ),
    "x15d-sweep-holds-candidates-across-policy": (
        DIAL + "sweep_releases_expired_candidates_before_loading_policy",
        "sweep held the candidate write while waiting for policy",
        [("dial", """            fs.discovery
                .candidates
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .expire(Instant::now());
            let policy = fs.current_peers();""",
          """            let policy = {
                let mut held = fs.discovery.candidates.write().unwrap_or_else(|e| e.into_inner());
                held.expire(Instant::now());
                fs.current_peers()
            };""")],
    ),
    "x22b-warn-on-every-startup": (
        "tailnet_doctor_passes_when_starting_recently",
        "recent tailnet startup did not pass",
        [("doctor", "now.saturating_sub(since) > 15);\n    let status",
          "now.saturating_sub(since) >= 0);\n    let status")],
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


def verify_shards(manifests):
    expected = {shard: list(CASES)[shard::4] for shard in range(4)}
    if len(manifests) != len(expected):
        raise ValueError("expected completion from every tailnet mutant shard")
    for receipt in manifests:
        manifest = json.loads(receipt.read_text())
        shard = manifest["shard"]
        if type(shard) is not int or shard not in expected:
            raise ValueError(f"unexpected or duplicate tailnet mutant shard: {shard}")
        if manifest["cases"] != expected.pop(shard):
            raise ValueError(f"incomplete tailnet mutant cases in shard {shard}")
    print(f"tailnet-discovery-mutants: {len(CASES)}/{len(CASES)} verified across four shards")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    select = parser.add_mutually_exclusive_group()
    select.add_argument("--case", choices=tuple(CASES), action="append")
    select.add_argument("--shard", type=int, choices=range(4))
    select.add_argument("--verify-shards", type=Path, nargs="+")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--manifest-out", type=Path)
    parser.add_argument("--check-anchors", action="store_true")
    args = parser.parse_args()
    if args.check_anchors:
        check_anchors(ROOT, {name: [(FILES[file], old, new) for file, old, new in case[2]] for name, case in CASES.items()})
        return
    if args.verify_shards is not None:
        verify_shards(args.verify_shards)
        return
    if args.manifest_out is not None and (args.shard is None or args.preflight):
        parser.error("--manifest-out requires an executed --shard")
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
        for name in ("Cargo.toml", "Cargo.lock", "build.rs"):
            shutil.copyfile(ROOT / name, tree / name)
        for name in ("src", "tests", "assets", "proto/generated/rust", "proto/xmsg"):
            shutil.copytree(ROOT / name, tree / name)
        shutil.copytree(ROOT / "web/mc-roster/src", tree / "web/mc-roster/src")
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
    if args.manifest_out is not None:
        manifest = {"shard": args.shard, "cases": list(names)}
        args.manifest_out.write_text(json.dumps(manifest) + "\n")
    print(f"tailnet-discovery-mutants: {len(names)}/{len(CASES)} {'anchors' if args.preflight else 'verified'}")


if __name__ == "__main__":
    main()
