"""Validate this standalone package's executed inventory and record measured platform totals."""
import argparse
import json
from pathlib import Path
import re


HELPER_ENTRYPOINTS = {"supervisor::tests::fixture_process_entrypoint", "control::tests::bridge_live_peer_fixture"}

# Tests gated with #[cfg(target_os = "linux")] because they exercise Linux /proc
# process-lineage attestation or /proc start-time/boot_id fencing (fail-closed on darwin).
LINUX_ONLY_TESTS = {
    "teams_mcp_drives_the_owner_lifecycle_socket",
    "teams_mcp_qualifies_a_codex_parent",
    "teams_mcp_qualifies_an_agy_parent",
    "lifecycle::tests::c12_point_of_effect_recheck_refuses_revoked_reregistered_or_stale_agent_decision",
    "lifecycle::tests::c1_named_dispatcher_approves_teammate_request_and_records_agent_decider",
    "lifecycle::tests::c8_same_execution_sub_address_and_setsid_descendant_denied_while_dispatcher_succeeds",
    "lifecycle::tests::kill_a_orphaned_setsid_descendant_refused_via_matched_pid",
    "lifecycle::tests::n1_dead_prior_generation_pid_does_not_block_target_generation_approval",
    "supervisor::tests::serve_restart_fences_a_live_supervisor_that_does_not_answer",
    "supervisor::tests::terminal_profile_record_uses_profile_revision_and_rejects_policy_replacement",
}

def census(inventory, listing, results, platform, linux_only=LINUX_ONLY_TESTS):
    listed = sorted(re.findall(r"^([A-Za-z_][A-Za-z0-9_:]*): test$", listing, re.M))
    executed = sorted(re.findall(r"^test ([A-Za-z_][A-Za-z0-9_:]*) \.\.\. ok$", results, re.M))
    ignored_helpers = sorted(re.findall(r"^test ([A-Za-z_][A-Za-z0-9_:]*) \.\.\. ignored(?:,.*)?$", results, re.M))
    expected_helpers = sorted(set(listed) & HELPER_ENTRYPOINTS)
    functional = sorted(set(listed) - HELPER_ENTRYPOINTS)
    inventory_set = set(inventory)
    if not inventory or len(inventory) != len(inventory_set) or not linux_only.issubset(inventory_set):
        raise ValueError("executor inventory mismatch")
    expected_inventory = sorted(inventory_set - linux_only) if platform == "darwin" else sorted(inventory)
    if expected_inventory != listed or functional != executed or ignored_helpers != expected_helpers:
        raise ValueError("executor inventory mismatch")
    rows = re.findall(r"^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", results, re.M)
    if not rows:
        raise ValueError("executor result summaries missing")
    passed, failed, ignored = [sum(int(row[i]) for row in rows) for i in range(3)]
    if failed or ignored != len(expected_helpers) or passed + ignored != len(expected_inventory):
        raise ValueError("executor result totals mismatch")
    return {"platform": platform, "passed": passed, "failed": failed, "ignored": ignored,
            "summaries": len(rows), "tests": executed, "ignored_helper_entrypoints": expected_helpers,
            "linux_only_omitted": sorted(linux_only) if platform == "darwin" else [], "evidence_class": "fake_only"}


def controls():
    listing = "planted: test\n"
    result = "test planted ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n"
    assert census(["planted"], listing, result, "control", linux_only=set())["passed"] == 1
    helper = next(iter(HELPER_ENTRYPOINTS))
    helper_listing = listing + helper + ": test\n"
    helper_result = result.replace("0 ignored", "1 ignored") + "test " + helper + " ... ignored, test-only subprocess fixture entrypoint\n"
    measured = census(["planted", helper], helper_listing, helper_result, "control", linux_only=set())
    assert measured["passed"] == 1 and measured["ignored_helper_entrypoints"] == [helper]
    for bad in ["", result.replace("1 passed", "2 passed"), result.replace("planted ... ok", "other ... ok"), result.replace("planted ... ok", "planted ... ignored")]:
        try:
            census(["planted"], listing, bad, "control", linux_only=set())
        except ValueError:
            continue
        raise AssertionError("census negative control survived")
    # Platform-gating controls: linux requires LINUX_ONLY_TESTS; darwin subtracts them.
    linux_only = {"linux_only_case"}
    both_inventory = ["linux_only_case", "planted"]
    both_listing = "linux_only_case: test\nplanted: test\n"
    both_result = "test linux_only_case ... ok\ntest planted ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored;\n"
    on_linux = census(both_inventory, both_listing, both_result, "linux", linux_only=linux_only)
    assert on_linux["passed"] == 2 and on_linux["linux_only_omitted"] == []
    on_darwin = census(both_inventory, listing, result, "darwin", linux_only=linux_only)
    assert on_darwin["passed"] == 1 and on_darwin["linux_only_omitted"] == ["linux_only_case"]
    for inv, lst, res, plat, lo in [
        (both_inventory, listing, result, "linux", linux_only),
        (both_inventory, both_listing, both_result, "darwin", linux_only),
        (["linux_only_case", "other", "planted"], listing, result, "darwin", linux_only),
        (["planted"], listing, result, "darwin", linux_only),
    ]:
        try:
            census(inv, lst, res, plat, linux_only=lo)
        except ValueError:
            continue
        raise AssertionError(f"platform census negative control survived: {plat}")
    print("executor census controls: 4 positives and 8 negatives passed")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--inventory", type=Path)
    p.add_argument("--listing", type=Path)
    p.add_argument("--results", type=Path)
    p.add_argument("--platform", choices=["linux", "darwin"])
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    if a.self_test:
        controls()
        return
    record = census(json.loads(a.inventory.read_text()), a.listing.read_text(), a.results.read_text(), a.platform)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(record, indent=2) + "\n")
    print("executor measured census: " + json.dumps({k: v for k, v in record.items() if k != "tests"}, sort_keys=True))


if __name__ == "__main__":
    main()
