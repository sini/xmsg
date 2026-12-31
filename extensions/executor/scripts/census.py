"""Validate this standalone package's executed inventory and record measured platform totals."""
import argparse
import json
from pathlib import Path
import re


HELPER_ENTRYPOINTS = {"supervisor::tests::fixture_process_entrypoint", "control::tests::bridge_live_peer_fixture"}

# Tests gated with #[cfg(target_os = "linux")] because they exercise Linux /proc
# process-lineage attestation, /proc start-time/boot_id fencing (fail-closed on darwin),
# or Linux full Unix listen-queue EAGAIN behavior (darwin returns ECONNREFUSED).
LINUX_ONLY_TESTS = {
    "supervisor::tests::a_process_entry_hidden_during_exec_is_read_again_and_a_dead_one_is_not",
    "multiplexer::tests::np_eagain_bounded_and_idle",
    "multiplexer::tests::np_eagain_recovers",
    # Approver role tests that read /proc/<pid>/stat and /proc lineage (macOS runs role_refuses_when_lineage_unavailable_on_non_linux).
    "approver_role_tests::compaction_commit_prepare_refuses_stale_holder_and_epoch",
    "approver_role_tests::handover_returns_undelivered_role_decision_to_pending_for_successor",
    "approver_role_tests::native_decision_refuses_parked_lineage_and_stale_pid_start_and_unlisted_policy",
    "approver_role_tests::role_compaction_and_epoch_staleness_and_lineage_refusal",
    "approver_role_tests::role_holder_and_parked_approval_after_restart_with_raised_policy_revision",
    "approver_role_tests::role_holder_handover_epoch_staleness_and_policy_removal",
    "approver_role_tests::rv_compaction_role_retry_replays",
    "approver_role_tests::rv_native_role_decision_leaves_no_operator_record",
    "approver_role_tests::rv_unknown_execution_pid_is_refused",
    "teams_mcp_drives_the_owner_lifecycle_socket",
    "teams_mcp_synthetic_codex_parent",
    "teams_mcp_synthetic_agy_parent",
    "lifecycle::tests::c12_point_of_effect_recheck_refuses_revoked_reregistered_or_stale_agent_decision",
    "lifecycle::tests::c1_named_dispatcher_approves_teammate_request_and_records_agent_decider",
    "lifecycle::tests::c8_same_execution_sub_address_and_setsid_descendant_denied_while_dispatcher_succeeds",
    "lifecycle::tests::kill_a_orphaned_setsid_descendant_refused_via_matched_pid",
    "lifecycle::tests::n1_dead_prior_generation_pid_does_not_block_target_generation_approval",
    "supervisor::tests::serve_restart_fences_a_live_supervisor_that_does_not_answer",
    "supervisor::tests::terminal_profile_record_uses_profile_revision_and_rejects_policy_replacement",
    # Owned-descendant and boot_id attestation checks are Linux-only.
    "runtime_process::tests::c1m_malformed_daemon_activity_reads_as_absent_and_never_refuses",
    "runtime_process::tests::c3_harness_address_report_carries_the_attestation_only_when_resolved_and_current",
    "runtime_process::tests::owned_descendants_fails_closed_on_non_notfound_walk_error",
    "runtime_process::tests::owned_descendants_tracks_fork_tree_excludes_siblings_and_fails_on_cap",
    "runtime_process::tests::owned_descendants_retries_task_dir_during_exec_and_reports_exited_immediately",
    "runtime_process::tests::owned_descendants_returns_immediately_when_thread_exited",
    "journal::proc_reader_tests::read_proc_stat_retries_exec_refuses_when_still_hidden_and_reports_exited_gone",
    "runtime_process::tests::refresh_harness_address_ignores_partial_lookup_errors_and_fires_ready_by_timeout",
    # verify_handoff lineage admission is Linux-only (attestation_unavailable elsewhere).
    "handoff::tests::a11_a12_a13_a14_a15_after_exit_identity_multiplexer_and_harness_address",
    "handoff::tests::a12_dead_leader_with_live_group_member_fails_group_alive",
    "handoff::tests::a16_missing_chain_tag_or_list_socket_returns_not_supported_and_leaves_key_unused",
    "handoff::tests::a1_pre_exit_passes_with_distinct_predecessor_base_and_live_evidence",
    "handoff::tests::a2_shared_binding_checks_run_in_both_phases",
    "handoff::tests::a4_pre_exit_fails_when_predecessor_not_live",
    "handoff::tests::a5_a6_lineage_enforcement_and_lineage_before_key",
    "handoff::tests::a7_listing_failures_and_query_parameters",
    "handoff::tests::a8_a9_a10_immutable_replay_conflicts_and_phase_order",
    "handoff::tests::f1_real_scratch_daemon_listing_verifies_pass_mismatch_and_two_holders",
    "lifecycle::tests::role_decision_refused_by_submit_native_decision_returns_to_pending_for_operator",
}

# Tests gated with #[cfg(not(target_os = "linux"))] because they verify fail-closed
# behavior when Linux /proc lineage is unavailable.
MACOS_ONLY_TESTS = {
    "approver_role_tests::role_refuses_when_lineage_unavailable_on_non_linux",
}

def census(inventory, listing, results, platform, linux_only=LINUX_ONLY_TESTS, macos_only=MACOS_ONLY_TESTS):
    listed = sorted(re.findall(r"^([A-Za-z_][A-Za-z0-9_:]*): test$", listing, re.M))
    executed = sorted(re.findall(r"^test ([A-Za-z_][A-Za-z0-9_:]*) \.\.\. ok$", results, re.M))
    ignored_helpers = sorted(re.findall(r"^test ([A-Za-z_][A-Za-z0-9_:]*) \.\.\. ignored(?:,.*)?$", results, re.M))
    expected_helpers = sorted(set(listed) & HELPER_ENTRYPOINTS)
    functional = sorted(set(listed) - HELPER_ENTRYPOINTS)
    inventory_set = set(inventory)
    if (
        not inventory
        or len(inventory) != len(inventory_set)
        or not linux_only.issubset(inventory_set)
        or not macos_only.issubset(inventory_set)
        or (linux_only & macos_only)
    ):
        raise ValueError("executor inventory mismatch")
    if platform == "darwin":
        expected_inventory = sorted(inventory_set - linux_only)
    elif platform == "linux":
        expected_inventory = sorted(inventory_set - macos_only)
    else:
        expected_inventory = sorted(inventory)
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
    assert census(["planted"], listing, result, "control", linux_only=set(), macos_only=set())["passed"] == 1
    helper = next(iter(HELPER_ENTRYPOINTS))
    helper_listing = listing + helper + ": test\n"
    helper_result = result.replace("0 ignored", "1 ignored") + "test " + helper + " ... ignored, test-only subprocess fixture entrypoint\n"
    measured = census(["planted", helper], helper_listing, helper_result, "control", linux_only=set(), macos_only=set())
    assert measured["passed"] == 1 and measured["ignored_helper_entrypoints"] == [helper]
    for bad in ["", result.replace("1 passed", "2 passed"), result.replace("planted ... ok", "other ... ok"), result.replace("planted ... ok", "planted ... ignored")]:
        try:
            census(["planted"], listing, bad, "control", linux_only=set(), macos_only=set())
        except ValueError:
            continue
        raise AssertionError("census negative control survived")
    # Platform-gating controls: linux omits MACOS_ONLY_TESTS; darwin omits LINUX_ONLY_TESTS.
    linux_only = {"linux_only_case"}
    macos_only = {"macos_only_case"}
    both_inventory = ["linux_only_case", "macos_only_case", "planted"]
    linux_listing = "linux_only_case: test\nplanted: test\n"
    linux_result = "test linux_only_case ... ok\ntest planted ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored;\n"
    darwin_listing = "macos_only_case: test\nplanted: test\n"
    darwin_result = "test macos_only_case ... ok\ntest planted ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored;\n"
    on_linux = census(both_inventory, linux_listing, linux_result, "linux", linux_only=linux_only, macos_only=macos_only)
    assert on_linux["passed"] == 2 and on_linux["linux_only_omitted"] == []
    on_darwin = census(both_inventory, darwin_listing, darwin_result, "darwin", linux_only=linux_only, macos_only=macos_only)
    assert on_darwin["passed"] == 2 and on_darwin["linux_only_omitted"] == ["linux_only_case"]
    for inv, lst, res, plat, lo, mo in [
        (both_inventory, listing, result, "linux", linux_only, macos_only),
        (both_inventory, darwin_listing, darwin_result, "linux", linux_only, macos_only),
        (both_inventory, linux_listing, linux_result, "darwin", linux_only, macos_only),
        (["linux_only_case", "other", "planted"], darwin_listing, darwin_result, "darwin", linux_only, macos_only),
        (["planted"], listing, result, "darwin", linux_only, macos_only),
    ]:
        try:
            census(inv, lst, res, plat, linux_only=lo, macos_only=mo)
        except ValueError:
            continue
        raise AssertionError(f"platform census negative control survived: {plat}")
    print("executor census controls: 4 positives and 9 negatives passed")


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
