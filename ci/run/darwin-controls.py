"""Exercise native descriptor transfer and the blocked-write cutoff in a disposable source tree."""

from pathlib import Path
import subprocess

controls = [
    (
        "src/client/caller_attribution.rs",
        "if !valid || flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {",
        "if !valid {",
        "client::caller_attribution::tests::darwin_peek_decision_checks_each_ancillary_field_independently",
        "Darwin peek verdict: control truncation",
    ),
    (
        "src/client/caller_attribution.rs",
        "header.len == length\n                    && header.level",
        "header.level",
        "client::caller_attribution::tests::darwin_peek_decision_checks_each_ancillary_field_independently",
        "Darwin peek verdict: wrong header length",
    ),
    (
        "src/client/caller_attribution.rs",
        "let control_fds = 1;",
        "let control_fds = 2;",
        "client::caller_attribution::tests::darwin_consume_uses_exactly_one_fd_control_capacity",
        "Darwin consuming control capacity must fit exactly one FD",
    ),
    (
        "src/client/caller_attribution.rs",
        "if count > 0 && received != usize::from(expect_right) {",
        "if false && count > 0 && received != usize::from(expect_right) {",
        "client::caller_attribution::tests::darwin_consume_decision_checks_owned_descriptor_count",
        "Darwin consume count: bytes=1 descriptors=0 expected=true",
    ),

    (
        "src/caller_attribution.rs",
        '    #[cfg(target_os = "macos")]\n    eligibility(provider, &key)?;\n',
        '    #[cfg(target_os = "macos")]\n    return Err(FailureReason::Unsupported);\n',
        "caller_attribution::tests::real_daemon_fixture_resolves_original_registered_process",
        "real daemon failed original attribution:",
    ),
    (
        "src/client/caller_attribution.rs",
        "let length = darwin_peek(stream, &mut bytes, expect_fd && data.is_empty())?;",
        "let length = if data.is_empty() { bytes.len() } else { darwin_peek(stream, &mut bytes, false)? };",
        "client::caller_attribution::tests::darwin_marker_multi_fd_refuses_before_consuming",
        "Darwin consuming read reached an unapproved ancillary record",
    ),
    (
        "src/client/caller_attribution.rs",
        "let length = darwin_peek(stream, &mut bytes, expect_fd && data.is_empty())?;",
        "let length = if data.is_empty() { darwin_peek(stream, &mut bytes, expect_fd)? } else { bytes.len() };",
        "client::caller_attribution::tests::darwin_later_rights_refuse_without_consuming",
        "Darwin consuming read reached an unapproved ancillary record",
    ),

    (
        "src/caller_attribution.rs",
        '    #[cfg(target_os = "macos")]\n    eligibility(provider, &key)?;\n',
        "",
        "caller_attribution::darwin_tests::darwin_refuses_attribution_before_receiving_rights",
        "unqualified Darwin receiver consumed the query",
    ),
    (
        "src/agy.rs",
        "crate::client::caller_attribution::with_fd_inheritance_gate(|| {\n        crate::spawn::darwin::spawn(&command)\n    })",
        "crate::spawn::darwin::spawn(&command)",
        "agy::attribution_spawn_tests::actual_delivery_spawn_holds_the_receive_inheritance_gate_at_fork",
        "actual Darwin delivery spawned outside the shared receive-to-fcntl gate",
    ),
    (
        "src/spawn/darwin.rs",
        "libc::POSIX_SPAWN_CLOEXEC_DEFAULT | libc::POSIX_SPAWN_SETSIGDEF",
        "libc::POSIX_SPAWN_SETSIGDEF",
        "agy::attribution_spawn_tests::darwin_delivery_exec_excludes_the_high_fd_canary",
        "unlisted high FD survived exec",
    ),
    (
        "src/client/caller_attribution.rs",
        'let _guard = INHERITANCE_GATE\n        .lock()\n        .map_err(|_| io::Error::other("FD inheritance gate poisoned"))?;',
        "let _guard = ();",
        "client::caller_attribution::tests::actual_inheritance_gate_owns_the_shared_mutex_during_spawn_operation",
        "spawn operation did not own the shared receive-to-fcntl mutex",
    ),
    (
        "src/client/caller_attribution.rs",
        "mark_cloexec(owned.as_raw_fd())?;",
        "let _ = owned;",
        "client::caller_attribution::tests::attribution_wire_passes_one_descriptor_without_consuming_original",
        "received original descriptor was not close-on-exec",
    ),
]

cutoff = "observe_collector::tests::mission_control_blocked_writes_end_by_audited_cutoff"
controls.append((
    "src/mission_control/authority.rs",
    "let _ = socket.shutdown(Shutdown::Both);",
    "let _ = socket;",
    cutoff,
    (
        "blocked socket remained open past the recorded cutoff:",
        "blocked socket closed past the recorded cutoff:",
    ),
))


def run(witness):
    args = ["cargo", "test", "--locked", "--lib", witness, "--", "--exact"]
    if witness == cutoff:
        args.append("--nocapture")
    result = subprocess.run(
        args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=600,
    )
    print(result.stdout, flush=True)
    return result


for filename, needle, replacement, witness, diagnostic in controls:
    path = Path(filename)
    source = path.read_text()
    assert source.count(needle) == 1, (filename, needle)
    try:
        path.write_text(source.replace(needle, replacement, 1))
        result = run(witness)
        assert result.returncode == 101
        assert f"test {witness} ... FAILED" in result.stdout
        if witness == cutoff:
            matched = [line for line in result.stdout.splitlines() if line.startswith(diagnostic)]
            assert len(matched) == 1, "expected a cutoff failure from the mutant"
            print(f"SP5 RED accepted: {matched.pop()}", flush=True)
        else:
            assert diagnostic in result.stdout
    finally:
        path.write_text(source)

witnesses = dict.fromkeys(control[3] for control in controls)
witnesses["client::caller_attribution::tests::darwin_record_boundary_and_fd_counter_sensitivity"] = None
for witness in witnesses:
    result = run(witness)
    assert result.returncode == 0
    assert f"test {witness} ... ok" in result.stdout
