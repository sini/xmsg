#!/usr/bin/env python3
"""Run exact Mission Control state and carrier oracles against isolated source edits."""

import argparse
import json
import os
import runpy
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


from mutant_anchors import check_anchors, rewritten_sources

ROOT = Path(__file__).resolve().parents[1]
MATCH = runpy.run_path(str(ROOT / "scripts/mission-control-wire-mutants.py"))["run"]

SHARD_COUNT = 5
CASE_TIMEOUT = 600
COSTS = ROOT / "ci/mission-control-state-mutant-costs.json"

COMMAND = "src/mission_control/command.rs"
STORE = "src/mission_control/command_store.rs"
AUTHORITY = "src/mission_control/authority.rs"
WIRE = "src/mission_control/command_wire.rs"
WEBSOCKET = "src/mission_control/websocket.rs"
CLIENT = "src/mission_control_client/command_review.rs"
STATE_TEST = "mission_control::command::tests::"
STORE_TEST = "mission_control::command_store::tests::"
TRANSPORT_TEST = "mission_control::command_transport_tests::"
PRIORITY_TEST = "mission_control::command_priority_tests::"
CLIENT_TEST = "mission_control_client::command_review::tests::"

FRESH_AUTH = """        let checked = self
            .command_entitled_stored(&state, &row.record_id, &request)
            .map_err(|_| "denied")
            .and_then(|_| match &request {
                StoredCommandRequest::Decide(_) => Ok(()),
                _ => self.commands.bind(&request),
            });"""
EXISTS = """                if let Some(row) = store::reservation(&state.conn, &record.principal, &request_id)
                    .map_err(store_error)?"""
FRESH_BINDING = """                if let PreparedRequest::Send(mut send_probe) = request.clone() {
                    let probe = if send_probe.executor.is_some() {
                        self.commands.bind_executor(&mut send_probe, "send")
                    } else {
                        self.commands.binding(&send_probe.target).map(|_| json!({}))
                    };
                    if let Err(code @ ("target_changed" | "unattested")) = probe {
                        return refused(
                            &self.commands,
                            id,
                            &request_id,
                            code,
                            at,
                            Some(StoredCommandRequest::Send(send_probe)),
                        );
                    }
                }
"""
AGE_CHECK = """                if requested < at.saturating_sub(self.config.request_max_age_secs as i64 * 1000)
                    || requested > at.saturating_add(self.config.clock_skew_secs as i64 * 1000)
                {
                    let stored_for_audit = match request {
                        PreparedRequest::Send(s) => Some(StoredCommandRequest::Send(s)),
                        PreparedRequest::Dispatch(s) => Some(StoredCommandRequest::Dispatch(s)),
                        PreparedRequest::Stop(s) => Some(StoredCommandRequest::Stop(s)),
                        PreparedRequest::Interrupt(s) => Some(StoredCommandRequest::Interrupt(s)),
                        PreparedRequest::Replace(s) => Some(StoredCommandRequest::Replace(s)),
                        PreparedRequest::Choose(s) => Some(StoredCommandRequest::Choose(s)),
                        PreparedRequest::Decide(_) => None,
                    };
                    return refused(
                        &self.commands,
                        id,
                        &request_id,
                        "expired_request",
                        at,
                        stored_for_audit,
                    );
                }"""
CAS_TEST = "sc2_sc4_one_submit_owner_for_same_and_independent_intents"
CLOCK_TEST = "sc15_unchanged_retry_uses_reservation_before_age_and_expires_after_compaction"
COMPACT_TEST = "compaction_keeps_live_rows_and_respects_both_final_timestamps"
FRESH_TEST = "oq13_exact_authority_checks_live_bindings_only_for_fresh_work"
SAME_NODE_TEST = "oq13_same_node_mismatch_and_ambiguity_do_not_mint_intents"
DELEGATED_BOUNDS = TRANSPORT_TEST + "sc11_delegated_command_bounds_refuse_without_submission"
HOLDER_RECOVERY = TRANSPORT_TEST + "sc10_sc16_command_only_holder_recovers_without_an_owner_session"
NARROWED_INCUMBENT = TRANSPORT_TEST + "sc16_narrowed_incumbent_denies_prepare_and_commit_without_consuming"
CRASH_SETTLEMENT = """            let result = store::transition(
                &state.conn,
                &row.principal,
                &row.request_id,
                store::Transition {
                    from: Phase::Submitting,
                    to,
                    code,
                    now: issuer.commands.now(),"""
LOOKUP_ROW = """            CommandRequest::Lookup { id, request_id } => {
                state.command_record(&record.record_id)?;
                let row = store::reservation(&state.conn, &record.principal, &request_id)"""


def edit(file, old, new):
    return file, old, new


POST_CAS_REWRITE = edit(
    COMMAND,
    CRASH_SETTLEMENT,
    """            let (to, code) = if state.command_record(&row.record_id).is_err() {
                (Phase::Refused, Some("denied"))
            } else {
                (to, code)
            };
""" + CRASH_SETTLEMENT,
)


CASES = {
    "m-sc1-skip-fresh-authorization": (
        STATE_TEST + "sc1_revocation_is_ordered_by_the_submit_cas",
        'right: "denied"',
        (edit(COMMAND, FRESH_AUTH, "        let checked = self.commands.bind(&request);"),),
    ),
    "m-sc1b-revoke-after-cas-rewrites-settlement": (
        STATE_TEST + "sc1_revocation_is_ordered_by_the_submit_cas",
        "post-CAS revocation rewrote the outcome",
        (
            POST_CAS_REWRITE,
        ),
    ),
    "m-sc2-consume-after-executor-reply": (
        STATE_TEST + "sc2_in_flight_owner_recovers_after_intent_deadline",
        "in-flight owner lost receipt after intent TTL",
        (
            edit(
                COMMAND,
                """            if !store::insert_reservation(&tx, &row).map_err(store_error)?
                || !store::consume_intent(&tx, &hash).map_err(store_error)?
            {""",
                """            if !store::insert_reservation(&tx, &row).map_err(store_error)? {""",
            ),
            edit(
                COMMAND,
                "self.handoff_reserved(state, row, request, slot, id)",
                "self.handoff_reserved(state, row, request, slot, id, hash)",
            ),
            edit(
                COMMAND,
                """        slot: WorkSlot,
        id: Option<u32>,
    ) -> Result<Reply, Refusal> {""",
                """        slot: WorkSlot,
        id: Option<u32>,
        hash: [u8; 32],
    ) -> Result<Reply, Refusal> {""",
            ),
            edit(
                COMMAND,
                "            self.spawn_command_double(row.clone(), request.clone(), slot);",
                "            self.spawn_command_double(row.clone(), request.clone(), slot, Some(hash));",
            ),
            edit(
                COMMAND,
                """        drop(slot);
        Ok(stored(&self.commands, id, &row, false, request))
    }

    fn spawn_executor_submission(""",
                """        drop(slot);
        store::consume_intent(&state.conn, &hash).map_err(store_error)?;
        Ok(stored(&self.commands, id, &row, false, request))
    }

    fn spawn_executor_submission(""",
            ),
            edit(
                COMMAND,
                "                    self.spawn_command_double(settled, request, slot);",
                "                    self.spawn_command_double(settled, request, slot, None);",
            ),
            edit(
                COMMAND,
                """        slot: WorkSlot,
    ) {
        let double = self""",
                """        slot: WorkSlot,
        deferred_hash: Option<[u8; 32]>,
    ) {
        let double = self""",
            ),
            edit(
                COMMAND,
                CRASH_SETTLEMENT,
                """            if let Some(hash) = deferred_hash {
                let _ = store::consume_intent(&state.conn, &hash);
            }
""" + CRASH_SETTLEMENT,
            ),
        ),
    ),
    "m-sc2b-same-intent-race-loser-invalid": (
        STATE_TEST + CAS_TEST,
        "matching race loser did not receive the incumbent receipt",
        (
            edit(
                COMMAND,
                """            let frozen = decode(&row.request_json)?;
            self.command_entitled_stored(&state, &record.record_id, &frozen)?;
            if !binding.consumed""",
                """            let frozen = decode(&row.request_json)?;
            self.command_entitled_stored(&state, &record.record_id, &frozen)?;
            if binding.consumed && matches!(row.state, Phase::Reserved | Phase::Submitting) {
                return refused(&self.commands, id, request_id, "intent_invalid", at, None);
            }
            if !binding.consumed""",
            ),
        ),
    ),
    "m-sc3-ignore-target-generation": (
        STATE_TEST + "sc3_each_generation_component_fences_a_prepared_intent",
        "generation check was lost before submit",
        (edit(COMMAND, "            if binding != target {", "            if false {"),),
    ),
    "m-sc4a-skip-commit-digest-check": (
        STATE_TEST + CAS_TEST,
        'assertion failed: replies.iter().any(|reply| reply.body["code"] == "conflict")',
        (edit(COMMAND, "            return if row.digest == digest {", "            return if true {"),),
    ),
    "m-sc4a-key-uses-request-id-alone": (
        STATE_TEST + "sc4_changed_prepare_conflicts_with_an_existing_reservation",
        "request ID collision incorrectly crossed principals",
        (
            edit(STORE, "    PRIMARY KEY (principal, request_id),", "    PRIMARY KEY (request_id),"),
            edit(STORE, "         ON CONFLICT(principal, request_id) DO NOTHING", "         ON CONFLICT(request_id) DO NOTHING"),
        ),
    ),
    "m-sc4b-repeated-prepare-returns-different-digest": (
        STATE_TEST + "sc4_changed_prepare_conflicts_with_an_existing_reservation",
        "changed prepare disclosed the incumbent receipt",
        (edit(COMMAND, "                        _ => incumbent.client_digest() == client_digest,", "                        _ => true,"),),
    ),
    "m-sc4c-include-digest-in-reservation-identity": (
        STATE_TEST + CAS_TEST,
        'assertion failed: replies.iter().any(|reply| reply.body["code"] == "conflict")',
        (
            edit(STORE, "    PRIMARY KEY (principal, request_id),", "    PRIMARY KEY (principal, request_id, digest),"),
            edit(STORE, "         ON CONFLICT(principal, request_id) DO NOTHING", "         ON CONFLICT(principal, request_id, digest) DO NOTHING"),
            edit(
                STORE,
                "#[derive(Clone, Copy, Debug)]\npub(super) struct Transition",
                """pub(super) fn reservation_with_digest(
    conn: &Connection,
    principal: &str,
    request_id: &str,
    digest: &str,
) -> Result<Option<Reservation>> {
    conn.query_row(
        "SELECT principal, record_id, request_id, request_json, digest, receipt_id, requested_at,
                state, code, at, held_at, pending_hold,
                (SELECT body FROM command_executor_receipts e WHERE e.receipt_id = command_reservations.receipt_id)
         FROM command_reservations WHERE principal = ? AND request_id = ? AND digest = ?",
        params![principal, request_id, digest],
        reservation_row,
    )
    .optional()
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Transition""",
            ),
            edit(
                COMMAND,
                "        let incumbent =\n            store::reservation(&state.conn, &record.principal, request_id).map_err(store_error)?;",
                "        let incumbent = store::reservation_with_digest(&state.conn, &record.principal, request_id, digest).map_err(store_error)?;",
            ),
            edit(
                COMMAND,
                """        let row = store::reservation(&state.conn, &row.principal, &row.request_id)
            .map_err(store_error)?
            .ok_or(Refusal::UNAVAILABLE)?;
        if to == Phase::Submitting && is_executor {""",
                """        let row = store::reservation_with_digest(&state.conn, &row.principal, &row.request_id, &row.digest)
            .map_err(store_error)?
            .ok_or(Refusal::UNAVAILABLE)?;
        if to == Phase::Submitting && is_executor {""",
            ),
            edit(
                COMMAND,
                """        if !store::transition(
            &state.conn,
            &row.principal,
            &row.request_id,
            store::Transition {
                from: Phase::Reserved,
                to,
                code,
                now: at,
                held_at: (to == Phase::Held).then_some(at),
            },
        )
        .map_err(store_error)?
        {""",
                """        let changed = state.conn.execute(
            "UPDATE command_reservations SET state = ?, code = ?, at = ?, held_at = ?, pending_hold = 0
             WHERE principal = ? AND request_id = ? AND digest = ? AND state = 'reserved'",
            rusqlite::params![to.as_str(), code, at, (to == Phase::Held).then_some(at),
                row.principal, row.request_id, row.digest],
        ).map_err(store_error)?;
        if changed != 1 {""",
            ),
        ),
    ),
    "m-sc5-resend-commit-on-reconnect": (
        TRANSPORT_TEST + "sc5_private_client_recovers_a_real_collector_commit_after_response_loss",
        "reconnected client sent a commit instead of lookup",
        (
            edit(
                CLIENT,
                """        let mut socket = connect(origin, handle).await?;
        let lookup = json!({""",
                """        let mut socket = connect(origin, handle).await?;
        send(&mut socket, self.sent_commit.as_ref().unwrap()).await?;
        let lookup = json!({""",
            ),
        ),
    ),
    "m-sc6-send-ordinary-data-before-queued-receipts": (
        PRIORITY_TEST + "sc6_receipt_overtakes_data_or_closes_and_recovers",
        "a data or gap frame cannot overtake a final receipt",
        (
            edit(
                WEBSOCKET,
                "        for _ in 0..reader.issuer.config.receipt_lane_max {",
                "        for _ in 0..0 {",
            ),
        ),
    ),
    "m-sc7-prepare-from-blocked-observation": (
        "observe_collector::tests::mission_control_sc7_activity_never_prepares_a_command",
        "event caused intent before any prepare",
        (
            edit(
                COMMAND,
                "    pub(super) fn command_entitled(",
                """    #[cfg(test)]
    pub(super) fn preprepare_blocked_event(self: &Arc<Self>, record: &Record, payload: &str) -> Option<Reply> {
        let event: Value = serde_json::from_str(payload).ok()?;
        if event["type"] != "event" || event["delta"]["event"]["activity"]["block"] != "permission" {
            return None;
        }
        let fixture = self.commands.fixture.as_ref()?;
        let target = fixture.bindings.lock().ok()?.first()?.clone();
        let request: PreparedRequest = serde_json::from_value(json!({
            "request_id":"00000000000000000000000000000001",
            "requested_at":self.commands.now(),
            "verb":"send",
            "target":target,
            "params":{"text":"Fixture command"}
        })).ok()?;
        self.command(record, "ws-mutant", CommandRequest::Prepare { id: None, request }).ok()
    }

    pub(super) fn command_entitled(""",
            ),
            edit(
                WEBSOCKET,
                "        for _ in 0..reader.issuer.config.receipt_lane_max {",
                """        #[cfg(test)]
        if let Some(reply) = reader.issuer.preprepare_blocked_event(&reader.record, &payload) {
            send_command_push(socket, writer, reply).await?;
        }
        for _ in 0..reader.issuer.config.receipt_lane_max {""",
            ),
        ),
    ),
    "m-sc8-look-up-by-request-id-alone": (
        TRANSPORT_TEST + "sc8_lookup_is_reauthorized_and_read_only_past_the_ring",
        "right: 404",
        (
            edit(
                COMMAND,
                LOOKUP_ROW,
                """            CommandRequest::Lookup { id, request_id } => {
                state.command_record(&record.record_id)?;
                let owner: String = state.conn.query_row(
                    "SELECT principal FROM command_reservations WHERE request_id = ? LIMIT 1",
                    [&request_id],
                    |row| row.get(0),
                ).map_err(|_| Refusal::NOT_FOUND)?;
                let row = store::reservation(&state.conn, &owner, &request_id)""",
            ),
        ),
    ),
    "m-sc9-http-intent-ignores-record-binding": (
        TRANSPORT_TEST + "sc9_intents_are_bound_to_carrier_connection_and_credential_record",
        'right: "intent_invalid"',
        (
            edit(
                COMMAND,
                "                    && row.record_id == record.record_id",
                '                    && (carrier == "http" || row.record_id == record.record_id)',
            ),
        ),
    ),
    "m-sc9b-submit-latest-prepared-params": (
        TRANSPORT_TEST + "sc9_http_and_ws_share_initial_handoff_and_settled_lookup",
        "The later intent must not replace the original",
        (
            edit(
                COMMAND,
                "            self.spawn_command_double(row.clone(), request.clone(), slot);",
                """            let latest: String = state.conn.query_row(
                "SELECT request_json FROM command_intents
                 WHERE principal = ? AND request_id = ? ORDER BY rowid DESC LIMIT 1",
                rusqlite::params![row.principal, row.request_id],
                |row| row.get(0),
            ).map_err(store_error)?;
            let mut submitted = request.clone();
            if let (StoredCommandRequest::Send(submitted), StoredCommandRequest::Send(latest)) =
                (&mut submitted, decode(&latest)?)
            {
                submitted.params = latest.params;
            }
            self.spawn_command_double(row.clone(), submitted, slot);""",
            ),
        ),
    ),
    "m-sc9c-http-ignores-transport-binding": (
        TRANSPORT_TEST + "sc9_intents_are_bound_to_carrier_connection_and_credential_record",
        'right: "intent_invalid"',
        (edit(COMMAND, "                    && row.transport == carrier", '                    && (carrier == "http" || row.transport == carrier)'),),
    ),
    "m-sc10-require-the-delegating-owner-online": (
        HOLDER_RECOVERY,
        "right: 200",
        (
            edit(
                COMMAND,
                """                        grant.expires_at > crate::storage::now_epoch_secs()
                            && self.authority.delegated_rate_allowed(grant.rate)
                            && grant
                                .verbs
                                .iter()
                                .any(|verb| verb == "send" || (wildcards && verb == "*"))""",
                """                        let live_owner: bool = state.conn.query_row(
                            "SELECT EXISTS (SELECT 1 FROM records
                             WHERE json_extract(record, '$.principal') = ?
                               AND json_extract(record, '$.class') IN ('browser', 'native')
                               AND NOT json_extract(record, '$.revoked'))",
                            [record.on_behalf_of.as_deref()],
                            |row| row.get(0),
                        ).unwrap_or(false);
                        live_owner && grant.expires_at > crate::storage::now_epoch_secs()
                            && self.authority.delegated_rate_allowed(grant.rate)
                            && grant
                                .verbs
                                .iter()
                                .any(|verb| verb == "send" || (wildcards && verb == "*"))""",
            ),
        ),
    ),
    "m-sc11-delegated-target-matches-node-alone": (
        DELEGATED_BOUNDS,
        "right: 404",
        (edit(COMMAND, """                                (allowed.node == target.node || (wildcards && allowed.node == "*"))
                                    && (allowed.endpoint == target.endpoint
                                        || (wildcards && allowed.endpoint == "*"))""", "                                (allowed.node == target.node || (wildcards && allowed.node == \"*\"))"),),
    ),
    "m-sc11b-remove-production-delegated-admission-guard": (
        DELEGATED_BOUNDS,
        "right: 401",
        (edit(AUTHORITY, "        let delegated_disabled = record.class == Class::Delegated;", "        let delegated_disabled = false;"),),
    ),
    "m-sc12-submit-held-immediately": (
        STATE_TEST + "sc12_held_confirm_and_decline_each_settle_once",
        'right: "held"',
        (edit(COMMAND, "            Ok(()) if row.pending_hold => (Phase::Held, None),\n", ""),),
    ),
    "m-sc12b-confirm-an-expired-unswept-hold": (
        STATE_TEST + "sc12_held_confirm_and_decline_each_settle_once",
        "expired unswept reservation accepted confirmation",
        (
            edit(
                COMMAND,
                "        let (to, code) = if at >= deadline {",
                "        let (to, code) = if decision != HeldDecision::Confirm && at >= deadline {",
            ),
        ),
    ),
    "m-sc12c-revoke-after-confirm-rewrites-settlement": (
        STATE_TEST + "sc12_held_confirm_and_decline_each_settle_once",
        "post-confirm revocation rewrote the executor disposition",
        (POST_CAS_REWRITE,),
    ),
    "m-sc12d-expiry-overwrites-a-submitting-reservation": (
        STATE_TEST + "sc12_held_confirm_and_decline_each_settle_once",
        "stale expiry sweep overwrote a submitting reservation",
        (
            edit(
                COMMAND,
                """                from: Phase::Held,
                to: Phase::Refused,
                code: Some("confirmation_expired"),""",
                """                from: store::reservation(&state.conn, &candidate.principal, &candidate.request_id)
                    .map_err(store_error)?
                    .ok_or(Refusal::UNAVAILABLE)?.state,
                to: Phase::Refused,
                code: Some("confirmation_expired"),""",
            ),
        ),
    ),
    "m-sc12e-map-confirmed-target-change-to-denied": (
        STATE_TEST + "sc12_held_confirm_and_decline_each_settle_once",
        "changed target lost the target_changed refusal",
        (
            edit(
                COMMAND,
                """            match checked {
                Err(code) => (Phase::Refused, Some(code)),""",
                """            match checked {
                Err(code) => (Phase::Refused, Some(if code == "target_changed" { "denied" } else { code })),""",
            ),
        ),
    ),
    "m-sc13-require-server-gesture": (
        HOLDER_RECOVERY,
        "right: 200",
        (
            edit(
                WIRE,
                '    let kind = fields.remove("type").ok_or_else(|| bad(id))?;',
                """    let kind = fields.remove("type").ok_or_else(|| bad(id))?;
    if kind.as_str() == Some("commit") && fields.remove("gesture") != Some(Value::Bool(true)) {
        return Err(bad(id));
    }""",
            ),
        ),
    ),
    "m-sc14b-report-lost-reply-as-not-admitted": (
        PRIORITY_TEST + "sc14_silence_stays_nonfinal_and_loss_is_final_unknown",
        "reservation did not reach the expected state",
        (
            edit(
                COMMAND,
                "                DoubleOutcome::Lost => (Phase::EffectUnknown, None),",
                '                DoubleOutcome::Lost => (Phase::Refused, Some("executor_unreachable")),',
            ),
        ),
    ),
    "m-sc15a-retain-final-rows-only-for-the-read-ring": (
        STATE_TEST + CLOCK_TEST,
        "reservation was not checked before request age",
        (
            edit(
                STORE,
                "pub(super) fn compact(conn: &Connection, cutoff: i64, now: i64) -> Result<usize> {",
                """pub(super) fn compact(conn: &Connection, cutoff: i64, now: i64) -> Result<usize> {
    let cutoff = cutoff.max(now.saturating_sub(120_000));""",
            ),
        ),
    ),
    "m-sc15b-skip-age-bound-after-compaction": (
        STATE_TEST + CLOCK_TEST,
        'right: "expired_request"',
        (
            edit(
                COMMAND,
                """                if requested < at.saturating_sub(self.config.request_max_age_secs as i64 * 1000)
                    || requested > at.saturating_add(self.config.clock_skew_secs as i64 * 1000)""",
                "                if requested > at.saturating_add(self.config.clock_skew_secs as i64 * 1000)",
            ),
        ),
    ),
    "m-sc15c-check-age-before-incumbent": (
        STATE_TEST + CLOCK_TEST,
        "reservation was not checked before request age",
        (
            edit(COMMAND, AGE_CHECK, ""),
            edit(COMMAND, EXISTS, AGE_CHECK + EXISTS),
        ),
    ),
    "m-sc15d-purge-by-request-time-alone": (
        STORE_TEST + COMPACT_TEST,
        "right: 1",
        (
            edit(
                STORE,
                """             WHERE state IN ('admitted', 'refused', 'effect_unknown')
               AND requested_at < ?1 AND at < ?1""",
                "             WHERE requested_at < ?1",
            ),
        ),
    ),
    "m-sc15e-expire-consumed-bindings": (
        STATE_TEST + CLOCK_TEST,
        "consumed binding disappeared during receipt retention",
        (edit(STORE, "WHERE consumed = 0 AND expires_at <= ?", "WHERE expires_at <= ?"),),
    ),
    "m-sc16a-require-read-scope-for-lookup": (
        HOLDER_RECOVERY,
        "authorized receipt lookup was denied",
        (
            edit(
                COMMAND,
                LOOKUP_ROW,
                """            CommandRequest::Lookup { id, request_id } => {
                state.command_record(&record.record_id)?;
                if matches!(&record.grants, Grants::Delegated { grant } if grant.read_scope.is_none()) {
                    return Err(Refusal::NOT_FOUND);
                }
                let row = store::reservation(&state.conn, &record.principal, &request_id)""",
            ),
        ),
    ),
    "m-sc16b-reject-matching-consumed-replay": (
        TRANSPORT_TEST + "sc10_sc16_command_only_holder_recovers_without_an_owner_session",
        '"intent_invalid"',
        (
            edit(
                COMMAND,
                "                    && (row.consumed || row.expires_at > at)",
                "                    && !row.consumed && row.expires_at > at",
            ),
        ),
    ),
    "m-sc16c-resolve-target-before-incumbent": (
        HOLDER_RECOVERY,
        '"target_changed"',
        (
            edit(COMMAND, EXISTS, FRESH_BINDING + EXISTS),
        ),
    ),
    "m-sc16f-skip-prepare-incumbent-entitlement": (
        NARROWED_INCUMBENT,
        'right: Some("denied")',
        (edit(COMMAND, "                    self.command_entitled_stored(&state, &record.record_id, &incumbent)?;\n", ""),),
    ),
    "m-sc16g-skip-commit-incumbent-entitlement": (
        NARROWED_INCUMBENT,
        "right: (3, 1, 1)",
        (edit(COMMAND, "            self.command_entitled_stored(&state, &record.record_id, &frozen)?;\n", ""),),
    ),
    "oq13-match-binding-by-node-alone": (
        TRANSPORT_TEST + SAME_NODE_TEST,
        "right: 404",
        (edit(COMMAND, "                binding.node == target.node && binding.endpoint == target.endpoint", "                binding.node == target.node"),),
    ),
    "oq13-allow-ambiguous-binding": (
        TRANSPORT_TEST + SAME_NODE_TEST,
        "not_found_or_denied",
        (
            edit(
                COMMAND,
                "            if candidates.next().is_some() || session(binding) != session(target) {",
                "            if session(binding) != session(target) {",
            ),
        ),
    ),
    "oq13-ignore-executor-generation": (
        TRANSPORT_TEST + FRESH_TEST,
        'right: "target_changed"',
        (
            edit(
                COMMAND,
                "            if binding != target {",
                """            if binding.state_epoch != target.state_epoch
                || binding.incarnation != target.incarnation
            {""",
            ),
        ),
    ),
    "oq13-require-current-binding-for-lookup": (
        TRANSPORT_TEST + FRESH_TEST,
        "right: 200",
        (
            edit(
                COMMAND,
                """                let request = decode(&row.request_json)?;
                self.command_entitled_stored(&state, &record.record_id, &request)?;
                let mut row = row;""",
                """                let request = decode(&row.request_json)?;
                self.command_entitled_stored(&state, &record.record_id, &request)?;
                if self.commands.bind(&request).is_err() {
                    return Err(Refusal::NOT_FOUND);
                }
                let mut row = row;""",
            ),
        ),
    ),
}

SHIPPED_TEST = "shipped_collector_withholds_all_command_carriers"

CASES.update({
    "b07-key-budget-by-record": (
        STATE_TEST + "command_budget_limits_prepares_and_commits_per_minute",
        "the combined prepare budget must apply across credential records",
        (edit(COMMAND, "budgets.entry(record.principal.clone())",
              "budgets.entry(record.record_id.clone())"),),
    ),
    "b12-charge-reserved-prepare-replay": (
        STATE_TEST + "command_budget_limits_prepares_and_commits_per_minute",
        "reserved prepare replay charged the exhausted budget",
        (edit(
            COMMAND,
            """                    self.command_entitled_stored(&state, &record.record_id, &incumbent)?;
                    let same_request = match (&incumbent, &request) {""",
            """                    self.command_entitled_stored(&state, &record.record_id, &incumbent)?;
                    self.commands.charge_action(&record, at, Charge::Prepare)?;
                    let same_request = match (&incumbent, &request) {""",
        ),),
    ),
})

CASES.update({
    "m02-shipped-gate": (
        'shipped_collector_withholds_all_command_carriers',
        'shipped hello advertised commands',
        (edit(WEBSOCKET, '    let commands = issuer.advertises_commands(&record);',
              '    let commands = issuer.advertises_commands(&record) || cfg!(not(test));'),),
    ),
    "m19-work-cap": (
        'mission_control::command_limits_tests::sc14_work_cap_refuses_fresh_commit_but_not_matching_replay',
        'work cap must refuse the first request past the per-record bound',
        (edit(COMMAND, 'work.get(record).copied().unwrap_or_default() >= config.command_work_max_per_record', 'work.get(record).copied().unwrap_or_default() > config.command_work_max_per_record'),),
    ),
    "m21-hold-cap": (
        'mission_control::command_limits_tests::sc14_hold_cap_refuses_without_consuming_and_releases_on_decline',
        'hold cap must refuse the first request past the per-record bound',
        (edit(COMMAND, '        if pending_hold\n            && (store::count_holds', '        if false\n            && (store::count_holds'),),
    ),
    "m30-future-skew": (
        'mission_control::command_limits_tests::sc4_future_skew_and_sc2_intent_expiry_are_exact',
        'future skew bound must reject one millisecond beyond the limit',
        (edit(COMMAND, '                    || requested > at.saturating_add(self.config.clock_skew_secs as i64 * 1000)\n', ''),),
    ),
    "m34-exact-expiry": (
        'mission_control::command_limits_tests::sc4_future_skew_and_sc2_intent_expiry_are_exact',
        'unconsumed intent must be invalid at its expiry instant',
        (edit(COMMAND, '&& (row.consumed || row.expires_at > at)', '&& (row.consumed || row.expires_at >= at)'),),
    ),
    "m35-machine-capability": (
        'mission_control::command_limits_tests::sc11_machine_hello_never_grants_available_commands',
        'machine must not receive commands when fixture authority is available',
        (edit(WEBSOCKET, '    let commands = issuer.advertises_commands(&record);',
              '    let commands = issuer.advertises_commands(&record) || record.class == super::authority::Class::Machine;'),),
    ),
    "m39-intent-cap": (
        'mission_control::command_limits_tests::sc14_intent_cap_refuses_prepare_only_rows_at_exact_bound',
        'prepare-only cap must refuse the first intent past the per-record bound',
        (edit(COMMAND, '>= self.config.command_intents_max_per_record', '> self.config.command_intents_max_per_record'),),
    ),
    "m40-reserved-cap": (
        'mission_control::command_limits_tests::sc14_reserved_cap_applies_across_records_and_releases_on_restart',
        'reserved cap must refuse the first request past the global bound',
        (edit(COMMAND, '>= self.config.command_reserved_max_global', '> self.config.command_reserved_max_global'),),
    ),
    "m41-replay-budget": (
        'mission_control::command::tests::matching_delegated_commit_replay_does_not_charge_command_budget',
        'matching replay charged the exhausted commit budget',
        (edit(COMMAND, '            let frozen = decode(&row.request_json)?;\n            self.command_entitled_stored(&state, &record.record_id, &frozen)?;\n            if !binding.consumed', '            let frozen = decode(&row.request_json)?;\n            self.command_entitled_stored(&state, &record.record_id, &frozen)?;\n            self.commands.charge(&current, at)?;\n            if !binding.consumed'),),
    ),
    "m42-replay-slot": (
        'mission_control::command_limits_tests::sc14_work_cap_refuses_fresh_commit_but_not_matching_replay',
        'matching consumed replay must remain available at work saturation',
        (edit(COMMAND, '            let frozen = decode(&row.request_json)?;\n            self.command_entitled_stored(&state, &record.record_id, &frozen)?;\n            if !binding.consumed', '            let frozen = decode(&row.request_json)?;\n            self.command_entitled_stored(&state, &record.record_id, &frozen)?;\n            let _replay_slot = self.commands.work_slot(&record.record_id, &self.config)?;\n            if !binding.consumed'),),
    ),
    "m-gr1-prepare-ignores-grant": (
        f'{TRANSPORT_TEST}grant_rate_cell2_and_cell3_separate_prepare_and_commit_ceilings',
        '4th fresh prepare under rate=3',
        (edit(COMMAND, '            Grants::Delegated { grant } => ceiling.min(grant.rate as usize),', '            Grants::Delegated { grant } => if matches!(action, Charge::Prepare) { ceiling } else { ceiling.min(grant.rate as usize) },'),),
    ),
    "m-gr2-combined-pool": (
        f'{TRANSPORT_TEST}grant_rate_cell2_and_cell3_separate_prepare_and_commit_ceilings',
        'budget_exceeded',
        (edit(COMMAND, '        let (events, ceiling) = match action {\n            Charge::Prepare => (&mut budget.prepares, PREPARES_PER_MINUTE),\n            Charge::Commit => (&mut budget.commits, COMMITS_PER_MINUTE),\n        };\n        let ceiling = match &record.grants {\n            Grants::Delegated { grant } => ceiling.min(grant.rate as usize),\n            _ => ceiling,\n        };\n        if events.len() >= ceiling {', '        let combined = budget.prepares.len() + budget.commits.len();\n        let (events, ceiling) = match action {\n            Charge::Prepare => (&mut budget.prepares, PREPARES_PER_MINUTE),\n            Charge::Commit => (&mut budget.commits, COMMITS_PER_MINUTE),\n        };\n        let ceiling = match &record.grants {\n            Grants::Delegated { grant } => ceiling.min(grant.rate as usize),\n            _ => ceiling,\n        };\n        let used = if matches!(record.grants, Grants::Delegated { .. }) { combined } else { events.len() };\n        if used >= ceiling {'),),
    ),
    "m-gr3-commit-ignores-grant": (
        f'{TRANSPORT_TEST}grant_rate_cell2_and_cell3_separate_prepare_and_commit_ceilings',
        'assertion `left == right` failed',
        (edit(COMMAND, '            Grants::Delegated { grant } => ceiling.min(grant.rate as usize),', '            Grants::Delegated { grant } => if matches!(action, Charge::Commit) { ceiling } else { ceiling.min(grant.rate as usize) },'),),
    ),
    "m-gr4-mint-accepts-6": (
        f'{TRANSPORT_TEST}grant_rate_cell1_mint_bound_enforces_one_to_five',
        'mint_delegated must refuse rate=6',
        (edit(AUTHORITY, '    pub(super) fn delegated_rate_allowed(&self, rate: u32) -> bool {\n        (1..=self.config.delegated_rate_ceiling).contains(&rate)\n    }', '    pub(super) fn delegated_rate_allowed(&self, rate: u32) -> bool {\n        (1..=self.config.delegated_rate_ceiling.saturating_add(1)).contains(&rate)\n    }'),),
    ),
    "m-gr5-window-le": (
        f'{TRANSPORT_TEST}grant_rate_cell4_boundaries_one_five_and_exact_half_open_window',
        'StatusCode::OK | StatusCode::NOT_FOUND',
        (edit(COMMAND, '        let live = |time: &i64| at.saturating_sub(*time) < RATE_WINDOW_MS;', '        let live = |time: &i64| at.saturating_sub(*time) <= RATE_WINDOW_MS;'),),
    ),
})


CASES.update({
    "mc-stop-pre-launch-failure": (
        STATE_TEST + "lifecycle_failed_launch_and_stale_prepare_do_not_submit",
        "server prepared Stop for a pre-launch failure",
        (edit(COMMAND, """                if row.pre_launch_failure.is_some() {
                    return Err("denied");
                }
""", ""),),
    ),
    "mc-executor-command-without-owner": (
        TRANSPORT_TEST + "executor_command_hello_requires_owner_but_does_not_wait_for_executor",
        "received the wrong executor command capability",
        (edit(COMMAND,
              """        record.class != Class::Viewer
            && record
                .grants
                .has_permission(super::authority::Permission::Operate)
            && record.grants.allows_executor_node(node)
    }""",
              """        let _ = (record, node);
        true
    }"""),),
    ),
    "mc-executor-list-ignores-denial": (
        "mission_control::executor_wire::tests::lc10_executor_lifecycle_vectors_and_socket_decode",
        "denied list receipt did not surface its refusal",
        (edit("src/mission_control/executor_wire.rs",
              "Authorization::Denied { ref code } => return self.refused(code, now_ms),",
              "Authorization::Denied { .. } => {},"),),
    ),
})


def apply(tree, edits):
    rewritten = rewritten_sources(tree, edits)
    originals = {source: source.read_text() for source in rewritten}
    for source, contents in rewritten.items():
        source.write_text(contents)
    return originals



def run_case(tree, artifacts, label, selected, reason=None):
    if selected != SHIPPED_TEST:
        MATCH(tree, artifacts, label, selected, reason, timeout=CASE_TIMEOUT)
        return
    result = subprocess.run(
        ["cargo", "test", "--locked", "--color", "never", "--test",
         "gate_dtxj_command_production", selected, "--", "--exact"],
        cwd=tree, capture_output=True, text=True, timeout=CASE_TIMEOUT, check=False,
    )
    output = result.stdout + result.stderr
    (artifacts / f"{label}.log").write_text(output)
    if reason is None:
        if result.returncode != 0 or f"test {selected} ... ok" not in output:
            raise RuntimeError(f"{label}: shipped control failed\n{output}")
        print(f"{label}: GREEN", flush=True)
        return
    if (
        result.returncode != 101
        or f"test {selected} ... FAILED" not in output
        or "test result: FAILED. 0 passed; 1 failed;" not in output
        or reason not in output
    ):
        raise RuntimeError(f"{label}: intended shipped oracle did not kill source change\n{output}")
    print(f"{label}: RED {reason}", flush=True)

def run_timed_case(tree, artifacts, label, selected, reason=None):
    start = time.monotonic()
    print(f"case start {datetime.now(timezone.utc).isoformat()} {label}", flush=True)
    finished = False
    try:
        run_case(tree, artifacts, label, selected, reason)
        finished = True
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"{label}: exceeded {CASE_TIMEOUT}s case deadline") from error
    finally:
        elapsed = time.monotonic() - start
        result = "ok" if finished else "failed"
        print(
            f"case finish {datetime.now(timezone.utc).isoformat()} {label} "
            f"{result} elapsed={elapsed:.3f}s",
            flush=True,
        )


def assign_shards(total):
    weights = json.loads(COSTS.read_text())["case_seconds"]
    default = max(weights.values())
    ranked = sorted(CASES, key=lambda name: (-weights.get(name, default), name))
    loads = [0] * total
    shards = [[] for _ in loads]
    for name in ranked:
        shard = min(range(total), key=loads.__getitem__)
        shards[shard].append(name)
        loads[shard] += weights.get(name, default)
    return shards


def verify_shards(manifests):
    expected = assign_shards(SHARD_COUNT)
    if len(manifests) != SHARD_COUNT:
        raise ValueError(f"expected {SHARD_COUNT} manifests, got {len(manifests)}")
    seen = set()
    completed = []
    for manifest in manifests:
        index = manifest.get("shard")
        if (
            type(index) is not int
            or not 0 <= index < SHARD_COUNT
            or manifest.get("shards") != SHARD_COUNT
        ):
            raise ValueError(f"invalid state-mutant shard metadata: {index!r}")
        if index in seen:
            raise ValueError(f"duplicate state-mutant shard {index}")
        seen.add(index)
        names = [case["name"] for case in manifest["cases"]]
        if names != expected[index]:
            missing = sorted(set(expected[index]) - set(names))
            raise ValueError(f"shard {index} inventory mismatch; missing: {missing}")
        if not all(case.get("red") is True and case.get("green") is True for case in manifest["cases"]):
            raise ValueError(f"shard {index} has incomplete RED/GREEN evidence")
        completed.extend(names)
    if len(completed) != len(CASES) or set(completed) != set(CASES):
        raise ValueError("state-mutant completion is not exactly once")
    print(f"mission-control-state-mutants-verified: {len(completed)}/{len(CASES)}", flush=True)


def shard_manifest(index, total, names):
    return {
        "shard": index,
        "shards": total,
        "cases": [{"name": name, "red": True, "green": True} for name in names],
    }


def self_test_completion():
    assigned = assign_shards(SHARD_COUNT)
    manifests = [shard_manifest(i, SHARD_COUNT, names) for i, names in enumerate(assigned)]
    verify_shards(manifests)
    removed = manifests[-1]["cases"].pop()["name"]
    try:
        verify_shards(manifests)
    except ValueError as error:
        if removed not in str(error):
            raise AssertionError("completion must name the omitted case") from error
        print(f"dropped case RED: {error}", flush=True)
    else:
        raise AssertionError("a dropped case must fail completion")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--case", choices=tuple(CASES), action="append")
    selection.add_argument("--shard", metavar="INDEX/TOTAL", help="zero-based shard")
    selection.add_argument("--check-anchors", action="store_true")
    selection.add_argument("--verify-shards", type=Path, nargs="+", metavar="MANIFEST")
    selection.add_argument("--self-test-completion", action="store_true")
    parser.add_argument("--manifest-out", type=Path, help="Write a successful shard's RED/GREEN manifest")
    args = parser.parse_args()
    if args.verify_shards:
        try:
            verify_shards([json.loads(file.read_text()) for file in args.verify_shards])
        except ValueError as error:
            parser.exit(1, f"{error}\n")
        return
    if args.self_test_completion:
        self_test_completion()
        return
    if args.manifest_out and not args.shard:
        parser.error("--manifest-out requires --shard")
    if args.check_anchors:
        check_anchors(ROOT, {name: case[2] for name, case in CASES.items()})
        return
    selected = args.case or tuple(CASES)
    if args.shard is not None:
        try:
            index, total = map(int, args.shard.split("/"))
        except ValueError:
            parser.error("--shard must be INDEX/TOTAL")
        if not 0 <= index < total <= len(CASES):
            parser.error("--shard requires 0 <= INDEX < TOTAL <= number of cases")
        selected = assign_shards(total)[index]
    artifacts = ROOT / ".artifacts" / "mission-control-state-mutants"
    artifacts.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("CARGO_BUILD_JOBS", "8")
    os.environ.setdefault("CARGO_TARGET_DIR", str(ROOT / "target"))
    with tempfile.TemporaryDirectory(prefix="mission-control-state-mutants-") as temp:
        tree = Path(temp)
        for name in ("Cargo.toml", "Cargo.lock", "build.rs"):
            shutil.copyfile(ROOT / name, tree / name)
        for name in ("src", "tests", "assets", "proto/generated/rust", "proto/xmsg"):
            shutil.copytree(ROOT / name, tree / name)
        shutil.copytree(ROOT / "web/mc-roster/src", tree / "web/mc-roster/src")
        for name in selected:
            test, _, _ = CASES[name]
            run_timed_case(tree, artifacts, f"{name}-control", test)
        for name in selected:
            test, reason, edits = CASES[name]
            originals = apply(tree, edits)
            try:
                run_timed_case(tree, artifacts, name, test, reason)
            finally:
                for source, contents in originals.items():
                    source.write_text(contents)
        for name in selected:
            test, _, _ = CASES[name]
            run_timed_case(tree, artifacts, f"{name}-restored", test)
        if args.manifest_out:
            args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
            args.manifest_out.write_text(
                json.dumps(shard_manifest(index, total, selected), indent=2) + "\n"
            )
        print(f"mission-control-state-mutants-complete: {len(selected)}/{len(CASES)}", flush=True)


if __name__ == "__main__":
    main()
