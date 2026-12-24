//! Controls for a held Send owned by this Mission Control authority.
use prost::Message;
use serde::{Deserialize, Serialize};

use super::*;
use crate::session_reads::wire::{
    command::Action, command_result::Result as Output, Approval, Command,
    CommandFailure as Failure, CommandReceipt, CommandResult, DeclineHeldIntent, Effect,
    OperationKey,
};

const DOMAIN: &str = "controls.decline-held.v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    domain: String,
    node: String,
    endpoint: String,
    state_epoch: String,
    incarnation: u64,
    command: Vec<u8>,
}

fn result(output: Output) -> CommandResult {
    CommandResult {
        result: Some(output),
        review_detail: None,
        compaction: None,
    }
}

fn failure(code: Failure) -> CommandResult {
    result(Output::Failure(code.into()))
}

fn receipt(command: Command) -> CommandResult {
    result(Output::Receipt(CommandReceipt {
        command: Some(command),
        effect: Effect::Confirmed.into(),
    }))
}

fn fields(command: &Command) -> Result<(&str, &DeclineHeldIntent, &str), Failure> {
    let Some(key) = command.key.as_ref() else {
        return Err(Failure::Invalid);
    };
    let key = &key.operation_id;
    let Some(Action::DeclineHeldIntent(hold)) = command.action.as_ref() else {
        return Err(Failure::Unsupported);
    };
    let id = std::str::from_utf8(&hold.hold_id).map_err(|_| Failure::Invalid)?;
    if key.is_empty()
        || key.len() > 128
        || key.chars().any(char::is_control)
        || hold.authority_id.is_empty()
        || hold.authority_id.len() > 128
        || hold.authority_id.chars().any(char::is_control)
        || id.is_empty()
        || id.len() > 64
        || id.chars().any(char::is_control)
        || hold.hold_revision.len() != 32
    {
        return Err(Failure::Invalid);
    }
    Ok((key, hold, id))
}

fn digest(hold: &DeclineHeldIntent) -> String {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    for value in [
        hold.authority_id.as_bytes(),
        &hold.hold_id,
        &hold.hold_revision,
    ] {
        h.update((value.len() as u64).to_be_bytes());
        h.update(value);
    }
    hex::encode(h.finalize())
}

pub(super) fn revision(row: &Reservation) -> Option<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(row.receipt_id.as_bytes());
    h.update(row.held_at?.to_be_bytes());
    Some(h.finalize().into())
}

fn bound_target(row: &Reservation) -> Option<Target> {
    match decode(&row.request_json).ok()? {
        StoredCommandRequest::Send(send) => Some(send.target),
        _ => None,
    }
}

fn authorized(
    state: &State,
    record_id: &str,
    node: &str,
    endpoint: &str,
) -> Result<Record, Refusal> {
    Ok(state.command_decline_record(
        record_id,
        &super::super::authority::Target {
            node: node.to_owned(),
            endpoint: endpoint.to_owned(),
        },
    )?)
}

fn replay(
    state: &State,
    record_id: &str,
    existing: &Reservation,
    fingerprint: Option<&str>,
) -> Result<CommandResult, Refusal> {
    let Ok(binding) = serde_json::from_str::<Binding>(&existing.request_json) else {
        return Ok(failure(Failure::NotFound));
    };
    if binding.domain != DOMAIN {
        return Ok(failure(Failure::NotFound));
    }
    authorized(state, record_id, &binding.node, &binding.endpoint)?;
    if fingerprint.is_some_and(|value| value != existing.digest) {
        return Ok(failure(Failure::Conflict));
    }
    if existing.state != Phase::Admitted {
        return Err(Refusal::UNAVAILABLE);
    }
    Ok(receipt(
        Command::decode(binding.command.as_slice()).map_err(|_| Refusal::UNAVAILABLE)?,
    ))
}

impl Issuer {
    pub(in crate::mission_control) fn held_decline_receipt_scope(
        &self,
        command: &Command,
    ) -> Result<super::super::authority::Target, Refusal> {
        let (_, _, id) = fields(command).map_err(|_| Refusal::INVALID)?;
        let state = self.authority.locked()?;
        let target = store::reservation_by_receipt(&state.conn, id)
            .map_err(store_error)?
            .as_ref()
            .and_then(bound_target)
            .ok_or(Refusal::NOT_FOUND)?;
        Ok(super::super::authority::Target {
            node: target.node,
            endpoint: target.endpoint,
        })
    }

    pub(in crate::mission_control) fn prepare_held_decline(
        &self,
        record_id: &str,
        command: Command,
    ) -> Result<CommandResult, Refusal> {
        let (key, hold, id) = match fields(&command) {
            Ok(fields) => fields,
            Err(code) => return Ok(failure(code)),
        };
        if hold.authority_id != self.config.public_origin {
            return Ok(failure(Failure::Denied));
        }
        let state = self.authority.locked()?;
        let record = state.command_record(record_id)?;
        let fingerprint = digest(hold);
        if let Some(existing) =
            store::reservation(&state.conn, &record.principal, key).map_err(store_error)?
        {
            return replay(&state, record_id, &existing, Some(&fingerprint));
        }
        let Some(row) = store::reservation_by_receipt(&state.conn, id).map_err(store_error)? else {
            return Ok(failure(Failure::Denied));
        };
        let Some(target) = bound_target(&row) else {
            return Ok(failure(Failure::Denied));
        };
        authorized(&state, record_id, &target.node, &target.endpoint)?;
        if row.state != Phase::Held
            || revision(&row).as_ref().map(|bytes| bytes.as_slice())
                != Some(hold.hold_revision.as_slice())
        {
            return Ok(failure(Failure::Stale));
        }
        let now = self.commands.now();
        let hold_expiry = row
            .held_at
            .unwrap()
            .saturating_add(self.config.confirm_ttl_secs as i64 * 1000);
        if now >= hold_expiry {
            return Ok(failure(Failure::Expired));
        }
        if store::held_decline_intent_conflicts(
            &state.conn,
            &record.principal,
            key,
            &fingerprint,
            now,
        )
        .map_err(store_error)?
        {
            return Ok(failure(Failure::Conflict));
        }
        if store::count_unused_intents(&state.conn, None).map_err(store_error)?
            >= self.config.command_intents_max_global
            || store::count_unused_intents(&state.conn, Some(&record.record_id))
                .map_err(store_error)?
                >= self.config.command_intents_max_per_record
        {
            return Err(Refusal::UNAVAILABLE);
        }
        if store::count_active_intents_for_principal(&state.conn, &record.principal, now)
            .map_err(store_error)?
            >= OUTSTANDING_INTENTS
        {
            return Err(Refusal::RATE_LIMIT);
        }
        self.commands.charge_action(&record, now, Charge::Prepare)?;
        let token = self.commands.random_id()?;
        let expires_at = hold_expiry
            .min(now.saturating_add(self.config.intent_ttl_ms as i64))
            .min(record.absolute_expires_at.saturating_mul(1000))
            .min(record.idle_expires_at.saturating_mul(1000));
        let binding = Binding {
            domain: DOMAIN.into(),
            node: target.node,
            endpoint: target.endpoint,
            state_epoch: target.state_epoch,
            incarnation: target.incarnation,
            command: command.encode_to_vec(),
        };
        store::insert_intent(
            &state.conn,
            &Intent {
                hash: Sha256::digest(token).into(),
                principal: record.principal,
                record_id: record.record_id,
                transport: DOMAIN.into(),
                request_id: key.into(),
                request_json: serde_json::to_string(&binding).map_err(|_| Refusal::UNAVAILABLE)?,
                digest: fingerprint,
                expires_at,
                consumed: false,
            },
        )
        .map_err(store_error)?;
        Ok(result(Output::Prepared(Approval {
            command: Some(command),
            intent: token.to_vec(),
            expires_unix_ms: u64::try_from(expires_at).map_err(|_| Refusal::UNAVAILABLE)?,
        })))
    }

    pub(in crate::mission_control) fn commit_held_decline(
        &self,
        record_id: &str,
        approval: Approval,
    ) -> Result<CommandResult, Refusal> {
        let Some(command) = approval.command else {
            return Ok(failure(Failure::Invalid));
        };
        let (key, hold, id) = match fields(&command) {
            Ok(fields) => fields,
            Err(code) => return Ok(failure(code)),
        };
        if hold.authority_id != self.config.public_origin || approval.intent.len() != 16 {
            return Ok(failure(Failure::Denied));
        }
        let mut state = self.authority.locked()?;
        let record = state.command_record(record_id)?;
        let hash = Sha256::digest(&approval.intent).into();
        let Some(intent) = store::intent(&state.conn, &hash)
            .map_err(store_error)?
            .filter(|intent| {
                intent.transport == DOMAIN
                    && intent.principal == record.principal
                    && intent.request_id == key
                    && i64::try_from(approval.expires_unix_ms).ok() == Some(intent.expires_at)
            })
        else {
            return Ok(failure(Failure::Denied));
        };
        let binding: Binding =
            serde_json::from_str(&intent.request_json).map_err(|_| Refusal::UNAVAILABLE)?;
        authorized(&state, record_id, &binding.node, &binding.endpoint)?;
        if intent.digest != digest(hold) || binding.command != command.encode_to_vec() {
            return Ok(failure(Failure::Conflict));
        }
        if let Some(existing) =
            store::reservation(&state.conn, &record.principal, key).map_err(store_error)?
        {
            return replay(&state, record_id, &existing, Some(&intent.digest));
        }
        if intent.consumed {
            return Ok(failure(Failure::Stale));
        }
        let now = self.commands.now();
        if now >= intent.expires_at {
            return Ok(failure(Failure::Expired));
        }
        let Some(row) = store::reservation_by_receipt(&state.conn, id).map_err(store_error)? else {
            return Ok(failure(Failure::Stale));
        };
        if row.state != Phase::Held
            || revision(&row).as_ref().map(|bytes| bytes.as_slice())
                != Some(hold.hold_revision.as_slice())
        {
            return Ok(failure(Failure::Stale));
        }
        self.commands.charge(&record, now)?;
        let operation = Reservation {
            principal: record.principal.clone(),
            record_id: record.record_id.clone(),
            request_id: key.into(),
            request_json: intent.request_json,
            digest: intent.digest,
            receipt_id: self.commands.receipt_id()?,
            requested_at: now,
            state: Phase::Admitted,
            code: None,
            at: now,
            held_at: None,
            pending_hold: false,
            executor_json: None,
        };
        let original_receipt = &row.receipt_id;
        let fact = serde_json::json!({
            "state_epoch": binding.state_epoch,
            "incarnation": binding.incarnation,
            "settled_unix_ms": now,
        })
        .to_string();
        let entry = store::commit_held_decline(&mut state.conn, &row, &operation, now, intent.expires_at, |tx| {
            if !store::consume_intent(tx, &hash)? {
                return Err(rusqlite::Error::InvalidQuery);
            }
            tx.execute(
                "INSERT INTO audit(at, action, principal, record_id, node, endpoint, verb, request_id, outcome, receipt_id, decision_fact)
                 VALUES(?1, 'held_intent_declined', ?2, ?3, ?4, ?5, 'decline_held', ?6, 'declined', ?7, ?8)",
                rusqlite::params![now / 1000, record.principal, record.record_id, binding.node,
                    binding.endpoint, key, original_receipt, fact],
            )?;
            Ok(())
        }).map_err(store_error)?;
        match entry {
            store::HeldDeclineCommit::Committed => {
                if let Ok(request) = decode(&row.request_json) {
                    if self
                        .command_entitled_stored(&state, &row.record_id, &request)
                        .is_ok()
                    {
                        if let Ok(Some(settled)) =
                            store::reservation(&state.conn, &row.principal, &row.request_id)
                        {
                            state.publish_command(
                                &row.record_id,
                                stored(&self.commands, None, &settled, false, request),
                            );
                        }
                    }
                }
                Ok(receipt(command))
            }
            store::HeldDeclineCommit::Replay => Ok(receipt(command)),
            store::HeldDeclineCommit::Conflict => Ok(failure(Failure::Conflict)),
            store::HeldDeclineCommit::Stale => Ok(failure(Failure::Stale)),
            store::HeldDeclineCommit::Expired => Ok(failure(Failure::Expired)),
        }
    }

    pub(in crate::mission_control) fn lookup_held_decline(
        &self,
        record_id: &str,
        key: OperationKey,
    ) -> Result<CommandResult, Refusal> {
        if key.operation_id.is_empty()
            || key.operation_id.len() > 128
            || key.operation_id.chars().any(char::is_control)
        {
            return Ok(failure(Failure::Invalid));
        }
        let state = self.authority.locked()?;
        let record = state.command_record(record_id)?;
        let Some(existing) = store::reservation(&state.conn, &record.principal, &key.operation_id)
            .map_err(store_error)?
        else {
            return Ok(failure(Failure::NotFound));
        };
        replay(&state, record_id, &existing, None)
    }
}
