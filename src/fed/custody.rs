//! A pending row is the only permission to start the original provider handoff.
use super::*;
use mail::internal;
use rusqlite::{params, OptionalExtension};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Binding {
    session: String,
    harness: String,
    pid: u32,
    started: u64,
    generation: Option<u64>,
    parked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch_registration: Option<String>,
}

impl Binding {
    pub fn of(target: &crate::http::ResolvedTarget, watch_registration: Option<String>) -> Self {
        use crate::http::ResolvedTarget;
        let s = target.session();
        Self {
            session: s.session_id.clone(),
            harness: target.recipient_harness().into(),
            pid: s.pid,
            started: s.started_at,
            generation: match target {
                ResolvedTarget::Codex(snapshot, _) => Some(snapshot.generation),
                ResolvedTarget::ParkedCodex { generation, .. } => Some(*generation),
                _ => None,
            },
            parked: target.is_parked(),
            watch_registration,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Pending {
    peer: AuthenticatedPeer,
    envelope: FedEnvelope,
    binding: Binding,
    owner_mark: bool,
    #[serde(default)]
    attestation: Option<crate::owner_attested_send::Mark>,
    live_only: bool,
}

pub(super) struct Recovery {
    pub commit: String,
    pub binding: Binding,
    pub owner_mark: bool,
}

pub(super) fn enqueue(
    tx: &rusqlite::Transaction<'_>,
    commit: &str,
    peer: &AuthenticatedPeer,
    envelope: &FedEnvelope,
    binding: Binding,
    owner: (bool, Option<&crate::owner_attested_send::Mark>),
    live_only: bool,
) -> Result<(), AppError> {
    let job = Pending {
        peer: peer.clone(),
        envelope: envelope.clone(),
        binding,
        owner_mark: owner.0,
        attestation: owner.1.cloned(),
        live_only,
    };
    let bytes = serde_json::to_vec(&job).map_err(internal)?;
    tx.execute(
        "INSERT INTO mail_pending(intent_id,commit_id,job) VALUES(?,?,?)",
        params![envelope.id, commit, bytes],
    )
    .map_err(internal)?;
    Ok(())
}

pub(super) struct Claimed {
    id: String,
    commit: String,
    job: Vec<u8>,
}

impl Claimed {
    pub(super) fn restore_after_connect_failure(self, state: &FedState) -> Result<(), AppError> {
        let db = state.db.lock().map_err(internal)?;
        let tx = crate::observe_effects::transaction(&state.db, &db).map_err(internal)?;
        let restored = tx
            .execute(
                "INSERT INTO mail_pending(intent_id,commit_id,job)
             SELECT a.intent_id,a.commit_id,?3 FROM mail_acceptance a
             JOIN messages m ON m.id=a.intent_id
             WHERE a.intent_id=?1 AND a.commit_id=?2 AND m.outcome='delivery_unknown'",
                params![self.id, self.commit, self.job],
            )
            .map_err(internal)?;
        if restored != 1 {
            return Err(AppError::AcceptanceGap);
        }
        storage::update_message_outcome(&tx, &self.id, "accepted").map_err(internal)?;
        tx.commit().map_err(internal)
    }
}

// Once the claim commits, a crash cannot distinguish a started provider from a completed one.
pub(super) fn claim(
    state: &FedState,
    id: &str,
    commit: &str,
    outcome: &str,
) -> Result<Option<Claimed>, AppError> {
    let db = state.db.lock().map_err(internal)?;
    let tx = crate::observe_effects::transaction(&state.db, &db).map_err(internal)?;
    let Some(job) = tx
        .query_row(
            "DELETE FROM mail_pending WHERE intent_id=? AND commit_id=? RETURNING job",
            params![id, commit],
            |row| row.get(0),
        )
        .optional()
        .map_err(internal)?
    else {
        return Ok(None);
    };
    if storage::get_message(&tx, id).map_err(internal)?.is_none() {
        return Err(AppError::AcceptanceGap);
    }
    storage::update_message_outcome(&tx, id, outcome).map_err(internal)?;
    tx.commit().map_err(internal)?;
    Ok(Some(Claimed {
        id: id.into(),
        commit: commit.into(),
        job,
    }))
}

pub async fn recover_pending_mail(state: Arc<FedState>) -> Result<usize, AppError> {
    let mut cursor = 0;
    let mut recovered = 0;
    let high: i64 = state
        .db
        .lock()
        .map_err(internal)?
        .query_row("SELECT coalesce(max(rowid),0) FROM mail_pending", [], |r| {
            r.get(0)
        })
        .map_err(internal)?;
    while cursor < high {
        let row = state
            .db
            .lock()
            .map_err(internal)?
            .query_row(
                "SELECT rowid, intent_id, commit_id, job FROM mail_pending
                 WHERE rowid>? AND rowid<=? ORDER BY rowid LIMIT 1",
                params![cursor, high],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(internal)?;
        let Some((seq, id, commit, bytes)) = row else {
            break;
        };
        cursor = seq;
        let job: Pending = serde_json::from_slice(&bytes).map_err(internal)?;
        if job.envelope.id != id || job.envelope.forwarded.is_some() {
            return Err(AppError::AcceptanceGap);
        }
        let prior =
            storage::get_message(&*state.db.lock().map_err(internal)?, &id).map_err(internal)?;
        if prior
            .is_some_and(|m| matches!(m.outcome.as_str(), "gone" | "not_found" | "delivery_failed"))
        {
            claim(&state, &id, &commit, "delivery_failed")?;
            continue;
        }
        let watched = job.binding.watch_registration.is_some();
        let recovery = Recovery {
            commit: commit.clone(),
            binding: job.binding,
            owner_mark: job.owner_mark,
        };
        match fed_send_message(
            state.clone(),
            Arc::new(job.peer),
            job.live_only,
            job.envelope,
            job.attestation.map(Ok),
            Some(recovery),
            None,
            watched,
        )
        .await
        {
            Ok(submission) if submission.delivery.outcome.as_deref() != Some("accepted") => {
                recovered += 1;
            }
            Ok(_) => {}
            Err(
                AppError::BadRequest(_)
                | AppError::OpDenied(_)
                | AppError::PeerRejected(_)
                | AppError::UnknownPeer(_)
                | AppError::NotFound(_)
                | AppError::NotFoundDetail(_)
                | AppError::GoneDetail(_)
                | AppError::Gone { .. },
            ) => {
                claim(&state, &id, &commit, "delivery_failed")?;
            }
            Err(error) => tracing::warn!(code = error.code().1, "pending mail recovery deferred"),
        }
    }
    Ok(recovered)
}

pub async fn run_mail_recovery(state: Arc<FedState>) {
    loop {
        if let Err(error) = recover_pending_mail(state.clone()).await {
            tracing::warn!(code = error.code().1, "pending mail recovery interrupted");
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}
