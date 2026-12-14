//! The first tmux brief is carried by the native bootstrap. It has no ordinary delivery queue row.
use crate::{
    client::{ExecutorBrief as Brief, ExecutorBriefRequest as Materialize},
    error::AppError,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const PREFIX: &str = "team-brief-";
const MAX_RECORDS: u32 = 4096;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub session: String,
    pub harness: String,
    pub registration: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Claim {
    pub session: String,
    pub generation: u64,
    pub worker: Endpoint,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Completion {
    pub message_id: String,
    pub reply_id: String,
    pub session_id: String,
    pub generation: u64,
    pub text: String,
    pub replier_session_id: String,
    pub completes: bool,
    pub seq: i64,
}

#[derive(Deserialize, Serialize)]
struct Binding {
    parent: Endpoint,
    team: String,
    digest: String,
}

pub(crate) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS executor_initial_briefs (
           message_id TEXT PRIMARY KEY, expires INTEGER NOT NULL, binding TEXT NOT NULL,
           claim TEXT, body TEXT, completion TEXT
         );
         CREATE INDEX IF NOT EXISTS executor_initial_briefs_expiry
           ON executor_initial_briefs(expires);",
    )
}

pub(crate) fn is_message(id: &str) -> bool {
    id.starts_with(PREFIX)
}

pub(crate) fn scoped_request(address: &str, key: &str) -> String {
    let bytes =
        serde_json::to_vec(&("xmsg-teams-mcp-v1", address, key)).expect("string tuple serializes");
    format!("mcp:{}", hex::encode(Sha256::digest(bytes)))
}

fn message_id(request: &str) -> String {
    format!("{PREFIX}{}", hex::encode(&Sha256::digest(request)[..16]))
}

fn digest(brief: &str) -> String {
    hex::encode(Sha256::digest(brief))
}

fn denied() -> AppError {
    AppError::NotRecipient("executor brief binding does not match".into())
}

fn storage(error: impl std::fmt::Display) -> AppError {
    tracing::warn!(%error, "executor brief storage unavailable");
    AppError::Internal("executor brief storage unavailable".into())
}

pub(crate) fn prepare(
    db: &mut Connection,
    request: &str,
    parent: Endpoint,
    team: String,
    brief: &str,
    now: i64,
    ttl: i64,
) -> Result<String, AppError> {
    let id = message_id(request);
    let binding = serde_json::to_string(&Binding {
        parent,
        team,
        digest: digest(brief),
    })
    .map_err(storage)?;
    let tx = db.transaction().map_err(storage)?;
    let previous: Option<(String, i64)> = tx
        .query_row(
            "SELECT binding,expires FROM executor_initial_briefs WHERE message_id=?1",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(storage)?;
    if let Some((old, expires)) = previous {
        return (old == binding && expires > now)
            .then_some(id)
            .ok_or_else(denied);
    }
    tx.execute(
        "DELETE FROM executor_initial_briefs WHERE expires<=?1",
        [now],
    )
    .map_err(storage)?;
    let count: u32 = tx
        .query_row("SELECT COUNT(*) FROM executor_initial_briefs", [], |r| {
            r.get(0)
        })
        .map_err(storage)?;
    if count >= MAX_RECORDS {
        return Err(AppError::ServiceUnavailable(
            "executor brief store is full".into(),
        ));
    }
    tx.execute(
        "INSERT INTO executor_initial_briefs(message_id,expires,binding,body) VALUES(?1,?2,?3,?4)",
        params![id, now.saturating_add(ttl), binding, brief],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(id)
}

pub(crate) fn materialize(
    db: &mut Connection,
    request: &Materialize,
    worker: Endpoint,
    node: &str,
    now: i64,
) -> Result<Option<Brief>, AppError> {
    let id = message_id(&request.request_id);
    let claim = serde_json::to_string(&Claim {
        session: request.session.clone(),
        generation: request.generation,
        worker,
    })
    .map_err(storage)?;
    let tx = db.transaction().map_err(storage)?;
    let row: Option<(String, Option<String>, i64)> = tx
        .query_row(
            "SELECT binding,claim,expires FROM executor_initial_briefs WHERE message_id=?1",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(storage)?;
    let Some((binding, previous, expires)) = row else {
        return Ok(None);
    };
    let binding: Binding = serde_json::from_str(&binding).map_err(storage)?;
    if expires <= now
        || binding.team != request.team
        || binding.digest != request.brief_digest
        || format!("{}@{node}", binding.parent.session) != request.parent
        || previous.as_ref().is_some_and(|saved| saved != &claim)
    {
        return Err(denied());
    }
    let submit = previous.is_none();
    if submit {
        tx.execute(
            "UPDATE executor_initial_briefs SET claim=?2 WHERE message_id=?1",
            params![id, claim],
        )
        .map_err(storage)?;
    }
    tx.commit().map_err(storage)?;
    Ok(Some(Brief {
        message_id: id,
        parent: format!("{}@{node}", binding.parent.session),
        submit,
    }))
}

fn read(
    db: &Connection,
    id: &str,
    now: i64,
) -> Result<(Binding, Claim, Option<Completion>), AppError> {
    let (binding, claim, completion): (String, String, Option<String>) = db
        .query_row(
            "SELECT binding,claim,completion FROM executor_initial_briefs
         WHERE message_id=?1 AND expires>?2 AND claim IS NOT NULL",
            params![id, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or_else(denied)?;
    Ok((
        serde_json::from_str(&binding).map_err(storage)?,
        serde_json::from_str(&claim).map_err(storage)?,
        completion
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(storage)?,
    ))
}

pub(crate) fn answer(
    db: &mut Connection,
    id: &str,
    worker: &Endpoint,
    text: &str,
    now: i64,
) -> Result<Completion, AppError> {
    let tx = db.transaction().map_err(storage)?;
    let (_, claim, previous) = read(&tx, id, now)?;
    if worker != &claim.worker {
        return Err(denied());
    }
    if let Some(reply) = previous {
        return (reply.text == text).then_some(reply).ok_or_else(denied);
    }
    let reply = Completion {
        message_id: id.to_owned(),
        reply_id: ulid::Ulid::new().to_string(),
        session_id: claim.session,
        generation: claim.generation,
        text: text.to_owned(),
        replier_session_id: worker.session.clone(),
        completes: true,
        seq: 1,
    };
    tx.execute(
        "UPDATE executor_initial_briefs SET completion=?2 WHERE message_id=?1",
        params![id, serde_json::to_string(&reply).map_err(storage)?],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(reply)
}

pub(crate) fn replies(
    db: &Connection,
    id: &str,
    parent: &Endpoint,
    after: i64,
    now: i64,
) -> Result<Vec<Completion>, AppError> {
    let (binding, reply): (String, Option<String>) = db.query_row(
        "SELECT binding,completion FROM executor_initial_briefs WHERE message_id=?1 AND expires>?2",
        params![id, now], |r| Ok((r.get(0)?, r.get(1)?)),
    ).optional().map_err(storage)?.ok_or_else(denied)?;
    let binding: Binding = serde_json::from_str(&binding).map_err(storage)?;
    if &binding.parent != parent {
        return Err(denied());
    }
    let reply: Option<Completion> = reply
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(storage)?;
    Ok(reply
        .into_iter()
        .filter(|reply| reply.seq > after)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handback_replays_one_owned_brief_after_restart_and_refuses_replacements() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("bus.sqlite");
        let mut db = Connection::open(&path).unwrap();
        crate::storage::init_db(&db).unwrap();
        let parent = Endpoint {
            session: "parent".into(),
            harness: "claude".into(),
            registration: "parent-current".into(),
        };
        let worker = Endpoint {
            session: "worker".into(),
            harness: "codex".into(),
            registration: "codex:3".into(),
        };
        let request_id = scoped_request("parent@fixture", "attempt");
        let id = prepare(
            &mut db,
            &request_id,
            parent.clone(),
            "scout".into(),
            "read files",
            10,
            60,
        )
        .unwrap();
        assert_eq!(
            prepare(
                &mut db,
                &request_id,
                parent.clone(),
                "scout".into(),
                "read files",
                11,
                60,
            )
            .unwrap(),
            id
        );
        assert!(prepare(
            &mut db,
            &request_id,
            parent.clone(),
            "scout".into(),
            "different",
            11,
            60,
        )
        .is_err());
        assert!(replies(&db, &id, &parent, 0, 11).unwrap().is_empty());

        let mut request = Materialize {
            request_id,
            team: "scout".into(),
            brief_digest: digest("read files"),
            parent: "wrong@fixture".into(),
            session: "session-1".into(),
            generation: 1,
            nonce: "a".repeat(32),
            pane_pid: 42,
        };
        assert!(materialize(&mut db, &request, worker.clone(), "fixture", 12).is_err());
        request.parent = "parent@fixture".into();
        let first = materialize(&mut db, &request, worker.clone(), "fixture", 12)
            .unwrap()
            .unwrap();
        assert_eq!(first.message_id, id);
        assert!(first.submit);
        assert!(
            crate::storage::get_message(&db, &id).unwrap().is_none(),
            "a rollback must not see a generic reply route"
        );
        drop(db);

        let mut db = Connection::open(&path).unwrap();
        crate::storage::init_db(&db).unwrap();
        let retry = materialize(&mut db, &request, worker.clone(), "fixture", 13)
            .unwrap()
            .unwrap();
        assert_eq!(retry.message_id, id);
        assert!(
            !retry.submit,
            "a lost permit cannot submit the prompt twice"
        );
        let mut replacement = worker.clone();
        replacement.registration = "codex:4".into();
        assert!(materialize(&mut db, &request, replacement.clone(), "fixture", 14).is_err());
        request.generation = 2;
        assert!(materialize(&mut db, &request, worker.clone(), "fixture", 14).is_err());
        assert!(answer(&mut db, &id, &replacement, "answer", 15).is_err());
        let mut other_worker = worker.clone();
        other_worker.session = "other-worker".into();
        assert!(answer(&mut db, &id, &other_worker, "answer", 15).is_err());
        let reply = answer(&mut db, &id, &worker, "answer", 15).unwrap();
        assert!(reply.completes);
        assert_eq!(reply.generation, 1);
        assert_eq!(reply.session_id, "session-1");
        assert_eq!(answer(&mut db, &id, &worker, "answer", 16).unwrap(), reply);
        assert!(answer(&mut db, &id, &worker, "different", 16).is_err());
        assert_eq!(replies(&db, &id, &parent, 0, 16).unwrap(), [reply]);
        assert!(replies(&db, &id, &parent, 1, 16).unwrap().is_empty());
        let mut takeover = parent.clone();
        takeover.registration = "parent-replaced".into();
        assert!(replies(&db, &id, &takeover, 0, 16).is_err());
        assert!(replies(&db, &id, &parent, 0, 71).is_err());
    }
}
