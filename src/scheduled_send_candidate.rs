use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
enum TimeInput<'a> {
    Delay(i64),
    At(&'a str),
}

#[derive(Clone, Copy)]
struct Request<'a> {
    key: &'a str,
    target: &'a str,
    body: &'a str,
    attachments: &'a [&'a str],
    time: TimeInput<'a>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Receipt {
    id: String,
    destination: String,
    release_key: Vec<u8>,
    due: i64,
    expires: i64,
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Unattested,
    Invalid,
    OutsideHorizon,
    Conflict,
    NotSender,
    Claimed,
    Store,
}

impl From<rusqlite::Error> for Refusal {
    fn from(_: rusqlite::Error) -> Self {
        Self::Store
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Withdrawal {
    Withdrawn,
    AlreadyWithdrawn,
}

struct Store<'a> {
    db: &'a mut Connection,
    reply_ttl: i64,
    horizon: i64,
}

enum SubmittedTime {
    Delay(i64),
    Instant(i128),
}

impl SubmittedTime {
    fn parse(input: TimeInput<'_>) -> Result<Self, Refusal> {
        match input {
            TimeInput::Delay(seconds) if seconds > 0 => Ok(Self::Delay(seconds)),
            TimeInput::Delay(_) => Err(Refusal::Invalid),
            TimeInput::At(value) => {
                use time::format_description::well_known::Rfc3339;
                let time =
                    time::OffsetDateTime::parse(value, &Rfc3339).map_err(|_| Refusal::Invalid)?;
                Ok(Self::Instant(time.unix_timestamp_nanos()))
            }
        }
    }

    fn due(&self, now: i64) -> Result<i64, Refusal> {
        match *self {
            Self::Delay(seconds) => now.checked_add(seconds).ok_or(Refusal::Invalid),
            Self::Instant(nanos) => {
                const SECOND: i128 = 1_000_000_000;
                let seconds = nanos.div_euclid(SECOND) + i128::from(nanos.rem_euclid(SECOND) != 0);
                i64::try_from(seconds).map_err(|_| Refusal::Invalid)
            }
        }
    }
}

fn digest(domain: &[u8], fields: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(domain);
    for field in fields {
        let field = field.as_ref();
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().to_vec()
}

fn fingerprint(request: Request<'_>, time: &SubmittedTime) -> Vec<u8> {
    let mut refs = request.attachments.to_vec();
    refs.sort_unstable();
    refs.dedup();
    let attachments = digest(b"bxoc.refs.v1", refs);
    let (tag, value) = match *time {
        SubmittedTime::Delay(seconds) => ("delay", i128::from(seconds)),
        SubmittedTime::Instant(nanos) => ("absolute", nanos),
    };
    digest(
        b"bxoc.intent.v1",
        [
            request.target.as_bytes(),
            &Sha256::digest(request.body),
            &attachments,
            tag.as_bytes(),
            &value.to_be_bytes(),
        ],
    )
}

fn receipt(row: &rusqlite::Row<'_>) -> rusqlite::Result<Receipt> {
    Ok(Receipt {
        id: row.get(0)?,
        destination: row.get(1)?,
        release_key: row.get(2)?,
        due: row.get(3)?,
        expires: row.get(4)?,
    })
}

impl<'a> Store<'a> {
    fn open(
        db: &'a mut Connection,
        enabled: Option<bool>,
        reply_ttl: i64,
        horizon: Option<i64>,
    ) -> Result<Option<Self>, Refusal> {
        if !enabled.unwrap_or_default() {
            return Ok(None);
        }
        let horizon = horizon.unwrap_or(reply_ttl);
        if reply_ttl <= 0 || horizon <= 0 {
            return Err(Refusal::Invalid);
        }
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS scheduled_sends (
                id TEXT PRIMARY KEY, principal TEXT NOT NULL, request_key TEXT NOT NULL,
                binding BLOB NOT NULL, destination TEXT NOT NULL, release_key BLOB NOT NULL,
                due INTEGER NOT NULL, expires INTEGER NOT NULL,
                body TEXT, attachments TEXT,
                state TEXT NOT NULL CHECK(state IN ('waiting', 'claimed', 'withdrawn')),
                UNIQUE(principal, request_key)
            )",
        )?;
        Ok(Some(Self {
            db,
            reply_ttl,
            horizon,
        }))
    }

    fn schedule(
        &mut self,
        attested: Option<&str>,
        request: Request<'_>,
        destination: &str,
        now: i64,
    ) -> Result<Receipt, Refusal> {
        let principal = attested
            .filter(|principal| !principal.is_empty())
            .ok_or(Refusal::Unattested)?;
        if request.key.is_empty() || request.target.is_empty() || request.target.starts_with('#') {
            return Err(Refusal::Invalid);
        }
        let time = SubmittedTime::parse(request.time)?;
        let binding = fingerprint(request, &time);
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((saved, actual)) = tx
            .query_row(
                "SELECT id,destination,release_key,due,expires,binding
             FROM scheduled_sends WHERE principal=?1 AND request_key=?2",
                params![principal, request.key],
                |row| Ok((receipt(row)?, row.get::<_, Vec<u8>>(5)?)),
            )
            .optional()?
        {
            return if actual == binding {
                Ok(saved)
            } else {
                Err(Refusal::Conflict)
            };
        }
        if destination.is_empty() {
            return Err(Refusal::Invalid);
        }
        let due = time.due(now)?;
        if due < now.saturating_sub(5) || due > now.saturating_add(self.horizon) {
            return Err(Refusal::OutsideHorizon);
        }
        let expires = due.checked_add(self.reply_ttl).ok_or(Refusal::Invalid)?;
        let id = ulid::Ulid::new().to_string();
        let release_key = digest(b"send.schedule.release.v1", [id.as_str(), destination]);
        let attachments =
            serde_json::to_string(request.attachments).map_err(|_| Refusal::Invalid)?;
        tx.execute(
            "INSERT INTO scheduled_sends VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'waiting')",
            params![
                id,
                principal,
                request.key,
                binding,
                destination,
                release_key,
                due,
                expires,
                request.body,
                attachments
            ],
        )?;
        tx.commit()?;
        Ok(Receipt {
            id,
            destination: destination.to_owned(),
            release_key,
            due,
            expires,
        })
    }

    fn claim(&mut self, id: &str, now: i64) -> Result<Option<Receipt>, Refusal> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let claimed = tx
            .query_row(
                "UPDATE scheduled_sends SET state='claimed'
             WHERE id=?1 AND state='waiting' AND due<=?2 AND expires>?2
             RETURNING id,destination,release_key,due,expires",
                params![id, now],
                receipt,
            )
            .optional()?;
        tx.commit()?;
        Ok(claimed)
    }

    fn withdraw(&mut self, principal: &str, id: &str) -> Result<Withdrawal, Refusal> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE scheduled_sends SET state='withdrawn', body=NULL, attachments=NULL
             WHERE id=?1 AND principal=?2 AND state='waiting'",
            params![id, principal],
        )?;
        if changed == 1 {
            tx.commit()?;
            return Ok(Withdrawal::Withdrawn);
        }
        let state: Option<String> = tx
            .query_row(
                "SELECT state FROM scheduled_sends WHERE id=?1 AND principal=?2",
                params![id, principal],
                |row| row.get(0),
            )
            .optional()?;
        match state.as_deref() {
            Some("withdrawn") => Ok(Withdrawal::AlreadyWithdrawn),
            Some("claimed") => Err(Refusal::Claimed),
            _ => Err(Refusal::NotSender),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn request(time: TimeInput<'_>) -> Request<'_> {
        Request {
            key: "request",
            target: "team",
            body: "brief",
            attachments: &[],
            time,
        }
    }

    #[test]
    fn transition_and_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("fixture.sqlite");
        let mut db = Connection::open(&path).unwrap();
        let mut store = Store::open(&mut db, Some(true), 20, None).unwrap().unwrap();
        let receipt = store
            .schedule(Some("sender"), request(TimeInput::Delay(5)), "node/A", 100)
            .unwrap();
        assert_eq!((receipt.due, receipt.expires), (105, 125));
        assert_eq!(store.claim(&receipt.id, 104).unwrap(), None);
        let mut db = Connection::open(path).unwrap();
        let mut store = Store::open(&mut db, Some(true), 20, None).unwrap().unwrap();
        assert_eq!(
            store.claim(&receipt.id, 105).unwrap(),
            Some(receipt.clone())
        );
        assert_eq!(store.claim(&receipt.id, 105).unwrap(), None);
        assert_eq!(store.withdraw("sender", &receipt.id), Err(Refusal::Claimed));
    }

    #[test]
    fn replay_freezes_identity_and_normalizes_submitted_time() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut store = Store::open(&mut db, Some(true), 20, None).unwrap().unwrap();
        let submitted = request(TimeInput::Delay(5));
        let receipt = store
            .schedule(Some("sender"), submitted, "node/A", 100)
            .unwrap();
        assert_eq!(
            store.schedule(Some("sender"), submitted, "node/B", 200),
            Ok(receipt)
        );
        assert_eq!(
            store.schedule(Some("sender"), request(TimeInput::Delay(6)), "node/A", 100),
            Err(Refusal::Conflict)
        );
        assert_eq!(
            store.schedule(None, submitted, "node/A", 100),
            Err(Refusal::Unattested)
        );
        let mut explicit = request(TimeInput::At("1970-01-01T01:01:45+01:00"));
        explicit.key = "absolute";
        let receipt = store
            .schedule(Some("sender"), explicit, "node/A", 100)
            .unwrap();
        explicit.time = TimeInput::At("1970-01-01T00:01:45Z");
        assert_eq!(
            store.schedule(Some("sender"), explicit, "node/B", 200),
            Ok(receipt)
        );
    }

    #[test]
    fn withdraw_only_while_waiting() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut store = Store::open(&mut db, Some(true), 20, None).unwrap().unwrap();
        let submitted = request(TimeInput::Delay(5));
        let receipt = store
            .schedule(Some("sender/child"), submitted, "node/A", 100)
            .unwrap();
        assert_eq!(
            store.withdraw("sender", &receipt.id),
            Err(Refusal::NotSender)
        );
        assert_eq!(
            store.withdraw("sender/child", &receipt.id),
            Ok(Withdrawal::Withdrawn)
        );
        assert_eq!(
            store.withdraw("sender/child", &receipt.id),
            Ok(Withdrawal::AlreadyWithdrawn)
        );
        assert_eq!(store.claim(&receipt.id, 105).unwrap(), None);
        assert_eq!(
            store.schedule(Some("sender/child"), submitted, "node/B", 200),
            Ok(receipt.clone())
        );
        let body: Option<String> = store
            .db
            .query_row(
                "SELECT body FROM scheduled_sends WHERE id = ?1",
                [&receipt.id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(body, None);
    }

    #[test]
    fn claim_and_withdraw_respect_both_durable_orders() {
        use std::sync::Barrier;

        for claim_first in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("fixture.sqlite");
            let mut db = Connection::open(&path).unwrap();
            let mut store = Store::open(&mut db, Some(true), 20, None).unwrap().unwrap();
            let receipt = store
                .schedule(Some("sender"), request(TimeInput::Delay(5)), "node/A", 100)
                .unwrap();
            let mut contender_db = Connection::open(path).unwrap();
            let mut contender = Store::open(&mut contender_db, Some(true), 20, None)
                .unwrap()
                .unwrap();
            let ordered = Barrier::new(2);

            let (claim, withdrawal) = std::thread::scope(|scope| {
                let claim = scope.spawn(|| {
                    if !claim_first {
                        ordered.wait();
                    }
                    let result = contender.claim(&receipt.id, 105);
                    if claim_first {
                        ordered.wait();
                    }
                    result
                });
                if claim_first {
                    ordered.wait();
                }
                let withdrawal = store.withdraw("sender", &receipt.id);
                if !claim_first {
                    ordered.wait();
                }
                (claim.join().unwrap(), withdrawal)
            });

            if claim_first {
                assert_eq!(claim, Ok(Some(receipt)));
                assert_eq!(withdrawal, Err(Refusal::Claimed));
            } else {
                assert_eq!(claim, Ok(None));
                assert_eq!(withdrawal, Ok(Withdrawal::Withdrawn));
            }
        }
    }

    #[test]
    fn default_off_preserves_baseline() {
        let mut db = Connection::open_in_memory().unwrap();
        let baseline = crate::surface::parse_to("target@node").unwrap();
        assert!(Store::open(&mut db, None, 20, None).unwrap().is_none());
        assert_eq!(crate::surface::parse_to("target@node").unwrap(), baseline);
        assert_eq!(
            db.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
