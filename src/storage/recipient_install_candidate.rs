//! Unattached candidate. The context is fixture evidence only.
//! Product grant-key derivation, typed scope and versioned binding encoding
//! remain open. Fixture strings and JSON storage are not product contracts.

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use std::{fs::OpenOptions, path::Path};

#[derive(Clone, Copy, Serialize)]
enum Operation {
    // Built only by synthetic fixtures until the policy input is reviewed.
    #[allow(dead_code)]
    Send,
    // Built only by synthetic fixtures until the policy input is reviewed.
    #[allow(dead_code)]
    Reply,
}

#[derive(Clone, Copy, Serialize)]
enum Recipient<'a> {
    // Built only by synthetic fixtures until the policy input is reviewed.
    #[allow(dead_code)]
    Service(&'a str),
    // Built only by synthetic fixtures until the policy input is reviewed.
    #[allow(dead_code)]
    Instance(&'a str),
}

#[derive(Clone, Copy, Serialize)]
struct Binding<'a> {
    origin_node: &'a str,
    origin_principal: &'a str,
    recipient_node: &'a str,
    recipient: Recipient<'a>,
    operation: Operation,
    scope: &'a str,
    route: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
struct Transition<'a> {
    context: &'a str,
    sequence: i64,
}

#[derive(Serialize)]
struct Install<'a> {
    grant: &'a str,
    request: &'a str,
    binding: Binding<'a>,
    context: &'a str,
    expected: Option<Transition<'a>>,
    allow: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Missing,
    Conflict,
    Stale,
    Storage,
}

impl From<rusqlite::Error> for Refusal {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

#[derive(Debug, PartialEq, Eq)]
struct InstallAcknowledgement {
    request_id: String,
    context: String,
    sequence: i64,
}

#[derive(Debug, PartialEq, Eq)]
enum CurrentDecision {
    Allow,
    Deny,
    Unconfirmed,
}

struct CandidateStore(Connection);

impl CandidateStore {
    // No production caller. Keep schema creation outside init_db.
    #[allow(dead_code)]
    fn migrate_disposable(file: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        OpenOptions::new().write(true).create_new(true).open(file)?;
        let mut db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE candidate_recipient_transition (
                 grant_key TEXT NOT NULL,
                 context TEXT NOT NULL,
                 sequence INTEGER NOT NULL CHECK(sequence > 0),
                 binding TEXT NOT NULL,
                 allowed INTEGER NOT NULL CHECK(allowed IN (0, 1)),
                 PRIMARY KEY(grant_key, context, sequence)
             );
             CREATE TABLE candidate_recipient_head (
                 grant_key TEXT PRIMARY KEY NOT NULL,
                 context TEXT NOT NULL,
                 sequence INTEGER NOT NULL
             );
             CREATE TABLE candidate_recipient_receipt (
                 grant_key TEXT NOT NULL,
                 request_id TEXT NOT NULL,
                 request_binding TEXT NOT NULL,
                 context TEXT NOT NULL,
                 sequence INTEGER NOT NULL,
                 PRIMARY KEY(grant_key, request_id)
             );",
        )?;
        tx.commit()?;
        Ok(Self(db))
    }

    // The candidate has no caller outside its disposable-store tests.
    #[allow(dead_code)]
    fn install(&mut self, request: &Install<'_>) -> Result<InstallAcknowledgement, Refusal> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let receipt = Self::prepare_install(&tx, request)?;
        tx.commit()?;
        Ok(receipt)
    }

    fn prepare_install(
        tx: &rusqlite::Transaction<'_>,
        request: &Install<'_>,
    ) -> Result<InstallAcknowledgement, Refusal> {
        let binding = encode_binding(request.binding)?;
        if [request.grant, request.request, request.context]
            .iter()
            .any(|value| value.is_empty())
        {
            return Err(Refusal::Missing);
        }
        let request_binding = serde_json::to_string(request).map_err(|_| Refusal::Storage)?;
        if let Some((saved, context, sequence)) = tx
            .query_row(
                "SELECT request_binding, context, sequence FROM candidate_recipient_receipt
                 WHERE grant_key=?1 AND request_id=?2",
                params![request.grant, request.request],
                |row| Ok((row.get::<_, String>(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
        {
            return if saved == request_binding {
                Ok(InstallAcknowledgement {
                    request_id: request.request.to_owned(),
                    context,
                    sequence,
                })
            } else {
                Err(Refusal::Conflict)
            };
        }

        let current = tx
            .query_row(
                "SELECT h.context,h.sequence,t.binding FROM candidate_recipient_head h
             LEFT JOIN candidate_recipient_transition t USING(grant_key,context,sequence)
             WHERE h.grant_key=?1",
                [request.grant],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        let sequence = match (current.as_ref(), request.expected) {
            (None, None) => 1,
            (Some((context, previous, saved)), Some(expected))
                if context == expected.context
                    && *previous == expected.sequence
                    && context == request.context =>
            {
                if saved != &binding {
                    return Err(Refusal::Conflict);
                }
                previous.checked_add(1).ok_or(Refusal::Stale)?
            }
            _ => return Err(Refusal::Stale),
        };
        tx.execute(
            "INSERT INTO candidate_recipient_transition VALUES (?1,?2,?3,?4,?5)",
            params![
                request.grant,
                request.context,
                sequence,
                binding,
                request.allow
            ],
        )?;
        tx.execute(
            "INSERT INTO candidate_recipient_head VALUES (?1,?2,?3)
             ON CONFLICT(grant_key) DO UPDATE SET sequence=excluded.sequence",
            params![request.grant, request.context, sequence],
        )?;
        tx.execute(
            "INSERT INTO candidate_recipient_receipt VALUES (?1,?2,?3,?4,?5)",
            params![
                request.grant,
                request.request,
                request_binding,
                request.context,
                sequence,
            ],
        )?;
        Ok(InstallAcknowledgement {
            request_id: request.request.to_owned(),
            context: request.context.to_owned(),
            sequence,
        })
    }

    // Reads are exact and remain unattached to any daemon authority path.
    #[allow(dead_code)]
    fn read(
        &self,
        grant: &str,
        transition: Transition<'_>,
        binding: Binding<'_>,
    ) -> Result<CurrentDecision, Refusal> {
        let binding = encode_binding(binding)?;
        let allowed = self
            .0
            .query_row(
                "SELECT t.allowed FROM candidate_recipient_head h
             JOIN candidate_recipient_transition t USING(grant_key,context,sequence)
             WHERE h.grant_key=?1 AND h.context=?2 AND h.sequence=?3 AND t.binding=?4",
                params![grant, transition.context, transition.sequence, binding],
                |row| row.get::<_, bool>(0),
            )
            .optional()?;
        Ok(match allowed {
            Some(true) => CurrentDecision::Allow,
            Some(false) => CurrentDecision::Deny,
            None => CurrentDecision::Unconfirmed,
        })
    }
}

fn encode_binding(binding: Binding<'_>) -> Result<String, Refusal> {
    let recipient = match binding.recipient {
        Recipient::Service(key) | Recipient::Instance(key) => key,
    };
    if [
        binding.origin_node,
        binding.origin_principal,
        binding.recipient_node,
        recipient,
        binding.scope,
        binding.route,
    ]
    .iter()
    .any(|value| value.is_empty())
    {
        return Err(Refusal::Missing);
    }
    serde_json::to_string(&binding).map_err(|_| Refusal::Storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding<'static> = Binding {
        origin_node: "fixture-origin",
        origin_principal: "fixture-principal",
        recipient_node: "fixture-recipient",
        recipient: Recipient::Service("fixture"),
        operation: Operation::Send,
        scope: "fixture-scope",
        route: "fixture-route",
    };
    const FIRST: Transition<'static> = Transition {
        context: "opaque-fixture",
        sequence: 1,
    };

    fn request() -> Install<'static> {
        Install {
            grant: "fixture-grant",
            request: "first",
            binding: BINDING,
            context: FIRST.context,
            expected: None,
            allow: true,
        }
    }

    fn counts(store: &CandidateStore) -> (i64, i64) {
        store
            .0
            .query_row(
                "SELECT (SELECT COUNT(*) FROM candidate_recipient_transition),
                    (SELECT COUNT(*) FROM candidate_recipient_receipt)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }

    #[test]
    fn committed_recipient_install_reopens_with_exact_binding() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("candidate.sqlite");
        let mut store = CandidateStore::migrate_disposable(&file).unwrap();
        let receipt = store.install(&request()).unwrap();
        drop(store);
        let reopened = CandidateStore(
            Connection::open_with_flags(&file, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap(),
        );
        assert_eq!(receipt.request_id, request().request);
        assert_eq!(
            reopened.read(request().grant, FIRST, BINDING),
            Ok(CurrentDecision::Allow)
        );
        assert!(CandidateStore::migrate_disposable(&file).is_err());
    }

    #[test]
    fn aborted_install_persists_no_head_transition_or_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("candidate.sqlite");
        let mut store = CandidateStore::migrate_disposable(&file).unwrap();
        let tx = store
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        CandidateStore::prepare_install(&tx, &request()).unwrap();
        tx.rollback().unwrap();
        drop(store);
        let reopened = CandidateStore(
            Connection::open_with_flags(&file, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap(),
        );
        assert_eq!(
            reopened.read(request().grant, FIRST, BINDING),
            Ok(CurrentDecision::Unconfirmed)
        );
        assert_eq!(counts(&reopened), (0, 0));
        assert_eq!(
            reopened
                .0
                .query_row("SELECT COUNT(*) FROM candidate_recipient_head", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
    }

    #[test]
    fn exact_install_replay_allocates_nothing_and_changed_replay_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let mut store =
            CandidateStore::migrate_disposable(&dir.path().join("candidate.sqlite")).unwrap();
        let first = store.install(&request()).unwrap();
        assert_eq!(store.install(&request()), Ok(first));
        assert_eq!(counts(&store), (1, 1));
        assert_eq!(
            store.install(&Install {
                allow: false,
                ..request()
            }),
            Err(Refusal::Conflict)
        );
        assert_eq!(counts(&store), (1, 1));
    }

    #[test]
    fn stale_and_mismatched_install_refuse_and_deny_is_retained() {
        let dir = tempfile::tempdir().unwrap();
        let mut store =
            CandidateStore::migrate_disposable(&dir.path().join("candidate.sqlite")).unwrap();
        assert_eq!(
            store.read(request().grant, FIRST, BINDING),
            Ok(CurrentDecision::Unconfirmed)
        );
        assert_eq!(
            store.install(&Install {
                request: "",
                ..request()
            }),
            Err(Refusal::Missing)
        );
        store.install(&request()).unwrap();
        let deny = || Install {
            request: "second",
            expected: Some(FIRST),
            allow: false,
            ..request()
        };
        for binding in [
            Binding {
                recipient: Recipient::Instance("fixture"),
                ..BINDING
            },
            Binding {
                operation: Operation::Reply,
                ..BINDING
            },
            Binding {
                origin_principal: "other",
                ..BINDING
            },
            Binding {
                scope: "other",
                ..BINDING
            },
            Binding {
                route: "other",
                ..BINDING
            },
        ] {
            assert_eq!(
                store.install(&Install { binding, ..deny() }),
                Err(Refusal::Conflict)
            );
        }
        assert_eq!(
            store.install(&Install {
                context: "another-context",
                ..deny()
            }),
            Err(Refusal::Stale)
        );
        let receipt = store.install(&deny()).unwrap();
        assert_eq!(
            receipt,
            InstallAcknowledgement {
                request_id: "second".into(),
                context: FIRST.context.into(),
                sequence: 2,
            }
        );
        assert_eq!(
            store.read(
                request().grant,
                Transition {
                    sequence: 2,
                    ..FIRST
                },
                BINDING
            ),
            Ok(CurrentDecision::Deny)
        );
        assert_eq!(
            store.read(request().grant, FIRST, BINDING),
            Ok(CurrentDecision::Unconfirmed)
        );
        assert_eq!(
            store.install(&Install {
                request: "third",
                ..deny()
            }),
            Err(Refusal::Stale)
        );
        assert_eq!(counts(&store), (2, 2));
    }

    #[test]
    fn replay_of_an_older_allow_acknowledgement_leaves_current_deny() {
        let dir = tempfile::tempdir().unwrap();
        let mut store =
            CandidateStore::migrate_disposable(&dir.path().join("candidate.sqlite")).unwrap();
        let old_ack = store.install(&request()).unwrap();
        let deny_ack = store
            .install(&Install {
                request: "second",
                expected: Some(FIRST),
                allow: false,
                ..request()
            })
            .unwrap();
        let current = Transition {
            context: &deny_ack.context,
            sequence: deny_ack.sequence,
        };

        assert_eq!(store.install(&request()), Ok(old_ack));
        assert_eq!(counts(&store), (2, 2));
        assert_eq!(
            store.read(request().grant, current, BINDING),
            Ok(CurrentDecision::Deny)
        );
        assert_eq!(
            store.read(request().grant, FIRST, BINDING),
            Ok(CurrentDecision::Unconfirmed)
        );
    }

    #[test]
    fn default_init_db_has_no_candidate_recipient_tables() {
        let dir = tempfile::tempdir().unwrap();
        let db = Connection::open(dir.path().join("default.sqlite")).unwrap();
        crate::storage::init_db(&db).unwrap();
        assert_eq!(db.query_row(
            "SELECT COUNT(*) FROM sqlite_schema
             WHERE name IN ('candidate_recipient_head','candidate_recipient_transition','candidate_recipient_receipt')",
            [], |row| row.get::<_, i64>(0),
        ).unwrap(), 0);
    }
}

// Fixture adapter. Real authority installation and authenticated negotiation remain held.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub(crate) mod milestone {
    use super::*;

    pub(crate) fn seed(
        file: &Path,
        recipient_node: &str,
        origin_node: &str,
        origin_principal: &str,
        service: &str,
        hub: &str,
    ) {
        let mut store = CandidateStore::migrate_disposable(file).unwrap();
        store
            .install(&Install {
                grant: "milestone",
                request: "fixture-install",
                binding: text_send(recipient_node, origin_node, origin_principal, service, hub),
                context: "fixture-context",
                expected: None,
                allow: true,
            })
            .unwrap();
    }

    pub(crate) fn allows(
        file: &Path,
        recipient_node: &str,
        origin_node: &str,
        origin_principal: &str,
        service: &str,
        hub: &str,
    ) -> bool {
        Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .ok()
            .and_then(|db| {
                CandidateStore(db)
                    .read(
                        "milestone",
                        Transition {
                            context: "fixture-context",
                            sequence: 1,
                        },
                        text_send(recipient_node, origin_node, origin_principal, service, hub),
                    )
                    .ok()
            })
            == Some(CurrentDecision::Allow)
    }

    fn text_send<'a>(
        recipient_node: &'a str,
        origin_node: &'a str,
        origin_principal: &'a str,
        service: &'a str,
        hub: &'a str,
    ) -> Binding<'a> {
        Binding {
            origin_node,
            origin_principal,
            recipient_node,
            recipient: Recipient::Service(service),
            operation: Operation::Send,
            scope: "text",
            route: hub,
        }
    }

    #[cfg(test)]
    #[test]
    fn missing_or_unmatched_fixture_decision_denies() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fixture.sqlite");
        let read = |origin| allows(&file, "leaf", origin, "sender", "service", "hub");
        assert!(!read("origin"));
        assert!(!file.exists());

        seed(&file, "leaf", "origin", "sender", "service", "hub");
        assert!(read("origin"));
        assert!(!read("other-origin"));
        assert!(!allows(
            &file,
            "leaf",
            "origin",
            "other-principal",
            "service",
            "hub"
        ));
        assert!(!allows(
            &file,
            "leaf",
            "origin",
            "sender",
            "other-service",
            "hub"
        ));
        assert!(!allows(
            &file,
            "leaf",
            "origin",
            "sender",
            "service",
            "other-hub"
        ));
    }
}
