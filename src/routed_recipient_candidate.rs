//! Route-off recipient policy model for synthetic fixtures.
//!
//! This model does not check message ID or expiry, verify attested origin
//! binding, or exercise transactional effect gates. Fixture origins are
//! already verified inputs. Distinct fresh restore context is a fixture
//! assumption, not a generated guarantee.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AuthorityContext {
    restore: u64,
    transition: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Principal {
    Service(u64),
    Session(u64),
    Anonymous,
    Absent,
}

#[derive(Clone, Copy)]
struct VerifiedOrigin {
    owner: u64,
    node: u64,
    principal: Principal,
}

#[derive(Clone, Copy)]
enum Subject {
    Owner(u64),
    Node(u64),
    Principal { node: u64, principal: Principal },
}

impl Subject {
    fn matches(self, origin: VerifiedOrigin) -> bool {
        match self {
            Self::Owner(owner) => owner == origin.owner,
            Self::Node(node) => node == origin.node,
            Self::Principal { node, principal } => {
                node == origin.node && principal == origin.principal
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Recipient {
    Service(u64),
    Instance(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Operation {
    Send,
    Reply { correlation: u64 },
}

#[derive(Clone, Copy)]
enum Verb {
    Send,
    Reply,
}

struct Grant {
    subject: Subject,
    verb: Verb,
    recipient: Recipient,
}

struct Correlation {
    id: u64,
    replier_node: u64,
    replier: Principal,
    return_target: Recipient,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Custody {
    id: u64,
    context: AuthorityContext,
    node: u64,
    principal: Principal,
    operation: Operation,
    recipient: Recipient,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoreFixture {
    installed: Option<AuthorityContext>,
    queue: Vec<Custody>,
}

// Only an already-fenced synthetic restore can supply this fixture input.
// HELD: no external restore witness or authenticated authority reader is wired here.
struct FencedRestoreFixture {
    fresh_restore: u64,
}

impl StoreFixture {
    fn after_fenced_restore(mut self, witness: FencedRestoreFixture) -> Self {
        self.installed = Some(AuthorityContext {
            restore: witness.fresh_restore,
            transition: 1,
        });
        self
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Eligible,
    Denied,
    Unconfirmed,
}

fn eligible(
    installed: Option<AuthorityContext>,
    origin: VerifiedOrigin,
    item: Custody,
    resolved: Recipient,
    grants: &[Grant],
    correlations: &[Correlation],
) -> Decision {
    let Some(current) = installed else {
        return Decision::Unconfirmed;
    };
    if matches!(origin.principal, Principal::Absent | Principal::Anonymous)
        || current != item.context
        || origin.node != item.node
        || origin.principal != item.principal
        || resolved != item.recipient
    {
        return Decision::Denied;
    }

    let verb = match item.operation {
        Operation::Send => Verb::Send,
        Operation::Reply { correlation } => {
            if !correlations.iter().any(|entry| {
                entry.id == correlation
                    && entry.replier_node == origin.node
                    && entry.replier == origin.principal
                    && entry.return_target == resolved
            }) {
                return Decision::Denied;
            }
            Verb::Reply
        }
    };
    if grants.iter().any(|grant| {
        grant.subject.matches(origin)
            && grant.recipient == resolved
            && matches!(
                (grant.verb, verb),
                (Verb::Send, Verb::Send) | (Verb::Reply, Verb::Reply)
            )
    }) {
        Decision::Eligible
    } else {
        Decision::Denied
    }
}

const CONTEXT: AuthorityContext = AuthorityContext {
    restore: 1,
    transition: 3,
};
const ORIGIN: VerifiedOrigin = VerifiedOrigin {
    owner: 1,
    node: 2,
    principal: Principal::Service(3),
};
const TARGET: Recipient = Recipient::Service(4);

fn custody(operation: Operation) -> Custody {
    Custody {
        id: 9,
        context: CONTEXT,
        node: ORIGIN.node,
        principal: ORIGIN.principal,
        operation,
        recipient: TARGET,
    }
}

fn send_grant(subject: Subject) -> Grant {
    Grant {
        subject,
        verb: Verb::Send,
        recipient: TARGET,
    }
}

#[test]
fn empty_original_origin_grant_set_denies() {
    let item = custody(Operation::Send);
    assert_eq!(
        eligible(Some(CONTEXT), ORIGIN, item, TARGET, &[], &[]),
        Decision::Denied
    );
    assert_eq!(
        eligible(
            Some(CONTEXT),
            ORIGIN,
            item,
            TARGET,
            &[send_grant(Subject::Owner(1))],
            &[]
        ),
        Decision::Eligible
    );
    assert_eq!(
        eligible(
            Some(CONTEXT),
            ORIGIN,
            item,
            TARGET,
            &[send_grant(Subject::Owner(99))],
            &[]
        ),
        Decision::Denied
    );
}

#[test]
fn send_and_reply_require_exact_scope_and_reply_correlation() {
    let send = send_grant(Subject::Node(ORIGIN.node));
    let reply = Grant {
        subject: Subject::Principal {
            node: ORIGIN.node,
            principal: ORIGIN.principal,
        },
        verb: Verb::Reply,
        recipient: TARGET,
    };
    let request = custody(Operation::Reply { correlation: 10 });
    let correlation = Correlation {
        id: 10,
        replier_node: ORIGIN.node,
        replier: ORIGIN.principal,
        return_target: TARGET,
    };
    assert_eq!(
        eligible(Some(CONTEXT), ORIGIN, request, TARGET, &[send], &[]),
        Decision::Denied
    );
    let grants = [reply];
    assert_eq!(
        eligible(Some(CONTEXT), ORIGIN, request, TARGET, &grants, &[]),
        Decision::Denied
    );
    let correlations = [correlation];
    assert_eq!(
        eligible(
            Some(CONTEXT),
            ORIGIN,
            request,
            TARGET,
            &grants,
            &correlations
        ),
        Decision::Eligible
    );
    assert_eq!(
        eligible(
            Some(CONTEXT),
            ORIGIN,
            request,
            Recipient::Instance(4),
            &grants,
            &correlations
        ),
        Decision::Denied
    );
    assert_eq!(
        eligible(
            Some(CONTEXT),
            ORIGIN,
            custody(Operation::Send),
            TARGET,
            &grants,
            &correlations
        ),
        Decision::Denied
    );
    let mut wrong = request;
    wrong.operation = Operation::Reply { correlation: 11 };
    assert_eq!(
        eligible(Some(CONTEXT), ORIGIN, wrong, TARGET, &grants, &correlations),
        Decision::Denied
    );
}

#[test]
fn owner_and_node_require_a_service_or_session_principal() {
    for subject in [Subject::Owner(ORIGIN.owner), Subject::Node(ORIGIN.node)] {
        let grants = [send_grant(subject)];
        for (principal, expected) in [
            (Principal::Service(3), Decision::Eligible),
            (Principal::Session(3), Decision::Eligible),
            (Principal::Anonymous, Decision::Denied),
            (Principal::Absent, Decision::Denied),
        ] {
            let origin = VerifiedOrigin {
                principal,
                ..ORIGIN
            };
            let item = Custody {
                principal,
                ..custody(Operation::Send)
            };
            assert_eq!(
                eligible(Some(CONTEXT), origin, item, TARGET, &grants, &[]),
                expected
            );
        }
    }
}

#[test]
fn missing_installed_context_is_unconfirmed_with_matching_grant() {
    let grants = [send_grant(Subject::Node(ORIGIN.node))];
    assert_eq!(
        eligible(None, ORIGIN, custody(Operation::Send), TARGET, &grants, &[]),
        Decision::Unconfirmed
    );
}

#[test]
fn scopes_and_correlations_cannot_cross_recipient_or_origin() {
    let node_grant = send_grant(Subject::Node(ORIGIN.node));
    let other_target = Recipient::Instance(4);
    let retargeted = Custody {
        recipient: other_target,
        ..custody(Operation::Send)
    };
    assert_eq!(
        eligible(
            Some(CONTEXT),
            ORIGIN,
            retargeted,
            other_target,
            &[node_grant],
            &[]
        ),
        Decision::Denied
    );
    let other_origin = VerifiedOrigin { node: 8, ..ORIGIN };
    let reassigned = Custody {
        node: other_origin.node,
        ..custody(Operation::Send)
    };
    assert_eq!(
        eligible(
            Some(CONTEXT),
            other_origin,
            reassigned,
            TARGET,
            &[send_grant(Subject::Node(ORIGIN.node))],
            &[]
        ),
        Decision::Denied
    );

    let correlation = [Correlation {
        id: 10,
        replier_node: ORIGIN.node,
        replier: ORIGIN.principal,
        return_target: TARGET,
    }];
    let reply_grant = |recipient| Grant {
        subject: Subject::Owner(ORIGIN.owner),
        verb: Verb::Reply,
        recipient,
    };
    let reply = custody(Operation::Reply { correlation: 10 });
    let retargeted = Custody {
        recipient: other_target,
        ..reply
    };
    assert_eq!(
        eligible(
            Some(CONTEXT),
            ORIGIN,
            retargeted,
            other_target,
            &[reply_grant(other_target)],
            &correlation
        ),
        Decision::Denied
    );
    let reassigned = Custody {
        node: other_origin.node,
        ..reply
    };
    assert_eq!(
        eligible(
            Some(CONTEXT),
            other_origin,
            reassigned,
            TARGET,
            &[reply_grant(TARGET)],
            &correlation
        ),
        Decision::Denied
    );
    let other_principal = VerifiedOrigin {
        principal: Principal::Session(3),
        ..ORIGIN
    };
    let reassigned = Custody {
        principal: other_principal.principal,
        ..reply
    };
    assert_eq!(
        eligible(
            Some(CONTEXT),
            other_principal,
            reassigned,
            TARGET,
            &[reply_grant(TARGET)],
            &correlation
        ),
        Decision::Denied
    );
}

#[test]
fn verified_same_store_restart_retains_queue_and_context() {
    let original = StoreFixture {
        installed: Some(CONTEXT),
        queue: vec![custody(Operation::Send)],
    };
    let bytes = serde_json::to_vec(&original).unwrap();
    let reopened: StoreFixture = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(reopened, original);
    assert_eq!(
        eligible(
            reopened.installed,
            ORIGIN,
            reopened.queue[0],
            TARGET,
            &[send_grant(Subject::Node(2))],
            &[]
        ),
        Decision::Eligible
    );
}

#[test]
fn already_fenced_restore_issues_fresh_context_and_denies_old_custody() {
    let closed = StoreFixture {
        installed: None,
        queue: vec![custody(Operation::Send)],
    };
    let grants = [send_grant(Subject::Node(2))];
    assert_eq!(
        eligible(
            closed.installed,
            ORIGIN,
            closed.queue[0],
            TARGET,
            &grants,
            &[]
        ),
        Decision::Unconfirmed
    );
    let restored = closed.after_fenced_restore(FencedRestoreFixture { fresh_restore: 2 });
    let current = restored.installed.unwrap();
    assert_ne!(current.restore, CONTEXT.restore);
    assert_eq!(
        eligible(
            restored.installed,
            ORIGIN,
            restored.queue[0],
            TARGET,
            &grants,
            &[]
        ),
        Decision::Denied
    );
    let fresh = Custody {
        id: 10,
        context: current,
        ..custody(Operation::Send)
    };
    assert_eq!(
        eligible(restored.installed, ORIGIN, fresh, TARGET, &grants, &[]),
        Decision::Eligible
    );
}
