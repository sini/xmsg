//! In-process federation topology. The Stop wire image is a 64-byte P-256 signature
//! followed by the exact signed UTF-8 JSON. The fixture hub forwards it without parsing.
use super::*;
use crate::protocol::{Action, ControlRequest};
use ring::{
    rand::SystemRandom,
    signature::{
        EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
        ECDSA_P256_SHA256_FIXED_SIGNING,
    },
};
use serde::{Deserialize, Serialize};

const DOMAIN: &str = "xmsg.fed.executor.stop.v1";
const DESTINATION: &str = "leaf.fixture";
const HUB: &str = "hub.fixture";
const ISSUER: &str = "https://issuer.fixture";
const MAX_PAYLOAD: usize = 4096;
const MAX_AGE_MS: i64 = 10_000;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StopPayload {
    domain: String,
    origin: String,
    destination: String,
    issuer: String,
    subject: String,
    requested_at: i64,
    request: ControlRequest,
}

const SIGNATURE_BYTES: usize = 64;

impl StopPayload {
    fn fixture(subject: &str, request_id: &str) -> Self {
        Self {
            domain: DOMAIN.into(),
            origin: PEER.into(),
            destination: DESTINATION.into(),
            issuer: ISSUER.into(),
            subject: subject.into(),
            requested_at: NOW * 1000,
            request: serde_json::from_value(json!({
                "version": 1, "request_id": request_id, "verb": "stop",
                "target": {"kind": "execution", "session_id": "session-1", "generation": 1},
                "args": {}, "deadline": null
            }))
            .unwrap(),
        }
    }

    fn sign(&self, key: &EcdsaKeyPair) -> Vec<u8> {
        let payload = serde_json::to_vec(self).unwrap();
        let signature = key.sign(&SystemRandom::new(), &payload).unwrap();
        [signature.as_ref(), &payload].concat()
    }
}

fn keypair() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap()
}

struct Leaf<'a> {
    // Raw P-256 point from the leaf's existing enrollment for this route's source.
    origin_key: &'a [u8],
    executor: &'a ControlService,
}

impl Leaf<'_> {
    fn receive(&self, envelope: &[u8], now_ms: i64) -> Option<Value> {
        let (signature, payload) = envelope.split_at_checked(SIGNATURE_BYTES)?;
        if payload.len() > MAX_PAYLOAD {
            return None;
        }
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, self.origin_key)
            .verify(payload, signature)
            .ok()?;
        let payload: StopPayload = serde_json::from_slice(payload).ok()?;
        if payload.domain != DOMAIN
            || payload.origin != PEER
            || payload.destination != DESTINATION
            || !matches!(payload.request.action, Action::Stop(_))
            || !matches!(payload.request.target, Some(Target::Execution { .. }))
            || payload.issuer.is_empty()
            || payload.subject.is_empty()
            || payload.issuer.contains('#')
            || payload.subject.contains('#')
            || !(now_ms.saturating_sub(MAX_AGE_MS)..=now_ms).contains(&payload.requested_at)
        {
            return None;
        }
        let principal = format!(
            "remote:{}/{}#{}",
            payload.origin, payload.issuer, payload.subject
        );
        Some(call(
            self.executor,
            json!({"request": payload.request, "remote": {
                "principal": principal, "peer": payload.origin, "requested_at": payload.requested_at,
            }}),
        ))
    }
}

fn forward_at_hub(envelope: Vec<u8>) -> Vec<u8> {
    envelope
}

fn establish(executor: &ControlService, fixture: &mut Fixture) {
    assert_eq!(
        state(&as_owner(executor, dispatch_request("owner-dispatch"))),
        "allowed"
    );
    start_turn(fixture, executor);
}

fn effect(
    executor: &ControlService,
    request_id: &str,
) -> (
    String,
    Result<crate::execution::ExecutionIdentity, ErrorCode>,
) {
    let mut journal = executor.journal.lock().unwrap();
    let (admission, principal) = journal
        .db
        .query_row(
            "SELECT id,principal FROM admissions WHERE request_id=?1",
            [request_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    (principal, journal.authorize_stop(admission, NOW))
}

fn leaf<'a>(executor: &'a ControlService, origin: &'a EcdsaKeyPair) -> Leaf<'a> {
    Leaf {
        origin_key: origin.public_key().as_ref(),
        executor,
    }
}

#[test]
fn relay_stop_same_owner_matches_direct() {
    let mut direct_fixture = base();
    let mut routed_fixture = base();
    // Existing target policy already maps this signed-in owner to an exact remote principal.
    let owner_grant = || vec![grant(REMOTE, Verb::Stop, GrantTarget::NodeSessions {})];
    let direct = service(&configuration(&direct_fixture, true, owner_grant()));
    let routed = service(&configuration(&routed_fixture, true, owner_grant()));
    establish(&direct, &mut direct_fixture);
    establish(&routed, &mut routed_fixture);
    let origin = keypair();
    let mut payload = StopPayload::fixture("subject-1", "owner-stop");
    let direct_reply = as_remote(&direct, serde_json::to_value(&payload.request).unwrap());
    let leaf = leaf(&routed, &origin);
    let wire = forward_at_hub(payload.sign(&origin));
    let routed_reply = leaf.receive(&wire, NOW * 1000).unwrap();
    let replay = leaf.receive(&wire, NOW * 1000).unwrap();
    assert_eq!(replay["result"]["replayed"], true);
    assert_eq!(
        replay["result"]["receipt"],
        routed_reply["result"]["receipt"]
    );

    payload.request.target = Some(Target::Execution {
        session_id: "session-1".into(),
        generation: 2,
    });
    let changed_generation = [
        &wire[..SIGNATURE_BYTES],
        &serde_json::to_vec(&payload).unwrap(),
    ]
    .concat();
    assert!(leaf.receive(&changed_generation, NOW * 1000).is_none());
    assert_eq!(state(&direct_reply), "allowed");
    assert_eq!(state(&routed_reply), state(&direct_reply));
    for service in [&direct, &routed] {
        let (principal, outcome) = effect(service, "owner-stop");
        assert_eq!(principal, REMOTE);
        let execution = outcome.unwrap();
        assert_eq!(execution.session_id, "session-1");
        assert_eq!(execution.generation, 1);
        assert_eq!(stop_effects(service), 1);
    }
}

#[test]
fn relay_stop_existing_delegate_preserves_actor() {
    let mut fixture = base();
    let mut config = configuration(
        &fixture,
        true,
        vec![grant(
            OTHER_REMOTE,
            Verb::Stop,
            GrantTarget::Session {
                session_id: "session-1".into(),
                generation: 1,
            },
        )],
    );
    let executor = service(&config);
    establish(&executor, &mut fixture);
    let origin = keypair();
    let delivered =
        forward_at_hub(StopPayload::fixture("subject-2", "delegate-stop").sign(&origin));
    let queued = forward_at_hub(StopPayload::fixture("subject-2", "delegate-queued").sign(&origin));
    let waiting_effect =
        forward_at_hub(StopPayload::fixture("subject-2", "delegate-waiting-effect").sign(&origin));
    let leaf = self::leaf(&executor, &origin);
    assert_eq!(
        state(&leaf.receive(&delivered, NOW * 1000).unwrap()),
        "allowed"
    );
    assert_eq!(
        state(&leaf.receive(&waiting_effect, NOW * 1000).unwrap()),
        "allowed"
    );
    let (principal, outcome) = effect(&executor, "delegate-stop");
    assert_eq!(principal, OTHER_REMOTE);
    assert_eq!(outcome.unwrap().generation, 1);
    let audited: String = executor
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT principal FROM audit WHERE request_id='delegate-stop' ORDER BY id LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(audited, OTHER_REMOTE);

    // Exercise the normal configuration revision path with the same database and enrollment.
    drop(executor);
    config.control.revision += 1;
    config
        .control
        .grants
        .retain(|g| g.principal != OTHER_REMOTE);
    let executor = service(&config);
    let reply = self::leaf(&executor, &origin)
        .receive(&queued, NOW * 1000)
        .unwrap();
    assert_eq!(refusal(&reply).as_deref(), Some("grant_denied"));
    assert_eq!(
        effect(&executor, "delegate-waiting-effect").1,
        Err(ErrorCode::GrantDenied)
    );
    assert_eq!(stop_effects(&executor), 1);
}

fn stop_effects(executor: &ControlService) -> i64 {
    executor
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT count(*) FROM execution_effects WHERE operation='stop'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn relay_stop_ungranted_actor_has_no_effect() {
    let mut fixture = base();
    let executor = service(&configuration(
        &fixture,
        true,
        vec![grant(REMOTE, Verb::Stop, GrantTarget::NodeSessions {})],
    ));
    establish(&executor, &mut fixture);
    let origin = keypair();
    let leaf = leaf(&executor, &origin);
    let reply = leaf
        .receive(
            &forward_at_hub(StopPayload::fixture("subject-2", "ungranted").sign(&origin)),
            NOW * 1000,
        )
        .unwrap();
    assert_eq!(refusal(&reply).as_deref(), Some("grant_denied"));
    assert_eq!(stop_effects(&executor), 0);
}

#[test]
fn relay_stop_rejects_wrong_signer_destination_operation_and_age() {
    let fixture = base();
    let executor = service(&configuration(&fixture, true, vec![]));
    let origin = keypair();
    let hub = keypair();
    let leaf = leaf(&executor, &origin);
    let at = NOW * 1000;

    let mut payload = StopPayload::fixture("subject-1", "rejected");
    let hub_substitution = payload.sign(&hub);
    payload.origin = HUB.into();
    let wrong_origin = payload.sign(&origin);
    payload.origin = PEER.into();
    let mut tampered = payload.sign(&origin);
    tampered.push(b' ');
    payload.destination = HUB.into();
    let wrong_destination = payload.sign(&origin);
    payload.destination = DESTINATION.into();
    payload.request = serde_json::from_value(list_request("rejected")).unwrap();
    let wrong_operation = payload.sign(&origin);
    let expired = StopPayload::fixture("subject-1", "expired").sign(&origin);

    for (label, envelope, now) in [
        ("relay signature in place of origin", hub_substitution, at),
        ("wrong origin", wrong_origin, at),
        ("tampered bytes", tampered, at),
        ("wrong destination", wrong_destination, at),
        ("wrong operation", wrong_operation, at),
        ("expired", expired, at + MAX_AGE_MS + 1),
    ] {
        assert!(
            leaf.receive(&forward_at_hub(envelope), now).is_none(),
            "{label}"
        );
    }
    let admissions: i64 = executor
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT count(*) FROM admissions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(admissions, 0);
    assert_eq!(stop_effects(&executor), 0);
}
