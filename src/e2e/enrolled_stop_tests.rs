//! Synthetic l09g vertical slice. Existing federation enrollment authenticates the
//! key records. Dedicated endpoint keys protect one private request and receipt.
use super::{
    suite::{self, EnvelopeKind, SecretKeyBytes, SUITE_IDS},
    transcript::{CustodyMode, RecordPayload, Transcript, RECORD_DOMAIN, TRANSCRIPT_PROTOCOL},
};
use crate::fed::{self, PeersMap};
use coset::{iana, CoseSign1, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable};
use ring::{
    rand::SystemRandom,
    signature::{
        EcdsaKeyPair, Ed25519KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
        ECDSA_P256_SHA256_FIXED_SIGNING, ED25519,
    },
};
use rustls::pki_types::{CertificateDer, UnixTime};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use zeroize::Zeroizing;

const COLLECTOR: &str = "operator.collector";
const LEAF: &str = "worker.leaf";
const COLLECTOR_URI: &str = "spiffe://fixture.test/host/collector/user/operator";
const LEAF_URI: &str = "spiffe://fixture.test/host/leaf/user/worker";
const RECORD_AAD: &[u8] = b"xmsg-e2e-record/1";
const ENDPOINT: &str = "endpoint";
const MAX_RECORD: usize = 8192;
const MAX_CIPHERTEXT: usize = 4096;
const LIFETIME: i64 = 30;

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Anchor,
    Identity,
    Record,
    Stale,
    KeyReuse,
    Route,
    Envelope,
}

struct EndpointKeys {
    kem: SecretKeyBytes,
    signing: Zeroizing<Vec<u8>>,
}

fn endpoint(
    chain: Vec<Vec<u8>>,
    uri: &str,
    generation: u64,
    now: i64,
) -> (EndpointKeys, RecordPayload) {
    let (kem, kem_pk) = suite::generate_keypair().unwrap();
    let (signing, sig_pk) = suite::generate_signing_keypair().unwrap();
    (
        EndpointKeys { kem, signing },
        RecordPayload {
            domain: RECORD_DOMAIN.into(),
            identity: uri.into(),
            gen: generation,
            kem_pk,
            kem_kid: suite::kid_for_key(&kem_pk),
            sig_pk,
            sig_kid: suite::kid_for_key(&sig_pk),
            custody: CustodyMode::Ephemeral,
            max_residence: 0,
            issued_at: now - 1,
            expires_at: now + 60,
            delegations: vec![],
            cert_chain: chain,
        },
    )
}

fn certify_record(record: &RecordPayload, identity_key: &rcgen::KeyPair) -> Vec<u8> {
    let der = Zeroizing::new(identity_key.serialize_der());
    let payload = record.encode().unwrap();
    let cose = if identity_key.algorithm() == &rcgen::PKCS_ED25519 {
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).unwrap();
        CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(iana::Algorithm::Ed25519)
                    .build(),
            )
            .payload(payload)
            .create_signature(RECORD_AAD, |data| key.sign(data).as_ref().to_vec())
            .build()
    } else {
        assert_eq!(identity_key.algorithm(), &rcgen::PKCS_ECDSA_P256_SHA256);
        let rng = SystemRandom::new();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng).unwrap();
        CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(iana::Algorithm::ES256)
                    .build(),
            )
            .payload(payload)
            .create_signature(RECORD_AAD, |data| {
                key.sign(&rng, data).unwrap().as_ref().to_vec()
            })
            .build()
    };
    cose.to_tagged_vec().unwrap()
}

// The trust lookup and identity come from the endpoint's current, local peers
// map. The retrieval location and the record itself supply neither.
#[derive(Debug)]
struct VerifiedRecord(RecordPayload);

fn verify_record(
    wire: &[u8],
    enrolled: &PeersMap,
    name: &str,
    minimum_generation: u64,
    now: i64,
) -> Result<VerifiedRecord, Refusal> {
    let peer = enrolled.get_peer_config(name).ok_or(Refusal::Anchor)?;
    let anchors = enrolled.get_ca_anchors(&peer.name).ok_or(Refusal::Anchor)?;
    let Some([uri]) = peer.identities.as_deref() else {
        return Err(Refusal::Identity);
    };
    if wire.len() > MAX_RECORD {
        return Err(Refusal::Record);
    }
    let cose = CoseSign1::from_tagged_slice(wire).map_err(|_| Refusal::Record)?;
    if !cose.unprotected.is_empty() {
        return Err(Refusal::Record);
    }
    let payload = cose.payload.as_deref().ok_or(Refusal::Record)?;
    let record = RecordPayload::decode(payload).map_err(|_| Refusal::Record)?;
    let Some((leaf, chain)) = record.cert_chain.split_first() else {
        return Err(Refusal::Record);
    };
    let cert = CertificateDer::from(leaf.as_slice());
    let chain: Vec<_> = chain
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let unix_time = UnixTime::since_unix_epoch(Duration::from_secs(
        now.try_into().map_err(|_| Refusal::Stale)?,
    ));
    enrolled
        .check_certificate_deny(&cert)
        .map_err(|_| Refusal::Anchor)?;
    fed::verify_cert_chain(
        &cert,
        &chain,
        anchors,
        unix_time,
        webpki::KeyUsage::client_auth(),
    )
    .map_err(|_| Refusal::Anchor)?;
    if fed::extract_uri_sans(leaf)
        .map_err(|_| Refusal::Identity)?
        .as_slice()
        != [uri.as_str()]
        || &record.identity != uri
    {
        return Err(Refusal::Identity);
    }
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf).map_err(|_| Refusal::Record)?;
    let tls_key = parsed.public_key().subject_public_key.data.as_ref();
    let (algorithm, verifier): (_, &dyn ring::signature::VerificationAlgorithm) = match parsed
        .public_key()
        .algorithm
        .algorithm
        .to_id_string()
        .as_str()
    {
        "1.3.101.112" => (iana::Algorithm::Ed25519, &ED25519),
        "1.2.840.10045.2.1" => (iana::Algorithm::ES256, &ECDSA_P256_SHA256_FIXED),
        _ => return Err(Refusal::Record),
    };
    if cose.protected.header != HeaderBuilder::new().algorithm(algorithm).build() {
        return Err(Refusal::Record);
    }
    UnparsedPublicKey::new(verifier, tls_key)
        .verify(&cose.tbs_data(RECORD_AAD), &cose.signature)
        .map_err(|_| Refusal::Record)?;
    if tls_key == record.sig_pk || tls_key == record.kem_pk || record.sig_pk == record.kem_pk {
        return Err(Refusal::KeyReuse);
    }
    if record.gen == 0
        || record.gen < minimum_generation
        || record.issued_at > now
        || record.expires_at <= now
        || !record.delegations.is_empty()
    {
        return Err(Refusal::Stale);
    }
    Ok(VerifiedRecord(record))
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Body {
    Stop {
        request_id: String,
        issuer: String,
        subject: String,
        session: String,
        generation: u64,
    },
    Receipt {
        request_id: String,
        admitted: bool,
    },
}

struct Sealed {
    transcript: Vec<u8>,
    enc: Vec<u8>,
    ciphertext: Vec<u8>,
    signature: Vec<u8>,
}

fn seal(
    keys: &EndpointKeys,
    VerifiedRecord(sender): &VerifiedRecord,
    VerifiedRecord(recipient): &VerifiedRecord,
    body: &Body,
    now: i64,
) -> Sealed {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    // The public transcript describes a generic endpoint message. The action,
    // actor, execution and request ID live only in the encrypted body.
    let transcript = Transcript {
        protocol: TRANSCRIPT_PROTOCOL,
        kind: EnvelopeKind::Message,
        suite: SUITE_IDS,
        sender: sender.identity.clone(),
        recipient: recipient.identity.clone(),
        target_ref: ENDPOINT.into(),
        message_id: hex::encode(nonce),
        in_reply_to: None,
        sender_sig_kid: sender.sig_kid,
        sender_gen: sender.gen,
        recipient_kem_kid: recipient.kem_kid,
        created_at: now,
        expires_at: now + LIFETIME,
        refs_digest: [0; 32],
        status_attempt_digest: None,
    }
    .encode()
    .unwrap();
    let bytes = serde_json::to_vec(body).unwrap();
    let (enc, ciphertext) = suite::seal(
        &recipient.kem_pk,
        EnvelopeKind::Message,
        &transcript,
        &bytes,
    )
    .unwrap();
    let signature = suite::sign_envelope(&keys.signing, &transcript, &enc, &ciphertext).unwrap();
    Sealed {
        transcript,
        enc,
        ciphertext,
        signature,
    }
}

fn bounded_route(sealed: &Sealed, now: i64) -> Result<Transcript, Refusal> {
    if sealed.transcript.len() > 1024
        || sealed.ciphertext.len() > MAX_CIPHERTEXT
        || sealed.enc.len() != 32
        || sealed.signature.len() != 64
    {
        return Err(Refusal::Route);
    }
    let route = Transcript::decode(&sealed.transcript).map_err(|_| Refusal::Route)?;
    if route.kind != EnvelopeKind::Message
        || route.target_ref != ENDPOINT
        || route.in_reply_to.is_some()
        || route.refs_digest != [0; 32]
        || route.message_id.len() != 32
        || !route
            .message_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || route.created_at > now
        || !(now + 1..=now + LIFETIME).contains(&route.expires_at)
        || route.expires_at > route.created_at.saturating_add(LIFETIME)
    {
        return Err(Refusal::Route);
    }
    Ok(route)
}

fn forward_at_hub(sealed: Sealed, from: &str, to: &str, now: i64) -> Result<Sealed, Refusal> {
    let route = bounded_route(&sealed, now)?;
    if route.sender != from || route.recipient != to {
        return Err(Refusal::Route);
    }
    Ok(sealed)
}

fn open(
    sealed: &Sealed,
    recipient_keys: &EndpointKeys,
    VerifiedRecord(sender): &VerifiedRecord,
    VerifiedRecord(recipient): &VerifiedRecord,
    now: i64,
) -> Result<Body, Refusal> {
    let route = bounded_route(sealed, now)?;
    if route.sender != sender.identity
        || route.recipient != recipient.identity
        || route.sender_gen != sender.gen
        || route.sender_sig_kid != sender.sig_kid
        || route.recipient_kem_kid != recipient.kem_kid
        || sender.expires_at <= now
        || recipient.expires_at <= now
    {
        return Err(Refusal::Identity);
    }
    suite::verify_envelope(
        &sender.sig_pk,
        &sealed.transcript,
        &sealed.enc,
        &sealed.ciphertext,
        &sealed.signature,
    )
    .map_err(|_| Refusal::Envelope)?;
    let bytes = suite::open(
        &recipient_keys.kem,
        &sealed.enc,
        route.kind,
        &sealed.transcript,
        &sealed.ciphertext,
    )
    .map_err(|_| Refusal::Envelope)?;
    serde_json::from_slice(&bytes).map_err(|_| Refusal::Envelope)
}

fn enrolled_ca() -> rcgen::CertifiedIssuer<'static, rcgen::KeyPair> {
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate().unwrap()).unwrap()
}

fn identity_leaf(
    issuer: &rcgen::CertifiedIssuer<'_, rcgen::KeyPair>,
    uri: &str,
    algorithm: &'static rcgen::SignatureAlgorithm,
) -> (rcgen::KeyPair, Vec<Vec<u8>>) {
    let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
    let mut params = rcgen::CertificateParams::default();
    params
        .subject_alt_names
        .push(rcgen::SanType::URI(uri.try_into().unwrap()));
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let leaf = params.signed_by(&key, issuer).unwrap();
    (key, vec![leaf.der().to_vec()])
}

fn enrollment(directory: &tempfile::TempDir, root: &str) -> PeersMap {
    let ca_file = directory.path().join("enrolled-ca.pem");
    std::fs::write(&ca_file, root).unwrap();
    PeersMap::load_from_json(
        &serde_json::json!({
            COLLECTOR: {"address":"127.0.0.1:1", "ca":ca_file, "identities":[COLLECTOR_URI], "allow":["observe"]},
            LEAF: {"address":"127.0.0.1:1", "ca":ca_file, "identities":[LEAF_URI], "allow":["observe"]},
        })
        .to_string(),
    )
    .unwrap()
}

const NOW: i64 = 1_700_000_000;

#[test]
fn enrolled_stop_round_trip_keeps_actor_and_execution_off_the_hub() {
    let collector_dir = tempfile::tempdir().unwrap();
    let leaf_dir = tempfile::tempdir().unwrap();
    let ca = enrolled_ca();
    let collector_enrollment = enrollment(&collector_dir, &ca.pem());
    let leaf_enrollment = enrollment(&leaf_dir, &ca.pem());
    let (collector_tls, collector_chain) =
        identity_leaf(&ca, COLLECTOR_URI, &rcgen::PKCS_ECDSA_P256_SHA256);
    let (leaf_tls, leaf_chain) = identity_leaf(&ca, LEAF_URI, &rcgen::PKCS_ECDSA_P256_SHA256);
    let (collector_keys, collector_payload) = endpoint(collector_chain, COLLECTOR_URI, 2, NOW);
    let (leaf_keys, leaf_payload) = endpoint(leaf_chain, LEAF_URI, 1, NOW);
    // The fixture directory is untrusted. Each endpoint selects its peer and
    // checks the returned certificate using its own enrollment.
    let directory = std::collections::BTreeMap::from([
        (
            COLLECTOR,
            certify_record(&collector_payload, &collector_tls),
        ),
        (LEAF, certify_record(&leaf_payload, &leaf_tls)),
    ]);
    let collector_wire = &directory[COLLECTOR];
    let leaf_wire = &directory[LEAF];
    let collector = verify_record(collector_wire, &leaf_enrollment, COLLECTOR, 2, NOW).unwrap();
    let leaf = verify_record(leaf_wire, &collector_enrollment, LEAF, 1, NOW).unwrap();

    let stop = Body::Stop {
        request_id: "private-request-canary".into(),
        issuer: "https://actor-issuer.fixture".into(),
        subject: "private-actor-canary".into(),
        session: "private-execution-canary".into(),
        generation: 7,
    };
    let sealed = seal(&collector_keys, &collector, &leaf, &stop, NOW);
    let forwarded = forward_at_hub(sealed, COLLECTOR_URI, LEAF_URI, NOW).unwrap();
    let raw_at_hub = [
        forwarded.transcript.as_slice(),
        forwarded.enc.as_slice(),
        forwarded.ciphertext.as_slice(),
        forwarded.signature.as_slice(),
    ]
    .concat();
    let plaintext = serde_json::to_vec(&stop).unwrap();
    for canary in [
        b"private-request-canary".as_slice(),
        b"private-actor-canary",
        b"private-execution-canary",
        b"actor-issuer",
        br#""type":"stop""#,
    ] {
        assert!(plaintext.windows(canary.len()).any(|slice| slice == canary));
        assert!(!raw_at_hub
            .windows(canary.len())
            .any(|slice| slice == canary));
    }
    // Re-read the source enrollment at the leaf before accepting its request.
    let receive = |current: &PeersMap| {
        let collector = verify_record(collector_wire, current, COLLECTOR, 2, NOW)?;
        open(&forwarded, &leaf_keys, &collector, &leaf, NOW)
    };
    assert_eq!(receive(&PeersMap::default()), Err(Refusal::Anchor));
    let body = receive(&leaf_enrollment).unwrap();
    assert_eq!(body, stop);
    let Body::Stop { request_id, .. } = body else {
        panic!("expected Stop")
    };
    let receipt = Body::Receipt {
        request_id,
        admitted: true,
    };
    let sealed = seal(&leaf_keys, &leaf, &collector, &receipt, NOW);
    let forwarded = forward_at_hub(sealed, LEAF_URI, COLLECTOR_URI, NOW).unwrap();
    let leaf = verify_record(leaf_wire, &collector_enrollment, LEAF, 1, NOW).unwrap();
    assert_eq!(
        open(&forwarded, &collector_keys, &leaf, &collector, NOW).unwrap(),
        receipt
    );
}

#[test]
fn enrolled_stop_refuses_unanchored_wrong_identity_and_stale_records() {
    let dir = tempfile::tempdir().unwrap();
    let ca = enrolled_ca();
    let enrolled = enrollment(&dir, &ca.pem());
    let other_ca = enrolled_ca();
    let (tls, chain) = identity_leaf(&ca, COLLECTOR_URI, &rcgen::PKCS_ECDSA_P256_SHA256);
    let (_, record) = endpoint(chain, COLLECTOR_URI, 1, NOW);
    let wire = certify_record(&record, &tls);
    assert!(verify_record(&wire, &enrolled, COLLECTOR, 1, NOW).is_ok());
    assert_eq!(
        verify_record(&wire, &PeersMap::default(), COLLECTOR, 1, NOW).unwrap_err(),
        Refusal::Anchor
    );
    assert_eq!(
        verify_record(&wire, &enrolled, COLLECTOR, 2, NOW).unwrap_err(),
        Refusal::Stale
    );
    assert_eq!(
        verify_record(&wire, &enrolled, COLLECTOR, 1, NOW + 60).unwrap_err(),
        Refusal::Stale
    );

    let (foreign_tls, foreign_chain) =
        identity_leaf(&other_ca, COLLECTOR_URI, &rcgen::PKCS_ECDSA_P256_SHA256);
    let (_, foreign) = endpoint(foreign_chain, COLLECTOR_URI, 1, NOW);
    let foreign_wire = certify_record(&foreign, &foreign_tls);
    assert_eq!(
        verify_record(&foreign_wire, &enrolled, COLLECTOR, 1, NOW).unwrap_err(),
        Refusal::Anchor
    );

    let (wrong_tls, wrong_chain) = identity_leaf(&ca, LEAF_URI, &rcgen::PKCS_ECDSA_P256_SHA256);
    let (_, wrong) = endpoint(wrong_chain, COLLECTOR_URI, 1, NOW);
    let wrong_wire = certify_record(&wrong, &wrong_tls);
    assert_eq!(
        verify_record(&wrong_wire, &enrolled, COLLECTOR, 1, NOW).unwrap_err(),
        Refusal::Identity
    );
}

#[test]
fn enrolled_stop_refuses_tls_application_key_reuse_and_hub_changes() {
    let dir = tempfile::tempdir().unwrap();
    let ca = enrolled_ca();
    let enrolled = enrollment(&dir, &ca.pem());
    let (tls, chain) = identity_leaf(&ca, COLLECTOR_URI, &rcgen::PKCS_ED25519);
    let (keys, payload) = endpoint(chain, COLLECTOR_URI, 1, NOW);
    let wire = certify_record(&payload, &tls);
    let collector = verify_record(&wire, &enrolled, COLLECTOR, 1, NOW).unwrap();
    let tls_public: [u8; 32] = tls.public_key_raw().try_into().unwrap();
    for replace_signing_key in [true, false] {
        let mut reused = payload.clone();
        if replace_signing_key {
            reused.sig_pk = tls_public;
            reused.sig_kid = suite::kid_for_key(&tls_public);
        } else {
            reused.kem_pk = tls_public;
            reused.kem_kid = suite::kid_for_key(&tls_public);
        }
        let reuse = certify_record(&reused, &tls);
        assert_eq!(
            verify_record(&reuse, &enrolled, COLLECTOR, 1, NOW).unwrap_err(),
            Refusal::KeyReuse
        );
    }

    let (leaf_tls, leaf_chain) = identity_leaf(&ca, LEAF_URI, &rcgen::PKCS_ECDSA_P256_SHA256);
    let (leaf_keys, leaf_payload) = endpoint(leaf_chain, LEAF_URI, 1, NOW);
    let leaf = verify_record(
        &certify_record(&leaf_payload, &leaf_tls),
        &enrolled,
        LEAF,
        1,
        NOW,
    )
    .unwrap();
    let (hub_keys, _) = endpoint(vec![], "spiffe://fixture.test/host/hub/user/router", 1, NOW);
    let stop = Body::Stop {
        request_id: "stop-fixture".into(),
        issuer: "https://issuer.fixture".into(),
        subject: "operator".into(),
        session: "session-1".into(),
        generation: 1,
    };
    let relabelled = seal(&hub_keys, &collector, &leaf, &stop, NOW);
    assert_eq!(
        open(&relabelled, &leaf_keys, &collector, &leaf, NOW),
        Err(Refusal::Envelope)
    );
    let mut tampered = seal(&keys, &collector, &leaf, &stop, NOW);
    tampered.ciphertext[0] ^= 1;
    assert_eq!(
        open(&tampered, &leaf_keys, &collector, &leaf, NOW),
        Err(Refusal::Envelope)
    );
    assert!(matches!(
        forward_at_hub(tampered, COLLECTOR_URI, COLLECTOR_URI, NOW),
        Err(Refusal::Route)
    ));
}
