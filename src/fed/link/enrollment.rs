//! Public records are scoped to one authorized correspondent. Only the endpoint
//! holds the matching private key material.
use super::*;
use crate::e2e::suite::SecretKeyBytes;
use crate::e2e::transcript::{CustodyMode, RecordPayload, RECORD_DOMAIN};
use crate::pairing::ceremony;
use crate::pairing::store::endpoints;
use coset::{iana, CoseSign1, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable};
use ring::{
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair, UnparsedPublicKey},
};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use wire::KeyPublication;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Keys {
    directory: PathBuf,
    remote: String,
}

pub(super) struct Active {
    pub local: RecordPayload,
    pub remote: RecordPayload,
    pub signing: Zeroizing<Vec<u8>>,
    pub decryption: SecretKeyBytes,
}

fn aad(p: &KeyPublication) -> Vec<u8> {
    let mut out = b"xmsg-e2e-record/1/link\0".to_vec();
    for value in [&p.origin, &p.destination] {
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    out.extend_from_slice(&p.revoked_through.to_be_bytes());
    out.extend_from_slice(&p.nonce);
    out
}

fn identity(cert: &[u8]) -> Result<String, Status> {
    match extract_uri_sans(cert).map_err(|_| denied())?.as_slice() {
        [] => canonical(cert),
        [uri] => Ok(uri.clone()),
        _ => Err(denied()),
    }
}

fn sign(state: &FedState, p: &mut KeyPublication, record: &RecordPayload) -> Result<(), Status> {
    let key = Zeroizing::new(state.key_der());
    let payload = record.encode().map_err(|_| denied())?;
    let builder = CoseSign1Builder::new().payload(payload);
    let rng = SystemRandom::new();
    let cose = if let Ok(pair) = ceremony::ed25519_keypair_from_der(&key, &record.cert_chain[0]) {
        builder
            .protected(
                HeaderBuilder::new()
                    .algorithm(iana::Algorithm::Ed25519)
                    .build(),
            )
            .create_signature(&aad(p), |data| pair.sign(data).as_ref().to_vec())
            .build()
    } else {
        let pair =
            EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &key, &rng)
                .map_err(|_| denied())?;
        builder
            .protected(
                HeaderBuilder::new()
                    .algorithm(iana::Algorithm::ES256)
                    .build(),
            )
            .try_create_signature(&aad(p), |data| {
                pair.sign(&rng, data).map(|s| s.as_ref().to_vec())
            })
            .map_err(|_| denied())?
            .build()
    };
    p.signed_record = cose.to_tagged_vec().map_err(|_| denied())?;
    Ok(())
}

fn check(state: &FedState, p: &KeyPublication, local: bool) -> Result<RecordPayload, Status> {
    if p.nonce.len() != 32 || p.signed_record.len() > 16384 {
        return Err(denied());
    }
    let cose = CoseSign1::from_tagged_slice(&p.signed_record).map_err(|_| denied())?;
    if !cose.unprotected.is_empty() {
        return Err(denied());
    }
    let record =
        RecordPayload::decode(cose.payload.as_deref().ok_or_else(denied)?).map_err(|_| denied())?;
    let leaf = record.cert_chain.first().ok_or_else(denied)?;
    let now = storage::now_epoch_secs();
    if record.identity != identity(leaf)?
        || canonical(leaf)? != p.origin
        || record.gen <= p.revoked_through
        || record.issued_at > now
        || record.expires_at <= now
        || !record.delegations.is_empty()
        || record.custody != CustodyMode::Ephemeral
        || record.max_residence != 0
    {
        return Err(denied());
    }
    if local {
        if state.cert_chain()[0].as_ref() != leaf {
            return Err(denied());
        }
    } else {
        enrolled(state, &record)?;
    }
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf).map_err(|_| denied())?;
    let tls_key = parsed.public_key().subject_public_key.data.as_ref();
    if tls_key == record.sig_pk
        || tls_key == record.kem_pk
        || record.sig_pk == record.kem_pk
        || record.expires_at > parsed.validity().not_after.timestamp()
    {
        return Err(denied());
    }
    let (algorithm, verifier): (_, &dyn signature::VerificationAlgorithm) = match parsed
        .public_key()
        .algorithm
        .algorithm
        .to_id_string()
        .as_str()
    {
        "1.3.101.112" => (iana::Algorithm::Ed25519, &signature::ED25519),
        "1.2.840.10045.2.1" => (iana::Algorithm::ES256, &signature::ECDSA_P256_SHA256_FIXED),
        _ => return Err(denied()),
    };
    if cose.protected.header != HeaderBuilder::new().algorithm(algorithm).build() {
        return Err(denied());
    }
    UnparsedPublicKey::new(verifier, tls_key)
        .verify(&cose.tbs_data(&aad(p)), &cose.signature)
        .map_err(|_| denied())?;
    Ok(record)
}

fn persist(state: &FedState, p: &KeyPublication, local: bool) -> Result<(), Status> {
    let record = check(state, p, local)?;
    let db = state.db.lock().map_err(|_| unavailable())?;
    endpoints::publish(
        &db,
        &p.origin,
        &p.destination,
        record.gen,
        p.revoked_through,
        &record.encode().map_err(|_| denied())?,
        &p.encode_to_vec(),
    )
    .map_err(|_| denied())
}

impl Keys {
    pub fn new(directory: PathBuf, remote: String) -> Self {
        Self { directory, remote }
    }

    fn pair(&self, state: &FedState, local: bool) -> Result<(String, String), Status> {
        let own = canonical(&state.cert_chain()[0])?;
        if self.remote == own {
            return Err(denied());
        }
        Ok(if local {
            (own, self.remote.clone())
        } else {
            (self.remote.clone(), own)
        })
    }

    fn load(
        &self,
        state: &FedState,
        local: bool,
        generation: Option<u64>,
    ) -> Result<(KeyPublication, RecordPayload), Status> {
        let (issuer, audience) = self.pair(state, local)?;
        let bytes = endpoints::load(
            &*state.db.lock().map_err(|_| unavailable())?,
            &issuer,
            &audience,
            generation,
        )
        .map_err(|_| denied())?;
        let p = KeyPublication::decode(bytes.as_slice()).map_err(|_| denied())?;
        if p.origin != issuer || p.destination != audience {
            return Err(denied());
        }
        let record = check(state, &p, local)?;
        if generation.is_some_and(|g| g != record.gen) {
            return Err(denied());
        }
        Ok((p, record))
    }

    /// Run once at the receiver (None), then on the outbound source (Some(hub)).
    pub async fn enroll(
        &self,
        state: &FedState,
        expires_at: i64,
        hub: Option<&str>,
    ) -> Result<(), Status> {
        let (origin, destination) = self.pair(state, true)?;
        approved(state, &destination)?;
        let existing = endpoints::current(
            &*state.db.lock().map_err(|_| unavailable())?,
            &origin,
            &destination,
        )
        .map_err(|_| unavailable())?;
        if existing.is_none() {
            self.rotate(state, expires_at)?;
        } else {
            self.load(state, true, None)?;
        }
        if let Some(route) = hub {
            self.synchronize(state, route).await?;
        }
        Ok(())
    }

    pub fn rotate(&self, state: &FedState, expires_at: i64) -> Result<u64, Status> {
        let (origin, destination) = self.pair(state, true)?;
        approved(state, &destination)?;
        let (high, floor) = endpoints::current(
            &*state.db.lock().map_err(|_| unavailable())?,
            &origin,
            &destination,
        )
        .map_err(|_| unavailable())?
        .unwrap_or_default();
        let (decryption, kem_pk) = suite::generate_keypair().map_err(|_| unavailable())?;
        let (signing, sig_pk) = suite::generate_signing_keypair().map_err(|_| unavailable())?;
        let chain = state.cert_chain();
        let record = RecordPayload {
            domain: RECORD_DOMAIN.into(),
            identity: identity(&chain[0])?,
            gen: high + 1,
            kem_pk,
            kem_kid: suite::kid_for_key(&kem_pk),
            sig_pk,
            sig_kid: suite::kid_for_key(&sig_pk),
            custody: CustodyMode::Ephemeral,
            max_residence: 0,
            issued_at: storage::now_epoch_secs(),
            expires_at,
            delegations: vec![],
            cert_chain: chain.iter().map(|c| c.to_vec()).collect(),
        };
        let mut p = KeyPublication {
            origin,
            destination,
            revoked_through: floor,
            nonce: vec![0; 32],
            signed_record: vec![],
        };
        sign(state, &mut p, &record)?;
        check(state, &p, true)?;
        crate::enroll_client::private_directory(&self.directory).map_err(|_| unavailable())?;
        let file = self.directory.join(hex::encode(record.sig_kid));
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&file)
            .map_err(|_| unavailable())?;
        out.write_all(decryption.as_bytes())
            .and_then(|_| out.write_all(&signing))
            .and_then(|_| out.sync_all())
            .map_err(|_| unavailable())?;
        std::fs::File::open(&self.directory)
            .and_then(|d| d.sync_all())
            .map_err(|_| unavailable())?;
        persist(state, &p, true)?;
        Ok(record.gen)
    }

    pub fn revoke_through(&self, state: &FedState, floor: u64) -> Result<(), Status> {
        let (mut p, record) = self.load(state, true, None)?;
        p.revoked_through = floor;
        sign(state, &mut p, &record)?;
        persist(state, &p, true)
    }

    pub(super) fn active(
        &self,
        state: &FedState,
        local: Option<u64>,
        remote: Option<u64>,
    ) -> Result<Active, Status> {
        let (_, local) = self.load(state, true, local)?;
        let (_, remote) = self.load(state, false, remote)?;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.directory.join(hex::encode(local.sig_kid)))
            .map_err(|_| denied())?;
        let mut decryption = SecretKeyBytes::new([0; 32]);
        let mut signing = Zeroizing::new(Vec::new());
        file.read_exact(&mut decryption.0[..])
            .and_then(|_| file.take(1024).read_to_end(&mut signing))
            .map_err(|_| denied())?;
        Ok(Active {
            local,
            remote,
            decryption,
            signing,
        })
    }

    fn publication(&self, state: &FedState, nonce: Vec<u8>) -> Result<KeyPublication, Status> {
        let (mut p, record) = self.load(state, true, None)?;
        p.nonce = nonce;
        sign(state, &mut p, &record)?;
        Ok(p)
    }

    fn accept(&self, state: &FedState, p: &KeyPublication) -> Result<(), Status> {
        if self.pair(state, false)? != (p.origin.clone(), p.destination.clone()) {
            return Err(denied());
        }
        approved(state, &p.origin)?;
        persist(state, p, false)
    }

    pub async fn synchronize(&self, state: &FedState, hub: &str) -> Result<(), Status> {
        let mut nonce = vec![0; 32];
        getrandom::fill(&mut nonce).map_err(|_| unavailable())?;
        let p = self.publication(state, nonce.clone())?;
        let reply = timeout(ATTEMPT, async {
            dial(state, hub).await?.exchange_keys(p).await
        })
        .await
        .map_err(|_| unavailable())??
        .into_inner();
        if reply.nonce != nonce {
            return Err(denied());
        }
        self.accept(state, &reply)
    }
}

fn approved(state: &FedState, remote: &str) -> Result<(), Status> {
    let peers = state.current_peers();
    let cfg = peers.get(remote).ok_or_else(denied)?;
    if peers.canonical_name(&cfg.name) != Some(remote)
        || !cfg.allow.iter().any(|v| v == "send")
        || cfg.from.is_some()
    {
        return Err(denied());
    }
    Ok(())
}

pub(super) async fn exchange(
    service: &Service,
    req: Request<KeyPublication>,
) -> Result<Reply<KeyPublication>, Status> {
    let _slot = service
        .slots
        .try_acquire()
        .map_err(|_| Status::resource_exhausted("link busy"))?;
    let peer = messaging::peer(&service.state, &req)?;
    let offer = req.into_inner();
    if offer.nonce.len() != 32 || offer.signed_record.len() > 16384 {
        return Err(denied());
    }
    match &service.role {
        Role::Hub { destination } => {
            let origin = authorize(&service.state, &peer, Operation::Forward)?;
            let peers = service.state.current_peers();
            let cfg = peers.get(destination).ok_or_else(denied)?;
            if origin != offer.origin
                || peers.canonical_name(&cfg.name) != Some(&offer.destination)
                || !cfg.allow.iter().any(|op| op == "send")
                || cfg.targets.is_some()
            {
                return Err(denied());
            }
            timeout(ATTEMPT, async {
                dial(&service.state, destination)
                    .await?
                    .exchange_keys(offer)
                    .await
            })
            .await
            .map_err(|_| unavailable())?
        }
        Role::Destination { .. } | Role::MultiHubDestination { .. } => {
            let Some((hubs, keys)) = service.role.destination() else {
                return Err(denied());
            };
            let hop_name = authorize(&service.state, &peer, Operation::Relayed)?;
            if !hubs.iter().any(|h| h == &hop_name) {
                return Err(denied());
            }
            keys.accept(&service.state, &offer)?;
            Ok(Reply::new(keys.publication(&service.state, offer.nonce)?))
        }
    }
}

/// Inventory only. Include intended correspondents that are currently visible only through a hub.
pub fn dry_run(state: &FedState, intended: &[String]) -> Result<Vec<(String, String)>, Status> {
    let me = canonical(&state.cert_chain()[0])?;
    let peers = state.current_peers();
    let mut nodes = std::collections::BTreeSet::from_iter(intended.iter().cloned());
    nodes.extend(
        peers
            .keys()
            .filter_map(|key| peers.canonical_name(key).map(str::to_owned)),
    );
    nodes.extend(
        peers
            .admitted_leaf_uris()
            .iter()
            .filter_map(|uri| crate::node::node_name_from_uri(uri).ok()),
    );
    let mut report = vec![];
    for remote in nodes {
        let step = if peers.get(&remote).is_some_and(|c| c.from.is_some()) {
            "original address evidence unavailable over a relay; retain the direct path"
        } else if approved(state, &remote).is_err() {
            "approve exact federation URI and existing CA bundle or pin, preserve source constraints and grant Send"
        } else {
            let keys = Keys::new(PathBuf::new(), remote.clone());
            if keys.load(state, true, None).is_err() {
                "issue or rotate local endpoint generation"
            } else if keys.load(state, false, None).is_err() {
                "exchange and verify peer publication"
            } else {
                "both endpoint records current; route and principal still checked per call"
            }
        };
        if remote != me {
            report.push((remote, step.to_owned()));
        }
    }
    Ok(report)
}
