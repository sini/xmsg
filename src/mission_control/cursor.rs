use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const EPOCH_END: usize = 16;
const SEQ_END: usize = EPOCH_END + 8;
const SCOPE_END: usize = SEQ_END + 32;
const RECORD_END: usize = SCOPE_END + 32;
const BODY_LEN: usize = RECORD_END + 8;
const TAG_LEN: usize = 16;
const CURSOR_LEN: usize = BODY_LEN + TAG_LEN;
const VIEWER_NONCE_END: usize = EPOCH_END + aead::NONCE_LEN;
const VIEWER_CURSOR_LEN: usize = VIEWER_NONCE_END + 8 + TAG_LEN;

#[derive(Debug, Eq, PartialEq)]
pub(super) enum ResumeFailure {
    Invalid,
    EpochChanged,
}

pub(super) struct CursorKey {
    epoch: [u8; EPOCH_END],
    key: hmac::Key,
    viewer_key: aead::LessSafeKey,
}

pub(super) struct Partition {
    scope_digest: [u8; 32],
    record_digest: [u8; 32],
    policy_generation: i64,
    viewer: bool,
}

impl Partition {
    pub(super) fn new(scope: &[u8], record_id: &[u8], policy_generation: i64) -> Self {
        Self {
            scope_digest: Sha256::digest(scope).into(),
            record_digest: Sha256::digest(record_id).into(),
            policy_generation,
            viewer: false,
        }
    }

    pub(super) fn for_viewer(mut self) -> Self {
        self.viewer = true;
        self
    }

    fn viewer_aad(&self, epoch: &[u8; EPOCH_END]) -> [u8; BODY_LEN - 8] {
        let mut aad = [0; BODY_LEN - 8];
        aad[..EPOCH_END].copy_from_slice(epoch);
        aad[EPOCH_END..SCOPE_END - 8].copy_from_slice(&self.scope_digest);
        aad[SCOPE_END - 8..RECORD_END - 8].copy_from_slice(&self.record_digest);
        aad[RECORD_END - 8..].copy_from_slice(&self.policy_generation.to_be_bytes());
        aad
    }
}

impl CursorKey {
    pub(super) fn new() -> Result<Self, ring::error::Unspecified> {
        let random = SystemRandom::new();
        let mut epoch = [0; EPOCH_END];
        let mut key = [0; 32];
        random.fill(&mut epoch)?;
        random.fill(&mut key)?;
        Ok(Self {
            epoch,
            key: hmac::Key::generate(hmac::HMAC_SHA256, &random)?,
            viewer_key: aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &key)?),
        })
    }

    pub(super) fn epoch(&self) -> String {
        hex::encode(self.epoch)
    }

    #[allow(
        dead_code,
        reason = "Mission Control transport console is wired in a later train commit"
    )]
    pub(super) fn issue(
        &self,
        seq: u64,
        partition: &Partition,
    ) -> Result<String, ring::error::Unspecified> {
        if partition.viewer {
            return self.issue_viewer(seq, partition);
        }
        let mut bytes = [0; CURSOR_LEN];
        bytes[..EPOCH_END].copy_from_slice(&self.epoch);
        bytes[EPOCH_END..SEQ_END].copy_from_slice(&seq.to_be_bytes());
        bytes[SEQ_END..SCOPE_END].copy_from_slice(&partition.scope_digest);
        bytes[SCOPE_END..RECORD_END].copy_from_slice(&partition.record_digest);
        bytes[RECORD_END..BODY_LEN].copy_from_slice(&partition.policy_generation.to_be_bytes());
        let mac = self.mac(&bytes[..BODY_LEN]);
        bytes[BODY_LEN..].copy_from_slice(&mac.as_ref()[..TAG_LEN]);
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    pub(super) fn verify(&self, cursor: &str, partition: &Partition) -> Result<u64, ResumeFailure> {
        if cursor.len() > 512 {
            return Err(ResumeFailure::Invalid);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(cursor)
            .map_err(|_| ResumeFailure::Invalid)?;
        if partition.viewer {
            return self.verify_viewer(bytes, partition);
        }
        let bytes: [u8; CURSOR_LEN] = bytes.try_into().map_err(|_| ResumeFailure::Invalid)?;
        if bytes[..EPOCH_END] != self.epoch {
            return Err(ResumeFailure::EpochChanged);
        }
        let mac = self.mac(&bytes[..BODY_LEN]);
        if !bool::from(mac.as_ref()[..TAG_LEN].ct_eq(&bytes[BODY_LEN..]))
            || bytes[SEQ_END..SCOPE_END] != partition.scope_digest
            || bytes[SCOPE_END..RECORD_END] != partition.record_digest
            || bytes[RECORD_END..BODY_LEN] != partition.policy_generation.to_be_bytes()
        {
            return Err(ResumeFailure::Invalid);
        }
        Ok(u64::from_be_bytes(
            bytes[EPOCH_END..SEQ_END]
                .try_into()
                .expect("cursor sequence width"),
        ))
    }

    fn issue_viewer(
        &self,
        seq: u64,
        partition: &Partition,
    ) -> Result<String, ring::error::Unspecified> {
        let mut nonce = [0; aead::NONCE_LEN];
        SystemRandom::new().fill(&mut nonce)?;
        let mut position = seq.to_be_bytes();
        let tag = self.viewer_key.seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(partition.viewer_aad(&self.epoch)),
            &mut position,
        )?;
        let mut cursor = [0; VIEWER_CURSOR_LEN];
        cursor[..EPOCH_END].copy_from_slice(&self.epoch);
        cursor[EPOCH_END..VIEWER_NONCE_END].copy_from_slice(&nonce);
        cursor[VIEWER_NONCE_END..VIEWER_NONCE_END + 8].copy_from_slice(&position);
        cursor[VIEWER_NONCE_END + 8..].copy_from_slice(tag.as_ref());
        Ok(URL_SAFE_NO_PAD.encode(cursor))
    }

    fn verify_viewer(&self, bytes: Vec<u8>, partition: &Partition) -> Result<u64, ResumeFailure> {
        let mut cursor: [u8; VIEWER_CURSOR_LEN] =
            bytes.try_into().map_err(|_| ResumeFailure::Invalid)?;
        if cursor[..EPOCH_END] != self.epoch {
            return Err(ResumeFailure::EpochChanged);
        }
        let nonce = aead::Nonce::try_assume_unique_for_key(&cursor[EPOCH_END..VIEWER_NONCE_END])
            .map_err(|_| ResumeFailure::Invalid)?;
        let position = self
            .viewer_key
            .open_in_place(
                nonce,
                aead::Aad::from(partition.viewer_aad(&self.epoch)),
                &mut cursor[VIEWER_NONCE_END..],
            )
            .map_err(|_| ResumeFailure::Invalid)?;
        let position: [u8; 8] = position.try_into().map_err(|_| ResumeFailure::Invalid)?;
        Ok(u64::from_be_bytes(position))
    }

    fn mac(&self, body: &[u8]) -> hmac::Tag {
        hmac::sign(&self.key, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_partition_and_rewrite_control() {
        let key = CursorKey::new().unwrap();
        assert_eq!(key.epoch().len(), 32);
        let node = Partition::new(b"node/laptop", b"browser-record", 42);
        let fleet = Partition::new(b"fleet", b"browser-record", 42);
        let native = Partition::new(b"node/laptop", b"native-record", 42);
        let next = Partition::new(b"node/laptop", b"browser-record", 43);
        let cursor = key.issue(42, &node).unwrap();
        assert_eq!(key.verify(&cursor, &node), Ok(42));
        assert_eq!(key.verify(&cursor, &fleet), Err(ResumeFailure::Invalid));
        assert_eq!(key.verify(&cursor, &native), Err(ResumeFailure::Invalid));
        assert_eq!(key.verify(&cursor, &next), Err(ResumeFailure::Invalid));
        let other_epoch = CursorKey::new().unwrap();
        assert_eq!(
            other_epoch.verify(&cursor, &node),
            Err(ResumeFailure::EpochChanged)
        );
        let bytes = URL_SAFE_NO_PAD.decode(cursor).unwrap();
        let mut corrupt = bytes.clone();
        corrupt[BODY_LEN] ^= 1;
        assert_eq!(
            key.verify(&URL_SAFE_NO_PAD.encode(corrupt), &node),
            Err(ResumeFailure::Invalid)
        );
        let mut rewritten_scope = bytes.clone();
        rewritten_scope[SEQ_END..SCOPE_END].copy_from_slice(&fleet.scope_digest);
        assert_eq!(
            key.verify(&URL_SAFE_NO_PAD.encode(rewritten_scope), &fleet),
            Err(ResumeFailure::Invalid),
            "rewritten scope must invalidate the MAC"
        );
        let mut rewritten_record = bytes;
        rewritten_record[SCOPE_END..RECORD_END].copy_from_slice(&native.record_digest);
        assert_eq!(
            key.verify(&URL_SAFE_NO_PAD.encode(rewritten_record), &native),
            Err(ResumeFailure::Invalid),
            "rewritten record must invalidate the MAC"
        );
    }

    #[test]
    fn viewer_cursor_hides_the_fleet_watermark_and_keeps_the_partition() {
        let key = CursorKey::new().unwrap();
        let viewer = Partition::new(b"fleet", b"viewer-record", 1).for_viewer();
        let owner = Partition::new(b"fleet", b"viewer-record", 1);
        let narrowed = Partition::new(b"fleet", b"viewer-record", 2).for_viewer();
        let other_scope = Partition::new(b"attention", b"viewer-record", 1).for_viewer();
        let cursor = key.issue(42, &viewer).unwrap();
        assert_ne!(key.issue(42, &viewer).unwrap(), cursor);
        assert_eq!(key.verify(&cursor, &viewer), Ok(42));
        assert_eq!(key.verify(&cursor, &owner), Err(ResumeFailure::Invalid));
        assert_eq!(key.verify(&cursor, &narrowed), Err(ResumeFailure::Invalid));
        assert_eq!(
            key.verify(&cursor, &other_scope),
            Err(ResumeFailure::Invalid)
        );
        let mut corrupt = URL_SAFE_NO_PAD.decode(cursor).unwrap();
        corrupt[VIEWER_NONCE_END] ^= 1;
        assert_eq!(
            key.verify(&URL_SAFE_NO_PAD.encode(corrupt), &viewer),
            Err(ResumeFailure::Invalid)
        );
    }
}
