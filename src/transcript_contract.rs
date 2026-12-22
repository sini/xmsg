//! Source-side contract primitives for `History.TranscriptPage` and `History.WatchTranscript`.
//!
//! Keeps pagination, exclusive history-to-live fencing, applied-cursor resume, rotation/truncation
//! gaps, revocation drop, and bounded queue/row/byte caps source-owned and testable independently of
//! gRPC/Edge wiring.

#![allow(dead_code)]

#[cfg(feature = "read-grpc")]
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, NONCE_LEN},
    rand::{SecureRandom, SystemRandom},
};
#[cfg(feature = "read-grpc")]
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
#[cfg(feature = "read-grpc")]
use std::sync::OnceLock;

pub(crate) const MAX_PAGE_ROWS: usize = 50;
pub(crate) const MAX_PAGE_BYTES: usize = 192 * 1024;
pub(crate) const MAX_TAIL_READ_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_WATCH_QUEUE_ROWS: usize = 256;
pub(crate) const MAX_CURSOR_BYTES: usize = 4096;

/// Per-process random AEAD key (`CHACHA20_POLY1305`) for sealing opaque READ cursors/tokens.
/// Key rotation on process restart invalidates prior cursors cleanly as `STALE_CURSOR` / `RESET_REQUIRED`.
#[cfg(feature = "read-grpc")]
pub(crate) struct CursorKey {
    key: LessSafeKey,
    rng: SystemRandom,
}

#[cfg(feature = "read-grpc")]
impl CursorKey {
    pub(crate) fn random() -> Self {
        let rng = SystemRandom::new();
        let mut raw = [0u8; 32];
        rng.fill(&mut raw).expect("system RNG for cursor key");
        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, &raw).expect("valid ChaCha20-Poly1305 key");
        Self {
            key: LessSafeKey::new(unbound),
            rng,
        }
    }

    pub(crate) fn process() -> &'static Self {
        static PROCESS_KEY: OnceLock<CursorKey> = OnceLock::new();
        PROCESS_KEY.get_or_init(CursorKey::random)
    }

    pub(crate) fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce_bytes).ok()?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = Vec::with_capacity(NONCE_LEN + plaintext.len() + CHACHA20_POLY1305.tag_len());
        buf.extend_from_slice(&nonce_bytes);
        buf.extend_from_slice(plaintext);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut buf[NONCE_LEN..])
            .ok()?;
        buf.extend_from_slice(tag.as_ref());
        (buf.len() <= MAX_CURSOR_BYTES).then_some(buf)
    }

    pub(crate) fn open(&self, aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() <= NONCE_LEN || sealed.len() > MAX_CURSOR_BYTES {
            return None;
        }
        let nonce_bytes: [u8; NONCE_LEN] = sealed[..NONCE_LEN].try_into().ok()?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = sealed[NONCE_LEN..].to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .ok()?;
        Some(plain.to_vec())
    }
}

/// Authoritative source, actor, scope, authorization view, epoch, and ordering binding
/// for opaque READ-contract cursors/tokens. Never acts as a credential.
#[cfg(feature = "read-grpc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CursorBinding {
    pub source: String,
    pub actor: String,
    pub scope: String,
    pub projection_digest: [u8; 32],
    pub epoch: String,
    pub order: Order,
}

#[cfg(feature = "read-grpc")]
impl CursorBinding {
    pub(crate) fn aad(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        for field in [
            self.source.as_bytes(),
            self.actor.as_bytes(),
            self.scope.as_bytes(),
            &self.projection_digest,
            self.epoch.as_bytes(),
        ] {
            h.update((field.len() as u64).to_le_bytes());
            h.update(field);
        }
        h.update([match self.order {
            Order::Unspecified => 0,
            Order::NewestFirst => 1,
            Order::OldestFirst => 2,
        }]);
        h.finalize().into()
    }
}

#[cfg(feature = "read-grpc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BoundCursor {
    pub binding_digest: [u8; 32],
    pub snapshot_id: u64,
    pub watermark: u64,
    pub position: usize,
}

#[cfg(feature = "read-grpc")]
impl BoundCursor {
    pub(crate) fn encode(&self, binding: &CursorBinding) -> Vec<u8> {
        self.encode_with_key(CursorKey::process(), binding)
    }

    pub(crate) fn encode_with_key(&self, key: &CursorKey, binding: &CursorBinding) -> Vec<u8> {
        let mut plain = Vec::with_capacity(24);
        plain.extend_from_slice(&self.snapshot_id.to_le_bytes());
        plain.extend_from_slice(&self.watermark.to_le_bytes());
        plain.extend_from_slice(&(self.position as u64).to_le_bytes());
        key.seal(&binding.aad(), &plain).unwrap_or_default()
    }

    pub(crate) fn decode_verified(raw: &[u8], expected: &CursorBinding) -> Option<Self> {
        Self::decode_verified_with_key(CursorKey::process(), raw, expected)
    }

    pub(crate) fn decode_verified_with_key(
        key: &CursorKey,
        raw: &[u8],
        expected: &CursorBinding,
    ) -> Option<Self> {
        if raw.is_empty() || raw.len() > MAX_CURSOR_BYTES {
            return None;
        }
        let aad = expected.aad();
        let plain = key.open(&aad, raw)?;
        if plain.len() != 24 {
            return None;
        }
        let snapshot_id = u64::from_le_bytes(plain[0..8].try_into().ok()?);
        let watermark = u64::from_le_bytes(plain[8..16].try_into().ok()?);
        let position = u64::from_le_bytes(plain[16..24].try_into().ok()?) as usize;
        Some(Self {
            binding_digest: aad,
            snapshot_id,
            watermark,
            position,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Order {
    Unspecified,
    NewestFirst,
    OldestFirst,
}

impl Order {
    pub(crate) fn is_newest_first(self) -> bool {
        !matches!(self, Self::OldestFirst)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Checkpoint {
    pub incarnation: String,
    pub offset: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GapReason {
    Retention,
    EpochChanged,
    ResetRequired,
    Lagged,
    IdentityMissing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PageStatus {
    Ok,
    Gap,
    ResetRequired,
    Unavailable,
    Denied,
    Unsupported,
    RateLimited,
    StaleCursor,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecordRow {
    pub offset: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PageSlice {
    pub source_id: String,
    pub status: PageStatus,
    pub rows: Vec<RecordRow>,
    pub next_cursor: Option<String>,
    pub has_more: bool,
    pub gap: Option<GapReason>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WatchFrame {
    Row {
        checkpoint: Checkpoint,
        payload: Vec<u8>,
    },
    Ready(Checkpoint),
    Gap(GapReason),
    ClosedDenied,
}

#[derive(Debug)]
pub(crate) struct WatchStream {
    incarnation: String,
    queue: VecDeque<WatchFrame>,
    closed: bool,
}

impl WatchStream {
    pub(crate) fn pop(&mut self) -> Option<WatchFrame> {
        self.queue.pop_front()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed && self.queue.is_empty()
    }
}

/// Contract boundary implemented over the existing `harness_transcript` / `observe::harness_live`
/// readers so the WS route and `History.{TranscriptPage, WatchTranscript}` RPCs share one read path.
pub(crate) trait TranscriptBackend {
    fn page(
        &self,
        source_id: &str,
        cursor: Option<&str>,
        limit: usize,
        order: Order,
        live_before: Option<&Checkpoint>,
    ) -> PageSlice;

    fn open_watch(&mut self, after: Option<&Checkpoint>) -> WatchStream;
}

/// Bounded in-memory test double for contract unit tests (`#[cfg(test)]` only).
#[cfg(test)]
pub(crate) struct TranscriptSource {
    source_id: String,
    incarnation: String,
    file_len: u64,
    retained_floor: u64,
    rows: Vec<RecordRow>,
    revoked: bool,
    masked: bool,
    watch: Option<WatchStream>,
    queue_cap: usize,
}

#[cfg(test)]
impl TranscriptSource {
    pub(crate) fn new(source_id: impl Into<String>, incarnation: impl Into<String>) -> Self {
        Self {
            source_id: source_id.into(),
            incarnation: incarnation.into(),
            file_len: 0,
            retained_floor: 0,
            rows: Vec::new(),
            revoked: false,
            masked: false,
            watch: None,
            queue_cap: MAX_WATCH_QUEUE_ROWS,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_queue_cap(mut self, cap: usize) -> Self {
        self.queue_cap = cap.max(1);
        self
    }

    pub(crate) fn append(&mut self, offset: u64, payload: Vec<u8>) {
        assert!(offset > self.file_len, "offsets must strictly advance");
        self.file_len = offset;
        let row = RecordRow { offset, payload };
        self.rows.push(row.clone());
        if let Some(w) = self.watch.as_mut() {
            if self.revoked || self.masked || w.closed {
                return;
            }
            if w.queue.len() >= self.queue_cap {
                w.queue.clear();
                w.queue.push_back(WatchFrame::Gap(GapReason::Lagged));
                w.closed = true;
                return;
            }
            w.queue.push_back(WatchFrame::Row {
                checkpoint: Checkpoint {
                    incarnation: self.incarnation.clone(),
                    offset: row.offset,
                },
                payload: row.payload,
            });
        }
    }

    pub(crate) fn rotate(&mut self, next_incarnation: impl Into<String>) {
        self.incarnation = next_incarnation.into();
        self.file_len = 0;
        self.retained_floor = 0;
        self.rows.clear();
        if let Some(w) = self.watch.as_mut() {
            if !w.closed {
                w.queue.clear();
                w.queue.push_back(WatchFrame::Gap(GapReason::EpochChanged));
                w.closed = true;
            }
        }
    }

    pub(crate) fn truncate_to(&mut self, new_len: u64) {
        self.file_len = new_len;
        self.retained_floor = new_len;
        self.rows.retain(|r| r.offset <= new_len);
        if let Some(w) = self.watch.as_mut() {
            if !w.closed {
                w.queue.clear();
                w.queue.push_back(WatchFrame::Gap(GapReason::Retention));
                w.closed = true;
            }
        }
    }

    pub(crate) fn revoke(&mut self) {
        self.revoked = true;
        if let Some(w) = self.watch.as_mut() {
            // Stop release immediately and drop unsent buffered rows; do not retract sent bytes.
            w.queue.clear();
            w.queue.push_back(WatchFrame::ClosedDenied);
            w.closed = true;
        }
    }

    pub(crate) fn mask(&mut self) {
        self.masked = true;
        if let Some(w) = self.watch.as_mut() {
            w.queue.clear();
            w.queue.push_back(WatchFrame::ClosedDenied);
            w.closed = true;
        }
    }

    pub(crate) fn take_watch(&mut self) -> Option<WatchStream> {
        self.watch.take()
    }

    pub(crate) fn page(
        &self,
        source_id: &str,
        cursor: Option<&str>,
        limit: usize,
        order: Order,
        live_before: Option<&Checkpoint>,
    ) -> PageSlice {
        if self.revoked || self.masked || source_id != self.source_id {
            return PageSlice {
                // Uniform refusal before capability or source details.
                source_id: String::new(),
                status: if source_id != self.source_id && cursor.is_some() {
                    PageStatus::StaleCursor
                } else {
                    PageStatus::Denied
                },
                rows: Vec::new(),
                next_cursor: None,
                has_more: false,
                gap: None,
            };
        }
        if let Some(fence) = live_before {
            if fence.incarnation != self.incarnation {
                return PageSlice {
                    source_id: self.source_id.clone(),
                    status: PageStatus::ResetRequired,
                    rows: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                    gap: Some(GapReason::ResetRequired),
                };
            }
        }
        let cursor_before: Option<u64> = match cursor {
            None => None,
            Some(raw) => {
                let Some((sid, inc, off)) = parse_cursor(raw) else {
                    return PageSlice {
                        source_id: self.source_id.clone(),
                        status: PageStatus::StaleCursor,
                        rows: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                        gap: Some(GapReason::ResetRequired),
                    };
                };
                if sid != self.source_id || inc != self.incarnation {
                    return PageSlice {
                        source_id: self.source_id.clone(),
                        status: PageStatus::StaleCursor,
                        rows: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                        gap: Some(GapReason::ResetRequired),
                    };
                }
                Some(off)
            }
        };

        let upper_excl = match (live_before.map(|f| f.offset), cursor_before) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let mut filtered: Vec<RecordRow> = self
            .rows
            .iter()
            .filter(|r| upper_excl.is_none_or(|u| r.offset < u))
            .cloned()
            .collect();
        if order.is_newest_first() {
            filtered.reverse();
        }

        let row_cap = limit.clamp(1, MAX_PAGE_ROWS);
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for row in filtered.iter() {
            if out.len() >= row_cap || bytes.saturating_add(row.payload.len()) > MAX_PAGE_BYTES {
                break;
            }
            bytes += row.payload.len();
            out.push(row.clone());
        }
        let has_more = out.len() < filtered.len();
        let next_cursor = if has_more {
            out.last()
                .map(|r| format!("{}:{}:{}", self.source_id, self.incarnation, r.offset))
        } else {
            None
        };
        PageSlice {
            source_id: self.source_id.clone(),
            status: PageStatus::Ok,
            rows: out,
            next_cursor,
            has_more,
            gap: None,
        }
    }

    pub(crate) fn open_watch(&mut self, after: Option<&Checkpoint>) -> WatchStream {
        if self.revoked || self.masked {
            let mut queue = VecDeque::new();
            queue.push_back(WatchFrame::ClosedDenied);
            return WatchStream {
                incarnation: self.incarnation.clone(),
                queue,
                closed: true,
            };
        }
        let mut queue = VecDeque::new();
        let mut closed = false;
        if let Some(cp) = after {
            if cp.incarnation != self.incarnation {
                queue.push_back(WatchFrame::Gap(GapReason::EpochChanged));
                closed = true;
            } else if self.file_len < cp.offset || self.retained_floor > cp.offset {
                queue.push_back(WatchFrame::Gap(GapReason::Retention));
                closed = true;
            } else {
                for row in &self.rows {
                    if row.offset > cp.offset {
                        if queue.len() >= self.queue_cap {
                            queue.clear();
                            queue.push_back(WatchFrame::Gap(GapReason::Lagged));
                            closed = true;
                            break;
                        }
                        queue.push_back(WatchFrame::Row {
                            checkpoint: Checkpoint {
                                incarnation: self.incarnation.clone(),
                                offset: row.offset,
                            },
                            payload: row.payload.clone(),
                        });
                    }
                }
            }
        }
        if !closed {
            queue.push_back(WatchFrame::Ready(Checkpoint {
                incarnation: self.incarnation.clone(),
                offset: self.file_len,
            }));
        }
        WatchStream {
            incarnation: self.incarnation.clone(),
            queue,
            closed,
        }
    }

    pub(crate) fn install_watch(&mut self, after: Option<&Checkpoint>) {
        let stream = self.open_watch(after);
        self.watch = Some(stream);
    }
}

#[cfg(test)]
impl TranscriptBackend for TranscriptSource {
    fn page(
        &self,
        source_id: &str,
        cursor: Option<&str>,
        limit: usize,
        order: Order,
        live_before: Option<&Checkpoint>,
    ) -> PageSlice {
        TranscriptSource::page(self, source_id, cursor, limit, order, live_before)
    }

    fn open_watch(&mut self, after: Option<&Checkpoint>) -> WatchStream {
        TranscriptSource::open_watch(self, after)
    }
}

fn parse_cursor(raw: &str) -> Option<(&str, &str, u64)> {
    let mut parts = raw.split(':');
    let sid = parts.next()?;
    let inc = parts.next()?;
    let off = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() || sid.is_empty() || inc.is_empty() {
        return None;
    }
    Some((sid, inc, off))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transcript::{MeteredTail, Pager, Source};
    use std::collections::HashSet;

    #[test]
    fn exclusive_fence_stitches_history_and_live_with_append_during_handoff() {
        let mut src = TranscriptSource::new("ws1", "inc-1");
        src.append(50, b"msg-50".to_vec());
        src.append(100, b"msg-100".to_vec());

        // Capture live ceiling at offset 100 and append 101 during handoff.
        let fence = Checkpoint {
            incarnation: "inc-1".to_owned(),
            offset: 100,
        };
        src.install_watch(Some(&fence));
        src.append(101, b"msg-101".to_vec());

        // History page uses live_before=100 (exclusive): sees 50, never 100 or 101.
        let page = src.page("ws1", None, 10, Order::Unspecified, Some(&fence));
        assert_eq!(page.status, PageStatus::Ok);
        assert_eq!(
            page.rows.iter().map(|r| r.offset).collect::<Vec<_>>(),
            vec![50]
        );

        let mut watch = src.take_watch().unwrap();
        assert_eq!(watch.pop(), Some(WatchFrame::Ready(fence)));
        assert_eq!(
            watch.pop(),
            Some(WatchFrame::Row {
                checkpoint: Checkpoint {
                    incarnation: "inc-1".to_owned(),
                    offset: 101
                },
                payload: b"msg-101".to_vec()
            })
        );
        assert_eq!(watch.pop(), None);
    }

    #[test]
    fn reconnect_resumes_from_last_applied_row_not_ready_and_deduplicates() {
        let mut src = TranscriptSource::new("ws1", "inc-1");
        src.append(100, b"msg-100".to_vec());
        let ready = Checkpoint {
            incarnation: "inc-1".to_owned(),
            offset: 100,
        };
        src.install_watch(Some(&ready));
        src.append(101, b"msg-101".to_vec());
        src.append(102, b"msg-102".to_vec());

        let mut watch = src.take_watch().unwrap();
        let mut applied = ready.clone();
        let mut seen = HashSet::new();
        assert_eq!(watch.pop(), Some(WatchFrame::Ready(ready)));
        // Apply 101, disconnect before applying 102.
        if let Some(WatchFrame::Row { checkpoint, .. }) = watch.pop() {
            assert_eq!(checkpoint.offset, 101);
            seen.insert((checkpoint.incarnation.clone(), checkpoint.offset));
            applied = checkpoint;
        }

        // Reconnect from last APPLIED (101), not Ready (100): replays 102 only.
        let mut resumed = src.open_watch(Some(&applied));
        let mut replayed = Vec::new();
        while let Some(frame) = resumed.pop() {
            if let WatchFrame::Row { checkpoint, .. } = frame {
                let key = (checkpoint.incarnation.clone(), checkpoint.offset);
                if seen.insert(key) {
                    replayed.push(checkpoint.offset);
                    applied = checkpoint;
                }
            }
        }
        assert_eq!(replayed, vec![102]);
        assert_eq!(applied.offset, 102);
    }

    #[test]
    fn rotation_truncation_stale_and_wrong_source_emit_explicit_gaps() {
        let mut src = TranscriptSource::new("ws1", "inc-1");
        src.append(100, b"msg-100".to_vec());
        let stale = src.page("ws2", Some("ws1:inc-1:100"), 10, Order::NewestFirst, None);
        assert_eq!(stale.status, PageStatus::StaleCursor);
        assert!(stale.source_id.is_empty());

        let bad_cursor = src.page("ws1", Some("corrupt"), 10, Order::NewestFirst, None);
        assert_eq!(bad_cursor.status, PageStatus::StaleCursor);
        assert_eq!(bad_cursor.gap, Some(GapReason::ResetRequired));

        let cp = Checkpoint {
            incarnation: "inc-1".to_owned(),
            offset: 100,
        };
        src.truncate_to(50);
        let mut truncated = src.open_watch(Some(&cp));
        assert_eq!(truncated.pop(), Some(WatchFrame::Gap(GapReason::Retention)));
        assert!(truncated.is_closed());

        src.rotate("inc-2");
        let mut rotated = src.open_watch(Some(&cp));
        assert_eq!(
            rotated.pop(),
            Some(WatchFrame::Gap(GapReason::EpochChanged))
        );
        assert!(rotated.is_closed());
    }

    #[test]
    fn slow_consumer_and_revocation_drop_unsent_rows_and_close_stream() {
        let mut src = TranscriptSource::new("ws1", "inc-1").with_queue_cap(2);
        src.install_watch(None);
        src.append(1, b"a".to_vec());
        src.append(2, b"b".to_vec());
        src.append(3, b"c".to_vec());
        let mut slow = src.take_watch().unwrap();
        assert_eq!(slow.pop(), Some(WatchFrame::Gap(GapReason::Lagged)));
        assert!(slow.is_closed());

        let mut src2 = TranscriptSource::new("ws1", "inc-1");
        src2.install_watch(None);
        src2.append(1, b"secret-unsent".to_vec());
        src2.revoke();
        let mut revoked = src2.take_watch().unwrap();
        assert_eq!(revoked.pop(), Some(WatchFrame::ClosedDenied));
        assert!(revoked.is_closed());
        let denied = src2.page("ws1", None, 10, Order::NewestFirst, None);
        assert_eq!(denied.status, PageStatus::Denied);
        assert!(denied.source_id.is_empty());
        assert!(denied.rows.is_empty());
    }

    #[test]
    fn page_enforces_row_and_byte_caps_with_opaque_cursor() {
        let mut src = TranscriptSource::new("ws1", "inc-1");
        for i in 1..=60 {
            src.append(i, vec![b'x'; 10]);
        }
        let p1 = src.page("ws1", None, 100, Order::Unspecified, None);
        assert_eq!(p1.rows.len(), MAX_PAGE_ROWS);
        assert!(p1.has_more);
        assert_eq!(p1.rows[0].offset, 60);
        assert_eq!(p1.rows[49].offset, 11);
        let p2 = src.page(
            "ws1",
            p1.next_cursor.as_deref(),
            100,
            Order::Unspecified,
            None,
        );
        assert!(!p2.has_more);
        assert_eq!(p2.rows.len(), 10);
        assert_eq!(p2.rows[0].offset, 10);
        assert_eq!(p2.rows[9].offset, 1);
    }

    #[test]
    fn size_agnostic_metered_virtual_reader_2m_vs_100g() {
        use crate::transcript::{decode_record, event, EventKind, Record};
        let tail = br#"
{"type":"user","message":{"role":"user","content":"hello"}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"world"}]}}
"#
        .to_vec();
        let small = MeteredTail::shared(2 * 1024 * 1024, tail.clone());
        let huge = MeteredTail::shared(100 * 1024 * 1024 * 1024, tail);

        let mut p1 = Pager::newest_first();
        let mut p2 = Pager::newest_first();
        let project = |line: &[u8]| {
            decode_record(line, |row| {
                Ok(Record::Events(vec![event(
                    row,
                    EventKind::TurnCompleted {
                        error: false,
                        turn_id: None,
                    },
                )]))
            })
        };
        let page_small = p1
            .read_records(
                "scope",
                (),
                None,
                0,
                None,
                |_| Ok((Source::Virtual(small.clone()), ())),
                |_| Ok(()),
                project,
            )
            .unwrap();
        let page_huge = p2
            .read_records(
                "scope",
                (),
                None,
                0,
                None,
                |_| Ok((Source::Virtual(huge.clone()), ())),
                |_| Ok(()),
                project,
            )
            .unwrap();

        assert_eq!(page_small.events.len(), page_huge.events.len());
        assert_eq!(small.lock().unwrap().reads, huge.lock().unwrap().reads);
    }
}
