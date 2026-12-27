//! Private, default-off harness usage (U) and in-memory local quota-freshness (Q)
//! candidates for Phase 2 r1 (synthetic inputs only).
//!
//! No public wire, CLI, HTTP, or persistent state-dir surface is exposed here.
//!
//! Limits:
//! - `QuotaFreshnessStore` uses a single global `evicted_floor_reported_at` watermark
//!   (O(1) metadata) when full (`MAX_QUOTA_ENTRIES = 64`), which is conservative across
//!   account scopes: if one account causes eviction of `T`, an unseen/evicted report
//!   for another account with `reported_at <= T` is also refused rather than risking
//!   resurrection or unbounded per-key tombstones.
//! - `tap_passthrough` performs cooperative budget checkpoints (pre-parse and pre-enqueue)
//!   clamped to `TAP_SIDE_BUDGET` (`50 ms`); hard preemptive termination of synchronous
//!   parser work is a separate pending design.

#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum length in bytes for bounded string identifiers (window/source names).
pub(crate) const MAX_NAME_LEN: usize = 64;

/// Maximum distinct windows stored per generation in [`UsageStore`].
pub(crate) const MAX_WINDOWS_PER_GENERATION: usize = 16;

/// Default staleness threshold in seconds (`900s` = 15 minutes).
pub(crate) const DEFAULT_STALE_AFTER_SECS: i64 = 900;

/// Maximum allowed future clock skew in seconds (`300s` = 5 minutes).
pub(crate) const MAX_FUTURE_SKEW_SECS: i64 = 300;

/// Maximum bytes inspected from stdin by [`tap_passthrough`] for side-channel parsing.
pub(crate) const TAP_INSPECT_CAP_BYTES: usize = 64 * 1024;

/// Maximum side-work time budget for [`tap_passthrough`].
pub(crate) const TAP_SIDE_BUDGET: Duration = Duration::from_millis(50);

/// Default bounded capacity for the non-blocking tap sink channel.
pub(crate) const TAP_SINK_CAPACITY: usize = 32;

/// Maximum number of ended generation IDs retained before advancing the monotonic watermark.
pub(crate) const MAX_ENDED_GENERATIONS: usize = 64;

/// Maximum number of local quota rows retained in memory.
pub(crate) const MAX_QUOTA_ENTRIES: usize = 64;

/// Configuration for private harness usage collection (all gates default-off).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageConfig {
    /// Master default-off toggle. When `false`, no collection or side-work occurs.
    pub collect: bool,
    /// Per-source opt-in for Claude `statusLine` tap.
    pub claude_statusline: bool,
    /// Per-source opt-in for Codex `token_count` ingestion.
    pub codex_token_count: bool,
    /// Per-source opt-in for adapter-reported ingress.
    pub adapter_reported: bool,
}

impl UsageConfig {
    /// Returns `true` only when both the master toggle and the specific source are enabled.
    pub(crate) fn is_source_enabled(&self, source: UsageSource) -> bool {
        if !self.collect {
            return false;
        }
        match source {
            UsageSource::ClaudeStatusline => self.claude_statusline,
            UsageSource::CodexTokenCount => self.codex_token_count,
            UsageSource::AdapterReported => self.adapter_reported,
        }
    }
}

/// Origin of a usage report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageSource {
    ClaudeStatusline,
    CodexTokenCount,
    AdapterReported,
}

/// A single rate-limit or usage window (e.g. `five_hour`, `seven_day`, `primary`, `secondary`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageWindow {
    pub name: String,
    pub used_pct: f64,
    pub resets_at: Option<i64>,
    pub reported_at: i64,
}

/// Materialized usage window in [`UsageDto`] with explicit timestamps and `stale` label.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct UsageWindowDto {
    pub name: String,
    pub used_pct: f64,
    pub resets_at: Option<i64>,
    pub reported_at: i64,
    pub received_at: i64,
    pub stale: bool,
}

/// Usage fields carried in an ingress update.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UsageFields {
    pub context_pct: Option<f64>,
    pub context_size: Option<u64>,
    pub context_used_tokens: Option<u64>,
    pub context_basis: Option<crate::client::session_controls::WindowBasis>,
    pub context_native_pct: Option<f64>,
    pub context_native_basis: Option<crate::client::session_controls::WindowBasis>,
    pub context_unavailable_yet: bool,
    pub context_epoch: Option<u64>,
    pub provider_turn_id: Option<String>,
    pub context_sample_key: Option<String>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cost_usd: Option<f64>,
    pub windows: Vec<UsageWindow>,
}

impl UsageFields {
    pub(crate) fn is_empty(&self) -> bool {
        self.context_pct.is_none()
            && self.context_size.is_none()
            && self.context_used_tokens.is_none()
            && !self.context_unavailable_yet
            && self.input_tokens.is_none()
            && self.output_tokens.is_none()
            && self.cost_usd.is_none()
            && self.windows.is_empty()
    }
}

/// Cost estimation provenance label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CostEstimateKind {
    ListPrice,
}

/// Ingress payload submitted for a session generation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageReport {
    pub generation: u64,
    pub source: UsageSource,
    pub reported_at: i64,
    pub fields: UsageFields,
}

/// Validation and lifecycle errors for ingress usage reports.
///
/// Errors intentionally carry no raw input values or unvalidated field strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsageError {
    CollectionDisabled,
    GenerationMismatch { active: Option<u64>, got: u64 },
    GenerationEnded { generation: u64 },
    NonMonotonicGeneration { max_seen: u64, got: u64 },
    NonMonotonicReportedAt { previous: i64, got: i64 },
    FutureSkew { reported_at: i64, now: i64 },
    InvalidTimestamp,
    InvalidPercentage { field: &'static str },
    InvalidCost,
    InvalidWindowName,
    WindowCapacityExceeded { max: usize },
    MalformedInput,
    NoUsableFields,
    EvictedStaleReport { reported_at: i64, floor: i64 },
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct StampedValue<T> {
    value: T,
    reported_at: i64,
    received_at: i64,
}

#[derive(Debug, Clone)]
struct StoredWindow {
    window: UsageWindow,
    received_at: i64,
}

#[derive(Debug, Clone, Default)]
struct SessionUsageState {
    generation: u64,
    source: Option<UsageSource>,
    last_reported_at: Option<i64>,
    context_pct: Option<StampedValue<f64>>,
    context_size: Option<StampedValue<u64>>,
    input_tokens: Option<StampedValue<u64>>,
    output_tokens: Option<StampedValue<u64>>,
    cost_usd: Option<StampedValue<f64>>,
    windows: BTreeMap<String, StoredWindow>,
}

/// Per-field timestamps exposed on [`UsageDto`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FieldTimestamps {
    pub context_pct: Option<i64>,
    pub context_size: Option<i64>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cost_usd: Option<i64>,
}

/// Per-field `stale` flags exposed on [`UsageDto`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FieldStaleFlags {
    pub context_pct: bool,
    pub context_size: bool,
    pub input_tokens: bool,
    pub output_tokens: bool,
    pub cost_usd: bool,
}

/// Materialized usage DTO for consumers.
///
/// Missing fields remain `None` (`unknown`), never coerced to `0`.
/// Stale fields and windows remain present with `stale: true`, never dropped or zeroed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct UsageDto {
    pub generation: u64,
    pub source: Option<UsageSource>,
    pub context_pct: Option<f64>,
    pub context_size: Option<u64>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cost_usd: Option<f64>,
    pub estimate: Option<CostEstimateKind>,
    pub field_reported_at: FieldTimestamps,
    pub field_received_at: FieldTimestamps,
    pub stale: FieldStaleFlags,
    pub windows: Vec<UsageWindowDto>,
}

impl UsageDto {
    /// Formats `cost_usd` with its explicit `list_price` estimate label.
    pub(crate) fn format_cost_usd(&self) -> String {
        match (self.cost_usd, self.estimate) {
            (Some(cost), Some(CostEstimateKind::ListPrice)) => {
                if self.stale.cost_usd {
                    format!("≈ ${cost:.4} (estimate: list_price, stale)")
                } else {
                    format!("≈ ${cost:.4} (estimate: list_price)")
                }
            }
            (Some(cost), None) => format!("≈ ${cost:.4}"),
            (None, _) => "unknown".to_string(),
        }
    }
}

/// Trusted-context in-memory store for per-generation usage state and freshness.
///
/// Generation retirement metadata is bounded via `MAX_ENDED_GENERATIONS` plus a
/// monotonic `revoked_watermark` so evicted generations cannot resurrect.
/// Per-generation windows are bounded by `MAX_WINDOWS_PER_GENERATION`.
#[derive(Debug, Default)]
pub(crate) struct UsageStore {
    config: UsageConfig,
    active_generation: Option<u64>,
    max_generation_seen: u64,
    revoked_watermark: u64,
    ended_generations: VecDeque<u64>,
    state: Option<SessionUsageState>,
}

impl UsageStore {
    pub(crate) fn new(config: UsageConfig) -> Self {
        Self {
            config,
            ..Default::default()
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.config.collect
    }

    /// Starts a new generation in a trusted adapter/session context, ending any
    /// prior active generation first so an old generation cannot overwrite its successor.
    pub(crate) fn begin_generation(&mut self, generation: u64) -> Result<(), UsageError> {
        if !self.config.collect {
            return Err(UsageError::CollectionDisabled);
        }
        if generation == 0 || generation <= self.max_generation_seen {
            return Err(UsageError::NonMonotonicGeneration {
                max_seen: self.max_generation_seen,
                got: generation,
            });
        }
        if let Some(prev) = self.active_generation.take() {
            self.record_ended_generation(prev);
        }
        self.max_generation_seen = generation;
        self.active_generation = Some(generation);
        self.state = Some(SessionUsageState {
            generation,
            ..Default::default()
        });
        Ok(())
    }

    /// Releases the active generation, revoking its in-memory state immediately.
    pub(crate) fn release_generation(&mut self, generation: u64) {
        if self.active_generation == Some(generation) {
            self.active_generation = None;
            self.record_ended_generation(generation);
            self.state = None;
        }
    }

    fn record_ended_generation(&mut self, generation: u64) {
        if self.ended_generations.len() >= MAX_ENDED_GENERATIONS {
            if let Some(evicted) = self.ended_generations.pop_front() {
                self.revoked_watermark = self.revoked_watermark.max(evicted);
            }
        }
        self.ended_generations.push_back(generation);
    }

    fn is_generation_ended(&self, generation: u64) -> bool {
        generation <= self.revoked_watermark || self.ended_generations.contains(&generation)
    }

    /// Validates an entire [`UsageReport`] atomically and merges fields in order.
    ///
    /// Invalid or over-capacity reports are refused as a whole without mutating state.
    pub(crate) fn ingest(&mut self, report: UsageReport, now: i64) -> Result<(), UsageError> {
        if !self.config.is_source_enabled(report.source) {
            return Err(UsageError::CollectionDisabled);
        }
        if self.is_generation_ended(report.generation) {
            return Err(UsageError::GenerationEnded {
                generation: report.generation,
            });
        }
        if self.active_generation != Some(report.generation) {
            return Err(UsageError::GenerationMismatch {
                active: self.active_generation,
                got: report.generation,
            });
        }
        if report.fields.is_empty() {
            return Err(UsageError::NoUsableFields);
        }

        validate_report(&report, now)?;

        let state = self.state.as_mut().ok_or(UsageError::GenerationMismatch {
            active: self.active_generation,
            got: report.generation,
        })?;

        if let Some(prev) = state.last_reported_at {
            if report.reported_at < prev {
                return Err(UsageError::NonMonotonicReportedAt {
                    previous: prev,
                    got: report.reported_at,
                });
            }
        }

        // Pre-check window capacity atomically before mutating any field or window.
        let mut projected_count = state.windows.len();
        let mut new_names: Vec<&str> = Vec::new();
        for win in &report.fields.windows {
            if !state.windows.contains_key(&win.name) && !new_names.contains(&win.name.as_str()) {
                new_names.push(win.name.as_str());
                projected_count += 1;
                if projected_count > MAX_WINDOWS_PER_GENERATION {
                    return Err(UsageError::WindowCapacityExceeded {
                        max: MAX_WINDOWS_PER_GENERATION,
                    });
                }
            }
        }

        state.last_reported_at = Some(report.reported_at);
        state.source = Some(report.source);

        merge_field(
            &mut state.context_pct,
            report.fields.context_pct,
            report.reported_at,
            now,
        );
        merge_field(
            &mut state.context_size,
            report.fields.context_size,
            report.reported_at,
            now,
        );
        merge_field(
            &mut state.input_tokens,
            report.fields.input_tokens,
            report.reported_at,
            now,
        );
        merge_field(
            &mut state.output_tokens,
            report.fields.output_tokens,
            report.reported_at,
            now,
        );
        merge_field(
            &mut state.cost_usd,
            report.fields.cost_usd,
            report.reported_at,
            now,
        );

        for win in report.fields.windows {
            match state.windows.get(&win.name) {
                Some(existing) if existing.window.reported_at > win.reported_at => {}
                _ => {
                    state.windows.insert(
                        win.name.clone(),
                        StoredWindow {
                            window: win,
                            received_at: now,
                        },
                    );
                }
            }
        }

        Ok(())
    }

    /// Returns a [`UsageDto`] at `now` with explicit `stale` labels and timestamps.
    ///
    /// - Fields older than `DEFAULT_STALE_AFTER_SECS` (`900s`) are labelled `stale: true` (never dropped or zeroed).
    /// - Windows older than `900s` or with `resets_at <= now` are labelled `stale: true` (never dropped or zeroed).
    /// - `None` stays `None` (`unknown`), never coerced to `0`.
    pub(crate) fn snapshot(&self, now: i64) -> Option<UsageDto> {
        if !self.config.collect {
            return None;
        }
        let state = self.state.as_ref()?;
        let (context_pct, ctx_pct_rep, ctx_pct_rec, ctx_pct_stale) =
            project_field(state.context_pct, now);
        let (context_size, ctx_sz_rep, ctx_sz_rec, ctx_sz_stale) =
            project_field(state.context_size, now);
        let (input_tokens, in_rep, in_rec, in_stale) = project_field(state.input_tokens, now);
        let (output_tokens, out_rep, out_rec, out_stale) = project_field(state.output_tokens, now);
        let (cost_usd, cost_rep, cost_rec, cost_stale) = project_field(state.cost_usd, now);
        let estimate = cost_usd.map(|_| CostEstimateKind::ListPrice);

        let windows = state
            .windows
            .values()
            .map(|sw| UsageWindowDto {
                name: sw.window.name.clone(),
                used_pct: sw.window.used_pct,
                resets_at: sw.window.resets_at,
                reported_at: sw.window.reported_at,
                received_at: sw.received_at,
                stale: !is_window_fresh(&sw.window, now),
            })
            .collect();

        Some(UsageDto {
            generation: state.generation,
            source: state.source,
            context_pct,
            context_size,
            input_tokens,
            output_tokens,
            cost_usd,
            estimate,
            field_reported_at: FieldTimestamps {
                context_pct: ctx_pct_rep,
                context_size: ctx_sz_rep,
                input_tokens: in_rep,
                output_tokens: out_rep,
                cost_usd: cost_rep,
            },
            field_received_at: FieldTimestamps {
                context_pct: ctx_pct_rec,
                context_size: ctx_sz_rec,
                input_tokens: in_rec,
                output_tokens: out_rec,
                cost_usd: cost_rec,
            },
            stale: FieldStaleFlags {
                context_pct: ctx_pct_stale,
                context_size: ctx_sz_stale,
                input_tokens: in_stale,
                output_tokens: out_stale,
                cost_usd: cost_stale,
            },
            windows,
        })
    }
}

fn checked_skew_exceeded(reported_at: i64, now: i64) -> Result<bool, UsageError> {
    if reported_at < 0 || now < 0 {
        return Err(UsageError::InvalidTimestamp);
    }
    match reported_at.checked_sub(now) {
        Some(diff) => Ok(diff > MAX_FUTURE_SKEW_SECS),
        None => Ok(true),
    }
}

fn validate_bounded_name(name: &str) -> Result<(), UsageError> {
    if name.is_empty()
        || name.len() > MAX_NAME_LEN
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(UsageError::InvalidWindowName);
    }
    Ok(())
}

fn validate_window(win: &UsageWindow, now: i64) -> Result<(), UsageError> {
    validate_bounded_name(&win.name)?;
    if let Some(resets_at) = win.resets_at {
        if resets_at < 0 {
            return Err(UsageError::InvalidTimestamp);
        }
    }
    if checked_skew_exceeded(win.reported_at, now)? {
        return Err(UsageError::FutureSkew {
            reported_at: win.reported_at,
            now,
        });
    }
    validate_pct("window.used_pct", win.used_pct)?;
    Ok(())
}

fn validate_report(report: &UsageReport, now: i64) -> Result<(), UsageError> {
    if checked_skew_exceeded(report.reported_at, now)? {
        return Err(UsageError::FutureSkew {
            reported_at: report.reported_at,
            now,
        });
    }
    if let Some(pct) = report.fields.context_pct {
        validate_pct("context_pct", pct)?;
    }
    if let Some(cost) = report.fields.cost_usd {
        if !cost.is_finite() || cost < 0.0 {
            return Err(UsageError::InvalidCost);
        }
    }
    for win in &report.fields.windows {
        validate_window(win, now)?;
    }
    Ok(())
}

fn validate_pct(field: &'static str, pct: f64) -> Result<(), UsageError> {
    if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
        return Err(UsageError::InvalidPercentage { field });
    }
    Ok(())
}

fn merge_field<T: Copy>(
    slot: &mut Option<StampedValue<T>>,
    incoming: Option<T>,
    reported_at: i64,
    received_at: i64,
) {
    if let Some(val) = incoming {
        match slot {
            Some(existing) if existing.reported_at > reported_at => {}
            _ => {
                *slot = Some(StampedValue {
                    value: val,
                    reported_at,
                    received_at,
                });
            }
        }
    }
}

fn project_field<T: Copy>(
    slot: Option<StampedValue<T>>,
    now: i64,
) -> (Option<T>, Option<i64>, Option<i64>, bool) {
    match slot {
        Some(sv) => (
            Some(sv.value),
            Some(sv.reported_at),
            Some(sv.received_at),
            !is_fresh(sv.reported_at, now),
        ),
        None => (None, None, None, false),
    }
}

fn is_fresh(reported_at: i64, now: i64) -> bool {
    match now.checked_sub(reported_at) {
        Some(age) if age >= 0 => age <= DEFAULT_STALE_AFTER_SECS,
        _ => false,
    }
}

fn is_window_fresh(win: &UsageWindow, now: i64) -> bool {
    if !is_fresh(win.reported_at, now) {
        return false;
    }
    if let Some(resets_at) = win.resets_at {
        if resets_at <= now {
            return false;
        }
    }
    true
}

/// Composite key for private in-memory per-account quota freshness.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct QuotaKey {
    pub provider: String,
    pub account: String,
    pub bucket: String,
    pub window: String,
}

/// Identifier-omitted quota freshness snapshot for safe unprivileged projection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ScopedQuotaSnapshot {
    pub bucket: String,
    pub window: String,
    pub used_pct: f64,
    pub resets_at: Option<i64>,
    pub reported_at: i64,
    pub received_at: i64,
    pub age_s: i64,
    pub stale: bool,
}

/// Synthetic local-Q source state for Phase 2 fake-input testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalQuotaSourceState {
    Disabled,
    AbsentSource,
    RegisteredButFailing,
    Fresh,
}

/// Projection outcome for local-Q source states.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum LocalQuotaProjection {
    Omitted,
    UnknownOrStale(Vec<ScopedQuotaSnapshot>),
    Rows(Vec<ScopedQuotaSnapshot>),
}

#[derive(Debug, Clone)]
struct StoredQuotaEntry {
    window: UsageWindow,
    received_at: i64,
}

/// Private, bounded (`MAX_QUOTA_ENTRIES = 64`), in-memory per-account quota freshness store.
///
/// Tracks a global `evicted_floor_reported_at` watermark so older reports cannot
/// resurrect rows without unbounded tombstone metadata. When full, the candidate
/// victim is inspected *before* any mutation: an unseen incoming report older than
/// or equal to `max(old_floor, victim.reported_at)` is refused without evicting
/// the newer victim.
#[derive(Debug, Default)]
pub(crate) struct QuotaFreshnessStore {
    entries: BTreeMap<QuotaKey, StoredQuotaEntry>,
    evicted_floor_reported_at: Option<i64>,
}

impl QuotaFreshnessStore {
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn upsert(
        &mut self,
        key: QuotaKey,
        window: UsageWindow,
        now: i64,
    ) -> Result<(), UsageError> {
        validate_bounded_name(&key.provider)?;
        validate_bounded_name(&key.account)?;
        validate_bounded_name(&key.bucket)?;
        validate_bounded_name(&key.window)?;
        validate_window(&window, now)?;

        if let Some(floor) = self.evicted_floor_reported_at {
            if window.reported_at <= floor {
                return Err(UsageError::EvictedStaleReport {
                    reported_at: window.reported_at,
                    floor,
                });
            }
        }

        if let Some(existing) = self.entries.get(&key) {
            if existing.window.reported_at > window.reported_at {
                return Ok(());
            }
        } else if self.entries.len() >= MAX_QUOTA_ENTRIES {
            // Select candidate victim without mutating state first.
            let Some((victim_key, victim_rep)) = self
                .entries
                .iter()
                .min_by(|(ka, ea), (kb, eb)| {
                    ea.window
                        .reported_at
                        .cmp(&eb.window.reported_at)
                        .then_with(|| ka.cmp(kb))
                })
                .map(|(k, e)| (k.clone(), e.window.reported_at))
            else {
                unreachable!("entries.len() >= MAX_QUOTA_ENTRIES");
            };

            let effective_floor = self
                .evicted_floor_reported_at
                .map_or(victim_rep, |f| f.max(victim_rep));
            if window.reported_at <= effective_floor {
                return Err(UsageError::EvictedStaleReport {
                    reported_at: window.reported_at,
                    floor: effective_floor,
                });
            }

            self.entries.remove(&victim_key);
            self.evicted_floor_reported_at = Some(effective_floor);
        }

        self.entries.insert(
            key,
            StoredQuotaEntry {
                window,
                received_at: now,
            },
        );
        Ok(())
    }

    /// Returns quota entries for `(provider, account)` with `provider` and `account`
    /// identifiers stripped, and with explicit `age_s` and `stale` labels (never dropped).
    pub(crate) fn scoped_snapshot(
        &self,
        provider: &str,
        account: &str,
        now: i64,
    ) -> Vec<ScopedQuotaSnapshot> {
        self.entries
            .iter()
            .filter(|(k, _)| k.provider == provider && k.account == account)
            .map(|(k, entry)| ScopedQuotaSnapshot {
                bucket: k.bucket.clone(),
                window: k.window.clone(),
                used_pct: entry.window.used_pct,
                resets_at: entry.window.resets_at,
                reported_at: entry.window.reported_at,
                received_at: entry.received_at,
                age_s: now.saturating_sub(entry.window.reported_at).max(0),
                stale: !is_window_fresh(&entry.window, now),
            })
            .collect()
    }

    /// Projects local-Q state according to the fake source state without exposing identifiers.
    pub(crate) fn project_source_state(
        &self,
        source_state: LocalQuotaSourceState,
        provider: &str,
        account: &str,
        now: i64,
    ) -> LocalQuotaProjection {
        match source_state {
            LocalQuotaSourceState::Disabled | LocalQuotaSourceState::AbsentSource => {
                LocalQuotaProjection::Omitted
            }
            LocalQuotaSourceState::RegisteredButFailing => {
                let mut rows = self.scoped_snapshot(provider, account, now);
                for r in &mut rows {
                    r.stale = true;
                }
                LocalQuotaProjection::UnknownOrStale(rows)
            }
            LocalQuotaSourceState::Fresh => {
                LocalQuotaProjection::Rows(self.scoped_snapshot(provider, account, now))
            }
        }
    }
}

fn opt_object<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<&'a serde_json::Map<String, Value>>, UsageError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(m)) => Ok(Some(m)),
        Some(_) => Err(UsageError::MalformedInput),
    }
}

fn opt_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Result<Option<u64>, UsageError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or(UsageError::MalformedInput),
    }
}

fn opt_nonneg_i64(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<i64>, UsageError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v.as_i64().ok_or(UsageError::InvalidTimestamp)?;
            if n < 0 {
                return Err(UsageError::InvalidTimestamp);
            }
            Ok(Some(n))
        }
    }
}

fn opt_f64_or_err(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    err: UsageError,
) -> Result<Option<f64>, UsageError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_f64().map(Some).ok_or(err),
    }
}

/// Strict allowlist parser for synthetic Claude Code `statusLine` JSON (r6 §2.2).
///
/// Extracts only:
/// - `cost.total_cost_usd`
/// - `context_window.{used_percentage, context_window_size, total_input_tokens, total_output_tokens}`
/// - `rate_limits.{five_hour, seven_day}.{used_percentage, resets_at}`
///
/// Rejects scalar/array JSON, wrong-typed present known fields, negative `resets_at`,
/// and empty reports with no usable fields.
pub fn parse_claude_statusline(
    raw: &[u8],
    generation: u64,
    reported_at: i64,
    now: i64,
) -> Result<UsageReport, UsageError> {
    use crate::client::session_controls::WindowBasis;

    let val: Value = serde_json::from_slice(raw).map_err(|_| UsageError::MalformedInput)?;
    let root = val.as_object().ok_or(UsageError::MalformedInput)?;

    let mut fields = UsageFields::default();

    if let Some(cw) = opt_object(root, "context_window")? {
        fields.context_pct = opt_f64_or_err(
            cw,
            "used_percentage",
            UsageError::InvalidPercentage {
                field: "context_pct",
            },
        )?;
        fields.context_size = opt_u64(cw, "context_window_size")?;
        fields.input_tokens = opt_u64(cw, "total_input_tokens")?;
        fields.output_tokens = opt_u64(cw, "total_output_tokens")?;

        let has_current_usage_key = cw.contains_key("current_usage");
        let current_sum = if let Some(cu) = opt_object(cw, "current_usage")? {
            let input = opt_u64(cu, "input_tokens")?.unwrap_or(0);
            let creation = opt_u64(cu, "cache_creation_input_tokens")?.unwrap_or(0);
            let read = opt_u64(cu, "cache_read_input_tokens")?.unwrap_or(0);
            Some(input.saturating_add(creation).saturating_add(read))
        } else {
            None
        };

        let effective_pct = fields.context_pct;
        match current_sum {
            Some(sum) if sum > 0 => {
                // total_input_tokens already includes cache creation + read; fallback to sum only if absent.
                if let Some(total) = fields.input_tokens {
                    if total != sum {
                        tracing::debug!(
                            total_input_tokens = total,
                            current_usage_sum = sum,
                            "claude statusLine total_input_tokens differs from current_usage sum"
                        );
                    }
                }
                let raw_used = fields.input_tokens.unwrap_or(sum);
                fields.context_used_tokens = Some(raw_used);
                fields.context_sample_key = Some(format!(
                    "claude:{:?}:{:?}:{}:{:?}:{:?}",
                    fields.input_tokens,
                    fields.output_tokens,
                    sum,
                    fields.context_size,
                    effective_pct
                ));
                if let Some(win) = fields.context_size.filter(|&w| w > 0) {
                    fields.context_pct =
                        Some(((raw_used as f64 / win as f64) * 100.0).clamp(0.0, 100.0));
                    fields.context_basis = Some(WindowBasis::Advertised);
                    if let Some(eff) = effective_pct {
                        fields.context_native_pct = Some(eff);
                        fields.context_native_basis = Some(WindowBasis::Effective);
                    }
                } else if effective_pct.is_some() {
                    fields.context_basis = Some(WindowBasis::Effective);
                } else {
                    fields.context_unavailable_yet = true;
                }
            }
            _ if has_current_usage_key => {
                // Explicit null or zero current_usage (e.g. post-/compact before next API response) -> UNKNOWN.
                fields.context_used_tokens = None;
                fields.context_pct = None;
                fields.context_basis = None;
                fields.context_unavailable_yet = true;
            }
            _ if effective_pct.is_some() => {
                fields.context_used_tokens = None;
                fields.context_basis = Some(WindowBasis::Effective);
            }
            _ => {
                fields.context_unavailable_yet = true;
            }
        }
    }

    if let Some(cost) = opt_object(root, "cost")? {
        fields.cost_usd = opt_f64_or_err(cost, "total_cost_usd", UsageError::InvalidCost)?;
    }

    if let Some(rl) = opt_object(root, "rate_limits")? {
        for name in ["five_hour", "seven_day"] {
            if let Some(wobj) = opt_object(rl, name)? {
                let Some(used_pct) = opt_f64_or_err(
                    wobj,
                    "used_percentage",
                    UsageError::InvalidPercentage {
                        field: "window.used_pct",
                    },
                )?
                else {
                    return Err(UsageError::MalformedInput);
                };
                let resets_at = opt_nonneg_i64(wobj, "resets_at")?;
                fields.windows.push(UsageWindow {
                    name: name.to_string(),
                    used_pct,
                    resets_at,
                    reported_at,
                });
            }
        }
    }

    if fields.is_empty() {
        return Err(UsageError::NoUsableFields);
    }

    let report = UsageReport {
        generation,
        source: UsageSource::ClaudeStatusline,
        reported_at,
        fields,
    };
    validate_report(&report, now)?;
    Ok(report)
}

/// Strict allowlist parser for synthetic Codex `token_count` JSON events (r6 §2.2).
///
/// Extracts only:
/// - `info.total_token_usage.{input_tokens, output_tokens}`
/// - `info.model_context_window`
/// - `rate_limits.{primary, secondary}.{used_percent, resets_at}`
///
/// When `rate_limits` is `null` or absent, `windows` is empty. `cost_usd` is always `None`.
pub fn parse_codex_token_count(
    raw: &[u8],
    generation: u64,
    reported_at: i64,
    now: i64,
) -> Result<UsageReport, UsageError> {
    use crate::client::session_controls::{codex_native_ratio, WindowBasis};

    let val: Value = serde_json::from_slice(raw).map_err(|_| UsageError::MalformedInput)?;
    let root = val.as_object().ok_or(UsageError::MalformedInput)?;

    let mut fields = UsageFields::default();

    if let Some(info) = opt_object(root, "info")? {
        if let Some(usage) = opt_object(info, "total_token_usage")? {
            fields.input_tokens = opt_u64(usage, "input_tokens")?;
            fields.output_tokens = opt_u64(usage, "output_tokens")?;
        }
        fields.context_size = opt_u64(info, "model_context_window")?;
        if let Some(last) = opt_object(info, "last_token_usage")? {
            let used = match opt_u64(last, "total_tokens")? {
                Some(total) => Some(total),
                None => {
                    let inp = opt_u64(last, "input_tokens")?;
                    let cached = opt_u64(last, "cached_input_tokens")?;
                    let out = opt_u64(last, "output_tokens")?;
                    let reasoning = opt_u64(last, "reasoning_output_tokens")?;
                    if inp.is_some() || cached.is_some() || out.is_some() || reasoning.is_some() {
                        Some(
                            inp.unwrap_or(0)
                                .saturating_add(cached.unwrap_or(0))
                                .saturating_add(out.unwrap_or(0))
                                .saturating_add(reasoning.unwrap_or(0)),
                        )
                    } else {
                        None
                    }
                }
            };
            fields.context_used_tokens = used;
            if let (Some(used), Some(win)) = (used, fields.context_size) {
                if win > 0 {
                    fields.context_pct =
                        Some(((used as f64 / win as f64) * 100.0).clamp(0.0, 100.0));
                    fields.context_basis = Some(WindowBasis::Advertised);
                    if let Some(ratio) = codex_native_ratio(used, win) {
                        fields.context_native_pct = Some(ratio * 100.0);
                        fields.context_native_basis = Some(WindowBasis::CodexNativeBaseline);
                    }
                }
            }
        } else {
            fields.context_unavailable_yet = true;
        }
    }

    if let Some(rl) = opt_object(root, "rate_limits")? {
        for name in ["primary", "secondary"] {
            if let Some(wobj) = opt_object(rl, name)? {
                let Some(used_pct) = opt_f64_or_err(
                    wobj,
                    "used_percent",
                    UsageError::InvalidPercentage {
                        field: "window.used_pct",
                    },
                )?
                else {
                    return Err(UsageError::MalformedInput);
                };
                let resets_at = opt_nonneg_i64(wobj, "resets_at")?;
                fields.windows.push(UsageWindow {
                    name: name.to_string(),
                    used_pct,
                    resets_at,
                    reported_at,
                });
            }
        }
    }

    if fields.is_empty() {
        return Err(UsageError::NoUsableFields);
    }

    let report = UsageReport {
        generation,
        source: UsageSource::CodexTokenCount,
        reported_at,
        fields,
    };
    validate_report(&report, now)?;
    Ok(report)
}

/// Strict allowlist parser for Codex `app-server` `thread/tokenUsage/updated` notifications.
pub fn parse_codex_thread_token_usage(
    raw: &[u8],
    generation: u64,
    reported_at: i64,
    now: i64,
) -> Result<UsageReport, UsageError> {
    use crate::client::session_controls::{codex_native_ratio, WindowBasis};

    let val: Value = serde_json::from_slice(raw).map_err(|_| UsageError::MalformedInput)?;
    let root = val.as_object().ok_or(UsageError::MalformedInput)?;
    if root.get("method").and_then(Value::as_str) != Some("thread/tokenUsage/updated") {
        return Err(UsageError::MalformedInput);
    }
    let params = opt_object(root, "params")?.ok_or(UsageError::MalformedInput)?;
    let mut fields = UsageFields::default();
    if let Some(turn_id) = params.get("turnId").and_then(Value::as_str) {
        if !turn_id.trim().is_empty() {
            fields.provider_turn_id = Some(turn_id.to_string());
        }
    }
    if let Some(tu) = opt_object(params, "tokenUsage")? {
        fields.context_size = opt_u64(tu, "modelContextWindow")?;
        if let Some(total) = opt_object(tu, "total")? {
            fields.input_tokens = opt_u64(total, "inputTokens")?;
            fields.output_tokens = opt_u64(total, "outputTokens")?;
        }
        if let Some(last) = opt_object(tu, "last")? {
            let used = opt_u64(last, "totalTokens")?;
            fields.context_used_tokens = used;
            if let (Some(used), Some(win)) = (used, fields.context_size) {
                if win > 0 {
                    fields.context_pct =
                        Some(((used as f64 / win as f64) * 100.0).clamp(0.0, 100.0));
                    fields.context_basis = Some(WindowBasis::Advertised);
                    if let Some(ratio) = codex_native_ratio(used, win) {
                        fields.context_native_pct = Some(ratio * 100.0);
                        fields.context_native_basis = Some(WindowBasis::CodexNativeBaseline);
                    }
                }
            }
        } else {
            fields.context_unavailable_yet = true;
        }
    }
    if fields.is_empty() {
        return Err(UsageError::NoUsableFields);
    }
    let report = UsageReport {
        generation,
        source: UsageSource::CodexTokenCount,
        reported_at,
        fields,
    };
    validate_report(&report, now)?;
    Ok(report)
}

pub fn occupancy_from_report(
    report: &UsageReport,
    received_at_ms: i64,
    context_epoch: Option<u64>,
) -> crate::client::session_controls::ContextOccupancy {
    use crate::client::session_controls::{
        ContextOccupancy, OccupancySource, OccupancySupport, WindowBasis,
    };
    if report.fields.context_unavailable_yet
        && report.fields.context_pct.is_none()
        && report.fields.context_used_tokens.is_none()
    {
        return ContextOccupancy::unavailable_yet(context_epoch, None);
    }
    let source = match report.source {
        UsageSource::ClaudeStatusline => OccupancySource::ClaudeStatusline,
        UsageSource::CodexTokenCount => OccupancySource::CodexTokenUsage,
        UsageSource::AdapterReported => OccupancySource::Adapter,
    };
    let used_ratio = report
        .fields
        .context_pct
        .map(|p| (p / 100.0).clamp(0.0, 1.0));
    let support = if used_ratio.is_some() || report.fields.context_used_tokens.is_some() {
        OccupancySupport::Supported
    } else {
        OccupancySupport::UnavailableYet
    };
    let basis = report.fields.context_basis.unwrap_or(WindowBasis::Unknown);
    let (used_tokens, window_tokens) = if basis == WindowBasis::Effective {
        (None, None)
    } else {
        (
            report.fields.context_used_tokens,
            report.fields.context_size,
        )
    };
    ContextOccupancy {
        used_tokens,
        window_tokens,
        used_ratio,
        basis,
        source,
        support,
        unsupported_reason: None,
        observed_at: Some(report.reported_at.saturating_mul(1000)),
        received_at: Some(received_at_ms),
        stale: false,
        context_epoch: context_epoch.or(report.fields.context_epoch),
        native_used_ratio: report
            .fields
            .context_native_pct
            .map(|p| (p / 100.0).clamp(0.0, 1.0)),
        native_basis: report
            .fields
            .context_native_basis
            .unwrap_or(WindowBasis::Unknown),
    }
}

pub(crate) fn record_context_occupancy(
    db: &rusqlite::Connection,
    session_id: &str,
    generation: u64,
    occ: &crate::client::session_controls::ContextOccupancy,
) -> rusqlite::Result<()> {
    record_context_occupancy_with_key(db, session_id, generation, occ, None)
}

pub(crate) fn record_context_occupancy_with_key(
    db: &rusqlite::Connection,
    session_id: &str,
    generation: u64,
    occ: &crate::client::session_controls::ContextOccupancy,
    sample_key: Option<&str>,
) -> rusqlite::Result<()> {
    use rusqlite::OptionalExtension;
    let existing: Option<(Option<String>, Option<i64>)> = db
        .query_row(
            "SELECT sample_key, observed_at FROM session_context_occupancy
             WHERE session_id = ?1 AND generation = ?2",
            rusqlite::params![session_id, i64::try_from(generation).unwrap_or(0)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let observed_at = match (sample_key, existing) {
        (Some(k), Some((Some(prev_k), Some(prev_obs)))) if prev_k == k => Some(prev_obs),
        _ => occ.observed_at,
    };

    let support =
        serde_json::to_string(&occ.support).unwrap_or_else(|_| "\"unavailable_yet\"".into());
    let source = serde_json::to_string(&occ.source).unwrap_or_else(|_| "\"none\"".into());
    let basis = serde_json::to_string(&occ.basis).unwrap_or_else(|_| "\"unknown\"".into());
    let native_basis =
        serde_json::to_string(&occ.native_basis).unwrap_or_else(|_| "\"unknown\"".into());
    db.execute(
        "INSERT INTO session_context_occupancy(
            session_id, generation, support, source, basis, used_tokens, window_tokens,
            used_ratio, observed_at, received_at, context_epoch, unsupported_reason,
            native_used_ratio, native_basis, sample_key
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
         ON CONFLICT(session_id, generation) DO UPDATE SET
            support=excluded.support,
            source=excluded.source,
            basis=excluded.basis,
            used_tokens=excluded.used_tokens,
            window_tokens=excluded.window_tokens,
            used_ratio=excluded.used_ratio,
            observed_at=excluded.observed_at,
            received_at=excluded.received_at,
            context_epoch=excluded.context_epoch,
            unsupported_reason=excluded.unsupported_reason,
            native_used_ratio=excluded.native_used_ratio,
            native_basis=excluded.native_basis,
            sample_key=excluded.sample_key",
        rusqlite::params![
            session_id,
            i64::try_from(generation).unwrap_or(0),
            support.trim_matches('"'),
            source.trim_matches('"'),
            basis.trim_matches('"'),
            occ.used_tokens.and_then(|v| i64::try_from(v).ok()),
            occ.window_tokens.and_then(|v| i64::try_from(v).ok()),
            occ.used_ratio,
            observed_at,
            occ.received_at,
            occ.context_epoch.and_then(|v| i64::try_from(v).ok()),
            occ.unsupported_reason,
            occ.native_used_ratio,
            native_basis.trim_matches('"'),
            sample_key,
        ],
    )?;
    Ok(())
}

pub(crate) fn load_context_occupancy(
    db: &rusqlite::Connection,
    session_id: &str,
    generation: u64,
    now_ms: i64,
) -> rusqlite::Result<Option<crate::client::session_controls::ContextOccupancy>> {
    use crate::client::session_controls::{
        ContextOccupancy, OccupancySource, OccupancySupport, WindowBasis,
    };
    use rusqlite::OptionalExtension;

    let parse_basis = |s: &str| match s {
        "effective" => WindowBasis::Effective,
        "advertised" => WindowBasis::Advertised,
        "codex_native_baseline" => WindowBasis::CodexNativeBaseline,
        _ => WindowBasis::Unknown,
    };

    db.query_row(
        "SELECT support, source, basis, used_tokens, window_tokens, used_ratio,
                observed_at, received_at, context_epoch, unsupported_reason,
                native_used_ratio, native_basis
         FROM session_context_occupancy
         WHERE session_id = ?1 AND generation = ?2",
        rusqlite::params![session_id, i64::try_from(generation).unwrap_or(0)],
        |r| {
            let support_s: String = r.get(0)?;
            let source_s: String = r.get(1)?;
            let basis_s: String = r.get(2)?;
            let used_tokens: Option<i64> = r.get(3)?;
            let window_tokens: Option<i64> = r.get(4)?;
            let used_ratio: Option<f64> = r.get(5)?;
            let observed_at: Option<i64> = r.get(6)?;
            let received_at: Option<i64> = r.get(7)?;
            let context_epoch: Option<i64> = r.get(8)?;
            let unsupported_reason: Option<String> = r.get(9)?;
            let native_used_ratio: Option<f64> = r.get(10)?;
            let native_basis_s: String = r.get(11)?;
            let support = match support_s.as_str() {
                "supported" => OccupancySupport::Supported,
                "unsupported" => OccupancySupport::Unsupported,
                _ => OccupancySupport::UnavailableYet,
            };
            let source = match source_s.as_str() {
                "claude_statusline" => OccupancySource::ClaudeStatusline,
                "claude_sdk_context_usage" => OccupancySource::ClaudeSdkContextUsage,
                "codex_token_usage" => OccupancySource::CodexTokenUsage,
                "adapter" => OccupancySource::Adapter,
                _ => OccupancySource::None,
            };
            let basis = parse_basis(basis_s.as_str());
            let native_basis = parse_basis(native_basis_s.as_str());
            Ok(ContextOccupancy {
                used_tokens: used_tokens.and_then(|v| u64::try_from(v).ok()),
                window_tokens: window_tokens.and_then(|v| u64::try_from(v).ok()),
                used_ratio,
                basis,
                source,
                support,
                unsupported_reason,
                observed_at,
                received_at,
                stale: false,
                context_epoch: context_epoch.and_then(|v| u64::try_from(v).ok()),
                native_used_ratio,
                native_basis,
            }
            .with_staleness(now_ms))
        },
    )
    .optional()
}

/// Outcome of the non-blocking side-channel allowlist tap in [`tap_passthrough`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TapSideStatus {
    Disabled,
    Sent,
    TruncatedPrefix,
    MalformedIgnored,
    BudgetExceeded,
    SinkFull,
    SinkClosed,
}

/// Inspection and time budgets for [`tap_passthrough`].
///
/// Runtime budgets are always clamped to `TAP_INSPECT_CAP_BYTES` (`64 KiB`) and
/// `TAP_SIDE_BUDGET` (`50 ms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TapBudgets {
    pub inspect_cap: usize,
    pub side_budget: Duration,
}

impl Default for TapBudgets {
    fn default() -> Self {
        Self {
            inspect_cap: TAP_INSPECT_CAP_BYTES,
            side_budget: TAP_SIDE_BUDGET,
        }
    }
}

impl TapBudgets {
    fn clamped(self) -> Self {
        Self {
            inspect_cap: self.inspect_cap.min(TAP_INSPECT_CAP_BYTES),
            side_budget: self.side_budget.min(TAP_SIDE_BUDGET),
        }
    }
}

/// Streaming full-stdin passthrough with bounded, pre-enqueue allowlist parsing.
pub fn tap_passthrough<R: Read, W: Write>(
    config: &UsageConfig,
    reader: R,
    writer: W,
    sink: Option<&SyncSender<UsageReport>>,
    generation: u64,
    now: i64,
    budgets: TapBudgets,
) -> io::Result<(u64, TapSideStatus)> {
    let start = Instant::now();
    tap_passthrough_with_clock(
        config,
        reader,
        writer,
        sink,
        generation,
        now,
        budgets,
        || start.elapsed(),
        || {},
    )
}

/// Deterministic clock/work seam for [`tap_passthrough`].
///
/// Checks the clamped side-work budget both **before** parsing and **after**
/// parsing (immediately before enqueueing), so expired parse output never enqueues.
#[allow(clippy::too_many_arguments)]
fn tap_passthrough_with_clock<R: Read, W: Write, C, Wk>(
    config: &UsageConfig,
    mut reader: R,
    mut writer: W,
    sink: Option<&SyncSender<UsageReport>>,
    generation: u64,
    now: i64,
    budgets: TapBudgets,
    mut elapsed_fn: C,
    mut on_parse_work: Wk,
) -> io::Result<(u64, TapSideStatus)>
where
    C: FnMut() -> Duration,
    Wk: FnMut(),
{
    let effective = budgets.clamped();
    let enabled = config.is_source_enabled(UsageSource::ClaudeStatusline);
    let mut buf = [0u8; 8192];
    let mut total_bytes: u64 = 0;
    let mut captured = if enabled {
        Vec::with_capacity(effective.inspect_cap.min(8192))
    } else {
        Vec::new()
    };
    let mut truncated = false;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        total_bytes += n as u64;

        if enabled && !truncated && elapsed_fn() < effective.side_budget {
            let remaining = effective.inspect_cap.saturating_sub(captured.len());
            if remaining == 0 {
                truncated = true;
            } else {
                let take = remaining.min(n);
                captured.extend_from_slice(&buf[..take]);
                if take < n {
                    truncated = true;
                }
            }
        }
    }
    writer.flush()?;

    if !enabled {
        return Ok((total_bytes, TapSideStatus::Disabled));
    }

    if elapsed_fn() >= effective.side_budget {
        return Ok((total_bytes, TapSideStatus::BudgetExceeded));
    }

    if truncated {
        return Ok((total_bytes, TapSideStatus::TruncatedPrefix));
    }

    let parsed = parse_claude_statusline(&captured, generation, now, now);
    on_parse_work();

    // Cooperative post-parse / pre-enqueue check: expired parse output never enqueues.
    if elapsed_fn() >= effective.side_budget {
        return Ok((total_bytes, TapSideStatus::BudgetExceeded));
    }

    let Ok(report) = parsed else {
        return Ok((total_bytes, TapSideStatus::MalformedIgnored));
    };

    let Some(tx) = sink else {
        return Ok((total_bytes, TapSideStatus::SinkClosed));
    };

    let status = match tx.try_send(report) {
        Ok(()) => TapSideStatus::Sent,
        Err(TrySendError::Full(_)) => TapSideStatus::SinkFull,
        Err(TrySendError::Disconnected(_)) => TapSideStatus::SinkClosed,
    };

    Ok((total_bytes, status))
}

/// Helper to create a bounded non-blocking allowlisted report sink for tests and callers.
pub(crate) fn bounded_tap_sink(
    capacity: usize,
) -> (SyncSender<UsageReport>, mpsc::Receiver<UsageReport>) {
    mpsc::sync_channel(capacity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::cell::Cell;
    use std::io::Cursor;

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn all_sources_enabled() -> UsageConfig {
        UsageConfig {
            collect: true,
            claude_statusline: true,
            codex_token_count: true,
            adapter_reported: true,
        }
    }

    #[test]
    fn u0_default_off_including_adapter_reported_and_no_tap_work() {
        let cfg = UsageConfig::default();
        assert!(!cfg.collect);
        assert!(!cfg.claude_statusline);
        assert!(!cfg.codex_token_count);
        assert!(!cfg.adapter_reported);

        let mut store = UsageStore::new(cfg.clone());
        assert_eq!(
            store.begin_generation(1),
            Err(UsageError::CollectionDisabled)
        );
        assert_eq!(store.snapshot(1000), None);

        let partial_cfg = UsageConfig {
            collect: true,
            ..Default::default()
        };
        let mut store2 = UsageStore::new(partial_cfg);
        store2.begin_generation(1).unwrap();
        assert_eq!(
            store2.ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1000,
                    fields: UsageFields {
                        context_pct: Some(10.0),
                        ..Default::default()
                    },
                },
                1000,
            ),
            Err(UsageError::CollectionDisabled)
        );

        let payload = br#"{"context_window":{"used_percentage":42.5}}"#;
        let (tx, rx) = bounded_tap_sink(TAP_SINK_CAPACITY);
        let mut out = Vec::new();
        let (bytes, status) = tap_passthrough(
            &cfg,
            Cursor::new(payload),
            &mut out,
            Some(&tx),
            1,
            1000,
            TapBudgets::default(),
        )
        .unwrap();
        assert_eq!(bytes as usize, payload.len());
        assert_eq!(out, payload);
        assert_eq!(status, TapSideStatus::Disabled);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn u1_partial_updates_and_labelled_stale_never_zeroed_or_dropped() {
        let mut store = UsageStore::new(all_sources_enabled());
        store.begin_generation(7).unwrap();

        store
            .ingest(
                UsageReport {
                    generation: 7,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1000,
                    fields: UsageFields {
                        context_pct: Some(25.0),
                        context_size: Some(200_000),
                        input_tokens: Some(1200),
                        output_tokens: None,
                        cost_usd: Some(0.015),
                        windows: vec![UsageWindow {
                            name: "five_hour".to_string(),
                            used_pct: 12.5,
                            resets_at: Some(1500),
                            reported_at: 1000,
                        }],
                        ..Default::default()
                    },
                },
                1000,
            )
            .unwrap();

        store
            .ingest(
                UsageReport {
                    generation: 7,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1600,
                    fields: UsageFields {
                        input_tokens: Some(1500),
                        output_tokens: Some(300),
                        ..Default::default()
                    },
                },
                1600,
            )
            .unwrap();

        let snap_1600 = store.snapshot(1600).unwrap();
        assert_eq!(snap_1600.context_pct, Some(25.0));
        assert!(!snap_1600.stale.context_pct);
        assert_eq!(snap_1600.input_tokens, Some(1500));
        assert_eq!(snap_1600.output_tokens, Some(300));
        assert_eq!(snap_1600.windows.len(), 1);
        assert_eq!(snap_1600.windows[0].name, "five_hour");
        assert!(snap_1600.windows[0].stale);

        let snap_1901 = store.snapshot(1901).unwrap();
        assert_eq!(snap_1901.context_pct, Some(25.0));
        assert!(snap_1901.stale.context_pct);
        assert_eq!(snap_1901.cost_usd, Some(0.015));
        assert!(snap_1901.stale.cost_usd);
        assert_eq!(
            snap_1901.format_cost_usd(),
            "≈ $0.0150 (estimate: list_price, stale)"
        );
        assert!(!snap_1901.stale.input_tokens);
    }

    #[test]
    fn u3_u4_checked_time_arithmetic_and_validation() {
        let mut store = UsageStore::new(all_sources_enabled());
        store.begin_generation(1).unwrap();

        assert!(matches!(
            store.ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: i64::MAX,
                    fields: UsageFields {
                        context_pct: Some(10.0),
                        ..Default::default()
                    },
                },
                1000,
            ),
            Err(UsageError::FutureSkew { .. })
        ));
        assert!(matches!(
            store.ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: i64::MIN,
                    fields: UsageFields {
                        context_pct: Some(10.0),
                        ..Default::default()
                    },
                },
                1000,
            ),
            Err(UsageError::InvalidTimestamp)
        ));

        // Negative resets_at refused atomically.
        assert_eq!(
            store.ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1000,
                    fields: UsageFields {
                        input_tokens: Some(777),
                        windows: vec![UsageWindow {
                            name: "five_hour".to_string(),
                            used_pct: 10.0,
                            resets_at: Some(-1),
                            reported_at: 1000,
                        }],
                        ..Default::default()
                    },
                },
                1000,
            ),
            Err(UsageError::InvalidTimestamp)
        );
        assert_eq!(store.snapshot(1000).unwrap().input_tokens, None);

        // Out-of-range percentage refused atomically without raw value in error.
        let err = store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1000,
                    fields: UsageFields {
                        context_pct: Some(105.25),
                        input_tokens: Some(999),
                        ..Default::default()
                    },
                },
                1000,
            )
            .unwrap_err();
        assert_eq!(
            err,
            UsageError::InvalidPercentage {
                field: "context_pct"
            }
        );
        assert!(!format!("{err:?}").contains("105.25"));
        assert_eq!(store.snapshot(1000).unwrap().input_tokens, None);
    }

    #[test]
    fn u_window_cardinality_and_name_bounds_atomic_refusal() {
        let mut store = UsageStore::new(all_sources_enabled());
        store.begin_generation(1).unwrap();

        let windows: Vec<UsageWindow> = (0..=MAX_WINDOWS_PER_GENERATION)
            .map(|i| UsageWindow {
                name: format!("win_{i}"),
                used_pct: 10.0,
                resets_at: Some(5000),
                reported_at: 1000,
            })
            .collect();

        // Exceeding MAX_WINDOWS_PER_GENERATION refuses the whole update with zero mutation.
        let err = store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1000,
                    fields: UsageFields {
                        context_pct: Some(44.0),
                        windows,
                        ..Default::default()
                    },
                },
                1000,
            )
            .unwrap_err();
        assert_eq!(
            err,
            UsageError::WindowCapacityExceeded {
                max: MAX_WINDOWS_PER_GENERATION
            }
        );
        let snap = store.snapshot(1000).unwrap();
        assert_eq!(snap.context_pct, None);
        assert!(snap.windows.is_empty());

        // Raw/invalid window name refused without echoing raw name in error.
        let raw_secret = "SECRET_CANARY_WINDOW_NAME";
        let err = store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1000,
                    fields: UsageFields {
                        windows: vec![UsageWindow {
                            name: format!("{raw_secret} spaces!"),
                            used_pct: 10.0,
                            resets_at: None,
                            reported_at: 1000,
                        }],
                        ..Default::default()
                    },
                },
                1000,
            )
            .unwrap_err();
        assert_eq!(err, UsageError::InvalidWindowName);
        assert!(!format!("{err:?}").contains(raw_secret));
    }

    #[test]
    fn r1_input_validation_shapes_and_empty_reports() {
        // Scalar and array JSON rejected.
        assert_eq!(
            parse_claude_statusline(b"42", 1, 1000, 1000),
            Err(UsageError::MalformedInput)
        );
        assert_eq!(
            parse_claude_statusline(b"[]", 1, 1000, 1000),
            Err(UsageError::MalformedInput)
        );

        // Wrong-typed known field rejected atomically.
        let bad_type = br#"{"context_window":{"used_percentage":"bad","total_input_tokens":10}}"#;
        assert_eq!(
            parse_claude_statusline(bad_type, 1, 1000, 1000),
            Err(UsageError::InvalidPercentage {
                field: "context_pct"
            })
        );

        // Present negative resets_at rejected atomically.
        let neg_reset =
            br#"{"context_window":{"used_percentage":12.0},"rate_limits":{"five_hour":{"used_percentage":5.0,"resets_at":-10}}}"#;
        assert_eq!(
            parse_claude_statusline(neg_reset, 1, 1000, 1000),
            Err(UsageError::InvalidTimestamp)
        );

        // Object with no usable fields rejected as NoUsableFields (stays unknown).
        assert_eq!(
            parse_claude_statusline(br#"{"unrelated":"value"}"#, 1, 1000, 1000),
            Err(UsageError::NoUsableFields)
        );
        assert_eq!(
            parse_codex_token_count(
                br#"{"type":"token_count","rate_limits":null}"#,
                1,
                1000,
                1000
            ),
            Err(UsageError::NoUsableFields)
        );
    }

    #[test]
    fn u4_bounded_generation_lifecycle_prevents_resurrection() {
        let mut store = UsageStore::new(all_sources_enabled());
        for g in 1..=(MAX_ENDED_GENERATIONS as u64 + 5) {
            store.begin_generation(g).unwrap();
        }
        assert!(store.ended_generations.len() <= MAX_ENDED_GENERATIONS);
        assert_eq!(
            store.ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1000,
                    fields: UsageFields {
                        context_pct: Some(1.0),
                        ..Default::default()
                    },
                },
                1000,
            ),
            Err(UsageError::GenerationEnded { generation: 1 })
        );
    }

    #[test]
    fn u5_u6_allowlist_before_sink_and_deterministic_budget_expiry() {
        let cfg = all_sources_enabled();
        let canary_payload = br#"{
            "oauthAccount": "CANARY_OAUTH_SECRET",
            "email": "canary@example.com",
            "cwd": "/home/canary/private",
            "workspace": {"name": "CANARY_WS"},
            "transcript_path": "/tmp/CANARY_TRANSCRIPT.jsonl",
            "context_window": {
                "used_percentage": 41.2,
                "context_window_size": 200000,
                "total_input_tokens": 1000,
                "total_output_tokens": 250
            },
            "cost": { "total_cost_usd": 0.042 },
            "rate_limits": {
                "five_hour": { "used_percentage": 18.5, "resets_at": 2000 },
                "seven_day": { "used_percentage": 5.0, "resets_at": 9000 }
            }
        }"#;

        let (tx, rx) = bounded_tap_sink(TAP_SINK_CAPACITY);
        let mut out = Vec::new();
        let (n, status) = tap_passthrough_with_clock(
            &cfg,
            Cursor::new(canary_payload),
            &mut out,
            Some(&tx),
            1,
            1000,
            TapBudgets::default(),
            || Duration::from_millis(10),
            || {},
        )
        .unwrap();
        assert_eq!(n as usize, canary_payload.len());
        assert_eq!(out, canary_payload);
        assert_eq!(status, TapSideStatus::Sent);

        let queued = rx.recv().unwrap();
        let serialized = serde_json::to_string(&queued).unwrap();
        for canary in [
            "oauthAccount",
            "CANARY_OAUTH_SECRET",
            "canary@example.com",
            "/home/canary/private",
            "CANARY_WS",
            "/tmp/CANARY_TRANSCRIPT.jsonl",
        ] {
            assert!(
                !serialized.contains(canary),
                "raw canary leaked into sink queue: {canary}"
            );
        }

        // Deterministic clock/work seam: caller passes oversized budget (500ms),
        // clamped to 50ms; parse work pushes elapsed to 55ms -> expired output NEVER enqueues,
        // while full stdin forwarding remains unchanged.
        let elapsed = Cell::new(Duration::from_millis(10));
        let (tx2, rx2) = bounded_tap_sink(TAP_SINK_CAPACITY);
        let mut out2 = Vec::new();
        let (n2, status2) = tap_passthrough_with_clock(
            &cfg,
            Cursor::new(canary_payload),
            &mut out2,
            Some(&tx2),
            1,
            1000,
            TapBudgets {
                inspect_cap: TAP_INSPECT_CAP_BYTES * 4,
                side_budget: Duration::from_millis(500),
            },
            || elapsed.get(),
            || elapsed.set(Duration::from_millis(55)),
        )
        .unwrap();
        assert_eq!(n2 as usize, canary_payload.len());
        assert_eq!(out2, canary_payload);
        assert_eq!(status2, TapSideStatus::BudgetExceeded);
        assert!(rx2.try_recv().is_err());

        // 1 MiB hash-equal passthrough.
        let one_mib: Vec<u8> = (0..(1024 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_hash = sha256_hex(&one_mib);
        let (tx3, rx3) = bounded_tap_sink(TAP_SINK_CAPACITY);
        let mut out3 = Vec::new();
        let (n3, status3) = tap_passthrough_with_clock(
            &cfg,
            Cursor::new(&one_mib),
            &mut out3,
            Some(&tx3),
            1,
            1000,
            TapBudgets::default(),
            || Duration::from_millis(10),
            || {},
        )
        .unwrap();
        assert_eq!(n3 as usize, one_mib.len());
        assert_eq!(sha256_hex(&out3), expected_hash);
        assert_eq!(status3, TapSideStatus::TruncatedPrefix);
        assert!(rx3.try_recv().is_err());
    }

    #[test]
    fn u7_codex_token_count_approved_shape() {
        let raw = br#"{
            "type": "token_count",
            "info": {
                "total_token_usage": {
                    "input_tokens": 500,
                    "output_tokens": 120
                },
                "model_context_window": 128000
            },
            "rate_limits": null
        }"#;

        let report = parse_codex_token_count(raw, 3, 1000, 1000).unwrap();
        assert_eq!(report.fields.input_tokens, Some(500));
        assert_eq!(report.fields.output_tokens, Some(120));
        assert_eq!(report.fields.context_size, Some(128_000));
        assert_eq!(report.fields.cost_usd, None);
        assert!(report.fields.windows.is_empty());
    }

    #[test]
    fn local_q_eviction_order_bounds_and_two_account_scopes() {
        let mut qstore = QuotaFreshnessStore::default();
        // Fill store with two account scopes; oldest reported_at in store is 2000.
        for i in 0..MAX_QUOTA_ENTRIES {
            let acct = if i % 2 == 0 { "acct-a" } else { "acct-b" };
            qstore
                .upsert(
                    QuotaKey {
                        provider: "anthropic".to_string(),
                        account: acct.to_string(),
                        bucket: format!("b{i}"),
                        window: "five_hour".to_string(),
                    },
                    UsageWindow {
                        name: "five_hour".to_string(),
                        used_pct: 20.0,
                        resets_at: Some(9000),
                        reported_at: 2000 + i as i64,
                    },
                    2100,
                )
                .unwrap();
        }
        assert_eq!(qstore.len(), MAX_QUOTA_ENTRIES);

        // 1. First full-store insert with unseen key older (1800) or equal (2000) to victim (2000):
        // must be REFUSED before mutating victim or floor!
        assert_eq!(
            qstore.upsert(
                QuotaKey {
                    provider: "anthropic".to_string(),
                    account: "acct-a".to_string(),
                    bucket: "unseen-old".to_string(),
                    window: "five_hour".to_string(),
                },
                UsageWindow {
                    name: "five_hour".to_string(),
                    used_pct: 10.0,
                    resets_at: Some(9000),
                    reported_at: 1800,
                },
                2100,
            ),
            Err(UsageError::EvictedStaleReport {
                reported_at: 1800,
                floor: 2000,
            })
        );
        assert_eq!(
            qstore.upsert(
                QuotaKey {
                    provider: "anthropic".to_string(),
                    account: "acct-a".to_string(),
                    bucket: "unseen-eq".to_string(),
                    window: "five_hour".to_string(),
                },
                UsageWindow {
                    name: "five_hour".to_string(),
                    used_pct: 10.0,
                    resets_at: Some(9000),
                    reported_at: 2000,
                },
                2100,
            ),
            Err(UsageError::EvictedStaleReport {
                reported_at: 2000,
                floor: 2000,
            })
        );
        // Victim b0 (reported_at=2000) must still be intact!
        assert!(qstore
            .scoped_snapshot("anthropic", "acct-a", 2100)
            .iter()
            .any(|r| r.bucket == "b0"));

        // 2. Truly newer spare (2001? Wait: victim is 2000, so 2001 > 2000) succeeds and evicts b0.
        qstore
            .upsert(
                QuotaKey {
                    provider: "anthropic".to_string(),
                    account: "acct-b".to_string(),
                    bucket: "unseen-newer".to_string(),
                    window: "five_hour".to_string(),
                },
                UsageWindow {
                    name: "five_hour".to_string(),
                    used_pct: 55.0,
                    resets_at: Some(9000),
                    reported_at: 2001,
                },
                2100,
            )
            .unwrap();
        assert!(!qstore
            .scoped_snapshot("anthropic", "acct-a", 2100)
            .iter()
            .any(|r| r.bucket == "b0"));

        // 3. Two account scopes stay isolated and identifier-omitted.
        let snap_a = qstore.scoped_snapshot("anthropic", "acct-a", 3500);
        let snap_b = qstore.scoped_snapshot("anthropic", "acct-b", 3500);
        assert!(!snap_a.is_empty());
        assert!(!snap_b.is_empty());
        assert!(snap_a.iter().all(|r| r.stale));
        let ser_a = serde_json::to_string(&snap_a).unwrap();
        assert!(!ser_a.contains("anthropic"));
        assert!(!ser_a.contains("acct-a"));
        assert!(!ser_a.contains("acct-b"));

        // 4. Q bounds UsageWindow.name without raw name in error.
        let secret_win = "RAW_Q_WINDOW_SECRET";
        let err = qstore
            .upsert(
                QuotaKey {
                    provider: "anthropic".to_string(),
                    account: "acct-a".to_string(),
                    bucket: "claude".to_string(),
                    window: "five_hour".to_string(),
                },
                UsageWindow {
                    name: format!("{secret_win}!!"),
                    used_pct: 10.0,
                    resets_at: Some(9000),
                    reported_at: 3000,
                },
                3000,
            )
            .unwrap_err();
        assert_eq!(err, UsageError::InvalidWindowName);
        assert!(!format!("{err:?}").contains(secret_win));
    }

    #[test]
    fn claude_statusline_primary_advertised_secondary_effective_and_null_unavailable() {
        use crate::client::session_controls::{OccupancySupport, WindowBasis};

        // 1. Both current_usage and total_input_tokens present:
        // raw = total_input_tokens / context_window_size (60k fresh + 20k create + 20k read = 100k / 200k = 50%);
        // do not double-count cache fields or add output_tokens.
        let both = br#"{
            "context_window": {
                "context_window_size": 200000,
                "total_input_tokens": 100000,
                "total_output_tokens": 5000,
                "used_percentage": 62.5,
                "current_usage": {
                    "input_tokens": 60000,
                    "cache_creation_input_tokens": 20000,
                    "cache_read_input_tokens": 20000
                }
            }
        }"#;
        let rep = parse_claude_statusline(both, 1, 1000, 1000).unwrap();
        let occ = occupancy_from_report(&rep, 1_001_000, None);
        assert_eq!(occ.support, OccupancySupport::Supported);
        assert_eq!(occ.basis, WindowBasis::Advertised);
        assert_eq!(occ.used_tokens, Some(100_000));
        assert_eq!(occ.window_tokens, Some(200_000));
        assert!((occ.used_ratio.unwrap() - 0.5).abs() < 1e-9);
        assert_eq!(occ.native_basis, WindowBasis::Effective);
        assert!((occ.native_used_ratio.unwrap() - 0.625).abs() < 1e-9);
        assert_eq!(occ.observed_at, Some(1_000_000));
        assert_eq!(occ.received_at, Some(1_001_000));

        // 1b. Statusline redraw with same sample_key at later time must NOT refresh observed_at,
        // while keeping received_at distinct.
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        record_context_occupancy_with_key(
            &conn,
            "s-claude",
            1,
            &occ,
            rep.fields.context_sample_key.as_deref(),
        )
        .unwrap();
        let redraw_rep = parse_claude_statusline(both, 1, 1500, 1500).unwrap();
        let redraw_occ = occupancy_from_report(&redraw_rep, 1_500_500, None);
        record_context_occupancy_with_key(
            &conn,
            "s-claude",
            1,
            &redraw_occ,
            redraw_rep.fields.context_sample_key.as_deref(),
        )
        .unwrap();
        let loaded = load_context_occupancy(&conn, "s-claude", 1, 1_500_500)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.observed_at, Some(1_000_000));
        assert_eq!(loaded.received_at, Some(1_500_500));
        assert!(!loaded.stale);
        let loaded_stale = load_context_occupancy(&conn, "s-claude", 1, 1_900_001)
            .unwrap()
            .unwrap();
        assert!(loaded_stale.stale);

        // 1c. Mismatch between total_input_tokens and current_usage 3-field sum keeps total_input_tokens primary.
        let mismatch = br#"{
            "context_window": {
                "context_window_size": 200000,
                "total_input_tokens": 110000,
                "current_usage": {
                    "input_tokens": 60000,
                    "cache_creation_input_tokens": 20000,
                    "cache_read_input_tokens": 20000
                }
            }
        }"#;
        let rep_mismatch = parse_claude_statusline(mismatch, 1, 1600, 1600).unwrap();
        let occ_mismatch = occupancy_from_report(&rep_mismatch, 1_600_000, None);
        assert_eq!(occ_mismatch.used_tokens, Some(110_000));
        assert!((occ_mismatch.used_ratio.unwrap() - 0.55).abs() < 1e-9);

        // 2. Only used_percentage present (current_usage key omitted): raw fields absent, ratio shown with Effective.
        let ratio_only = br#"{
            "context_window": {
                "context_window_size": 200000,
                "used_percentage": 35.0
            }
        }"#;
        let rep2 = parse_claude_statusline(ratio_only, 1, 1000, 1000).unwrap();
        let occ2 = occupancy_from_report(&rep2, 1_000_000, None);
        assert_eq!(occ2.support, OccupancySupport::Supported);
        assert_eq!(occ2.basis, WindowBasis::Effective);
        assert_eq!(occ2.used_tokens, None);
        assert_eq!(occ2.window_tokens, None);
        assert!((occ2.used_ratio.unwrap() - 0.35).abs() < 1e-9);
        assert_eq!(occ2.native_used_ratio, None);

        // 3. After /compact: current_usage is null or all-zero -> UnavailableYet (UNKNOWN), even if
        // total_input_tokens or used_percentage are non-zero.
        let post_compact_null = br#"{
            "context_window": {
                "context_window_size": 200000,
                "total_input_tokens": 100000,
                "used_percentage": 50.0,
                "current_usage": null
            }
        }"#;
        let rep3 = parse_claude_statusline(post_compact_null, 1, 1000, 1000).unwrap();
        let occ3 = occupancy_from_report(&rep3, 1_000_000, None);
        assert_eq!(occ3.support, OccupancySupport::UnavailableYet);
        assert_eq!(occ3.used_ratio, None);

        let post_compact_zero = br#"{
            "context_window": {
                "context_window_size": 200000,
                "total_input_tokens": 100000,
                "current_usage": {
                    "input_tokens": 0,
                    "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 0
                }
            }
        }"#;
        let rep4 = parse_claude_statusline(post_compact_zero, 1, 1000, 1000).unwrap();
        let occ4 = occupancy_from_report(&rep4, 1_000_000, None);
        assert_eq!(occ4.support, OccupancySupport::UnavailableYet);
        assert_eq!(occ4.used_ratio, None);
    }

    #[test]
    fn codex_parsers_use_last_not_total_with_advertised_primary_and_12k_secondary() {
        use crate::client::session_controls::{OccupancySupport, WindowBasis};

        // 1. token_count event: cumulative total_token_usage (900k) must NOT be used for occupancy;
        // last_token_usage (52k) / 200k = 26% advertised, (52k-12k)/(200k-12k) = 40/188 native.
        let tc = br#"{
            "type": "token_count",
            "info": {
                "total_token_usage": {"input_tokens": 800000, "output_tokens": 100000},
                "last_token_usage": {"total_tokens": 52000},
                "model_context_window": 200000
            }
        }"#;
        let rep = parse_codex_token_count(tc, 1, 1000, 1000).unwrap();
        let occ = occupancy_from_report(&rep, 1_000_000, None);
        assert_eq!(occ.support, OccupancySupport::Supported);
        assert_eq!(occ.basis, WindowBasis::Advertised);
        assert_eq!(occ.used_tokens, Some(52_000));
        assert_eq!(occ.window_tokens, Some(200_000));
        assert!((occ.used_ratio.unwrap() - 0.26).abs() < 1e-9);
        assert_eq!(occ.native_basis, WindowBasis::CodexNativeBaseline);
        assert!((occ.native_used_ratio.unwrap() - (40_000.0 / 188_000.0)).abs() < 1e-9);

        // 2. thread/tokenUsage/updated notification.
        let notif = br#"{
            "method": "thread/tokenUsage/updated",
            "params": {
                "threadId": "th-1",
                "turnId": "turn-1",
                "tokenUsage": {
                    "total": {"inputTokens": 999999, "outputTokens": 111111},
                    "last": {"totalTokens": 106000},
                    "modelContextWindow": 200000
                }
            }
        }"#;
        let rep2 = parse_codex_thread_token_usage(notif, 1, 1000, 1000).unwrap();
        let occ2 = occupancy_from_report(&rep2, 1_000_000, Some(2));
        assert_eq!(occ2.basis, WindowBasis::Advertised);
        assert!((occ2.used_ratio.unwrap() - 0.53).abs() < 1e-9);
        assert_eq!(occ2.native_basis, WindowBasis::CodexNativeBaseline);
        assert!((occ2.native_used_ratio.unwrap() - 0.5).abs() < 1e-9);
        assert_eq!(occ2.context_epoch, Some(2));

        // Staleness & epoch invalidation.
        let stale = occ2.clone().with_staleness(1_000_000 + 900_001);
        assert!(stale.stale);
        let invalidated = occ2.for_epoch(3);
        assert_eq!(invalidated.support, OccupancySupport::UnavailableYet);
        assert_eq!(invalidated.used_ratio, None);
    }
}
