//! Private, default-off harness usage (U) and in-memory local quota-freshness (Q)
//! candidates for Phase 2 (synthetic inputs only).
//!
//! No public wire, CLI, HTTP, or persistent state-dir surface is exposed here.

#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum length in bytes for bounded string identifiers (window/source names).
pub(crate) const MAX_NAME_LEN: usize = 64;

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
pub(crate) struct UsageConfig {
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
pub(crate) enum UsageSource {
    ClaudeStatusline,
    CodexTokenCount,
    AdapterReported,
}

/// A single rate-limit or usage window (e.g. `five_hour`, `seven_day`, `primary`, `secondary`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct UsageWindow {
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
pub(crate) struct UsageFields {
    pub context_pct: Option<f64>,
    pub context_size: Option<u64>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cost_usd: Option<f64>,
    pub windows: Vec<UsageWindow>,
}

/// Cost estimation provenance label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CostEstimateKind {
    ListPrice,
}

/// Ingress payload submitted for a session generation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct UsageReport {
    pub generation: u64,
    pub source: UsageSource,
    pub reported_at: i64,
    pub fields: UsageFields,
}

/// Validation and lifecycle errors for ingress usage reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UsageError {
    CollectionDisabled,
    GenerationMismatch { active: Option<u64>, got: u64 },
    GenerationEnded { generation: u64 },
    NonMonotonicGeneration { max_seen: u64, got: u64 },
    NonMonotonicReportedAt { previous: i64, got: i64 },
    FutureSkew { reported_at: i64, now: i64 },
    InvalidTimestamp { timestamp: i64 },
    InvalidPercentage { field: String, value: String },
    InvalidCost { value: String },
    InvalidWindowName { name: String },
    MalformedInput,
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
    /// Invalid reports are refused as a whole; values are never clamped.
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
        return Err(UsageError::InvalidTimestamp {
            timestamp: if reported_at < 0 { reported_at } else { now },
        });
    }
    match reported_at.checked_sub(now) {
        Some(diff) => Ok(diff > MAX_FUTURE_SKEW_SECS),
        None => Ok(true),
    }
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
            return Err(UsageError::InvalidCost {
                value: cost.to_string(),
            });
        }
    }
    for win in &report.fields.windows {
        if win.name.is_empty() || win.name.len() > MAX_NAME_LEN {
            return Err(UsageError::InvalidWindowName {
                name: win.name.clone(),
            });
        }
        if checked_skew_exceeded(win.reported_at, now)? {
            return Err(UsageError::FutureSkew {
                reported_at: win.reported_at,
                now,
            });
        }
        validate_pct(&win.name, win.used_pct)?;
    }
    Ok(())
}

fn validate_pct(field: &str, pct: f64) -> Result<(), UsageError> {
    if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
        return Err(UsageError::InvalidPercentage {
            field: field.to_string(),
            value: pct.to_string(),
        });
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
        Some(age) => age <= DEFAULT_STALE_AFTER_SECS,
        None => false,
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
/// Tracks `evicted_floor_reported_at` so older reports for evicted entries cannot
/// resurrect stale rows without unbounded tombstone metadata.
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
        if key.provider.is_empty()
            || key.provider.len() > MAX_NAME_LEN
            || key.account.is_empty()
            || key.account.len() > MAX_NAME_LEN
            || key.bucket.is_empty()
            || key.bucket.len() > MAX_NAME_LEN
            || key.window.is_empty()
            || key.window.len() > MAX_NAME_LEN
        {
            return Err(UsageError::InvalidWindowName {
                name: format!("{}:{}", key.bucket, key.window),
            });
        }
        if checked_skew_exceeded(window.reported_at, now)? {
            return Err(UsageError::FutureSkew {
                reported_at: window.reported_at,
                now,
            });
        }
        validate_pct(&window.name, window.used_pct)?;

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
            // Evict the oldest reported_at entry (tie-broken by key order).
            if let Some((evict_key, evict_rep)) = self
                .entries
                .iter()
                .min_by(|(ka, ea), (kb, eb)| {
                    ea.window
                        .reported_at
                        .cmp(&eb.window.reported_at)
                        .then_with(|| ka.cmp(kb))
                })
                .map(|(k, e)| (k.clone(), e.window.reported_at))
            {
                self.entries.remove(&evict_key);
                self.evicted_floor_reported_at = Some(
                    self.evicted_floor_reported_at
                        .map_or(evict_rep, |f| f.max(evict_rep)),
                );
            }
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

/// Strict allowlist parser for synthetic Claude Code `statusLine` JSON (r6 §2.2).
///
/// Extracts only:
/// - `cost.total_cost_usd`
/// - `context_window.{used_percentage, context_window_size, total_input_tokens, total_output_tokens}`
/// - `rate_limits.{five_hour, seven_day}.{used_percentage, resets_at}`
///
/// All other keys (including `oauthAccount`, `email`, `cwd`, `workspace`, `transcript_path`) are ignored.
pub(crate) fn parse_claude_statusline(
    raw: &[u8],
    generation: u64,
    reported_at: i64,
    now: i64,
) -> Result<UsageReport, UsageError> {
    let val: Value = serde_json::from_slice(raw).map_err(|_| UsageError::MalformedInput)?;

    let mut fields = UsageFields::default();

    if let Some(cw) = val.get("context_window").and_then(Value::as_object) {
        fields.context_pct = cw.get("used_percentage").and_then(Value::as_f64);
        fields.context_size = cw.get("context_window_size").and_then(Value::as_u64);
        fields.input_tokens = cw.get("total_input_tokens").and_then(Value::as_u64);
        fields.output_tokens = cw.get("total_output_tokens").and_then(Value::as_u64);
    }

    if let Some(cost) = val.get("cost").and_then(Value::as_object) {
        fields.cost_usd = cost.get("total_cost_usd").and_then(Value::as_f64);
    }

    if let Some(rl) = val.get("rate_limits").and_then(Value::as_object) {
        for name in ["five_hour", "seven_day"] {
            if let Some(wobj) = rl.get(name).and_then(Value::as_object) {
                if let Some(used_pct) = wobj.get("used_percentage").and_then(Value::as_f64) {
                    let resets_at = wobj.get("resets_at").and_then(Value::as_i64);
                    fields.windows.push(UsageWindow {
                        name: name.to_string(),
                        used_pct,
                        resets_at,
                        reported_at,
                    });
                }
            }
        }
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
pub(crate) fn parse_codex_token_count(
    raw: &[u8],
    generation: u64,
    reported_at: i64,
    now: i64,
) -> Result<UsageReport, UsageError> {
    let val: Value = serde_json::from_slice(raw).map_err(|_| UsageError::MalformedInput)?;

    let mut fields = UsageFields::default();

    if let Some(info) = val.get("info").and_then(Value::as_object) {
        if let Some(usage) = info.get("total_token_usage").and_then(Value::as_object) {
            fields.input_tokens = usage.get("input_tokens").and_then(Value::as_u64);
            fields.output_tokens = usage.get("output_tokens").and_then(Value::as_u64);
        }
        fields.context_size = info.get("model_context_window").and_then(Value::as_u64);
    }

    if let Some(rl) = val.get("rate_limits").and_then(Value::as_object) {
        for name in ["primary", "secondary"] {
            if let Some(wobj) = rl.get(name).and_then(Value::as_object) {
                if let Some(used_pct) = wobj.get("used_percent").and_then(Value::as_f64) {
                    let resets_at = wobj.get("resets_at").and_then(Value::as_i64);
                    fields.windows.push(UsageWindow {
                        name: name.to_string(),
                        used_pct,
                        resets_at,
                        reported_at,
                    });
                }
            }
        }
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

/// Outcome of the non-blocking side-channel allowlist tap in [`tap_passthrough`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TapSideStatus {
    Disabled,
    Sent,
    TruncatedPrefix,
    MalformedIgnored,
    BudgetExceeded,
    SinkFull,
    SinkClosed,
}

/// Inspection and time budgets for [`tap_passthrough`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TapBudgets {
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

/// Streaming full-stdin passthrough with bounded, pre-enqueue allowlist parsing.
///
/// Guarantees:
/// - Every byte read from `reader` is written unchanged to `writer`, regardless of
///   input size (e.g. `1 MiB`), sink availability, sink backpressure, or parse failures.
/// - When disabled (`!config.collect || !config.claude_statusline`), zero capture/parse/sink work occurs.
/// - Side inspection captures at most `budgets.inspect_cap` bytes (`64 KiB`), parses + allowlists
///   **before** anything crosses `sink`, and respects `budgets.side_budget` (`50 ms`).
/// - Raw stdin bytes are **never** enqueued onto `sink`.
pub(crate) fn tap_passthrough<R: Read, W: Write>(
    config: &UsageConfig,
    mut reader: R,
    mut writer: W,
    sink: Option<&SyncSender<UsageReport>>,
    generation: u64,
    now: i64,
    budgets: TapBudgets,
) -> io::Result<(u64, TapSideStatus)> {
    let enabled = config.is_source_enabled(UsageSource::ClaudeStatusline);
    let start = Instant::now();
    let mut buf = [0u8; 8192];
    let mut total_bytes: u64 = 0;
    let mut captured = if enabled {
        Vec::with_capacity(budgets.inspect_cap.min(8192))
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

        if enabled && !truncated && start.elapsed() < budgets.side_budget {
            let remaining = budgets.inspect_cap.saturating_sub(captured.len());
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

    if start.elapsed() >= budgets.side_budget {
        return Ok((total_bytes, TapSideStatus::BudgetExceeded));
    }

    if truncated {
        return Ok((total_bytes, TapSideStatus::TruncatedPrefix));
    }

    let Ok(report) = parse_claude_statusline(&captured, generation, now, now) else {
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

        // Even if collect=true, adapter_reported=false must still refuse AdapterReported ingress.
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

        // Tap disabled: zero sink enqueue, 100% passthrough.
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
                    },
                },
                1000,
            )
            .unwrap();

        // Second partial update at t=1600 omits context_pct, cost_usd, and five_hour.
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

        // At t=1600: five_hour has resets_at=1500 <= 1600 -> still present, labelled stale=true!
        let snap_1600 = store.snapshot(1600).unwrap();
        assert_eq!(snap_1600.context_pct, Some(25.0));
        assert!(!snap_1600.stale.context_pct);
        assert_eq!(snap_1600.input_tokens, Some(1500));
        assert_eq!(snap_1600.output_tokens, Some(300));
        assert_eq!(snap_1600.windows.len(), 1);
        assert_eq!(snap_1600.windows[0].name, "five_hour");
        assert!(snap_1600.windows[0].stale);

        // At t=1901 (>900s after 1000): context_pct and cost_usd become stale=true, NOT dropped or zeroed!
        let snap_1901 = store.snapshot(1901).unwrap();
        assert_eq!(snap_1901.context_pct, Some(25.0));
        assert!(snap_1901.stale.context_pct);
        assert_eq!(snap_1901.cost_usd, Some(0.015));
        assert!(snap_1901.stale.cost_usd);
        assert_eq!(
            snap_1901.format_cost_usd(),
            "≈ $0.0150 (estimate: list_price, stale)"
        );
        // input_tokens (reported at 1600) is still fresh at 1901.
        assert!(!snap_1901.stale.input_tokens);
    }

    #[test]
    fn u3_u4_checked_time_arithmetic_and_validation() {
        let mut store = UsageStore::new(all_sources_enabled());
        store.begin_generation(1).unwrap();

        // Extreme i64::MAX / i64::MIN timestamps never panic or wrap.
        assert!(matches!(
            store.ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: i64::MAX,
                    fields: UsageFields::default(),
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
                    fields: UsageFields::default(),
                },
                1000,
            ),
            Err(UsageError::InvalidTimestamp { .. })
        ));

        // Out-of-range percentage (>100) refused as a whole; never clamped.
        assert!(matches!(
            store.ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1000,
                    fields: UsageFields {
                        context_pct: Some(105.0),
                        input_tokens: Some(999),
                        ..Default::default()
                    },
                },
                1000,
            ),
            Err(UsageError::InvalidPercentage { .. })
        ));
        assert_eq!(store.snapshot(1000).unwrap().input_tokens, None);
    }

    #[test]
    fn u4_bounded_generation_lifecycle_prevents_resurrection() {
        let mut store = UsageStore::new(all_sources_enabled());
        for g in 1..=(MAX_ENDED_GENERATIONS as u64 + 5) {
            store.begin_generation(g).unwrap();
        }
        assert!(store.ended_generations.len() <= MAX_ENDED_GENERATIONS);
        // Generation 1 was evicted from the ring, yet watermark still rejects it!
        assert_eq!(
            store.ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1000,
                    fields: UsageFields::default(),
                },
                1000,
            ),
            Err(UsageError::GenerationEnded { generation: 1 })
        );
        // Cannot re-begin an older generation either.
        assert!(matches!(
            store.begin_generation(1),
            Err(UsageError::NonMonotonicGeneration { .. })
        ));

        let active = MAX_ENDED_GENERATIONS as u64 + 5;
        store.release_generation(active);
        assert_eq!(store.snapshot(1000), None);
    }

    #[test]
    fn u5_u6_allowlist_before_sink_canary_never_queued_and_passthrough_unchanged() {
        let cfg = all_sources_enabled();

        // 1. Raw canaries present in stdin must NEVER appear in any queued sink item.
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
        let (n, status) = tap_passthrough(
            &cfg,
            Cursor::new(canary_payload),
            &mut out,
            Some(&tx),
            1,
            1000,
            TapBudgets::default(),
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
        assert_eq!(queued.fields.context_size, Some(200_000));
        assert_eq!(queued.fields.input_tokens, Some(1000));
        assert_eq!(queued.fields.output_tokens, Some(250));
        assert_eq!(queued.fields.windows.len(), 2);

        // 2. 1 MiB payload: hash-equal passthrough, nothing enqueued on sink.
        let one_mib: Vec<u8> = (0..(1024 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_hash = sha256_hex(&one_mib);
        let (tx, rx) = bounded_tap_sink(TAP_SINK_CAPACITY);
        let mut out = Vec::new();
        let (n, status) = tap_passthrough(
            &cfg,
            Cursor::new(&one_mib),
            &mut out,
            Some(&tx),
            1,
            1000,
            TapBudgets::default(),
        )
        .unwrap();
        assert_eq!(n as usize, one_mib.len());
        assert_eq!(sha256_hex(&out), expected_hash);
        assert_eq!(status, TapSideStatus::TruncatedPrefix);
        assert!(rx.try_recv().is_err());

        // 3. Malformed JSON: never enqueued, passthrough verbatim.
        let malformed = b"{not valid json";
        let (tx, rx) = bounded_tap_sink(TAP_SINK_CAPACITY);
        let mut out = Vec::new();
        let (n, status) = tap_passthrough(
            &cfg,
            Cursor::new(malformed),
            &mut out,
            Some(&tx),
            1,
            1000,
            TapBudgets::default(),
        )
        .unwrap();
        assert_eq!(n as usize, malformed.len());
        assert_eq!(out, malformed);
        assert_eq!(status, TapSideStatus::MalformedIgnored);
        assert!(rx.try_recv().is_err());

        // 4. Synthetic saturation (full sink) never stalls forwarding.
        let (tx, _rx) = bounded_tap_sink(1);
        tx.try_send(parse_claude_statusline(canary_payload, 1, 1000, 1000).unwrap())
            .unwrap();
        let mut out = Vec::new();
        let (n, status) = tap_passthrough(
            &cfg,
            Cursor::new(canary_payload),
            &mut out,
            Some(&tx),
            1,
            1000,
            TapBudgets::default(),
        )
        .unwrap();
        assert_eq!(n as usize, canary_payload.len());
        assert_eq!(out, canary_payload);
        assert_eq!(status, TapSideStatus::SinkFull);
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
    fn local_q_bounded_eviction_labelled_stale_and_identifier_omitted() {
        let mut qstore = QuotaFreshnessStore::default();
        for i in 0..(MAX_QUOTA_ENTRIES + 5) {
            qstore
                .upsert(
                    QuotaKey {
                        provider: "anthropic".to_string(),
                        account: format!("acct-{i}"),
                        bucket: "claude".to_string(),
                        window: "five_hour".to_string(),
                    },
                    UsageWindow {
                        name: "five_hour".to_string(),
                        used_pct: 20.0,
                        resets_at: Some(5000),
                        reported_at: 1000 + i as i64,
                    },
                    1100,
                )
                .unwrap();
        }
        assert_eq!(qstore.len(), MAX_QUOTA_ENTRIES);

        // Older report for an evicted row cannot resurrect it.
        assert!(matches!(
            qstore.upsert(
                QuotaKey {
                    provider: "anthropic".to_string(),
                    account: "acct-0".to_string(),
                    bucket: "claude".to_string(),
                    window: "five_hour".to_string(),
                },
                UsageWindow {
                    name: "five_hour".to_string(),
                    used_pct: 10.0,
                    resets_at: Some(5000),
                    reported_at: 1000,
                },
                1100,
            ),
            Err(UsageError::EvictedStaleReport { .. })
        ));

        // Scoped snapshot omits provider/account and labels stale=true when >900s old.
        let last_acct = format!("acct-{}", MAX_QUOTA_ENTRIES + 4);
        let rows_stale = qstore.scoped_snapshot("anthropic", &last_acct, 2500);
        assert_eq!(rows_stale.len(), 1);
        assert!(rows_stale[0].stale);
        let serialized = serde_json::to_string(&rows_stale[0]).unwrap();
        assert!(!serialized.contains("anthropic"));
        assert!(!serialized.contains(&last_acct));

        // Fake source-state mapping.
        assert_eq!(
            qstore.project_source_state(
                LocalQuotaSourceState::Disabled,
                "anthropic",
                &last_acct,
                1100
            ),
            LocalQuotaProjection::Omitted
        );
        assert_eq!(
            qstore.project_source_state(
                LocalQuotaSourceState::AbsentSource,
                "anthropic",
                &last_acct,
                1100
            ),
            LocalQuotaProjection::Omitted
        );
        assert!(matches!(
            qstore.project_source_state(
                LocalQuotaSourceState::RegisteredButFailing,
                "anthropic",
                &last_acct,
                1100
            ),
            LocalQuotaProjection::UnknownOrStale(ref v) if v.len() == 1 && v[0].stale
        ));
    }

    #[test]
    fn fixture_overhead_benchmark_not_ship_gate() {
        let cfg_off = UsageConfig::default();
        let cfg_on = all_sources_enabled();
        let fixture = br#"{
            "context_window": {
                "used_percentage": 37.5,
                "context_window_size": 200000,
                "total_input_tokens": 2048,
                "total_output_tokens": 512
            },
            "cost": { "total_cost_usd": 0.0314 },
            "rate_limits": {
                "five_hour": { "used_percentage": 14.0, "resets_at": 5000 }
            }
        }"#;

        let runs = 200usize;
        let mut baseline_ns = Vec::with_capacity(runs);
        let mut wrapped_ns = Vec::with_capacity(runs);
        let mut arrived = 0usize;

        for i in 0..runs {
            let mut out_off = Vec::with_capacity(fixture.len());
            let t0 = Instant::now();
            let (_n, _st) = tap_passthrough(
                &cfg_off,
                Cursor::new(fixture),
                &mut out_off,
                None,
                1,
                1000 + i as i64,
                TapBudgets::default(),
            )
            .unwrap();
            baseline_ns.push(t0.elapsed().as_nanos() as f64);

            let (tx, rx) = bounded_tap_sink(TAP_SINK_CAPACITY);
            let mut store = UsageStore::new(cfg_on.clone());
            store.begin_generation(1).unwrap();
            let mut out_on = Vec::with_capacity(fixture.len());

            let t1 = Instant::now();
            let (_n, status) = tap_passthrough(
                &cfg_on,
                Cursor::new(fixture),
                &mut out_on,
                Some(&tx),
                1,
                1000 + i as i64,
                TapBudgets::default(),
            )
            .unwrap();
            if status == TapSideStatus::Sent {
                if let Ok(report) = rx.try_recv() {
                    if store.ingest(report, 1000 + i as i64).is_ok() {
                        arrived += 1;
                    }
                }
            }
            wrapped_ns.push(t1.elapsed().as_nanos() as f64);
        }

        let mut added_ms: Vec<f64> = wrapped_ns
            .iter()
            .zip(baseline_ns.iter())
            .map(|(w, b)| ((w - b).max(0.0)) / 1_000_000.0)
            .collect();
        added_ms.sort_by(|a, b| a.total_cmp(b));

        let p95_idx = ((runs as f64) * 0.95).ceil() as usize - 1;
        let p95_ms = added_ms[p95_idx];
        let max_ms = *added_ms.last().unwrap();

        println!(
            "FIXTURE_OVERHEAD_BENCHMARK (not a ship gate; real wrapper TBD) runs={runs} arrival={arrived}/{runs} p95_added_ms={p95_ms:.4} max_added_ms={max_ms:.4}"
        );

        assert_eq!(arrived, runs);
    }
}
