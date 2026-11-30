//! Private, default-off harness usage (U) and local quota-freshness (Q)
//! candidates for Phase 1.
//!
//! No public wire, CLI, HTTP, or state-dir surface is exposed here.

#![allow(dead_code)]

use std::collections::BTreeMap;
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

/// Configuration for private harness usage collection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UsageConfig {
    /// Default-off toggle. When `false`, no collection or side-work occurs.
    pub collect: bool,
}

/// Origin of a usage report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UsageSource {
    ClaudeStatusline,
    CodexTokenCount,
    AdapterReported,
}

/// A single rate-limit or usage window (e.g. `5h`, `7d`, `context`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct UsageWindow {
    pub name: String,
    pub used_pct: f64,
    pub resets_at: Option<i64>,
    pub reported_at: i64,
}

/// Usage fields carried in an ingress update or stored in a snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct UsageFields {
    pub context_pct: Option<f64>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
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

/// Validation errors for ingress usage reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UsageError {
    CollectionDisabled,
    GenerationMismatch { active: Option<u64>, got: u64 },
    GenerationEnded { generation: u64 },
    NonMonotonicReportedAt { previous: i64, got: i64 },
    FutureSkew { reported_at: i64, now: i64 },
    InvalidPercentage { field: String, value: String },
    InvalidCost { value: String },
    InvalidWindowName { name: String },
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct StampedValue<T> {
    value: T,
    reported_at: i64,
}

#[derive(Debug, Clone, Default)]
struct SessionUsageState {
    generation: u64,
    source: Option<UsageSource>,
    last_reported_at: Option<i64>,
    context_pct: Option<StampedValue<f64>>,
    input_tokens: Option<StampedValue<u64>>,
    output_tokens: Option<StampedValue<u64>>,
    cache_read_tokens: Option<StampedValue<u64>>,
    cost_usd: Option<StampedValue<f64>>,
    windows: BTreeMap<String, UsageWindow>,
}

/// Materialized usage DTO for consumers.
///
/// Missing or stale fields remain `None` (`unknown`), never coerced to `0`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct UsageDto {
    pub generation: u64,
    pub source: Option<UsageSource>,
    pub context_pct: Option<f64>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    pub cost_usd: Option<f64>,
    pub estimate: Option<CostEstimateKind>,
    pub windows: Vec<UsageWindow>,
}

impl UsageDto {
    /// Formats `cost_usd` with its explicit `list_price` estimate label.
    pub(crate) fn format_cost_usd(&self) -> String {
        match (self.cost_usd, self.estimate) {
            (Some(cost), Some(CostEstimateKind::ListPrice)) => {
                format!("${cost:.4} (estimate: list_price)")
            }
            (Some(cost), None) => format!("${cost:.4}"),
            (None, _) => "unknown".to_string(),
        }
    }
}

/// Trusted-context store for per-generation usage state and freshness.
#[derive(Debug, Default)]
pub(crate) struct UsageStore {
    config: UsageConfig,
    active_generation: Option<u64>,
    ended_generations: Vec<u64>,
    state: Option<SessionUsageState>,
}

impl UsageStore {
    pub(crate) fn new(config: UsageConfig) -> Self {
        Self {
            config,
            active_generation: None,
            ended_generations: Vec::new(),
            state: None,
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
        if let Some(prev) = self.active_generation.take() {
            self.ended_generations.push(prev);
        }
        self.active_generation = Some(generation);
        self.state = Some(SessionUsageState {
            generation,
            ..Default::default()
        });
        Ok(())
    }

    /// Releases the active generation, revoking its state immediately.
    pub(crate) fn release_generation(&mut self, generation: u64) {
        if self.active_generation == Some(generation) {
            self.active_generation = None;
            self.ended_generations.push(generation);
            self.state = None;
        }
    }

    /// Validates an entire [`UsageReport`] atomically and merges fresh fields.
    ///
    /// Invalid reports are refused as a whole; values are never clamped.
    pub(crate) fn ingest(&mut self, report: UsageReport, now: i64) -> Result<(), UsageError> {
        if !self.config.collect {
            return Err(UsageError::CollectionDisabled);
        }
        if self.ended_generations.contains(&report.generation) {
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
        );
        merge_field(
            &mut state.input_tokens,
            report.fields.input_tokens,
            report.reported_at,
        );
        merge_field(
            &mut state.output_tokens,
            report.fields.output_tokens,
            report.reported_at,
        );
        merge_field(
            &mut state.cache_read_tokens,
            report.fields.cache_read_tokens,
            report.reported_at,
        );
        merge_field(
            &mut state.cost_usd,
            report.fields.cost_usd,
            report.reported_at,
        );

        for win in report.fields.windows {
            match state.windows.get(&win.name) {
                Some(existing) if existing.reported_at > win.reported_at => {}
                _ => {
                    state.windows.insert(win.name.clone(), win);
                }
            }
        }

        Ok(())
    }

    /// Returns a freshness-filtered [`UsageDto`] at `now`.
    ///
    /// - Fields older than `DEFAULT_STALE_AFTER_SECS` (`900s`) become `None`.
    /// - Windows older than `900s` or with `resets_at <= now` are omitted.
    /// - Omitted fields in partial updates retain prior fresh values.
    /// - `None` stays `None` (`unknown`), never coerced to `0`.
    pub(crate) fn snapshot(&self, now: i64) -> Option<UsageDto> {
        if !self.config.collect {
            return None;
        }
        let state = self.state.as_ref()?;
        let cost_usd = fresh_value(state.cost_usd, now);
        let estimate = cost_usd.map(|_| CostEstimateKind::ListPrice);
        let windows = state
            .windows
            .values()
            .filter(|w| is_window_fresh(w, now))
            .cloned()
            .collect();

        Some(UsageDto {
            generation: state.generation,
            source: state.source,
            context_pct: fresh_value(state.context_pct, now),
            input_tokens: fresh_value(state.input_tokens, now),
            output_tokens: fresh_value(state.output_tokens, now),
            cache_read_tokens: fresh_value(state.cache_read_tokens, now),
            cost_usd,
            estimate,
            windows,
        })
    }
}

fn validate_report(report: &UsageReport, now: i64) -> Result<(), UsageError> {
    if report.reported_at - now > MAX_FUTURE_SKEW_SECS {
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
        if win.reported_at - now > MAX_FUTURE_SKEW_SECS {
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

fn merge_field<T: Copy>(slot: &mut Option<StampedValue<T>>, incoming: Option<T>, reported_at: i64) {
    if let Some(val) = incoming {
        match slot {
            Some(existing) if existing.reported_at > reported_at => {}
            _ => {
                *slot = Some(StampedValue {
                    value: val,
                    reported_at,
                });
            }
        }
    }
}

fn fresh_value<T: Copy>(slot: Option<StampedValue<T>>, now: i64) -> Option<T> {
    let sv = slot?;
    if is_fresh(sv.reported_at, now) {
        Some(sv.value)
    } else {
        None
    }
}

fn is_fresh(reported_at: i64, now: i64) -> bool {
    now - reported_at <= DEFAULT_STALE_AFTER_SECS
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

/// Composite key for private per-account quota freshness.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct QuotaKey {
    pub provider: String,
    pub account: String,
    pub bucket: String,
    pub window: String,
}

/// Identifier-omitted quota freshness snapshot for safe unprivileged projection.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ScopedQuotaSnapshot {
    pub bucket: String,
    pub window: String,
    pub used_pct: f64,
    pub resets_at: Option<i64>,
    pub reported_at: i64,
}

/// Private per-account quota freshness store.
#[derive(Debug, Default)]
pub(crate) struct QuotaFreshnessStore {
    entries: BTreeMap<QuotaKey, UsageWindow>,
}

impl QuotaFreshnessStore {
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
        if window.reported_at - now > MAX_FUTURE_SKEW_SECS {
            return Err(UsageError::FutureSkew {
                reported_at: window.reported_at,
                now,
            });
        }
        validate_pct(&window.name, window.used_pct)?;
        match self.entries.get(&key) {
            Some(existing) if existing.reported_at > window.reported_at => {}
            _ => {
                self.entries.insert(key, window);
            }
        }
        Ok(())
    }

    /// Returns fresh quota entries for `(provider, account)` with provider/account
    /// identifiers stripped out of the returned DTOs.
    pub(crate) fn scoped_snapshot(
        &self,
        provider: &str,
        account: &str,
        now: i64,
    ) -> Vec<ScopedQuotaSnapshot> {
        self.entries
            .iter()
            .filter(|(k, w)| {
                k.provider == provider && k.account == account && is_window_fresh(w, now)
            })
            .map(|(k, w)| ScopedQuotaSnapshot {
                bucket: k.bucket.clone(),
                window: k.window.clone(),
                used_pct: w.used_pct,
                resets_at: w.resets_at,
                reported_at: w.reported_at,
            })
            .collect()
    }
}

/// Strict allowlist parser for synthetic Claude Code `statusLine` JSON.
///
/// Only extracts `context_window.used_percentage`, `context_window.current_usage.{input_tokens,output_tokens,cache_read_input_tokens}`,
/// `cost.total_cost_usd`, and `rate_limits.<window>.{used_percentage,resets_at}`.
/// All other keys (including `oauthAccount`, `email`, `cwd`, `workspace`, `transcript_path`) are ignored.
pub(crate) fn parse_claude_statusline(
    raw: &[u8],
    generation: u64,
    reported_at: i64,
    now: i64,
) -> Result<UsageReport, UsageError> {
    let val: Value = serde_json::from_slice(raw).map_err(|_| UsageError::InvalidWindowName {
        name: "malformed_json".to_string(),
    })?;

    let mut fields = UsageFields::default();

    if let Some(cw) = val.get("context_window").and_then(Value::as_object) {
        if let Some(pct) = cw.get("used_percentage").and_then(Value::as_f64) {
            fields.context_pct = Some(pct);
        }
        if let Some(cur) = cw.get("current_usage").and_then(Value::as_object) {
            fields.input_tokens = cur.get("input_tokens").and_then(Value::as_u64);
            fields.output_tokens = cur.get("output_tokens").and_then(Value::as_u64);
            fields.cache_read_tokens = cur.get("cache_read_input_tokens").and_then(Value::as_u64);
        }
    }

    if let Some(cost) = val.get("cost").and_then(Value::as_object) {
        if let Some(usd) = cost.get("total_cost_usd").and_then(Value::as_f64) {
            fields.cost_usd = Some(usd);
        }
    }

    if let Some(rl) = val.get("rate_limits").and_then(Value::as_object) {
        for (name, wval) in rl {
            let Some(wobj) = wval.as_object() else {
                continue;
            };
            let Some(used_pct) = wobj.get("used_percentage").and_then(Value::as_f64) else {
                continue;
            };
            let resets_at = wobj.get("resets_at").and_then(Value::as_i64);
            fields.windows.push(UsageWindow {
                name: name.clone(),
                used_pct,
                resets_at,
                reported_at,
            });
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

/// Strict allowlist parser for synthetic Codex `token_count` JSON events.
///
/// When `rate_limits` is `null` or absent, `windows` is empty. `cost_usd` is always `None`.
pub(crate) fn parse_codex_token_count(
    raw: &[u8],
    generation: u64,
    reported_at: i64,
    now: i64,
) -> Result<UsageReport, UsageError> {
    let val: Value = serde_json::from_slice(raw).map_err(|_| UsageError::InvalidWindowName {
        name: "malformed_json".to_string(),
    })?;

    let mut fields = UsageFields::default();

    if let Some(info) = val.get("info").and_then(Value::as_object) {
        if let Some(usage) = info
            .get("last_token_usage")
            .or_else(|| info.get("total_token_usage"))
            .and_then(Value::as_object)
        {
            fields.input_tokens = usage.get("input_tokens").and_then(Value::as_u64);
            fields.output_tokens = usage.get("output_tokens").and_then(Value::as_u64);
            fields.cache_read_tokens = usage.get("cached_input_tokens").and_then(Value::as_u64);
        }
        if let Some(ctx_pct) = info.get("context_used_percentage").and_then(Value::as_f64) {
            fields.context_pct = Some(ctx_pct);
        }
    }

    if let Some(rl) = val.get("rate_limits").and_then(Value::as_object) {
        for (name, wval) in rl {
            let Some(wobj) = wval.as_object() else {
                continue;
            };
            let Some(used_pct) = wobj.get("used_percent").and_then(Value::as_f64) else {
                continue;
            };
            let resets_at = wobj.get("resets_at").and_then(Value::as_i64);
            fields.windows.push(UsageWindow {
                name: name.clone(),
                used_pct,
                resets_at,
                reported_at,
            });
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

/// Outcome of the non-blocking side-channel inspection in [`tap_passthrough`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TapSideStatus {
    Disabled,
    Sent,
    TruncatedPrefix,
    BudgetExceeded,
    SinkFull,
    SinkClosed,
}

/// Streaming full-stdin passthrough with bounded side-channel inspection.
///
/// Guarantees:
/// - Every byte read from `reader` is written unchanged to `writer`, regardless of
///   input size (e.g. `1 MiB`), sink availability, sink backpressure, or parse failures.
/// - Side inspection captures at most `inspect_cap` bytes (default `64 KiB`).
/// - Side-work never blocks passthrough and respects `side_budget` (default `50 ms`).
pub(crate) fn tap_passthrough<R: Read, W: Write>(
    config: &UsageConfig,
    mut reader: R,
    mut writer: W,
    sink: Option<&SyncSender<Vec<u8>>>,
    inspect_cap: usize,
    side_budget: Duration,
) -> io::Result<(u64, TapSideStatus)> {
    let start = Instant::now();
    let mut buf = [0u8; 8192];
    let mut total_bytes: u64 = 0;
    let mut captured = if config.collect {
        Vec::with_capacity(inspect_cap.min(8192))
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

        if config.collect && !truncated && start.elapsed() < side_budget {
            let remaining = inspect_cap.saturating_sub(captured.len());
            if remaining == 0 {
                truncated = true;
            } else {
                let take = remaining.min(n);
                captured.extend_from_slice(&buf[..take]);
                if take < n || captured.len() >= inspect_cap {
                    truncated = n > remaining;
                }
            }
        }
    }
    writer.flush()?;

    if !config.collect {
        return Ok((total_bytes, TapSideStatus::Disabled));
    }

    if start.elapsed() >= side_budget {
        return Ok((total_bytes, TapSideStatus::BudgetExceeded));
    }

    if truncated {
        return Ok((total_bytes, TapSideStatus::TruncatedPrefix));
    }

    let Some(tx) = sink else {
        return Ok((total_bytes, TapSideStatus::SinkClosed));
    };

    let status = match tx.try_send(captured) {
        Ok(()) => TapSideStatus::Sent,
        Err(TrySendError::Full(_)) => TapSideStatus::SinkFull,
        Err(TrySendError::Disconnected(_)) => TapSideStatus::SinkClosed,
    };

    Ok((total_bytes, status))
}

/// Helper to create a bounded non-blocking sink channel for tests and callers.
#[allow(dead_code)]
pub(crate) fn bounded_tap_sink(capacity: usize) -> (SyncSender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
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

    #[test]
    fn u0_off_mode_baseline_equality() {
        let cfg = UsageConfig::default();
        assert!(!cfg.collect);

        let mut store = UsageStore::new(cfg.clone());
        assert_eq!(
            store.begin_generation(1),
            Err(UsageError::CollectionDisabled)
        );
        assert_eq!(store.snapshot(1000), None);

        let payload = br#"{"context_window":{"used_percentage":42.5}}"#;
        let (tx, rx) = bounded_tap_sink(TAP_SINK_CAPACITY);
        let mut out = Vec::new();
        let (bytes, status) = tap_passthrough(
            &cfg,
            Cursor::new(payload),
            &mut out,
            Some(&tx),
            TAP_INSPECT_CAP_BYTES,
            TAP_SIDE_BUDGET,
        )
        .unwrap();

        assert_eq!(bytes as usize, payload.len());
        assert_eq!(out, payload);
        assert_eq!(status, TapSideStatus::Disabled);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn u1_partial_updates_and_omission_not_retirement() {
        let mut store = UsageStore::new(UsageConfig { collect: true });
        store.begin_generation(7).unwrap();

        store
            .ingest(
                UsageReport {
                    generation: 7,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1000,
                    fields: UsageFields {
                        context_pct: Some(25.0),
                        input_tokens: Some(1200),
                        output_tokens: None,
                        cache_read_tokens: None,
                        cost_usd: Some(0.015),
                        windows: vec![UsageWindow {
                            name: "5h".to_string(),
                            used_pct: 12.5,
                            resets_at: Some(5000),
                            reported_at: 1000,
                        }],
                    },
                },
                1000,
            )
            .unwrap();

        // Second partial update omits context_pct and cost_usd; they stay fresh.
        store
            .ingest(
                UsageReport {
                    generation: 7,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1100,
                    fields: UsageFields {
                        context_pct: None,
                        input_tokens: Some(1500),
                        output_tokens: Some(300),
                        cache_read_tokens: None,
                        cost_usd: None,
                        windows: vec![],
                    },
                },
                1100,
            )
            .unwrap();

        let snap = store.snapshot(1100).unwrap();
        assert_eq!(snap.context_pct, Some(25.0));
        assert_eq!(snap.input_tokens, Some(1500));
        assert_eq!(snap.output_tokens, Some(300));
        assert_eq!(snap.cache_read_tokens, None); // unknown != 0
        assert_eq!(snap.cost_usd, Some(0.015));
        assert_eq!(snap.estimate, Some(CostEstimateKind::ListPrice));
        assert_eq!(snap.format_cost_usd(), "$0.0150 (estimate: list_price)");
        assert_eq!(snap.windows.len(), 1);
    }

    #[test]
    fn u2_per_field_and_window_staleness() {
        let mut store = UsageStore::new(UsageConfig { collect: true });
        store.begin_generation(1).unwrap();

        store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1000,
                    fields: UsageFields {
                        context_pct: Some(50.0),
                        cost_usd: Some(0.25),
                        windows: vec![
                            UsageWindow {
                                name: "5h".to_string(),
                                used_pct: 40.0,
                                resets_at: Some(1500),
                                reported_at: 1000,
                            },
                            UsageWindow {
                                name: "7d".to_string(),
                                used_pct: 10.0,
                                resets_at: Some(9000),
                                reported_at: 1000,
                            },
                        ],
                        ..Default::default()
                    },
                },
                1000,
            )
            .unwrap();

        // Update only context_pct at t=1600; 5h has resets_at=1500 <= 1600 so it's stale.
        store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1600,
                    fields: UsageFields {
                        context_pct: Some(60.0),
                        ..Default::default()
                    },
                },
                1600,
            )
            .unwrap();

        let snap_1600 = store.snapshot(1600).unwrap();
        assert_eq!(snap_1600.context_pct, Some(60.0));
        assert_eq!(snap_1600.cost_usd, Some(0.25));
        assert_eq!(snap_1600.windows.len(), 1);
        assert_eq!(snap_1600.windows[0].name, "7d");

        // At t=1901 (>900s after 1000), cost_usd and 7d window expire, while context_pct (1600) remains fresh.
        let snap_1901 = store.snapshot(1901).unwrap();
        assert_eq!(snap_1901.context_pct, Some(60.0));
        assert_eq!(snap_1901.cost_usd, None);
        assert_eq!(snap_1901.estimate, None);
        assert!(snap_1901.windows.is_empty());
    }

    #[test]
    fn u3_ingress_validation_refuses_invalid_without_clamping() {
        let mut store = UsageStore::new(UsageConfig { collect: true });
        store.begin_generation(1).unwrap();

        // Out-of-range percentage (>100) refused as a whole; never clamped.
        let err = store
            .ingest(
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
            )
            .unwrap_err();
        assert!(matches!(err, UsageError::InvalidPercentage { .. }));
        assert_eq!(store.snapshot(1000).unwrap().input_tokens, None);

        // NaN refused.
        let err = store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1000,
                    fields: UsageFields {
                        context_pct: Some(f64::NAN),
                        ..Default::default()
                    },
                },
                1000,
            )
            .unwrap_err();
        assert!(matches!(err, UsageError::InvalidPercentage { .. }));

        // Negative cost refused.
        let err = store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1000,
                    fields: UsageFields {
                        cost_usd: Some(-0.01),
                        ..Default::default()
                    },
                },
                1000,
            )
            .unwrap_err();
        assert!(matches!(err, UsageError::InvalidCost { .. }));

        // Oversized window name (>64) refused.
        let err = store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1000,
                    fields: UsageFields {
                        windows: vec![UsageWindow {
                            name: "x".repeat(MAX_NAME_LEN + 1),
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
        assert!(matches!(err, UsageError::InvalidWindowName { .. }));

        // Future skew >300s refused.
        let err = store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1301,
                    fields: UsageFields::default(),
                },
                1000,
            )
            .unwrap_err();
        assert!(matches!(err, UsageError::FutureSkew { .. }));

        // Valid ingest then non-monotonic reported_at refused.
        store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1050,
                    fields: UsageFields {
                        context_pct: Some(10.0),
                        ..Default::default()
                    },
                },
                1050,
            )
            .unwrap();
        let err = store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::AdapterReported,
                    reported_at: 1049,
                    fields: UsageFields {
                        context_pct: Some(20.0),
                        ..Default::default()
                    },
                },
                1050,
            )
            .unwrap_err();
        assert_eq!(
            err,
            UsageError::NonMonotonicReportedAt {
                previous: 1050,
                got: 1049
            }
        );
    }

    #[test]
    fn u4_generation_lifecycle_and_release() {
        let mut store = UsageStore::new(UsageConfig { collect: true });
        store.begin_generation(1).unwrap();
        store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1000,
                    fields: UsageFields {
                        context_pct: Some(33.0),
                        ..Default::default()
                    },
                },
                1000,
            )
            .unwrap();

        // Transition to generation 2 ends generation 1.
        store.begin_generation(2).unwrap();
        let old_err = store
            .ingest(
                UsageReport {
                    generation: 1,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1010,
                    fields: UsageFields {
                        context_pct: Some(99.0),
                        ..Default::default()
                    },
                },
                1010,
            )
            .unwrap_err();
        assert_eq!(old_err, UsageError::GenerationEnded { generation: 1 });
        assert_eq!(store.snapshot(1010).unwrap().generation, 2);
        assert_eq!(store.snapshot(1010).unwrap().context_pct, None);

        // Release revokes generation 2.
        store.release_generation(2);
        assert_eq!(store.snapshot(1010), None);
        let rel_err = store
            .ingest(
                UsageReport {
                    generation: 2,
                    source: UsageSource::ClaudeStatusline,
                    reported_at: 1020,
                    fields: UsageFields::default(),
                },
                1020,
            )
            .unwrap_err();
        assert_eq!(rel_err, UsageError::GenerationEnded { generation: 2 });
    }

    #[test]
    fn u5_passthrough_tap_1mib_malformed_absent_slow_and_sink_down() {
        let cfg = UsageConfig { collect: true };

        // 1. 1 MiB payload hash-equal passthrough + 64 KiB inspection cap.
        let one_mib: Vec<u8> = (0..(1024 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_hash = sha256_hex(&one_mib);
        let (tx, _rx) = bounded_tap_sink(TAP_SINK_CAPACITY);
        let mut out = Vec::new();
        let (n, status) = tap_passthrough(
            &cfg,
            Cursor::new(&one_mib),
            &mut out,
            Some(&tx),
            TAP_INSPECT_CAP_BYTES,
            TAP_SIDE_BUDGET,
        )
        .unwrap();
        assert_eq!(n as usize, one_mib.len());
        assert_eq!(sha256_hex(&out), expected_hash);
        assert_eq!(status, TapSideStatus::TruncatedPrefix);

        // 2. Malformed JSON within cap still passes through verbatim and delivers to sink.
        let malformed = b"{not valid json";
        let (tx, rx) = bounded_tap_sink(TAP_SINK_CAPACITY);
        let mut out = Vec::new();
        let (n, status) = tap_passthrough(
            &cfg,
            Cursor::new(malformed),
            &mut out,
            Some(&tx),
            TAP_INSPECT_CAP_BYTES,
            TAP_SIDE_BUDGET,
        )
        .unwrap();
        assert_eq!(n as usize, malformed.len());
        assert_eq!(out, malformed);
        assert_eq!(status, TapSideStatus::Sent);
        assert_eq!(rx.recv().unwrap(), malformed);

        // 3. Absent sink (None) -> SinkClosed, bytes unchanged.
        let mut out = Vec::new();
        let (n, status) = tap_passthrough(
            &cfg,
            Cursor::new(b"hello"),
            &mut out,
            None,
            TAP_INSPECT_CAP_BYTES,
            TAP_SIDE_BUDGET,
        )
        .unwrap();
        assert_eq!(n, 5);
        assert_eq!(out, b"hello");
        assert_eq!(status, TapSideStatus::SinkClosed);

        // 4. Full/slow sink (capacity 1 already full) -> SinkFull, non-blocking, bytes unchanged.
        let (tx, _rx) = bounded_tap_sink(1);
        tx.try_send(vec![1]).unwrap();
        let mut out = Vec::new();
        let (n, status) = tap_passthrough(
            &cfg,
            Cursor::new(b"world"),
            &mut out,
            Some(&tx),
            TAP_INSPECT_CAP_BYTES,
            TAP_SIDE_BUDGET,
        )
        .unwrap();
        assert_eq!(n, 5);
        assert_eq!(out, b"world");
        assert_eq!(status, TapSideStatus::SinkFull);

        // 5. Disconnected sink -> SinkClosed, bytes unchanged.
        let (tx, rx) = bounded_tap_sink(1);
        drop(rx);
        let mut out = Vec::new();
        let (n, status) = tap_passthrough(
            &cfg,
            Cursor::new(b"down"),
            &mut out,
            Some(&tx),
            TAP_INSPECT_CAP_BYTES,
            TAP_SIDE_BUDGET,
        )
        .unwrap();
        assert_eq!(n, 4);
        assert_eq!(out, b"down");
        assert_eq!(status, TapSideStatus::SinkClosed);
    }

    #[test]
    fn u6_claude_allowlist_strips_sensitive_fields() {
        let raw = br#"{
            "oauthAccount": "secret-acct",
            "email": "user@example.com",
            "cwd": "/home/user/private",
            "workspace": "secret-ws",
            "transcript_path": "/tmp/transcript.jsonl",
            "context_window": {
                "used_percentage": 41.2,
                "current_usage": {
                    "input_tokens": 1000,
                    "output_tokens": 250,
                    "cache_read_input_tokens": 400
                }
            },
            "cost": { "total_cost_usd": 0.042 },
            "rate_limits": {
                "5h": { "used_percentage": 18.5, "resets_at": 2000 }
            }
        }"#;

        let report = parse_claude_statusline(raw, 1, 1000, 1000).unwrap();
        assert_eq!(report.fields.context_pct, Some(41.2));
        assert_eq!(report.fields.input_tokens, Some(1000));
        assert_eq!(report.fields.output_tokens, Some(250));
        assert_eq!(report.fields.cache_read_tokens, Some(400));
        assert_eq!(report.fields.cost_usd, Some(0.042));
        assert_eq!(report.fields.windows.len(), 1);
        assert_eq!(report.fields.windows[0].name, "5h");

        let serialized = serde_json::to_string(&report).unwrap();
        for forbidden in [
            "oauthAccount",
            "secret-acct",
            "user@example.com",
            "/home/user/private",
            "secret-ws",
            "/tmp/transcript.jsonl",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "allowlist leaked forbidden token: {forbidden}"
            );
        }
    }

    #[test]
    fn u7_codex_token_count_null_rate_limits_and_no_cost() {
        let raw = br#"{
            "type": "token_count",
            "info": {
                "last_token_usage": {
                    "input_tokens": 500,
                    "output_tokens": 120,
                    "cached_input_tokens": 80
                },
                "context_used_percentage": 15.0
            },
            "rate_limits": null
        }"#;

        let report = parse_codex_token_count(raw, 3, 1000, 1000).unwrap();
        assert_eq!(report.fields.input_tokens, Some(500));
        assert_eq!(report.fields.output_tokens, Some(120));
        assert_eq!(report.fields.cache_read_tokens, Some(80));
        assert_eq!(report.fields.context_pct, Some(15.0));
        assert_eq!(report.fields.cost_usd, None);
        assert!(report.fields.windows.is_empty());
    }

    #[test]
    fn u12_and_per_account_quota_freshness() {
        let mut qstore = QuotaFreshnessStore::default();
        qstore
            .upsert(
                QuotaKey {
                    provider: "anthropic".to_string(),
                    account: "acct-a".to_string(),
                    bucket: "claude".to_string(),
                    window: "5h".to_string(),
                },
                UsageWindow {
                    name: "5h".to_string(),
                    used_pct: 22.0,
                    resets_at: Some(2000),
                    reported_at: 1000,
                },
                1000,
            )
            .unwrap();
        qstore
            .upsert(
                QuotaKey {
                    provider: "anthropic".to_string(),
                    account: "acct-b".to_string(),
                    bucket: "claude".to_string(),
                    window: "5h".to_string(),
                },
                UsageWindow {
                    name: "5h".to_string(),
                    used_pct: 88.0,
                    resets_at: Some(2000),
                    reported_at: 1000,
                },
                1000,
            )
            .unwrap();

        let scoped_a = qstore.scoped_snapshot("anthropic", "acct-a", 1050);
        assert_eq!(scoped_a.len(), 1);
        assert_eq!(scoped_a[0].used_pct, 22.0);
        assert_eq!(scoped_a[0].bucket, "claude");
        assert_eq!(scoped_a[0].window, "5h");

        // Stale after 900s.
        assert!(qstore
            .scoped_snapshot("anthropic", "acct-a", 1901)
            .is_empty());
    }

    #[test]
    fn latency_and_arrival_synthetic_statusline_benchmark() {
        let cfg_off = UsageConfig { collect: false };
        let cfg_on = UsageConfig { collect: true };
        let fixture = br#"{
            "context_window": {
                "used_percentage": 37.5,
                "current_usage": {
                    "input_tokens": 2048,
                    "output_tokens": 512,
                    "cache_read_input_tokens": 1024
                }
            },
            "cost": { "total_cost_usd": 0.0314 },
            "rate_limits": {
                "5h": { "used_percentage": 14.0, "resets_at": 5000 }
            }
        }"#;

        let runs = 200usize;
        let mut baseline_ns = Vec::with_capacity(runs);
        let mut wrapped_ns = Vec::with_capacity(runs);
        let mut arrived = 0usize;

        for i in 0..runs {
            // Unwrapped baseline run.
            let mut out_off = Vec::with_capacity(fixture.len());
            let t0 = Instant::now();
            let (_n, _st) = tap_passthrough(
                &cfg_off,
                Cursor::new(fixture),
                &mut out_off,
                None,
                TAP_INSPECT_CAP_BYTES,
                TAP_SIDE_BUDGET,
            )
            .unwrap();
            baseline_ns.push(t0.elapsed().as_nanos() as f64);

            // Wrapped run with sink up & non-slow + parse + store ingest.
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
                TAP_INSPECT_CAP_BYTES,
                TAP_SIDE_BUDGET,
            )
            .unwrap();
            if status == TapSideStatus::Sent {
                if let Ok(bytes) = rx.try_recv() {
                    if let Ok(report) =
                        parse_claude_statusline(&bytes, 1, 1000 + i as i64, 1000 + i as i64)
                    {
                        if store.ingest(report, 1000 + i as i64).is_ok() {
                            arrived += 1;
                        }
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
        let arrival_pct = (arrived as f64 / runs as f64) * 100.0;

        println!(
            "LATENCY_MEASUREMENT runs={runs} arrival={arrived}/{runs} ({arrival_pct:.1}%) p95_added_ms={p95_ms:.4} max_added_ms={max_ms:.4}"
        );

        assert_eq!(
            arrived, runs,
            "expected 100% arrival on synthetic statusLine fixtures"
        );
        assert!(
            p95_ms <= 10.0,
            "p95 added latency {p95_ms:.4} ms exceeded 10 ms"
        );
        assert!(
            max_ms <= 50.0,
            "max added latency {max_ms:.4} ms exceeded 50 ms"
        );
    }
}
