//! Label refusals and the visible snapshot behind a continuation.
use crate::error::AppError;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PAGE: usize = 6;
const MAX_HOLDERS: usize = 4096;
const MAX_SNAPSHOTS: usize = 64;
const LIFETIME: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelCandidate {
    pub address: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ResolutionFailure {
    pub code: String,
    pub selector_kind: String,
    pub label: String,
    pub candidates: Vec<LabelCandidate>,
    pub disclosure_incomplete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
}

impl<'de> Deserialize<'de> for ResolutionFailure {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            code: String,
            selector_kind: String,
            label: String,
            candidates: Vec<LabelCandidate>,
            disclosure_incomplete: bool,
            continuation: Option<String>,
        }
        let w = Wire::deserialize(deserializer)?;
        let page = Self {
            code: w.code,
            selector_kind: w.selector_kind,
            label: w.label,
            candidates: w.candidates,
            disclosure_incomplete: w.disclosure_incomplete,
            continuation: w.continuation,
        };
        if !page.valid() {
            return Err(serde::de::Error::custom("invalid label resolution failure"));
        }
        Ok(page)
    }
}

fn valid_address(address: &str) -> bool {
    let Some((id, node)) = address.split_once('@') else {
        return false;
    };
    crate::claim::is_instance_ref(id)
        && id.split_once('~').is_none_or(|(_, suffix)| {
            suffix
                .parse::<u32>()
                .is_ok_and(|n| n >= 2 && n.to_string() == suffix)
        })
        && !node.is_empty()
        && node.len() <= 128
        && node
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl ResolutionFailure {
    pub fn valid(&self) -> bool {
        if self.selector_kind != "label" || !crate::labels::valid(&self.label) {
            return false;
        }
        if self.code != "ambiguous" {
            return matches!(
                self.code.as_str(),
                "unavailable" | "not_found" | "no_listener"
            ) && self.candidates.is_empty()
                && self.continuation.is_none()
                && !self.disclosure_incomplete;
        }
        (self.disclosure_incomplete || !self.candidates.is_empty())
            && self.candidates.len() <= PAGE
            && self
                .candidates
                .iter()
                .all(|c| c.label == self.label && valid_address(&c.address))
            && self
                .candidates
                .windows(2)
                .all(|pair| pair[0].address < pair[1].address)
            && self.continuation.as_ref().is_none_or(|token| {
                !self.candidates.is_empty()
                    && token.len() == 32
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
    }

    pub fn matches_selector(&self, label: &str, node: &str) -> bool {
        self.valid()
            && self.label == label
            && (self.code != "ambiguous"
                || self.disclosure_incomplete
                || self.candidates.len() >= 2)
            && self.candidates.iter().all(|c| {
                c.address
                    .split_once('@')
                    .is_some_and(|(_, host)| host == node)
            })
    }

    pub(crate) fn status(&self) -> (StatusCode, &'static str) {
        match self.code.as_str() {
            "ambiguous" => (StatusCode::CONFLICT, "ambiguous"),
            "no_listener" => (StatusCode::NOT_FOUND, "no_listener"),
            "not_found" => (StatusCode::NOT_FOUND, "not_found"),
            _ => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        }
    }
}

impl fmt::Display for ResolutionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.valid() {
            return f.write_str("label resolution unavailable");
        }
        match self.code.as_str() {
            "ambiguous" => {
                write!(f, "ambiguous label '{}'", self.label)?;
                for candidate in &self.candidates {
                    write!(f, "\n{}  {}", candidate.address, candidate.label)?;
                }
                if self.disclosure_incomplete {
                    f.write_str("\nSome candidates are withheld.")?;
                }
                if self.continuation.is_some() {
                    f.write_str("\nMore candidates are available.")?;
                }
                Ok(())
            }
            "no_listener" => write!(f, "no live listener matches '{}'", self.label),
            "not_found" => write!(f, "no live recipient matches '{}'", self.label),
            _ => write!(f, "label resolution unavailable for '{}'", self.label),
        }
    }
}

pub fn failure(code: &str, label: &str) -> AppError {
    let failure = ResolutionFailure {
        code: code.into(),
        selector_kind: "label".into(),
        label: label.into(),
        candidates: Vec::new(),
        disclosure_incomplete: false,
        continuation: None,
    };
    if failure.valid() {
        AppError::LabelResolution(Box::new(failure))
    } else {
        AppError::Unavailable("label resolution unavailable".into())
    }
}

struct Snapshot {
    scope: String,
    label: String,
    addresses: Vec<String>,
    withheld: bool,
    expires: Instant,
    tokens: Vec<String>,
}

impl Snapshot {
    fn page(&self, index: usize) -> ResolutionFailure {
        ResolutionFailure {
            code: "ambiguous".into(),
            selector_kind: "label".into(),
            label: self.label.clone(),
            candidates: self.addresses[index * PAGE..]
                .iter()
                .take(PAGE)
                .map(|address| LabelCandidate {
                    address: address.clone(),
                    label: self.label.clone(),
                })
                .collect(),
            disclosure_incomplete: self.withheld,
            continuation: self.tokens.get(index).cloned(),
        }
    }
}

static SNAPSHOTS: Mutex<Vec<Snapshot>> = Mutex::new(Vec::new());

/// The caller supplies only visible addresses and a scope including the reader and current policy.
pub fn ambiguous(
    label: &str,
    mut addresses: Vec<String>,
    scope: &str,
    disclosure_incomplete: bool,
) -> AppError {
    let unavailable = || failure("unavailable", label);
    if !crate::labels::valid(label) || addresses.iter().any(|a| !valid_address(a)) {
        return unavailable();
    }
    addresses.sort_unstable();
    addresses.dedup();
    if (!disclosure_incomplete && addresses.len() < 2) || addresses.len() > MAX_HOLDERS {
        return unavailable();
    }
    let mut snapshot = Snapshot {
        scope: String::new(),
        label: label.into(),
        addresses,
        withheld: disclosure_incomplete,
        expires: Instant::now() + LIFETIME,
        tokens: Vec::new(),
    };
    if snapshot.addresses.len() <= PAGE {
        return AppError::LabelResolution(Box::new(snapshot.page(0)));
    }
    if scope.is_empty() || scope.len() > 4096 {
        return unavailable();
    }
    let Ok(mut snapshots) = SNAPSHOTS.lock() else {
        return unavailable();
    };
    snapshots.retain(|s| s.expires > Instant::now());
    if snapshots.len() >= MAX_SNAPSHOTS {
        return unavailable();
    }
    snapshot.scope = scope.into();
    for _ in 1..snapshot.addresses.len().div_ceil(PAGE) {
        let mut bytes = [0; 16];
        if getrandom::fill(&mut bytes).is_err() {
            return unavailable();
        }
        snapshot.tokens.push(hex::encode(bytes));
    }
    let first = snapshot.page(0);
    snapshots.push(snapshot);
    AppError::LabelResolution(Box::new(first))
}

pub fn next(scope: &str, continuation: &str) -> Result<ResolutionFailure, AppError> {
    let unavailable = || AppError::Unavailable("label candidates unavailable. List again.".into());
    let mut snapshots = SNAPSHOTS.lock().map_err(|_| unavailable())?;
    let now = Instant::now();
    snapshots.retain(|s| s.expires > now);
    snapshots
        .iter()
        .filter(|s| s.scope == scope)
        .find_map(|s| {
            s.tokens
                .iter()
                .position(|t| t == continuation)
                .map(|i| s.page(i + 1))
        })
        .ok_or_else(unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use serde_json::{json, Value};

    fn address(index: usize) -> String {
        format!("11111111-1111-4111-8111-{index:012}@alice.lab")
    }

    #[test]
    fn label_pages_are_ordered_stable_scoped_and_expiring() {
        let scope = "reader-1/policy-3";
        let mut visible: Vec<_> = (0..2 * PAGE).map(address).collect();
        visible.push("11111111-1111-4111-8111-000000000000~2@bob.lab".into());
        visible.sort();
        let mut input = visible.clone();
        input.reverse();
        input.push(address(0));
        let first = ambiguous("review", input, scope, true);
        let page = first.resolution_failure().unwrap();
        assert!(page.disclosure_incomplete);
        assert_eq!(page.candidates.len(), PAGE);
        let token = page.continuation.as_deref().unwrap();
        assert!(!token.contains("review"));
        for other in ["reader-2/policy-3", "reader-1/policy-4", ""] {
            assert!(
                next(other, token).is_err(),
                "different reader or policy accepted"
            );
        }
        let middle = next(scope, token).unwrap();
        let replacement = ambiguous("review", (100..120).map(address).collect(), scope, false);
        assert_ne!(
            replacement.resolution_failure().unwrap().continuation,
            page.continuation
        );
        assert_eq!(next(scope, token).unwrap(), middle);
        let last = next(scope, middle.continuation.as_deref().unwrap()).unwrap();
        assert!(last.continuation.is_none() && last.disclosure_incomplete);
        let actual: Vec<_> = [page, &middle, &last]
            .into_iter()
            .flat_map(|p| p.candidates.iter().map(|c| c.address.clone()))
            .collect();
        assert_eq!(actual, visible);
        SNAPSHOTS
            .lock()
            .unwrap()
            .iter_mut()
            .find(|s| s.scope == scope && s.withheld)
            .unwrap()
            .expires = Instant::now();
        assert!(
            next(scope, token).is_err(),
            "expired snapshot remained readable"
        );
        assert_eq!(
            ambiguous("review", vec![address(1); 2], scope, false)
                .code()
                .1,
            "unavailable"
        );
        assert_eq!(
            ambiguous(
                "review",
                (0..=MAX_HOLDERS).map(address).collect(),
                scope,
                false
            )
            .code()
            .1,
            "unavailable"
        );
    }

    #[tokio::test]
    async fn label_failure_frames_match_http_and_do_not_disclose_hidden_rows() {
        let label = "a".repeat(64);
        let host = "b".repeat(128);
        let addresses: Vec<_> = (0..=PAGE)
            .map(|n| format!("11111111-1111-4111-8111-{n:012}~4294967295@{host}"))
            .collect();
        let refusal = ambiguous(&label, addresses.clone(), "reader-3", false);
        let frame = refusal.frame();
        assert_eq!(frame["status"], "error");
        assert_eq!(frame["error"], "ambiguous");
        assert!(frame.to_string().len() < 4096);
        let message = frame["detail"].as_str().unwrap();
        for a in &addresses[..PAGE] {
            assert!(message.contains(&format!("{a}  {label}")));
        }
        assert!(!message.contains(&addresses[PAGE]));
        let response = refusal.into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let http: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(http["resolution_failure"], frame["resolution_failure"]);
        assert_eq!(http["detail"], frame["detail"]);

        let hidden = ambiguous("review", Vec::new(), "restricted", true);
        assert_eq!(hidden.code(), (StatusCode::CONFLICT, "ambiguous"));
        let page = hidden.resolution_failure().unwrap();
        assert!(
            page.disclosure_incomplete && page.candidates.is_empty() && page.continuation.is_none()
        );
        assert!(!hidden.frame().to_string().contains("alice.lab"));
        assert_eq!(
            AppError::Ambiguous("old".into()).frame(),
            json!({"status":"error","error":"ambiguous","detail":"old"})
        );
        for (code, status) in [
            ("no_listener", 404),
            ("not_found", 404),
            ("unavailable", 503),
        ] {
            let error = failure(code, "review");
            assert_eq!(error.code().0.as_u16(), status);
            assert_eq!(error.frame()["resolution_failure"]["code"], code);
        }
    }

    #[test]
    fn malformed_or_mixed_label_pages_are_not_exposed() {
        let refusal = ambiguous("review", vec![address(1), address(2)], "reader", false);
        let valid = refusal.frame()["resolution_failure"].clone();
        let page: ResolutionFailure = serde_json::from_value(valid.clone()).unwrap();
        assert!(page.matches_selector("review", "alice.lab"));
        for (key, value) in [
            ("/label", json!("other")),
            ("/selector_kind", json!("id")),
            ("/code", json!("not_found")),
            ("/candidates/1/address", json!(address(1))),
            ("/candidates/0/address", json!("service@alice.lab")),
            (
                "/candidates/0/address",
                json!("11111111-1111-4111-8111-111111111111@host\nsecret"),
            ),
            ("/candidates/0/label", json!("different")),
            (
                "/candidates",
                json!((0..=PAGE)
                    .map(|n| json!({"address":address(n),"label":"review"}))
                    .collect::<Vec<_>>()),
            ),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(key).unwrap() = value;
            assert!(
                serde_json::from_value::<ResolutionFailure>(bad).is_err(),
                "{key}"
            );
        }
        let mut bad = valid;
        bad["continuation"] = json!("not-an-opaque-cursor");
        assert!(serde_json::from_value::<ResolutionFailure>(bad).is_err());
    }
}
