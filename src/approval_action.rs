//! The sanitized action summary of a parked permission request.
//!
//! The executor builds it from the raw ACP request; Mission Control and the executor-host forward
//! re-apply the same subject rule. It is one allowlisted token from a fixed position, never free text,
//! and it is not a secrecy guarantee: a short secret without a listed prefix can still pass, so only
//! the people entitled to decide the approval receive it.

pub mod review_detail;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Prefixes of common credential formats. A subject containing one is withheld.
pub const SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "sk-",
    "xoxa-",
    "xoxb-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
    "AKIA",
    "ASIA",
    "AIza",
];
/// A subject holding a run of this many ASCII letters and digits is withheld.
pub const MAX_ALNUM_RUN: usize = 23;
pub const MAX_SUBJECT_BYTES: usize = 64;
pub const MAX_MORE: u16 = 999;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub more: u16,
    /// A subject existed and the rule dropped it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub withheld: bool,
}

/// One allowlist and one bound for every kind, then the token-shape drop.
pub fn subject_allowed(subject: &str) -> bool {
    let shaped = !subject.is_empty()
        && subject.len() <= MAX_SUBJECT_BYTES
        && subject
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    shaped
        && !SECRET_PREFIXES
            .iter()
            .any(|prefix| subject.contains(prefix))
        && subject
            .split(|c: char| !c.is_ascii_alphanumeric())
            .all(|run| run.len() <= MAX_ALNUM_RUN)
}

impl ActionSummary {
    fn from_candidate(candidate: Option<&str>, more: usize) -> Option<Self> {
        let more = u16::try_from(more).unwrap_or(u16::MAX).min(MAX_MORE);
        let (subject, withheld) = match candidate {
            Some(c) if subject_allowed(c) => (Some(c.to_owned()), false),
            Some(_) => (None, true),
            None => (None, false),
        };
        (subject.is_some() || withheld || more > 0).then_some(Self {
            subject,
            more,
            withheld,
        })
    }

    /// Re-applies the subject rule and the bound without reference to kind; a failure drops the subject.
    pub fn revalidated(self) -> Option<Self> {
        let more = self.more.min(MAX_MORE);
        let had_subject = self.subject.is_some();
        let subject = self.subject.filter(|subject| subject_allowed(subject));
        let withheld = subject.is_none() && (self.withheld || had_subject);
        (subject.is_some() || withheld || more > 0).then_some(Self {
            subject,
            more,
            withheld,
        })
    }
}

fn basename(path: &str) -> Option<&str> {
    path.rsplit('/').next().filter(|name| !name.is_empty())
}

/// The host of an absolute URL, without userinfo, port, path or query.
fn url_host(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    // WHATWG ends a special-scheme authority at a backslash too: `evil.example\@good.example` is `evil.example`.
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = match host_port.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => host_port,
    };
    (!host.is_empty()).then_some(host)
}

/// The summary of a raw ACP `session/request_permission` params object. It reads only
/// `toolCall.kind`, the first token and token count of `rawInput.command`, `locations[0].path`
/// and the length of `locations`, and `rawInput.url`.
pub fn summarize(raw: &Value) -> Option<ActionSummary> {
    let call = raw.get("toolCall")?;
    let input = call.get("rawInput");
    match call.get("kind").and_then(Value::as_str)? {
        "execute" => {
            let command = input?.get("command")?.as_str()?;
            let mut tokens = command.split_whitespace();
            let first = tokens.next()?;
            ActionSummary::from_candidate(basename(first), tokens.count())
        }
        "read" | "edit" | "delete" | "move" => {
            let locations = call.get("locations")?.as_array()?;
            let first = locations
                .first()
                .and_then(|location| location.get("path"))
                .and_then(Value::as_str)
                .and_then(basename);
            ActionSummary::from_candidate(first, locations.len().saturating_sub(1))
        }
        "fetch" => {
            let host = url_host(input?.get("url")?.as_str()?);
            // The secret prefixes are case-sensitive, so the host is checked before it is lowercased.
            let host = host.map(|host| {
                if subject_allowed(host) {
                    host.to_ascii_lowercase()
                } else {
                    host.to_owned()
                }
            });
            ActionSummary::from_candidate(host.as_deref(), 0)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn exec(command: Value) -> Option<ActionSummary> {
        summarize(&json!({"toolCall":{"kind":"execute","rawInput":{"command":command}}}))
    }

    #[test]
    fn rule_boundaries() {
        assert!(subject_allowed("disk_usage.v2+x-y"));
        assert!(!subject_allowed(""));
        assert!(subject_allowed(&"a.".repeat(32)));
        assert!(!subject_allowed(&"a.".repeat(33)));
        assert!(subject_allowed(&"a".repeat(23)));
        assert!(!subject_allowed(&"a".repeat(24)));
        assert!(
            !subject_allowed("disk-usage"),
            "the accepted false drop on sk-"
        );
        assert!(!subject_allowed("a b"));
        assert_eq!(
            exec(json!(format!("x{}", " y".repeat(5000)))),
            Some(ActionSummary {
                subject: Some("x".into()),
                more: MAX_MORE,
                withheld: false
            })
        );
        assert_eq!(exec(json!("   ")), None);
        assert_eq!(
            url_host("https://U:p@Host.Example:8443/p?q"),
            Some("Host.Example")
        );
        assert_eq!(url_host("https://[::1]:80/"), Some("[::1]"));
        assert_eq!(
            summarize(
                &json!({"toolCall":{"kind":"fetch","rawInput":{"url":"https://Host.Example/"}}})
            ),
            Some(ActionSummary {
                subject: Some("host.example".into()),
                more: 0,
                withheld: false
            })
        );
        assert_eq!(
            ActionSummary {
                subject: None,
                more: 0,
                withheld: true
            }
            .revalidated(),
            Some(ActionSummary {
                subject: None,
                more: 0,
                withheld: true
            })
        );
        assert_eq!(
            summarize(&json!({"toolCall":{"kind":"fetch","rawInput":{"url":"https://[::1]/"}}})),
            Some(ActionSummary {
                subject: None,
                more: 0,
                withheld: true
            })
        );
        let too_long = ActionSummary {
            subject: Some("a.".repeat(40)),
            more: 4000,
            withheld: false,
        };
        assert_eq!(
            too_long.revalidated(),
            Some(ActionSummary {
                subject: None,
                more: MAX_MORE,
                withheld: true
            })
        );
    }
}
