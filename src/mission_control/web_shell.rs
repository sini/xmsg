use super::assets::{CSS_PATH, JS_PATH};
use super::hub::Snapshot;
use super::protocol::{Delivery, Endpoint, Status};
use crate::activity::{ActivityState, BlockKind};
use crate::observe_export::RegistrationState;
use hyper::header::HeaderMap;
use std::fmt::Write as _;

pub(super) const CANONICAL_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-src 'none'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'";

pub(crate) fn sec_fetch_site(headers: &HeaderMap) -> Option<&str> {
    let mut found = None;
    for value in headers.get_all("sec-fetch-site") {
        let s = value.to_str().ok()?.trim();
        if s.is_empty() || found.is_some() {
            return None;
        }
        found = Some(s);
    }
    found
}

pub(super) fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// `community` is `(id, label)` per community provider: one button each, after the owner's.
pub(super) fn signin_shell(community: &[(String, String)], next: bool) -> String {
    let marker = if next { " data-next-signin" } else { "" };
    let script = if next {
        format!(
            "<script type=\"module\" src=\"{}\"></script>",
            super::next_assets::GRAPH_PATH
        )
    } else {
        String::new()
    };
    let mut buttons = String::new();
    for (id, label) in community {
        // `id` is validated to `[a-z0-9-]`; the label is escaped.
        let _ = write!(
            buttons,
            "<a class=\"mc-btn\" href=\"/community/{id}/login\">{}</a>",
            escape_html(label)
        );
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Mission Control</title><link rel=\"stylesheet\" href=\"{CSS_PATH}\"></head><body><main><header class=\"mc-shell-bar\"><h1>Mission Control</h1><nav class=\"mc-shell-actions\"><a class=\"mc-btn\" href=\"/login\"{marker}>Sign in</a>{buttons}</nav></header><p class=\"mc-muted\">Sign in to inspect this fleet.</p></main>{script}</body></html>"
    )
}

/// The preview client (`web/mc-next`), served at `/next/` behind the same sign-in as `/`.
pub(super) fn next_shell(viewer: bool, csrf: &str) -> String {
    let (js, css) = (super::next_assets::JS_PATH, super::next_assets::CSS_PATH);
    let role = if viewer { " data-viewer=\"true\"" } else { "" };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Mission Control (preview)</title><link rel=\"stylesheet\" href=\"{css}\"><script defer src=\"{js}\"></script></head><body><div id=\"mc-next\"{role}></div><template id=\"mc-account\"><details class=\"mc-account\"><summary class=\"mc-btn\">Account</summary><template><nav aria-label=\"Account\"><a href=\"/device\">Connect a device</a><a href=\"/invites\">Reviewer invites</a><a class=\"mc-account-classic\" href=\"/\">Current view</a><form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><button class=\"mc-btn\" type=\"submit\">Sign out</button></form></nav></template></details></template></body></html>"
    )
}

pub(super) fn no_data_shell() -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Mission Control</title><link rel=\"stylesheet\" href=\"{CSS_PATH}\"></head><body><main><header class=\"mc-shell-bar\"><h1>Mission Control</h1><nav class=\"mc-shell-actions\"><a class=\"mc-btn\" href=\"/\">Open Mission Control</a></nav></header><p class=\"mc-muted\">Open Mission Control directly to view fleet state.</p></main></body></html>"
    )
}

pub(super) fn next_open_shell() -> String {
    let graph = super::next_assets::GRAPH_PATH;
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Mission Control</title><link rel=\"stylesheet\" href=\"{CSS_PATH}\"></head><body><main><h1>Mission Control</h1><a class=\"mc-btn\" href=\"/next/\" data-next-open>Open Mission Control</a></main><script type=\"module\" src=\"{graph}\"></script></body></html>"
    )
}

pub(super) fn callback_bridge() -> &'static str {
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url=/login/finish\"><title>Signing in</title></head><body><main><p>Signed in. <a href=\"/login/finish\">Continue</a></p></main></body></html>"
}

pub(super) fn authenticated_shell(
    csrf_token: &str,
    snapshot: Option<&Snapshot>,
    owner: bool,
    invite_manager: bool,
    show_device_link: bool,
) -> String {
    render_authenticated_shell(
        csrf_token,
        snapshot,
        false,
        owner,
        invite_manager,
        show_device_link,
    )
}

pub(super) fn authenticated_shell_for_viewer(
    csrf_token: &str,
    snapshot: Option<&Snapshot>,
) -> String {
    render_authenticated_shell(csrf_token, snapshot, true, false, false, false)
}

fn viewer_state(endpoint: &Endpoint) -> &'static str {
    if endpoint.descriptor.state == RegistrationState::Released {
        return "ended";
    }
    match endpoint
        .activity
        .as_ref()
        .map(|activity| (activity.state, activity.block))
    {
        Some((ActivityState::Working, _)) => "working",
        Some((ActivityState::Idle, _)) => "idle",
        Some((ActivityState::Blocked, Some(BlockKind::Permission))) => "needs approval",
        Some((ActivityState::Blocked, Some(BlockKind::Input))) => "needs input",
        Some((ActivityState::Blocked, Some(BlockKind::ToolsDenied))) => {
            "tools may be blocked (no tool completed)"
        }
        _ => "unknown",
    }
}

fn render_authenticated_shell(
    csrf_token: &str,
    snapshot: Option<&Snapshot>,
    viewer: bool,
    owner: bool,
    invite_manager: bool,
    show_device_link: bool,
) -> String {
    let mut ssr = String::new();
    if let Some(snap) = snapshot {
        if snap.nodes.is_empty() {
            ssr.push_str("<p class=\"mc-muted\">No nodes configured in scope.</p>");
        } else {
            for node in &snap.nodes {
                let status = match node.status {
                    Status::Loading => "loading",
                    Status::PendingRevalidation => "pending_revalidation",
                    Status::Healthy => "healthy",
                    Status::Stale => "stale",
                    Status::Denied => "denied",
                    Status::UnsupportedOutboundOnly => "unsupported_outbound_only",
                    Status::UnsupportedTransport => "unsupported_transport",
                    Status::StorageFull => "storage_full",
                    Status::RemovedRetained => "removed_retained",
                };
                let delivery = match node.delivery {
                    Delivery::Live => "live",
                    Delivery::Delayed => "delayed",
                };
                let _ = write!(
                    ssr,
                    "<section class=\"mc-node\" data-ssr-node=\"{}\"><div class=\"mc-node-header\"><h2 class=\"mc-node-name\">{}</h2><span class=\"mc-tag\">{}</span><span class=\"mc-tag\">{}</span></div>",
                    escape_html(&node.node),
                    escape_html(&node.node),
                    status,
                    delivery,
                );
                if node.history_hidden {
                    ssr.push_str("<p class=\"mc-muted\">History masked by node policy.</p>");
                } else if node.endpoints.is_empty() {
                    ssr.push_str("<p class=\"mc-muted\">No active endpoints.</p>");
                } else {
                    ssr.push_str("<table class=\"mc-table\"><thead><tr><th scope=\"col\">Agent</th><th scope=\"col\">Harness</th><th scope=\"col\">State</th>");
                    if viewer {
                        ssr.push_str("<th scope=\"col\">Changed</th>");
                    } else {
                        ssr.push_str("<th scope=\"col\">Manage</th>");
                    }
                    ssr.push_str("</tr></thead><tbody>");
                    for ep in &node.endpoints {
                        let label = if viewer {
                            escape_html(&ep.descriptor.id)
                        } else {
                            ep.descriptor
                                .label
                                .as_deref()
                                .map(|l| {
                                    format!(
                                        "{} ({})",
                                        escape_html(l),
                                        escape_html(&ep.descriptor.id)
                                    )
                                })
                                .unwrap_or_else(|| escape_html(&ep.descriptor.id))
                        };
                        let harness_json = serde_json::to_string(&ep.descriptor.harness)
                            .unwrap_or_else(|_| "\"unknown\"".to_owned());
                        let harness = escape_html(harness_json.trim_matches('"'));
                        let state = if viewer {
                            viewer_state(ep).to_owned()
                        } else {
                            ep.activity
                                .as_ref()
                                .map(|a| format!("{:?}", a.state).to_lowercase())
                                .unwrap_or_else(|| "unknown".to_owned())
                        };
                        let _ = write!(
                            ssr,
                            "<tr><td>{label}</td><td class=\"mc-mono\">{harness}</td><td>{state}</td>"
                        );
                        if viewer {
                            let changed = ep.activity.as_ref().and_then(|activity| {
                                chrono::DateTime::from_timestamp(activity.changed_at, 0)
                            });
                            if let Some(changed) = changed {
                                let _ = write!(ssr, "<td>{}</td>", changed.to_rfc3339());
                            } else {
                                ssr.push_str("<td>—</td>");
                            }
                        } else {
                            ssr.push_str(
                                "<td class=\"mc-muted\">Disabled: inspect-only rollout</td>",
                            );
                        }
                        ssr.push_str("</tr>");
                    }
                    ssr.push_str("</tbody></table>");
                }
                ssr.push_str("</section>");
            }
        }
    }
    let (device, role) = if viewer {
        ("", " data-viewer=\"true\"")
    } else {
        (
            if show_device_link {
                "<a class=\"mc-btn\" href=\"/device\">Connect a device</a>"
            } else {
                ""
            },
            if owner {
                " data-public-override-owner=\"true\""
            } else {
                ""
            },
        )
    };
    let invites = if invite_manager {
        "<a class=\"mc-btn\" href=\"/invites\">Reviewer invites</a>"
    } else {
        ""
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Mission Control</title><link rel=\"stylesheet\" href=\"{CSS_PATH}\"><script defer src=\"{JS_PATH}\"></script></head><body><main><header class=\"mc-shell-bar\"><h1>Mission Control</h1><nav class=\"mc-shell-actions\">{device}{invites}<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf_token}\"><button class=\"mc-btn\" type=\"submit\">Sign out</button></form></nav></header><div id=\"mc-live\"{role}></div><div id=\"mc-ssr\">{ssr}</div></main></body></html>"
    )
}
