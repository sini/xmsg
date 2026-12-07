use super::*;
use serde::Serialize;
use web_shell::escape_html;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ReviewerConfig {
    pub invite_ttl_secs: u64,
    pub pending_invites: u32,
}

impl Default for ReviewerConfig {
    fn default() -> Self {
        Self {
            invite_ttl_secs: 900,
            pending_invites: 16,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mint {
    grant: String,
    csrf: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeInvite {
    invite_id: String,
    csrf: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeReviewer {
    record_id: String,
    csrf: String,
}

const HTML: &str = "text/html; charset=utf-8";

impl Issuer {
    async fn invite_manager(&self, headers: &header::HeaderMap) -> Option<(String, Record)> {
        let (handle, record) = self.browser(headers).await.ok()?;
        self.authority
            .can_manage_invites(&record.record_id)
            .then_some((handle, record))
    }

    pub(super) async fn invites_page(&self, headers: &header::HeaderMap) -> WebResponse {
        let Some((handle, record)) = self.invite_manager(headers).await else {
            return forbidden();
        };
        let Ok((pending, sessions)) = self.authority.list_invites(&record.record_id) else {
            return forbidden();
        };
        let csrf = csrf(&handle);
        let mut entries = String::new();
        for invite in pending {
            use std::fmt::Write;
            let _ = write!(entries,
                "<li>{} · minted by {} · created {} · expires {}\
                 <form method=post action=/invites/revoke>\
                 <input type=hidden name=invite_id value=\"{}\"><input type=hidden name=csrf value=\"{csrf}\">\
                 <button>Revoke invite</button></form></li>",
                escape_html(&invite.grant_name), escape_html(&invite.minted_by), invite.created_at,
                invite.expires_at, escape_html(&invite.invite_id));
        }
        let mut active = String::new();
        for session in sessions {
            use std::fmt::Write;
            let _ = write!(active,
                "<li>{} · grant {} · created {} · last used {} · expires {}\
                 <form method=post action=/reviewers/revoke>\
                 <input type=hidden name=record_id value=\"{}\"><input type=hidden name=csrf value=\"{csrf}\">\
                 <button>Revoke reviewer session</button></form></li>",
                escape_html(&session.label), escape_html(&session.grant_name), session.created_at,
                session.last_used_at, session.expires_at, escape_html(&session.record_id));
        }
        response(StatusCode::OK, HTML, format!(
            "<!doctype html><title>Reviewer invites</title><main><h1>Reviewer invites</h1>\
             <p><a href=/ >Mission Control</a></p><form method=post action=/invites>\
             <label>Reviewer grant name <input name=grant required maxlength=256></label>\
             <input type=hidden name=csrf value=\"{csrf}\"><button>Create invite</button></form>\
             <h2>Pending invites</h2><ul>{entries}</ul><h2>Active reviewer sessions</h2><ul>{active}</ul></main>",
        ))
    }

    pub(super) async fn invite_mint(&self, request: Request<Incoming>) -> WebResponse {
        let refusal = |record: Option<&Record>, reason: &str| {
            let _ = self.authority.invite_mint_refused(record, reason);
            forbidden()
        };
        if self.owner_origin(request.headers()).is_err() {
            return refusal(None, "origin");
        }
        let Some((handle, record)) = self.invite_manager(request.headers()).await else {
            return refusal(None, "owner");
        };
        let Some(payload): Option<Mint> = form(request).await else {
            return refusal(Some(&record), "form");
        };
        if !self.synchronizer(&handle, &payload.csrf) {
            return refusal(Some(&record), "csrf");
        }
        let Ok(token) = self.authority.mint_invite(
            &record.record_id,
            &payload.grant,
            self.config.reviewer.invite_ttl_secs,
            self.config.reviewer.pending_invites,
        ) else {
            return refusal(Some(&record), "grant_or_capacity");
        };
        let link = escape_html(&format!("{}/invite?t={token}", self.config.public_origin));
        response(StatusCode::OK, HTML, format!(
            "<!doctype html><title>Reviewer invite created</title><main><h1>Reviewer invite created</h1>\
             <p>Copy this one-time link. It will only be shown here.</p><p><code>{link}</code></p>\
             <p><a href=/invites>Back to reviewer invites</a></p></main>"
        ))
    }

    pub(super) fn invite_confirm(&self, query: Option<&str>) -> WebResponse {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query {
            t: String,
        }
        let Some(Query { t }) = query.and_then(|query| form_decode(query.as_bytes())) else {
            return denied();
        };
        let Ok(Some(preview)) = self.authority.invite_preview(&t) else {
            return denied();
        };
        let label = escape_html(&preview.label);
        let preset = preview
            .preset
            .map_or("Custom permissions", |preset| preset.name());
        let expires = chrono::DateTime::<chrono::Utc>::from_timestamp(preview.expires_at, 0)
            .map_or_else(
                || preview.expires_at.to_string(),
                |time| time.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            );
        let token = escape_html(&t);
        let mut page = response(StatusCode::OK, HTML, format!(
            "<!doctype html><title>Confirm reviewer sign-in</title><main><h1>Confirm reviewer sign-in</h1>\
             <p>Sign in as {label}. This replaces the current session in this browser.</p>\
             <p>Grant preset: {preset}. Link expires: {expires}.</p>\
             <form method=post action=/invite/redeem><input type=hidden name=token value=\"{token}\">\
             <button>Sign in as reviewer</button></form></main>"
        ));
        page.headers_mut().insert(
            "referrer-policy",
            header::HeaderValue::from_static("no-referrer"),
        );
        page
    }

    pub(super) async fn invite_redeem(&self, request: Request<Incoming>) -> WebResponse {
        if self.owner_origin(request.headers()).is_err() {
            return denied();
        }
        let Some(Token { token }) = form(request).await else {
            return denied();
        };
        match self.authority.redeem_invite(&token) {
            Ok(issued) => handoff(&issued.handle),
            Err(_) => denied(),
        }
    }

    pub(super) async fn invite_revoke(
        &self,
        request: Request<Incoming>,
        session: bool,
    ) -> WebResponse {
        if self.owner_origin(request.headers()).is_err() {
            return forbidden();
        }
        let Some((handle, record)) = self.invite_manager(request.headers()).await else {
            return forbidden();
        };
        let (id, token) = if session {
            let Some(form): Option<RevokeReviewer> = form(request).await else {
                return forbidden();
            };
            (form.record_id, form.csrf)
        } else {
            let Some(form): Option<RevokeInvite> = form(request).await else {
                return forbidden();
            };
            (form.invite_id, form.csrf)
        };
        if !self.synchronizer(&handle, &token) {
            return forbidden();
        }
        let result = if session {
            self.authority.revoke_reviewer(&record.record_id, &id)
        } else {
            self.authority.revoke_invite(&record.record_id, &id)
        };
        match result {
            Ok(()) => redirect("/invites"),
            Err(_) => forbidden(),
        }
    }
}
