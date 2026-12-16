//! Community identity providers (`community_providers`): startup validation, the per-entry
//! OIDC verifier, and the `/community/<id>/login` and `/community/<id>/callback` routes. Every
//! entry mints the community class only; the owner `issuer` stays the only path to any other.

use super::authority::valid_provider_id;
use super::community_login::{FlowPermit, LoginBudget};
use super::*;
use crate::enroll_ca::VerifiedClaims;
use serde::Serialize;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::RwLock;

mod github;

#[cfg(test)]
pub(crate) mod tests;

const COMMUNITY_FLOW_COOKIE: &str = "__Host-mc_cflow";

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderConfig {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub preset: Option<String>,
    pub label: String,
    pub mints: Vec<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub accepted_iss: Vec<String>,
    pub client_id: String,
    #[serde(default)]
    pub client_secret_file: Option<PathBuf>,
    pub redirect_uri: String,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default = "web::default_signing_algorithms")]
    pub signing_algorithms: Vec<openidconnect::core::CoreJwsSigningAlgorithm>,
    #[serde(default)]
    pub pkce: Option<bool>,
    #[serde(default)]
    pub admit: Admit,
}

/// Optional admission filters. They narrow who is admitted; they never select a class.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admit {
    #[serde(default)]
    pub email_domains: Vec<String>,
    #[serde(default)]
    pub claim: Option<ClaimFilter>,
    #[serde(default)]
    pub orgs: Vec<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClaimFilter {
    pub name: String,
    pub values: Vec<String>,
}

impl ProviderConfig {
    /// Exactly the scopes sent: the configured set (default `openid`), plus `email` only when
    /// `email_domains` needs it.
    fn is_github(&self) -> bool {
        self.preset.as_deref() == Some("github")
    }

    fn issuer(&self) -> Option<&str> {
        if self.is_github() {
            Some(github::ISSUER)
        } else {
            self.issuer.as_deref()
        }
    }

    fn scopes(&self) -> Vec<String> {
        if self.is_github() {
            return if self.admit.orgs.is_empty() {
                Vec::new()
            } else {
                vec!["read:org".into()]
            };
        }
        let mut scopes = self.scopes.clone().unwrap_or_else(|| vec!["openid".into()]);
        if !self.admit.email_domains.is_empty() && !scopes.iter().any(|scope| scope == "email") {
            scopes.push("email".into());
        }
        scopes
    }

    /// Over the material fields only: the client secret is excluded, so rotating it signs
    /// nobody out, while any change to who can be admitted ends the entry's flows and records.
    fn digest(&self) -> String {
        let mut material = serde_json::json!({
            "kind": self.kind,
            "preset": self.preset,
            "issuer": self.issuer(),
            "accepted_iss": self.accepted_iss,
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scopes": self.scopes(),
            "admit": self.admit,
        });
        if self.is_github() {
            material["endpoints"] = serde_json::json!(github::ENDPOINTS);
            material["identity"] = serde_json::json!("id");
            material["pkce"] = serde_json::json!("S256");
        }
        let mut hash = Sha256::new();
        hash.update(b"xmsg community provider v1\0");
        hash.update(material.to_string());
        hex::encode(hash.finalize())
    }
}

fn refuse(id: &str, rule: &str) -> Error {
    Error::Configuration(format!(
        "mission_control.community_providers[{id:?}]: {rule}"
    ))
}

fn token_like(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len()) && value.bytes().all(|c| c.is_ascii_graphic())
}

/// Startup validation: refuses the whole configuration, naming the entry and the rule.
pub(super) fn validate(config: &Config) -> Result<(), Error> {
    let owner: Vec<&str> = std::iter::once(config.issuer.as_str())
        .chain(config.accepted_iss.iter().map(String::as_str))
        .collect();
    if config.community.enable
        && !config.community_providers.is_empty()
        && config.pending_handshakes_global < 4
    {
        return Err(Error::Configuration(
            "mission_control.pending_handshakes_global: community sign-in needs at least 4, \
             a quarter of which go to community handshakes"
                .into(),
        ));
    }
    if config.community.enable
        && !config.community_providers.is_empty()
        && config.session_limits.connections_global < 4
    {
        return Err(Error::Configuration(
            "mission_control.session_limits.connections_global: community connections need at \
             least 4, a quarter of which go to community sessions"
                .into(),
        ));
    }
    let mut ids = HashSet::new();
    let mut issuers = HashSet::new();
    let mut redirects = HashSet::new();
    for entry in &config.community_providers {
        let id = entry.id.as_str();
        let fail = |rule: &str| Err(refuse(id, rule));
        if entry.mints != ["community"] {
            return fail("mints must be exactly [\"community\"]");
        }
        if !valid_provider_id(id) {
            return fail("id must match ^[a-z0-9-]{1,32}$");
        }
        if !ids.insert(id) {
            return fail("duplicate id");
        }
        if !matches!(entry.kind.as_str(), "oidc" | "oauth2") {
            return fail("unknown kind");
        }
        if entry
            .preset
            .as_deref()
            .is_some_and(|preset| preset != "github" || entry.kind != "oauth2")
        {
            return fail("unknown preset");
        }
        if !entry.admit.orgs.is_empty() && entry.preset.as_deref() != Some("github") {
            return fail("admit.orgs needs the github preset");
        }
        if entry.admit.claim.is_some() && entry.kind != "oidc" {
            return fail("admit.claim needs kind oidc");
        }
        if !entry.admit.email_domains.is_empty() && entry.kind != "oidc" {
            return fail("admit.email_domains needs a verified-email source (kind oidc)");
        }
        if entry.pkce == Some(false) {
            return fail("pkce: false is refused");
        }
        if entry.kind == "oauth2" && entry.preset.is_none() {
            return fail("generic oauth2 entries are not admitted");
        }
        if entry.is_github() {
            if entry.issuer.is_some()
                || !entry.accepted_iss.is_empty()
                || entry.scopes.is_some()
                || entry.signing_algorithms != web::default_signing_algorithms()
            {
                return fail("github preset fixes issuer, endpoints, scopes and identity");
            }
            if entry.client_secret_file.is_none() {
                return fail("github preset needs client_secret_file");
            }
            if entry.admit.orgs.contains(&0) {
                return fail("admit.orgs must contain positive GitHub organization IDs");
            }
        }
        let Some(issuer) = entry.issuer() else {
            return fail("kind oidc needs issuer");
        };
        if !url::Url::parse(issuer).is_ok_and(|url| url.scheme() == "https") {
            return fail("issuer must be an https URL");
        }
        for name in std::iter::once(issuer).chain(entry.accepted_iss.iter().map(String::as_str)) {
            if owner.contains(&name) {
                return fail("issuer equals the owner issuer or one of its accepted_iss");
            }
            if !issuers.insert(name) {
                return fail("issuer duplicates another entry's issuer");
            }
        }
        let uri = entry.redirect_uri.as_str();
        if uri.contains(['?', '#']) {
            return fail("redirect_uri carries a query or fragment");
        }
        let Ok(parsed) = url::Url::parse(uri) else {
            return fail("redirect_uri is not a URL");
        };
        if parsed.origin().ascii_serialization() != config.public_origin {
            return fail("redirect_uri origin is not public_origin");
        }
        if uri == config.redirect_uri {
            return fail("redirect_uri equals the owner callback");
        }
        if !redirects.insert(uri) {
            return fail("redirect_uri duplicates another entry's");
        }
        if parsed.path() != format!("/community/{id}/callback") {
            return fail("redirect_uri path is not /community/<id>/callback");
        }
        if uri != format!("{}/community/{id}/callback", config.public_origin) {
            return fail("redirect_uri is not exactly <public_origin>/community/<id>/callback");
        }
        if !token_like(&entry.client_id, 256) {
            return fail("client_id must be 1..=256 printable bytes");
        }
        if entry.label.is_empty()
            || entry.label.chars().count() > 64
            || entry.label.chars().any(char::is_control)
        {
            return fail("label must be 1..=64 characters without control characters");
        }
        let scopes = entry.scopes();
        if !entry.is_github()
            && (!scopes.iter().any(|scope| scope == "openid")
                || scopes
                    .iter()
                    .any(|scope| !token_like(scope, 128) || scope.contains(['"', '\\']))
                || scopes.iter().any(|scope| scope == "offline_access"))
        {
            return fail("scopes must include openid, and never offline_access");
        }
        if entry.signing_algorithms.is_empty() {
            return fail("signing_algorithms must not be empty");
        }
        if entry
            .admit
            .claim
            .as_ref()
            .is_some_and(|claim| claim.name.is_empty() || claim.values.is_empty())
            || entry
                .admit
                .email_domains
                .iter()
                .any(|domain| !token_like(domain, 253) || domain.contains('@'))
        {
            return fail("admit filters need a claim name, its values, and bare email domains");
        }
    }
    Ok(())
}

/// A validated entry, its configuration digest, and its own verifier once discovered.
pub(crate) struct Entry {
    config: ProviderConfig,
    digest: String,
    public_origin: String,
    clock_skew_secs: u64,
    jwks_refresh_secs: u64,
    http: Option<reqwest::Client>,
    github: Option<github::Github>,
    provider: RwLock<Option<Arc<Provider>>>,
    discovering: tokio::sync::Mutex<()>,
}

impl Entry {
    /// Builds the entry and tries to discover its issuer. A failed discovery leaves the entry
    /// disabled, never the collector: a later login retries it.
    pub(super) async fn discover(
        config: &Config,
        entry: &ProviderConfig,
        http: Option<reqwest::Client>,
    ) -> Result<Self, Error> {
        let this = Self {
            digest: entry.digest(),
            config: entry.clone(),
            public_origin: config.public_origin.clone(),
            clock_skew_secs: config.clock_skew_secs,
            jwks_refresh_secs: config.jwks_refresh_secs,
            http,
            github: if entry.is_github() {
                github::validate_secret(entry).map_err(|_| {
                    refuse(
                        &entry.id,
                        "github client_secret_file must be a private readable file",
                    )
                })?;
                Some(github::Github::new()?)
            } else {
                None
            },
            provider: RwLock::new(None),
            discovering: tokio::sync::Mutex::new(()),
        };
        if this.github.is_none() {
            this.provider().await;
        }
        Ok(this)
    }

    fn current(&self) -> Option<Arc<Provider>> {
        self.provider.read().ok()?.clone()
    }

    /// The entry's verifier: the full owner verifier with the entry's callback path and scopes,
    /// and no email-or-groups requirement. Discovered on first need, one attempt at a time.
    async fn provider(&self) -> Option<Arc<Provider>> {
        if let Some(provider) = self.current() {
            return Some(provider);
        }
        let _single = self.discovering.lock().await;
        if let Some(provider) = self.current() {
            return Some(provider);
        }
        let entry = &self.config;
        let oidc = web::Config {
            issuer: entry.issuer.clone().unwrap_or_default(),
            accepted_iss: entry.accepted_iss.clone(),
            client_id: entry.client_id.clone(),
            signing_algorithms: entry.signing_algorithms.clone(),
            client_secret_file: entry.client_secret_file.clone(),
            redirect_uri: entry.redirect_uri.clone(),
            actor_presentation: Default::default(),
            request_offline_access: false,
            provider_auth_params: BTreeMap::new(),
            clock_skew_secs: self.clock_skew_secs,
            jwks_refresh_secs: self.jwks_refresh_secs,
            community: Some(web::Community {
                callback_path: format!("/community/{}/callback", entry.id),
                scopes: entry.scopes(),
            }),
        };
        let discovered = match &self.http {
            Some(http) => {
                Provider::discover_with_client(oidc, &self.public_origin, false, http.clone()).await
            }
            None => Provider::discover(oidc, &self.public_origin, false).await,
        };
        match discovered {
            Ok(provider) => {
                let provider = Arc::new(provider);
                *self.provider.write().ok()? = Some(Arc::clone(&provider));
                Some(provider)
            }
            Err(error) => {
                tracing::warn!(provider = %entry.id, ?error, "community provider discovery failed");
                None
            }
        }
    }
}

/// Builds every entry; nothing is contacted while community sign-in is off.
pub(super) async fn discover(config: &Config) -> Result<Vec<Entry>, Error> {
    if !config.community.enable {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in &config.community_providers {
        entries.push(Entry::discover(config, entry, None).await?);
    }
    Ok(entries)
}

struct Flow {
    entry: Arc<Entry>,
    expires: i64,
    cookie_hash: [u8; 32],
    pending: Pending,
    _permit: FlowPermit,
}

enum Pending {
    Oidc {
        provider: Arc<Provider>,
        flow: Box<web::Pending>,
    },
    Github(github::Pending),
}

impl Pending {
    fn state(&self) -> &str {
        match self {
            Self::Oidc { flow, .. } => flow.state(),
            Self::Github(flow) => &flow.state,
        }
    }

    fn authorization_url(&self) -> &str {
        match self {
            Self::Oidc { flow, .. } => &flow.authorization_url,
            Self::Github(flow) => &flow.authorization_url,
        }
    }
}

/// Community sign-in state. Its flow map is its own, so it cannot take the owner's 64 slots.
pub(super) struct Community {
    entries: RwLock<Vec<Arc<Entry>>>,
    flows: Mutex<HashMap<[u8; 32], Flow>>,
    budget: LoginBudget,
}

impl Community {
    pub(super) fn new(config: &Config, entries: Vec<Entry>) -> Self {
        Self {
            entries: RwLock::new(entries.into_iter().map(Arc::new).collect()),
            flows: Mutex::new(HashMap::new()),
            budget: LoginBudget::new(config.community.clone(), config.pending_handshakes_global),
        }
    }

    fn entry(&self, id: &str) -> Option<Arc<Entry>> {
        self.entries
            .read()
            .ok()?
            .iter()
            .find(|entry| entry.config.id == id)
            .cloned()
    }
}

/// `email` is set only for a verified address (`web::Provider::claims`), and `groups` carries
/// the values of the configured claim.
fn admitted(admit: &Admit, claims: &VerifiedClaims) -> bool {
    let domain = admit.email_domains.is_empty()
        || claims
            .email
            .as_deref()
            .and_then(|email| email.rsplit_once('@'))
            .is_some_and(|(_, domain)| {
                admit
                    .email_domains
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(domain))
            });
    let claim = admit.claim.as_ref().is_none_or(|filter| {
        claims
            .groups
            .iter()
            .any(|value| filter.values.contains(value))
    });
    domain && claim
}

impl Issuer {
    /// Binds every community provider's current digest into the authority: a record minted
    /// under a digest no longer current, or under a removed entry, ends with 4403.
    /// Entries whose issuer could not be discovered are audited here and stay disabled.
    pub(crate) fn apply_community_providers(&self) -> Result<(), Error> {
        let entries = self
            .community
            .entries
            .read()
            .map_err(|_| Error::Unavailable)?
            .clone();
        for entry in entries
            .iter()
            .filter(|entry| entry.github.is_none() && entry.current().is_none())
        {
            self.authority
                .community_provider_unavailable(&entry.config.id)
                .map_err(|_| Error::Unavailable)?;
        }
        let digests = entries
            .iter()
            .map(|entry| (entry.config.id.clone(), entry.digest.clone()))
            .collect();
        self.authority
            .apply_community_providers(digests)
            .map_err(|_| Error::Unavailable)
    }

    #[cfg(test)]
    pub(crate) fn replace_community_providers(&self, entries: Vec<Entry>) -> Result<(), Error> {
        *self
            .community
            .entries
            .write()
            .map_err(|_| Error::Unavailable)? = entries.into_iter().map(Arc::new).collect();
        self.apply_community_providers()
    }

    /// The sign-in page's community buttons, `(id, label)`, in configuration order.
    pub(super) fn community_buttons(&self) -> Vec<(String, String)> {
        if !self.config.community.enable {
            return Vec::new();
        }
        self.community
            .entries
            .read()
            .map(|entries| {
                entries
                    .iter()
                    .map(|entry| (entry.config.id.clone(), entry.config.label.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) async fn community_route(&self, request: Request<Incoming>) -> WebResponse {
        let route = request.uri().path().to_owned();
        let Some((id, action)) = route
            .strip_prefix("/community/")
            .and_then(|rest| rest.split_once('/'))
        else {
            return response(StatusCode::NOT_FOUND, "text/plain", "not found\n");
        };
        if !self.config.community.enable
            || self.community.entry(id).is_none()
            || !matches!(action, "login" | "callback")
        {
            return response(StatusCode::NOT_FOUND, "text/plain", "not found\n");
        }
        if request.method() != Method::GET {
            return response(
                StatusCode::METHOD_NOT_ALLOWED,
                "text/plain",
                "method refused\n",
            );
        }
        if action == "login" {
            if request.uri().query().is_some() {
                return response(StatusCode::BAD_REQUEST, "text/plain", "unexpected query\n");
            }
            // shortcut: a request without a recorded TCP peer (in-process tests) shares one bucket.
            let peer = request
                .extensions()
                .get::<SocketAddr>()
                .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), SocketAddr::ip);
            return self.community_login(id, peer, request.headers()).await;
        }
        let Ok(handshake) = self.community.budget.handshake() else {
            return unavailable();
        };
        let mut response = self
            .community_callback(id, request.uri().query(), request.headers())
            .await;
        drop(handshake);
        set_cookie(&mut response, COMMUNITY_FLOW_COOKIE, "", "Lax", 0);
        response
    }

    async fn community_login(
        &self,
        id: &str,
        peer: IpAddr,
        headers: &header::HeaderMap,
    ) -> WebResponse {
        let community = &self.community;
        let (Some(entry), Ok(_handshake)) = (community.entry(id), community.budget.handshake())
        else {
            return unavailable();
        };
        let pending = if let Some(github) = &entry.github {
            github.begin(&entry.config).map(Pending::Github)
        } else {
            let Some(provider) = entry.provider().await else {
                let authority = self.authority.clone();
                let provider_id = id.to_owned();
                let _ = tokio::task::spawn_blocking(move || {
                    authority.community_provider_unavailable(&provider_id)
                })
                .await;
                return unavailable();
            };
            let claim = entry
                .config
                .admit
                .claim
                .as_ref()
                .map(|claim| claim.name.clone());
            provider
                .begin(claim)
                .map(|flow| Pending::Oidc {
                    provider,
                    flow: Box::new(flow),
                })
                .map_err(|_| Error::Unavailable)
        };
        let now = now_epoch_secs();
        let Ok(mut flows) = community.flows.lock() else {
            return unavailable();
        };
        flows.retain(|_, flow| flow.expires > now);
        let source = community.budget.source(peer, headers);
        let Ok(permit) = community.budget.begin(source, std::time::Instant::now()) else {
            return unavailable();
        };
        let (Ok(pending), Ok(token)) = (pending, opaque()) else {
            return unavailable();
        };
        let state = digest(pending.state());
        if flows.contains_key(&state) {
            return unavailable();
        }
        let mut response = redirect(pending.authorization_url());
        flows.insert(
            state,
            Flow {
                entry,
                expires: now.saturating_add(self.config.login_flow_ttl_secs as i64),
                cookie_hash: digest(&token),
                pending,
                _permit: permit,
            },
        );
        set_cookie(
            &mut response,
            COMMUNITY_FLOW_COOKIE,
            &token,
            "Lax",
            self.config.login_flow_ttl_secs,
        );
        response
    }

    async fn community_callback(
        &self,
        id: &str,
        query: Option<&str>,
        headers: &header::HeaderMap,
    ) -> WebResponse {
        #[derive(Deserialize)]
        struct Callback {
            state: Option<String>,
            code: Option<String>,
            iss: Option<String>,
            error: Option<String>,
        }
        let community = &self.community;
        let cookie_hash = cookie(headers, COMMUNITY_FLOW_COOKIE).map(digest);
        let Some(query) = query.and_then(|query| form_decode::<Callback>(query.as_bytes())) else {
            return denied();
        };
        let Some(state) = query.state.as_deref() else {
            return denied();
        };
        // Single use: the flow is removed before any other check.
        let Some(flow) = community
            .flows
            .lock()
            .ok()
            .and_then(|mut flows| flows.remove(&digest(state)))
        else {
            return denied();
        };
        let Some(current) = community.entry(&flow.entry.config.id) else {
            return denied();
        };
        if flow.entry.config.id != id
            || !cookie_hash.is_some_and(|hash| bool::from(flow.cookie_hash.ct_eq(&hash)))
            || flow.expires <= now_epoch_secs()
            || current.digest != flow.entry.digest
            || query.error.is_some()
            || query
                .iss
                .as_deref()
                .is_some_and(|iss| Some(iss) != flow.entry.config.issuer())
        {
            return denied();
        }
        let Some(code) = query.code.map(zeroize::Zeroizing::new) else {
            return denied();
        };
        let Ok(_exchange) = community.budget.exchange() else {
            return unavailable();
        };
        // The code goes only to the flow's own provider.
        let claims = match flow.pending {
            Pending::Oidc {
                provider,
                flow: pending,
            } => {
                let Ok(login) = provider
                    .exchange(*pending, &code, state, now_epoch_secs())
                    .await
                else {
                    return denied();
                };
                admitted(&flow.entry.config.admit, &login.claims).then_some(login.claims)
            }
            Pending::Github(pending) => {
                let Some(github) = &flow.entry.github else {
                    return denied();
                };
                let Ok(claims) = github.exchange(&flow.entry.config, pending, &code).await else {
                    return denied();
                };
                claims
            }
        };
        let Some(claims) = claims else {
            if self
                .authority
                .community_admit_refused(&flow.entry.config.id)
                .is_err()
            {
                return unavailable();
            }
            return denied();
        };
        let Ok(issued) =
            self.authority
                .login_community(&flow.entry.config.id, &flow.entry.digest, &claims)
        else {
            return denied();
        };
        handoff(&issued.handle)
    }
}
