use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::{opaque, token_like, url, Error, ProviderConfig, Sha256, VerifiedClaims};
use sha2::Digest as _;

pub(super) const ISSUER: &str = "https://github.com";
const AUTHORIZE: &str = "https://github.com/login/oauth/authorize";
const TOKEN: &str = "https://github.com/login/oauth/access_token";
const USER: &str = "https://api.github.com/user";
const ORGS: &str = "https://api.github.com/user/orgs";
pub(super) const ENDPOINTS: [&str; 4] = [AUTHORIZE, TOKEN, USER, ORGS];
const RESPONSE_BYTES: usize = 64 * 1024;
const ORGS_PER_PAGE: usize = 30;
const MAX_ORG_PAGES: usize = 10;
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub(super) struct Github {
    http: reqwest::Client,
    authorize: String,
    token: String,
    user: String,
    orgs: String,
}

pub(super) struct Pending {
    pub(super) authorization_url: String,
    pub(super) state: String,
    verifier: Zeroizing<String>,
}

impl Github {
    pub(super) fn new() -> Result<Self, Error> {
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(TIMEOUT)
            .user_agent("xmsg-community")
            .build()
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            http,
            authorize: AUTHORIZE.into(),
            token: TOKEN.into(),
            user: USER.into(),
            orgs: ORGS.into(),
        })
    }

    #[cfg(test)]
    pub(super) fn fixture(origin: &str) -> Self {
        Self {
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(TIMEOUT)
                .user_agent("xmsg-community-fixture")
                .build()
                .unwrap(),
            authorize: format!("{origin}/authorize"),
            token: format!("{origin}/token"),
            user: format!("{origin}/user"),
            orgs: format!("{origin}/user/orgs"),
        }
    }

    pub(super) fn begin(&self, entry: &ProviderConfig) -> Result<Pending, Error> {
        let state = opaque()?;
        let verifier = Zeroizing::new(opaque()?);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = url::Url::parse(&self.authorize).map_err(|_| Error::Unavailable)?;
        url.query_pairs_mut()
            .append_pair("client_id", &entry.client_id)
            .append_pair("redirect_uri", &entry.redirect_uri)
            .append_pair("state", &state)
            .append_pair("scope", &entry.scopes().join(","))
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(Pending {
            authorization_url: url.into(),
            state,
            verifier,
        })
    }

    pub(super) async fn exchange(
        &self,
        entry: &ProviderConfig,
        pending: Pending,
        code: &str,
    ) -> Result<Option<VerifiedClaims>, ()> {
        tokio::time::timeout(TIMEOUT, self.exchange_inner(entry, pending, code))
            .await
            .map_err(|_| ())?
    }

    async fn exchange_inner(
        &self,
        entry: &ProviderConfig,
        pending: Pending,
        code: &str,
    ) -> Result<Option<VerifiedClaims>, ()> {
        if !token_like(code, 1024) {
            return Err(());
        }
        let secret = secret(entry)?;
        let form = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("client_id", entry.client_id.as_str()),
                    ("client_secret", secret.as_str()),
                    ("code", code),
                    ("code_verifier", pending.verifier.as_str()),
                    ("redirect_uri", entry.redirect_uri.as_str()),
                ])
                .finish(),
        );
        let reply = read(
            self.http
                .post(&self.token)
                .header("accept", "application/json")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(bytes::Bytes::from_owner(SecretForm(form))),
        )
        .await?;
        let token: Token<'_> = serde_json::from_slice(&reply).map_err(|_| ())?;
        if token.error.is_some()
            || !token.token_type.eq_ignore_ascii_case("bearer")
            || !token_like(token.access_token, 4096)
        {
            return Err(());
        }
        let user_body = read(self.api(&self.user, token.access_token)).await?;
        let user: User<'_> = serde_json::from_slice(&user_body).map_err(|_| ())?;
        if user.id == 0 {
            return Err(());
        }
        if !entry.admit.orgs.is_empty()
            && !self.in_org(token.access_token, &entry.admit.orgs).await?
        {
            return Ok(None);
        }
        Ok(Some(VerifiedClaims {
            provider: ISSUER.into(),
            iss: ISSUER.into(),
            sub: user.id.to_string(),
            email: None,
            email_verified: false,
            hd: None,
            groups: Vec::new(),
            preferred_username: user
                .login
                .filter(|login| token_like(login, 128))
                .map(str::to_owned),
        }))
    }

    fn api(&self, endpoint: &str, token: &str) -> reqwest::RequestBuilder {
        self.http
            .get(endpoint)
            .header("accept", "application/json")
            .bearer_auth(token)
    }

    async fn in_org(&self, token: &str, allowed: &[String]) -> Result<bool, ()> {
        for page in 1..=MAX_ORG_PAGES {
            let reply = read(
                self.api(&self.orgs, token)
                    .query(&[("page", page), ("per_page", ORGS_PER_PAGE)]),
            )
            .await?;
            let orgs: Vec<Organization<'_>> = serde_json::from_slice(&reply).map_err(|_| ())?;
            if orgs.iter().any(|org| {
                allowed
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(org.login))
            }) {
                return Ok(true);
            }
            if orgs.len() < ORGS_PER_PAGE {
                break;
            }
        }
        Ok(false)
    }
}

struct SecretForm(Zeroizing<String>);

impl AsRef<[u8]> for SecretForm {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[derive(Deserialize)]
struct Token<'a> {
    access_token: &'a str,
    token_type: &'a str,
    error: Option<&'a str>,
}

#[derive(Deserialize)]
struct User<'a> {
    id: u64,
    login: Option<&'a str>,
}

#[derive(Deserialize)]
struct Organization<'a> {
    login: &'a str,
}

async fn read(request: reqwest::RequestBuilder) -> Result<Zeroizing<Vec<u8>>, ()> {
    let mut response = request.send().await.map_err(|_| ())?;
    if !response.status().is_success() {
        return Err(());
    }
    let mut result = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if result.len().saturating_add(chunk.len()) > RESPONSE_BYTES {
            return Err(());
        }
        result.extend_from_slice(&chunk);
    }
    Ok(result)
}

fn secret(entry: &ProviderConfig) -> Result<Zeroizing<String>, ()> {
    Ok(Zeroizing::new(
        crate::enroll_oidc::read_client_secret(entry.client_secret_file.as_deref().ok_or(())?)
            .map_err(|_| ())?
            .into_secret(),
    ))
}

pub(super) fn validate_secret(entry: &ProviderConfig) -> Result<(), ()> {
    secret(entry).map(drop)
}
