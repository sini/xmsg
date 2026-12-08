use super::*;
use axum::extract::{Form, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

struct Canaries {
    access: String,
    refresh: String,
    secret: String,
}

impl Canaries {
    fn random() -> Self {
        Self {
            access: opaque().unwrap(),
            refresh: opaque().unwrap(),
            secret: opaque().unwrap(),
        }
    }

    fn values(&self) -> [&str; 3] {
        [&self.access, &self.refresh, &self.secret]
    }
}

struct Mock {
    canaries: Canaries,
    token_reply: Mutex<Option<Value>>,
    codes: Mutex<HashMap<String, String>>,
    user: Mutex<Value>,
    organizations: Mutex<Vec<Value>>,
    requests: AtomicUsize,
    org_reads: AtomicUsize,
    exchange_delay_ms: AtomicUsize,
    user_reads: AtomicUsize,
}

async fn authorize(
    State(mock): State<Arc<Mock>>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    if q.get("code_challenge_method").map(String::as_str) != Some("S256")
        || q.get("redirect_uri").map(String::as_str)
            != Some("https://collector.example/community/github/callback")
        || q.get("client_id").map(String::as_str) != Some("synthetic-app")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let state = q.get("state").ok_or(StatusCode::BAD_REQUEST)?;
    let challenge = q
        .get("code_challenge")
        .filter(|c| c.len() == 43)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let code = format!("mock-code-{state}");
    mock.codes
        .lock()
        .unwrap()
        .insert(code.clone(), challenge.clone());
    Ok(Json(json!({"code":code,"state":state})))
}

async fn token(
    State(mock): State<Arc<Mock>>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    mock.requests.fetch_add(1, Ordering::SeqCst);
    let expected = mock
        .codes
        .lock()
        .unwrap()
        .remove(form.get("code").ok_or(StatusCode::BAD_REQUEST)?)
        .ok_or(StatusCode::BAD_REQUEST)?;
    if form.get("client_id").map(String::as_str) != Some("synthetic-app")
        || form.get("client_secret").map(String::as_str) != Some(mock.canaries.secret.as_str())
        || form.get("redirect_uri").map(String::as_str)
            != Some("https://collector.example/community/github/callback")
        || form
            .get("code_verifier")
            .map(|value| URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes())))
            .as_deref()
            != Some(expected.as_str())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let reply = mock.token_reply.lock().unwrap().clone().unwrap_or_else(|| {
        json!({"access_token":mock.canaries.access,"refresh_token":mock.canaries.refresh,"token_type":"bearer"})
    });
    tokio::time::sleep(Duration::from_millis(
        mock.exchange_delay_ms.load(Ordering::SeqCst) as u64,
    ))
    .await;
    Ok(Json(reply))
}

fn bearer(mock: &Mock, headers: &header::HeaderMap) -> Result<(), StatusCode> {
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|header| header.to_str().ok())
        == Some(format!("Bearer {}", mock.canaries.access).as_str())
    {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn user(
    State(mock): State<Arc<Mock>>,
    headers: header::HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    bearer(&mock, &headers)?;
    mock.user_reads.fetch_add(1, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(
        mock.exchange_delay_ms.load(Ordering::SeqCst) as u64,
    ))
    .await;
    Ok(Json(mock.user.lock().unwrap().clone()))
}

async fn orgs(
    State(mock): State<Arc<Mock>>,
    headers: header::HeaderMap,
    Query(page): Query<HashMap<String, usize>>,
) -> Result<Json<Vec<Value>>, StatusCode> {
    bearer(&mock, &headers)?;
    mock.org_reads.fetch_add(1, Ordering::SeqCst);
    let number = page.get("page").copied().unwrap_or(1);
    let size = page.get("per_page").copied().unwrap_or(30);
    let orgs = mock.organizations.lock().unwrap();
    Ok(Json(
        orgs.iter()
            .skip((number - 1) * size)
            .take(size)
            .cloned()
            .collect(),
    ))
}

struct Fixture {
    mock: Arc<Mock>,
    issuer: Arc<Issuer>,
    owner: Oidc,
    directory: TempDir,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Fixture {
    async fn new(filter: bool) -> Self {
        Self::with_canaries(filter, Canaries::random()).await
    }

    async fn with_canaries(filter: bool, canaries: Canaries) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let owner = Oidc::new_at(now_epoch_secs()).await;
        let secret = directory.path().join("synthetic-secret");
        std::fs::write(&secret, &canaries.secret).unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let config = settings(
            &owner.issuer(),
            vec![json!({
                "id":"github","kind":"oauth2","preset":"github","label":"GitHub",
                "mints":["community"],"client_id":"synthetic-app",
                "client_secret_file":secret,
                "redirect_uri":"https://collector.example/community/github/callback",
                "admit":{"orgs":if filter { vec![9001] } else { Vec::new() }}
            })],
        );
        config.validate().unwrap();
        let mock = Arc::new(Mock {
            canaries,
            token_reply: Mutex::new(None),
            codes: Mutex::new(HashMap::new()),
            user: Mutex::new(json!({"id":42,"login":"initial-login","email":"alice@example.org"})),
            organizations: Mutex::new(vec![json!({"id":9001,"login":"fixture-org"})]),
            requests: AtomicUsize::new(0),
            org_reads: AtomicUsize::new(0),
            exchange_delay_ms: AtomicUsize::new(0),
            user_reads: AtomicUsize::new(0),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/user", get(user))
            .route("/user/orgs", get(orgs))
            .with_state(mock.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut entry = Entry::discover(&config, &config.community_providers[0], None)
            .await
            .unwrap();
        let original = entry.github.as_ref().unwrap().begin(&entry.config).unwrap();
        let expected_scope = if filter { "read:org" } else { "" };
        assert!(original
            .authorization_url
            .starts_with("https://github.com/login/oauth/authorize?"));
        assert_eq!(
            query_param(&original.authorization_url, "scope").as_deref(),
            Some(expected_scope)
        );
        entry.github = Some(super::super::github::Github::fixture(&origin));
        let issuer = issuer_with_config(&owner, &directory, false, config).await;
        issuer.replace_community_providers(vec![entry]).unwrap();
        Self {
            mock,
            issuer,
            owner,
            directory,
            server,
        }
    }

    async fn authorized(&self, begun: &Begun) -> (String, String) {
        let reply: Value = reqwest::Client::new()
            .get(&begun.location)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        (
            reply["code"].as_str().unwrap().into(),
            reply["state"].as_str().unwrap().into(),
        )
    }

    async fn login(&self) -> (StatusCode, Option<String>, String) {
        self.login_extra("").await
    }

    async fn login_extra(&self, extra: &str) -> (StatusCode, Option<String>, String) {
        let begun = begin(&self.issuer, "github", vec![]).await;
        let (code, state) = self.authorized(&begun).await;
        callback(
            &self.issuer,
            "github",
            &format!("code={code}&state={state}{extra}"),
            Some(&begun.cookie),
        )
        .await
    }
}

#[tokio::test]
async fn u1o_numeric_identity_is_stable_and_hidden_membership_refuses() {
    const ACCESS: &str = "XMSG_U1O_FIXTURE_ACCESS";
    const REFRESH: &str = "XMSG_U1O_FIXTURE_REFRESH";
    const SECRET: &str = "XMSG_U1O_FIXTURE_SECRET";
    const TEST: &str = concat!(
        "mission_control::community_provider::tests::github_tests::",
        "u1o_numeric_identity_is_stable_and_hidden_membership_refuses"
    );
    if let Ok(access) = std::env::var(ACCESS) {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .without_time()
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        measure_numeric_identity(Canaries {
            access,
            refresh: std::env::var(REFRESH).unwrap(),
            secret: std::env::var(SECRET).unwrap(),
        })
        .await;
        tracing::info!("fixture log scanner positive control");
        return;
    }
    // HTTP handlers run in spawned tasks, so give the mock its own process-wide subscriber.
    let canaries = Canaries::random();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--nocapture"])
        .env(ACCESS, &canaries.access)
        .env(REFRESH, &canaries.refresh)
        .env(SECRET, &canaries.secret)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    for canary in canaries.values() {
        assert!(
            !stderr.contains(canary) && !stdout.contains(canary),
            "synthetic credential in logs"
        );
    }
    assert!(
        output.status.success(),
        "mock sign-in fixture failed: {stderr}"
    );
    assert!(stderr.contains("fixture log scanner positive control"));
}

async fn measure_numeric_identity(canaries: Canaries) {
    let f = Fixture::with_canaries(true, canaries).await;
    let canaries = &f.mock.canaries;
    let (status, _, page) = send_to_issuer(&f.issuer, None, Method::GET, "/", vec![], b"").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("/community/github/login") && page.contains("GitHub"));
    let page_two = (0..30)
        .map(|i| json!({"id":10000+i,"login":format!("other-{i}")}))
        .chain([json!({"id":9001,"login":"Fixture-Org"})])
        .collect();
    *f.mock.organizations.lock().unwrap() = page_two;

    let owner = f
        .issuer
        .authority
        .login("alice@example.org", &f.owner.issuer(), "42", None)
        .unwrap();
    let (status, handle, body) = f.login().await;
    assert_eq!(status, StatusCode::OK);
    let first_handle = handle.unwrap();
    assert_eq!(f.mock.org_reads.load(Ordering::SeqCst), 2);
    *f.mock.organizations.lock().unwrap() = vec![json!({"id":9001,"login":"fixture-org"})];

    let admit = |handle: &str| f.issuer.authority.admit(handle, Carrier::Cookie).unwrap();
    let first = admit(&first_handle);
    assert_eq!(first.class, Class::Community);
    assert_ne!(first.principal, owner.record.principal);
    assert!(matches!(first.grants, authority::Grants::Community));
    for canary in canaries.values() {
        assert!(!body.contains(canary) && !first_handle.contains(canary));
    }

    *f.mock.user.lock().unwrap() = json!({"id":42,"login":"renamed"});
    let (_, renamed, _) = f.login().await;
    assert_eq!(admit(&renamed.unwrap()).principal, first.principal);

    *f.mock.user.lock().unwrap() = json!({"id":43,"login":"initial-login"});
    let (_, reused, _) = f.login().await;
    assert_ne!(admit(&reused.unwrap()).principal, first.principal);

    *f.mock.user.lock().unwrap() = json!({"id":"42","login":"initial-login"});
    assert_eq!(f.login().await.0, StatusCode::UNAUTHORIZED);
    *f.mock.user.lock().unwrap() = json!({"id":0,"login":"initial-login"});
    assert_eq!(f.login().await.0, StatusCode::UNAUTHORIZED);

    *f.mock.user.lock().unwrap() = json!({"id":99,"login":"fixture-member"});
    *f.mock.organizations.lock().unwrap() = Vec::new();
    let (status, handle, body) = f.login().await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(handle.is_none());
    for canary in canaries.values() {
        assert!(!body.contains(canary));
    }
    assert!(f
        .issuer
        .authority
        .audit_records()
        .unwrap()
        .iter()
        .any(|row| row.action == "community_admit_refused"));
    let synthetic_record = canaries.values().join(" ");
    assert!(canaries.values().into_iter().all(|canary| {
        synthetic_record
            .as_bytes()
            .windows(canary.len())
            .any(|window| window == canary.as_bytes())
    }));
    let mut scanned = 0;
    for entry in std::fs::read_dir(f.directory.path()).unwrap() {
        let entry = entry.unwrap();
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with("authority.sqlite")
        {
            continue;
        }
        let bytes = std::fs::read(entry.path()).unwrap();
        scanned += 1;
        for canary in canaries.values() {
            assert!(!bytes
                .windows(canary.len())
                .any(|window| window == canary.as_bytes()));
        }
    }
    assert!(scanned > 0, "authority storage scan measured nothing");
}

#[tokio::test]
async fn u1o_mock_enforces_s256_fresh_flows_and_cookie_binding() {
    let f = Fixture::new(false).await;
    let a = begin(&f.issuer, "github", vec![]).await;
    let b = begin(&f.issuer, "github", vec![]).await;
    assert_ne!(
        query_param(&a.location, "code_challenge"),
        query_param(&b.location, "code_challenge")
    );
    let (code, state) = f.authorized(&a).await;
    let query = format!("code={code}&state={state}");
    for cookie in [&b.cookie, &a.cookie] {
        let (status, handle, _) = callback(&f.issuer, "github", &query, Some(cookie)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(handle.is_none());
    }
    assert_eq!(f.mock.requests.load(Ordering::SeqCst), 0);

    let (code, state) = f.authorized(&b).await;
    let query = format!("code={code}&state={state}&iss=https%3A%2F%2Fgithub.com");
    assert!(callback(&f.issuer, "github", &query, Some(&b.cookie))
        .await
        .1
        .is_some());
    assert_eq!(f.mock.requests.load(Ordering::SeqCst), 1);
    assert_eq!(f.mock.org_reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn u1o_org_filter_pins_id_across_rename_and_bounds_pagination() {
    let f = Fixture::new(true).await;
    let page = |at| -> Vec<Value> {
        (0..310)
            .map(|i| {
                if i == at {
                    json!({"id":9001, "login":"fixture-org"})
                } else {
                    json!({"id":10000+i, "login":format!("o{i}")})
                }
            })
            .collect()
    };
    *f.mock.organizations.lock().unwrap() = page(299);
    assert_eq!(f.login().await.0, StatusCode::OK);
    *f.mock.organizations.lock().unwrap() = page(305);
    let before = f.mock.org_reads.load(Ordering::SeqCst);
    assert_eq!(f.login().await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(f.mock.org_reads.load(Ordering::SeqCst) - before, 10);

    *f.mock.organizations.lock().unwrap() = vec![json!({"id":9002,"login":"fixture-org"})];
    assert_eq!(
        f.login().await.0,
        StatusCode::UNAUTHORIZED,
        "old org name was reassigned"
    );
    *f.mock.organizations.lock().unwrap() = vec![json!({"id":9001,"login":"renamed-org"})];
    assert_eq!(
        f.login().await.0,
        StatusCode::OK,
        "same org id after rename"
    );
}

#[tokio::test]
async fn u1o_rejects_invalid_identity_token_type_and_callback_issuer() {
    let f = Fixture::new(false).await;
    for id in [
        json!(-1),
        json!(4.2),
        json!(42.0),
        json!("42"),
        json!(null),
        json!(1e20),
    ] {
        *f.mock.user.lock().unwrap() = json!({"id":id,"login":"fixture"});
        assert_eq!(f.login().await.0, StatusCode::UNAUTHORIZED, "id {id}");
    }
    *f.mock.user.lock().unwrap() = json!({"login":"fixture"});
    assert_eq!(f.login().await.0, StatusCode::UNAUTHORIZED, "missing id");
    *f.mock.user.lock().unwrap() = json!({"id":7,"login":"fixture"});

    for reply in [
        json!({"error":"bad_verification_code","access_token":f.mock.canaries.access,"token_type":"bearer"}),
        json!({"access_token":f.mock.canaries.access,"token_type":"mac"}),
        json!({"error":"bad_verification_code"}),
    ] {
        *f.mock.token_reply.lock().unwrap() = Some(reply);
        assert_eq!(
            f.login().await.0,
            StatusCode::UNAUTHORIZED,
            "invalid token response"
        );
    }
    *f.mock.token_reply.lock().unwrap() = None;
    let before = f.mock.requests.load(Ordering::SeqCst);
    assert_eq!(
        f.login_extra("&iss=https%3A%2F%2Fother.example").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(f.mock.requests.load(Ordering::SeqCst), before);
    assert_eq!(f.login().await.0, StatusCode::OK);
    assert_eq!(f.mock.org_reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn u1o_exchange_deadline_spans_multiple_github_requests() {
    let f = Fixture::new(false).await;
    assert_eq!(f.login().await.0, StatusCode::OK);

    // Each response fits its own 10 s HTTP deadline, but the exchange cannot wait for both.
    f.mock.exchange_delay_ms.store(6_000, Ordering::SeqCst);
    let (status, handle, _) = tokio::time::timeout(Duration::from_secs(20), f.login())
        .await
        .expect("mock callback did not settle");
    assert_eq!(f.mock.requests.load(Ordering::SeqCst), 2);
    assert_eq!(f.mock.user_reads.load(Ordering::SeqCst), 2);
    assert_eq!(status, StatusCode::UNAUTHORIZED, "exchange exceeded 10 s");
    assert!(handle.is_none());
}

#[tokio::test]
async fn u1o_github_response_cap_counts_body_bytes() {
    let f = Fixture::new(false).await;
    for (size, expected) in [
        (64 * 1024, StatusCode::OK),
        (64 * 1024 + 1, StatusCode::UNAUTHORIZED),
    ] {
        let mut user = json!({"id":42,"login":"fixture","padding":""});
        let overhead = serde_json::to_vec(&user).unwrap().len();
        user["padding"] = json!("x".repeat(size - overhead));
        assert_eq!(serde_json::to_vec(&user).unwrap().len(), size);
        *f.mock.user.lock().unwrap() = user;
        let (status, handle, _) = f.login().await;
        assert_eq!(status, expected, "response body of {size} bytes");
        assert_eq!(handle.is_some(), expected == StatusCode::OK);
    }
    assert_eq!(f.mock.user_reads.load(Ordering::SeqCst), 2);
}
