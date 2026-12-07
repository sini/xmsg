use super::*;
use axum::extract::{Form, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};

const ACCESS: &str = "test-access-value-0123456789";
const REFRESH: &str = "test-refresh-value-0123456789";
const SECRET: &str = "synthetic-app-secret";

struct Mock {
    codes: Mutex<HashMap<String, String>>,
    user: Mutex<Value>,
    organizations: Mutex<Vec<Value>>,
    requests: AtomicUsize,
    org_reads: AtomicUsize,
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
        || form.get("client_secret").map(String::as_str) != Some(SECRET)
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
    Ok(Json(
        json!({"access_token":ACCESS,"refresh_token":REFRESH,"token_type":"bearer"}),
    ))
}

fn bearer(headers: &header::HeaderMap) -> Result<(), StatusCode> {
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|header| header.to_str().ok())
        == Some("Bearer test-access-value-0123456789")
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
    bearer(&headers)?;
    Ok(Json(mock.user.lock().unwrap().clone()))
}

async fn orgs(
    State(mock): State<Arc<Mock>>,
    headers: header::HeaderMap,
    Query(page): Query<HashMap<String, usize>>,
) -> Result<Json<Vec<Value>>, StatusCode> {
    bearer(&headers)?;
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
        let directory = tempfile::tempdir().unwrap();
        let owner = Oidc::new_at(now_epoch_secs()).await;
        let secret = directory.path().join("synthetic-secret");
        std::fs::write(&secret, SECRET).unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let config = settings(
            &owner.issuer(),
            vec![json!({
                "id":"github","kind":"oauth2","preset":"github","label":"GitHub",
                "mints":["community"],"client_id":"synthetic-app",
                "client_secret_file":secret,
                "redirect_uri":"https://collector.example/community/github/callback",
                "admit":{"orgs":if filter { vec!["fixture-org"] } else { Vec::new() }}
            })],
        );
        config.validate().unwrap();
        let mock = Arc::new(Mock {
            codes: Mutex::new(HashMap::new()),
            user: Mutex::new(json!({"id":42,"login":"initial-login","email":"alice@example.org"})),
            organizations: Mutex::new(vec![json!({"login":"fixture-org"})]),
            requests: AtomicUsize::new(0),
            org_reads: AtomicUsize::new(0),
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
        let begun = begin(&self.issuer, "github", vec![]).await;
        let (code, state) = self.authorized(&begun).await;
        callback(
            &self.issuer,
            "github",
            &format!("code={code}&state={state}"),
            Some(&begun.cookie),
        )
        .await
    }
}

#[tokio::test]
async fn u1o_numeric_identity_is_stable_and_hidden_membership_refuses() {
    use tracing::instrument::WithSubscriber;
    #[derive(Clone)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let stream = Log(bytes.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || stream.clone())
        .without_time()
        .finish();
    async {
        measure_numeric_identity().await;
        tracing::info!("fixture log scanner positive control");
    }
    .with_subscriber(subscriber)
    .await;
    let logs = bytes.lock().unwrap();
    let logs = String::from_utf8_lossy(&logs);
    assert!(logs.contains("fixture log scanner positive control"));
    for canary in [ACCESS, REFRESH, SECRET] {
        assert!(!logs.contains(canary), "synthetic credential in logs");
    }
}

async fn measure_numeric_identity() {
    let f = Fixture::new(true).await;
    let (status, _, page) = send_to_issuer(&f.issuer, None, Method::GET, "/", vec![], b"").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("/community/github/login") && page.contains("GitHub"));
    let page_two = (0..30)
        .map(|i| json!({"login":format!("other-{i}")}))
        .chain([json!({"login":"Fixture-Org"})])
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
    *f.mock.organizations.lock().unwrap() = vec![json!({"login":"fixture-org"})];

    let admit = |handle: &str| f.issuer.authority.admit(handle, Carrier::Cookie).unwrap();
    let first = admit(&first_handle);
    assert_eq!(first.class, Class::Community);
    assert_ne!(first.principal, owner.record.principal);
    assert!(matches!(first.grants, authority::Grants::Community));
    for canary in [ACCESS, REFRESH, SECRET] {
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
    for canary in [ACCESS, REFRESH, SECRET] {
        assert!(!body.contains(canary));
    }
    assert!(f
        .issuer
        .authority
        .audit_records()
        .unwrap()
        .iter()
        .any(|row| row.action == "community_admit_refused"));
    let token_body = json!({"access_token":ACCESS,"refresh_token":REFRESH});
    for canary in [ACCESS, REFRESH] {
        assert!(token_body.to_string().contains(canary));
    }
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
        for canary in [ACCESS, REFRESH] {
            assert!(!bytes
                .windows(canary.len())
                .any(|window| window == canary.as_bytes()));
        }
    }
    assert!(scanned > 0, "authority storage scan measured nothing");

    // The HTTP fixture handles the callback in another task. Poll the same
    // exchange directly under this test's tracing subscriber as well.
    let entry = f.issuer.community.entry("github").unwrap();
    let github = entry.github.as_ref().unwrap();
    let pending = github.begin(&entry.config).unwrap();
    let (code, _) = f
        .authorized(&Begun {
            location: pending.authorization_url.clone(),
            cookie: String::new(),
        })
        .await;
    assert!(github
        .exchange(&entry.config, pending, &code)
        .await
        .unwrap()
        .is_none());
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
