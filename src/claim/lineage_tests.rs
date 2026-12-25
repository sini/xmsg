use super::*;
use crate::claim::{claude_label_matches, sync_claims, ClaimPairs, AFTER_CLAIM_OBSERVATION};
use crate::labels::{self, writes};
use std::fs;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

const P: &str = "11111111-1111-4111-8111-111111111111";
const A: &str = "22222222-2222-4222-8222-222222222222";
const B: &str = "33333333-3333-4333-8333-333333333333";
const CWD: &str = "/tmp/project";

struct Fixture {
    _tmp: tempfile::TempDir,
    state: crate::http::AppState,
    root: PathBuf,
}

fn row(child: &str, parent: &str) -> String {
    format!(
        "{}\n",
        serde_json::json!({"sessionId":child,"type":"system","forkedFrom":{"sessionId":parent}})
    )
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let state = labels::tests::test_app_state();
        labels::bind_services(&state.db, &state.svc_store);
        labels::register(
            &state.db.lock().unwrap(),
            "claude",
            P,
            "launch",
            Some("review"),
            None,
        )
        .unwrap();
        for d in ["a", "b"] {
            fs::create_dir_all(root.join(d).join("sessions")).unwrap();
            fs::create_dir_all(
                root.join(d)
                    .join("projects")
                    .join(encode_claude_project_dir(CWD)),
            )
            .unwrap();
        }
        Self {
            _tmp: tmp,
            state,
            root,
        }
    }

    fn session(&self, d: &str, pid: u32, id: &str, cwd: &str) -> PathBuf {
        let file = self
            .root
            .join(d)
            .join("sessions")
            .join(format!("{pid}.json"));
        fs::write(&file,serde_json::json!({
            "pid":pid,"procStart":pid.to_string(),"sessionId":id,"cwd":cwd,
            "kind":"interactive","status":"idle","startedAt":1,"updatedAt":2,
            "messagingSocketPath":self.root.join(format!("{pid}.sock")),
            "forkedFrom":{"sessionId":P},"sessionsRoot":"b","name":"summary","nameSource":"user",
        }).to_string()).unwrap();
        file
    }

    fn file(&self, d: &str, id: &str) -> PathBuf {
        self.root
            .join(d)
            .join("projects")
            .join(encode_claude_project_dir(CWD))
            .join(format!("{id}.jsonl"))
    }

    async fn scan(&self) -> ClaimPairs {
        let dirs = ["a", "b"].map(|d| self.root.join(d).join("sessions"));
        sync_claims(&self.state.db, &self.root.join("proc"), &dirs[..], "test")
            .await
            .unwrap()
    }

    fn pin(&self, id: &str) -> (String, String, i64, Option<String>) {
        self.state.db.lock().unwrap().query_row("SELECT source,label,revision,lineage FROM label_pins WHERE harness='claude' AND id=?", [id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap()
    }
    fn rename(&self, pairs: &ClaimPairs, id: &str) {
        let (claim, entry) = pairs.iter().find(|(c, _)| c.address() == id).unwrap();
        writes::set(
            &self.state,
            writes::Target {
                session: &entry.clone().into(),
                registration: &claim.reg(),
                codex_owner: None,
            },
            writes::Authority::WholeSession { expected: None },
            "operation",
            "mine",
        )
        .unwrap();
    }
}

#[tokio::test]
async fn siblings_copy_once_parent_revival_and_self_rename_are_independent() {
    let f = Fixture::new();
    for (pid, id) in [(10, A), (20, B)] {
        f.session("a", pid, id, CWD);
        fs::write(f.file("a", id), row(id, P)).unwrap();
    }
    let pairs = f.scan().await;
    assert_eq!(claude_label_matches(&pairs, "review").len(), 2);
    let inherited = ("inherited".into(), "review".into(), 1, Some(P.into()));
    assert_eq!(f.pin(A), inherited);
    assert_eq!(f.pin(B), inherited);
    f.session("b", 30, P, CWD);
    let revived = f.scan().await;
    assert_eq!(claude_label_matches(&revived, "review").len(), 3);
    f.rename(&revived, A);
    let pairs = f.scan().await;
    assert_eq!(claude_label_matches(&pairs, "review").len(), 2);
    assert_eq!(f.pin(B), inherited);
    assert_eq!(f.pin(P).0, "launch");
    assert_eq!(f.pin(A), ("self".into(), "mine".into(), 2, None));
}

#[tokio::test]
async fn newly_live_parent_prevents_later_copy_even_after_resume() {
    let f = Fixture::new();
    let child = f.session("a", 1, A, CWD);
    fs::write(f.file("a", A), row(A, P)).unwrap();
    let parent = f.session("b", 22, P, CWD);
    f.scan().await;
    assert_eq!(f.pin(A).0, "cwd");
    fs::remove_file(parent).unwrap();
    fs::remove_file(child).unwrap();
    f.scan().await;
    f.session("a", 4, A, CWD);
    f.scan().await;
    assert_eq!(
        f.pin(A),
        ("cwd".into(), "project".into(), 1, Some(P.into()))
    );
}

#[tokio::test]
async fn missing_empty_and_partial_line_64_retry_without_superseding_an_edit() {
    let f = Fixture::new();
    f.session("a", 1, A, "");
    f.session("a", 2, B, CWD);
    fs::write(f.file("b", A), row(A, P)).unwrap();
    let pairs = f.scan().await;
    assert_eq!(f.pin(A).3, None);
    f.rename(&pairs, B);
    fs::write(f.file("a", B), row(B, P)).unwrap();
    f.session("a", 1, A, CWD);
    f.scan().await;
    assert_eq!(f.pin(A).0, "cwd");
    let line64 = format!("{}{}", row(A, A).repeat(63), row(A, P));
    fs::write(f.file("a", A), line64.trim_end()).unwrap();
    f.scan().await;
    assert_eq!(f.pin(A).3, None);
    fs::write(f.file("a", A), line64).unwrap();
    f.scan().await;
    assert_eq!(f.pin(A).0, "inherited");
    assert_eq!(f.pin(B).0, "self");
}

#[tokio::test]
async fn stale_transcript_retries_outside_db_and_sibling_root_cannot_supply_lineage() {
    let f = Fixture::new();
    f.session("a", 20, A, CWD);
    fs::write(f.file("b", A), row(A, P)).unwrap();
    let file = f.file("a", A);
    fs::write(&file, row(A, P)).unwrap();
    let scans = Arc::new(AtomicUsize::default());
    let seen = scans.clone();
    let db = f.state.db.clone();
    AFTER_CLAIM_OBSERVATION
        .scope(
            Arc::new(move || {
                assert!(db.try_lock().is_ok());
                if seen.fetch_add(1, Ordering::Relaxed) == 0 {
                    fs::remove_file(&file).unwrap();
                }
            }),
            f.scan(),
        )
        .await;
    assert_eq!(scans.load(Ordering::Relaxed), 2);
    assert_eq!(f.pin(A).3, None);
    f.session("b", 30, A, CWD);
    f.scan().await;
    assert_eq!(f.pin(A).0, "cwd");
    assert_eq!(f.pin(&format!("{A}~2")).0, "cwd");
    fs::write(f.file("a", A), row(A, P)).unwrap();
    f.scan().await;
    assert_eq!(f.pin(A).0, "inherited");
    assert_eq!(f.pin(&format!("{A}~2")).0, "cwd");
}

#[tokio::test]
async fn byte_and_line_caps_invalid_ids_and_partial_registry_do_not_seed_a_copy() {
    let f = Fixture::new();
    f.session("a", 1, A, CWD);
    let file = f.file("a", A);
    for prefix in [" ".repeat(65536), "\n".repeat(64)] {
        fs::write(&file, format!("{prefix}{}", row(A, P))).unwrap();
        assert!(read(&f.root.join("a/sessions"), CWD, A).is_none());
    }
    fs::write(
        &file,
        format!("{}{}{}", row(A, A), row(A, "bad"), row(B, P)),
    )
    .unwrap();
    f.scan().await;
    assert_eq!(f.pin(A).3, None);
    let invalid = f.root.join("a/sessions/partial.json");
    fs::write(&invalid, "{").unwrap();
    fs::write(&file, row(A, P)).unwrap();
    f.scan().await;
    assert_eq!(f.pin(A).3, None);
    fs::remove_file(invalid).unwrap();
    f.scan().await;
    assert_eq!(f.pin(A).0, "inherited");
}
