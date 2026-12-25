use crate::{registry::Session, surface::Local};
use rusqlite::{params, Connection};

/// The self-label adapter has already verified the exact Codex root thread.
pub(super) fn unique(local: &Local<'_>, db: &Connection, session: &Session) -> bool {
    let pid = session.pid;
    if pid == 0 || session.session_id.is_empty() || session.session_id.contains('/') {
        return false;
    }
    let (Ok(agy), Ok(pi), Ok(services)) = (
        local.agy_store.try_read(),
        local.pi_store.try_read(),
        local.svc_store.try_read(),
    ) else {
        return false;
    };
    if services.values().any(|info| info.pid == pid) {
        return false;
    }
    let mut matches = 0;
    for (key, info) in agy.iter().filter(|(_, info)| info.pid == pid) {
        if session.harness != "agy"
            || key != &session.session_id
            || info.conversation_id != *key
            || info.session_key != *key
            || info.reg.is_empty()
            || info.starttime.is_empty()
        {
            return false;
        }
        matches += 1;
    }
    for (key, info) in pi.iter().filter(|(_, info)| info.pid == pid) {
        if session.harness != "pi"
            || key != &session.session_id
            || info.session_id != *key
            || info.reg.is_empty()
            || info.starttime.is_empty()
        {
            return false;
        }
        matches += 1;
    }

    let sql = "SELECT
        NOT EXISTS(SELECT 1 FROM plugin_procs WHERE pid=?1)
        AND NOT EXISTS(SELECT 1 FROM plugin_sessions WHERE pid=?1)
        AND NOT EXISTS(SELECT 1 FROM instance_claim_uncertainty WHERE pid=?1)
        AND (SELECT count(*) FROM instance_claims WHERE pid=?1 AND released=0) = (?2='claude')
        AND EXISTS(SELECT 1 FROM instance_claims
                   WHERE pid=?1 AND released=0 AND proc_start!=''
                   AND id || CASE WHEN suffix>1 THEN '~'||suffix ELSE '' END=?3) = (?2='claude')
        AND EXISTS(SELECT 1 FROM codex_roots WHERE owner_pid=?1 AND active=1 AND revoked=0) = (?2='codex')
        AND EXISTS(SELECT 1 FROM codex_roots
                   WHERE owner_pid=?1 AND active=1 AND revoked=0 AND restart_pending=0
                   AND root_id=?3 AND owner_starttime!='') = (?2='codex')";
    let known = match session.harness.as_str() {
        "agy" | "pi" => matches == 1,
        "claude" | "codex" => matches == 0,
        _ => false,
    };
    known
        && db
            .query_row(
                sql,
                params![pid, session.harness, session.session_id],
                |r| r.get::<_, bool>(0),
            )
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agy::AgySessionInfo, labels::tests::test_app_state, pi::PiSessionInfo, svc::SvcSessionInfo,
    };

    fn caller(harness: &str, id: &str) -> Session {
        Session {
            session_id: id.into(),
            name: None,
            pid: 42,
            cwd: "/".into(),
            status: "idle".into(),
            kind: "interactive".into(),
            entrypoint: None,
            version: None,
            started_at: 1,
            updated_at: 1,
            harness: harness.into(),
            registered: Some(true),
        }
    }

    #[test]
    fn second_conversation_or_service_on_the_same_process_blocks_self_attribution() {
        let state = test_app_state();
        let local = state.local();
        let db = state.db.lock().unwrap();
        let caller = caller("agy", "one");
        let check = || unique(&local, &db, &caller);
        let add = |id: &str, pid| {
            state.agy_store.write().unwrap().insert(
                id.into(),
                AgySessionInfo::new(id.into(), pid, "start".into(), None),
            );
        };
        assert!(!check());
        add("one", 42);
        add("other", 43);
        assert!(check());
        add("other", 42);
        assert!(!check());
        add("other", 43);
        assert!(check());
        state.svc_store.write().unwrap().insert(
            "svc".into(),
            SvcSessionInfo {
                session_id: "svc".into(),
                name: "svc".into(),
                pid: 42,
                starttime: "start".into(),
                cwd: String::new(),
                registered_at: 1,
                token: 1,
                liveness: None,
            },
        );
        assert!(!check());
    }

    #[test]
    fn exact_fork_and_verified_root_still_require_cross_harness_uniqueness() {
        let state = test_app_state();
        let local = state.local();
        let db = state.db.lock().unwrap();
        let check = |kind, id| unique(&local, &db, &caller(kind, id));
        db.execute_batch("INSERT INTO instance_claims VALUES('parent',42,'start',2,0,1);")
            .unwrap();
        assert!(check("claude", "parent~2"));
        assert!(!check("claude", "parent"));
        db.execute_batch("INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,registered_at) VALUES
            ('first','/',42,'start',1,'',1),('second','/',42,'start',2,'',1);").unwrap();
        assert!(!check("claude", "parent~2"));
        assert!(!check("codex", "first"));
        db.execute_batch("UPDATE instance_claims SET released=1")
            .unwrap();
        assert!(check("codex", "first"));
        assert!(!check("codex", "missing"));
        db.execute_batch("UPDATE codex_roots SET restart_pending=1 WHERE root_id='first'")
            .unwrap();
        assert!(!check("codex", "first"));
        assert!(check("codex", "second"));
        let add = |id: &str| {
            state.pi_store.write().unwrap().insert(
                id.into(),
                PiSessionInfo {
                    session_id: id.into(),
                    name: None,
                    pid: 42,
                    starttime: "start".into(),
                    cwd: "/".into(),
                    registered_at: 1,
                    reg: "mint".into(),
                },
            );
        };
        add("pi-one");
        assert!(!check("codex", "second"));
        db.execute_batch("UPDATE codex_roots SET active=0").unwrap();
        assert!(check("pi", "pi-one"));
        add("pi-two");
        assert!(!check("pi", "pi-one"));
        state.pi_store.write().unwrap().remove("pi-two");
        db.execute_batch("INSERT INTO plugin_procs VALUES('c',42,'start')")
            .unwrap();
        assert!(!check("pi", "pi-one"));
    }
}
