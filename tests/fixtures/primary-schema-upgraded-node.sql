-- Schema only, no rows: the sqlite_master DDL and user_version of a deployed node's primary
-- database (created by an earlier main build and upgraded in place), read before this build's init_db.
PRAGMA user_version = 3;
CREATE TABLE messages (
            id TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL,
            session_id TEXT NOT NULL,
            from_name TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            outcome TEXT NOT NULL,
            recipient_harness TEXT NOT NULL DEFAULT 'claude',
            return_harness TEXT,
            return_session_id TEXT,
            thread_id TEXT NOT NULL DEFAULT '',
            return_host TEXT NOT NULL DEFAULT ''
        );
CREATE TABLE outbound (
            id TEXT PRIMARY KEY,
            peer TEXT NOT NULL,
            target_ref TEXT NOT NULL,
            outcome TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            resolved INTEGER NOT NULL DEFAULT 0,
            via_mailbox INTEGER NOT NULL DEFAULT 0
        );
CREATE INDEX idx_outbound_created_at ON outbound(created_at);
CREATE TABLE replies (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id TEXT NOT NULL REFERENCES messages(id),
            created_at INTEGER NOT NULL,
            replier_session_id TEXT NOT NULL,
            text TEXT NOT NULL,
            push_outcome TEXT,
            pushed_message_id TEXT
        );
CREATE TABLE pi_pending_messages (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            from_name TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            text TEXT NOT NULL,
            envelope TEXT NOT NULL,
            delivered_at INTEGER
        );
CREATE TABLE agy_pending_messages (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            from_name TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            text TEXT NOT NULL,
            envelope TEXT NOT NULL,
            delivered_at INTEGER
        );
CREATE TABLE svc_pending_messages (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            from_name TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            text TEXT NOT NULL,
            envelope TEXT NOT NULL,
            delivered_at INTEGER,
            origin TEXT NOT NULL,
            in_reply_to TEXT
        , expires_at INTEGER);
CREATE TABLE idempotency_keys (
            principal TEXT NOT NULL,
            key TEXT NOT NULL,
            body TEXT NOT NULL,
            message_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            from_name TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            outcome TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            to_ref TEXT NOT NULL DEFAULT '', refs_digest TEXT,
            PRIMARY KEY (principal, key)
        );
CREATE INDEX idx_replies_message_seq ON replies(message_id, seq);
CREATE INDEX idx_replies_created_at ON replies(created_at);
CREATE INDEX idx_pi_pending_session ON pi_pending_messages(session_id, delivered_at);
CREATE INDEX idx_pi_pending_created_at ON pi_pending_messages(created_at);
CREATE INDEX idx_agy_pending_session ON agy_pending_messages(session_id, delivered_at);
CREATE INDEX idx_agy_pending_created_at ON agy_pending_messages(created_at);
CREATE INDEX idx_svc_pending_session ON svc_pending_messages(session_id, delivered_at);
CREATE INDEX idx_svc_pending_created_at ON svc_pending_messages(created_at);
CREATE INDEX idx_idempotency_created_at ON idempotency_keys(created_at);
CREATE TABLE reply_idempotency_keys (
            principal TEXT NOT NULL,
            key TEXT NOT NULL,
            in_reply_to TEXT NOT NULL,
            body TEXT NOT NULL,
            reply_id TEXT NOT NULL,
            state TEXT NOT NULL,
            seq INTEGER,
            created_at INTEGER NOT NULL, refs_digest TEXT,
            PRIMARY KEY (principal, key)
        );
CREATE TABLE peer_mailbox (
            id TEXT PRIMARY KEY,
            peer TEXT NOT NULL,
            target_ref TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            from_name TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            body TEXT NOT NULL,
            envelope TEXT NOT NULL,
            origin TEXT NOT NULL
        , admitted INTEGER NOT NULL DEFAULT 0);
CREATE INDEX idx_peer_mailbox_peer_created ON peer_mailbox(peer, created_at);
CREATE TABLE forwarded_messages (
            id TEXT PRIMARY KEY,
            origin_peer TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
CREATE INDEX idx_forwarded_messages_created_at ON forwarded_messages(created_at);
CREATE TABLE instance_claims (
            id TEXT NOT NULL,
            pid INTEGER NOT NULL,
            proc_start TEXT NOT NULL,
            suffix INTEGER NOT NULL,
            released INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (id, pid, proc_start)
        );
CREATE INDEX idx_instance_claims_id ON instance_claims(id);
CREATE INDEX idx_instance_claims_proc ON instance_claims(pid, proc_start);
CREATE TABLE instance_queue (
            id TEXT PRIMARY KEY,
            instance_id TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            from_name TEXT NOT NULL,
            body TEXT NOT NULL,
            delivered_at INTEGER
        );
CREATE INDEX idx_instance_queue_instance ON instance_queue(instance_id, delivered_at);
CREATE TABLE handoff_owed (
            id TEXT NOT NULL,
            holder TEXT NOT NULL,
            acks TEXT NOT NULL DEFAULT '[]',
            until INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (id, holder)
        );
CREATE TABLE location_cache (
            id TEXT PRIMARY KEY,
            node TEXT NOT NULL,
            cached_at INTEGER NOT NULL
        );
CREATE TABLE instance_seen (
            id TEXT PRIMARY KEY,
            harness TEXT NOT NULL,
            last_live INTEGER NOT NULL
        , reclaim_hash TEXT);
CREATE TABLE fork_notices (
            id TEXT NOT NULL,
            pid1 INTEGER NOT NULL,
            proc_start1 TEXT NOT NULL,
            pid2 INTEGER NOT NULL,
            proc_start2 TEXT NOT NULL,
            recipient_pid INTEGER NOT NULL,
            recipient_proc_start TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (id, pid1, proc_start1, pid2, proc_start2, recipient_pid, recipient_proc_start)
        );
CREATE TABLE subagents (
            parent      TEXT NOT NULL,
            agent_id    TEXT NOT NULL,
            name        TEXT,
            agent_type  TEXT,
            tool_use_id TEXT,
            bound_at    INTEGER NOT NULL,
            turn_pid    INTEGER,
            turn_start  TEXT, last_active INTEGER NOT NULL DEFAULT 0, stopped_at INTEGER,
            PRIMARY KEY (parent, agent_id)
        );
CREATE UNIQUE INDEX idx_subagents_name ON subagents(parent, name) WHERE name IS NOT NULL;
CREATE TABLE codex_roots (
            root_id TEXT PRIMARY KEY,
            codex_home TEXT NOT NULL,
            owner_pid INTEGER NOT NULL,
            owner_starttime TEXT NOT NULL,
            generation INTEGER NOT NULL,
            label TEXT NOT NULL,
            cwd TEXT,
            registered_at INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        , rollout_dev INTEGER NOT NULL DEFAULT 0, rollout_ino INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, restart_pending INTEGER NOT NULL DEFAULT 0);
CREATE TABLE codex_handoff (
            message_id TEXT PRIMARY KEY,
            root_id TEXT NOT NULL,
            root_generation INTEGER NOT NULL,
            carrier TEXT NOT NULL,
            state TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
CREATE INDEX idx_codex_handoff_root ON codex_handoff(root_id, root_generation, state);
CREATE TABLE blobs (
            sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, utf8 INTEGER NOT NULL,
            data BLOB NOT NULL, created_at INTEGER NOT NULL
        );
CREATE TABLE attachments (
            item_id TEXT NOT NULL, idx INTEGER NOT NULL, sha256 TEXT NOT NULL,
            name TEXT NOT NULL, size INTEGER NOT NULL, media_type TEXT NOT NULL,
            expires_at INTEGER NOT NULL, upstream TEXT NOT NULL DEFAULT '',
            downstream TEXT NOT NULL DEFAULT '', PRIMARY KEY (item_id, idx)
        );
CREATE INDEX idx_attachments_sha256 ON attachments(sha256);
CREATE TABLE staged_blobs (
            principal TEXT NOT NULL, sha256 TEXT NOT NULL, expires_at INTEGER NOT NULL,
            PRIMARY KEY (principal, sha256)
        );
CREATE TABLE blob_chunks (
            owner TEXT NOT NULL, upload TEXT NOT NULL, offset INTEGER NOT NULL,
            data BLOB NOT NULL, created_at INTEGER NOT NULL,
            PRIMARY KEY (owner, upload, offset)
        );
CREATE TABLE attachment_verified (
            item_id TEXT NOT NULL, idx INTEGER NOT NULL, sha256 TEXT NOT NULL,
            upstream TEXT NOT NULL, PRIMARY KEY (item_id, idx)
        );
CREATE TABLE locator_metadata (
            address TEXT PRIMARY KEY,
            harness TEXT NOT NULL,
            native_id TEXT NOT NULL,
            env TEXT,
            cwd TEXT
        );
CREATE TABLE session_context (
        id TEXT NOT NULL,
        harness TEXT NOT NULL,
        display_id TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        fields TEXT NOT NULL,
        generation INTEGER NOT NULL,
        PRIMARY KEY (id, harness)
    );
CREATE INDEX session_context_display ON session_context(display_id, harness);
CREATE TABLE session_context_policy (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        enabled INTEGER NOT NULL,
        generation INTEGER NOT NULL
    );
CREATE TABLE session_context_mask (
        surface TEXT NOT NULL,
        field TEXT NOT NULL,
        PRIMARY KEY (surface, field)
    );
CREATE TABLE session_activity_meta (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            state_epoch TEXT NOT NULL,
            revision INTEGER NOT NULL
        );
CREATE TABLE session_activity (
            address TEXT PRIMARY KEY,
            harness TEXT NOT NULL,
            incarnation INTEGER NOT NULL,
            revision INTEGER NOT NULL DEFAULT 0,
            owner_pid INTEGER,
            owner_started_at INTEGER,
            state TEXT NOT NULL,
            block TEXT,
            reason TEXT,
            open_correlations TEXT NOT NULL,
            last_native_seq INTEGER,
            last_event_id TEXT,
            last_payload_digest TEXT,
            changed_at INTEGER NOT NULL,
            fresh_at INTEGER NOT NULL,
            ended_at INTEGER
        );
CREATE TABLE session_tag (
        id TEXT NOT NULL,
        harness TEXT NOT NULL,
        reg TEXT NOT NULL,
        tag TEXT NOT NULL,
        added_at INTEGER NOT NULL,
        PRIMARY KEY (id, harness, reg, tag)
    );
CREATE TABLE pairing_intents (
    intent_id BLOB PRIMARY KEY CHECK (length(intent_id) = 16),
    grant_id BLOB NOT NULL UNIQUE CHECK (length(grant_id) = 16),
    peer_id BLOB NOT NULL CHECK (length(peer_id) = 32),
    profile TEXT NOT NULL,
    exposure BLOB NOT NULL,
    grant_not_after INTEGER,
    revision INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    replaces BLOB,
    state TEXT NOT NULL CHECK (state IN ('open', 'consumed', 'cancelled', 'refused_cap')),
    cap_reserved INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE TABLE pairing_grants (
    grant_id BLOB PRIMARY KEY CHECK (length(grant_id) = 16),
    issuer BLOB NOT NULL CHECK (length(issuer) = 32),
    subject BLOB NOT NULL CHECK (length(subject) = 32),
    provenance TEXT NOT NULL CHECK (provenance IN ('manual_authenticated_oob', 'legacy_unilateral')),
    profile TEXT,
    exposure BLOB,
    legacy_predicates TEXT,
    not_after INTEGER,
    origin_intent_id BLOB,
    transaction_id BLOB,
    exporter BLOB,
    receipt_local BLOB,
    receipt_remote BLOB,
    ceremony_created INTEGER,
    ceremony_expires INTEGER,
    activated_at INTEGER NOT NULL,
    active INTEGER NOT NULL,
    CHECK ((provenance = 'manual_authenticated_oob') = (profile IS NOT NULL AND exposure IS NOT NULL
        AND receipt_local IS NOT NULL AND receipt_remote IS NOT NULL AND legacy_predicates IS NULL)),
    CHECK ((provenance = 'legacy_unilateral') = (legacy_predicates IS NOT NULL AND profile IS NULL))
);
CREATE INDEX idx_pairing_grants_subject ON pairing_grants(subject);
CREATE TABLE pairing_removed_grants (
    grant_id BLOB PRIMARY KEY CHECK (length(grant_id) = 16),
    removed_at INTEGER NOT NULL
);
CREATE TABLE pairing_device_blocks (
    device_id BLOB PRIMARY KEY CHECK (length(device_id) = 32),
    blocked_at INTEGER NOT NULL
);
CREATE TABLE pairing_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    authority_revision INTEGER NOT NULL
);
CREATE TABLE executor_launch_tags (
            nonce TEXT NOT NULL,
            address TEXT NOT NULL,
            harness TEXT NOT NULL,
            registration TEXT NOT NULL,
            UNIQUE (nonce, address, harness, registration)
        );
CREATE TABLE harness_transcript_audit (
    sequence INTEGER PRIMARY KEY, at INTEGER NOT NULL, peer TEXT NOT NULL,
    session TEXT NOT NULL, page INTEGER NOT NULL, disposition TEXT NOT NULL,
    response_bytes INTEGER NOT NULL
);
CREATE TABLE message_bodies (
    message_id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    text TEXT NOT NULL,
    truncated INTEGER NOT NULL
);
CREATE INDEX idx_message_bodies_created_at ON message_bodies(created_at);
CREATE TABLE message_body_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    retention_secs INTEGER NOT NULL
);
CREATE TABLE message_body_audit (
    sequence INTEGER PRIMARY KEY, at INTEGER NOT NULL, peer TEXT NOT NULL,
    route TEXT NOT NULL, message_id TEXT NOT NULL, disposition TEXT NOT NULL,
    response_bytes INTEGER NOT NULL
);
