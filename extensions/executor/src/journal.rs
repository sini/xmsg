use crate::{
    control::{
        AdminCommand, AdmittedDispatch, ControlReply, DispatchTemplate, ErrorCode, OwnerConfig,
        OwnerProfile,
    },
    protocol::{
        Action, Admission, Authorization, ControlRequest, ObservedEffect, OperationReceipt,
        Submission, Target, Verb,
    },
};
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

#[path = "compaction.rs"]
#[allow(dead_code)]
pub(crate) mod compaction;
#[path = "session_controls.rs"]
#[allow(dead_code)]
pub(crate) mod session_controls;

type PendingRecord = (String, i64, String, String, String, i64, String, bool);

pub(crate) struct Journal {
    pub(crate) db: Connection,
    pub(crate) runtime_policy: Option<std::sync::Arc<crate::runtime_policy::RuntimePolicy>>,
}
/// How long a runtime-side journal write waits for a reader's lock before it fails.
///
/// The journal is in rollback mode, so any reader (a Status call, the Mission Control list or
/// live-view poll) holds a lock that a commit must wait out. With no wait such a commit failed at
/// once, and a refusal record that fails ends the session. Readers hold the lock for at most
/// milliseconds; 500 ms covers a reader descheduled under load and stays well inside the
/// runtime's own bounds (the supervisor's 3 s startup hello, the 2 s lifecycle call deadline), so
/// a writer that holds the lock longer still fails and is still handled as before.
pub(crate) const RUNTIME_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

pub(crate) fn metadata_error(error: rusqlite::Error) -> ErrorCode {
    if matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    ) {
        ErrorCode::JournalBusy
    } else {
        ErrorCode::Storage
    }
}
fn sql_u64(value: u64) -> Result<i64, ErrorCode> {
    i64::try_from(value).map_err(|_| ErrorCode::InvalidConfiguration)
}
fn storage(_: impl std::fmt::Display) -> ErrorCode {
    ErrorCode::Storage
}
pub(crate) fn input_digest(request: &ControlRequest) -> Result<String, ErrorCode> {
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(request).map_err(storage)?,
    )))
}
pub(crate) fn lead_input_digest(request: &ControlRequest) -> Result<String, ErrorCode> {
    let bytes = serde_json::to_vec(&("executor-lead-self-v1", request)).map_err(storage)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}
pub(crate) fn is_remote_effect(request: &ControlRequest) -> bool {
    matches!(
        request.action.verb(),
        Verb::Dispatch | Verb::Stop | Verb::Interrupt | Verb::Replace
    )
}

pub(crate) fn remote_input_digest(
    request: &ControlRequest,
    caller: &crate::control::RemoteCaller,
) -> Result<String, ErrorCode> {
    let bytes =
        serde_json::to_vec(&("executor-remote-effect-v1", request, caller)).map_err(storage)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn fingerprint(principal: &str, input: &str, resolved: &str) -> String {
    hex::encode(Sha256::digest(format!(
        "executor-admission-v1\0{principal}\0{input}\0{resolved}"
    )))
}

fn template_identity(
    revision: u64,
    template: &DispatchTemplate,
    profile: &OwnerProfile,
) -> Result<String, ErrorCode> {
    // Keep the v1 digest preimage stable across the approval-channel rename.
    let capabilities =
        serde_json::to_string(&template.resolved.required_capabilities).map_err(storage)?;
    let legacy_capabilities = capabilities.replace(
        "\"approval_required_provenance\"",
        "\"human_mandatory_provenance\"",
    );
    let preimage = serde_json::to_string(&(revision, template, profile))
        .map_err(storage)?
        .replace("\"approval_checkpoints\":", "\"human_checkpoints\":")
        .replace(
            "\"review_mode\":\"approval_channel_only\"",
            "\"review_mode\":\"human_only\"",
        )
        .replace(
            &format!("\"required_capabilities\":{capabilities}"),
            &format!("\"required_capabilities\":{legacy_capabilities}"),
        );
    Ok(hex::encode(Sha256::digest(preimage)))
}

pub(crate) fn require_template_identity(
    config: &OwnerConfig,
    template: &DispatchTemplate,
    expected: Option<&str>,
) -> Result<(), ErrorCode> {
    if let Some(expected) = expected {
        let profile = config
            .profiles
            .iter()
            .find(|p| p.id == template.profile_id)
            .ok_or(ErrorCode::StaleGeneration)?;
        if template_identity(config.revision, template, profile)? != expected {
            return Err(ErrorCode::StaleGeneration);
        }
    }
    Ok(())
}
impl Journal {
    pub(crate) fn open_existing(path: &Path) -> Result<Self, ErrorCode> {
        use std::os::unix::fs::MetadataExt;
        let path = crate::unix::private_parent(path, xmsg::client::current_uid())?;
        let metadata = std::fs::symlink_metadata(&path).map_err(storage)?;
        if !metadata.is_file()
            || metadata.uid() != xmsg::client::current_uid()
            || metadata.mode() & 0o7777 != 0o600
        {
            return Err(ErrorCode::InvalidConfiguration);
        }
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(metadata_error)?;
        db.busy_timeout(RUNTIME_BUSY_TIMEOUT)
            .map_err(metadata_error)?;
        // Overwritten rows (a scrubbed choice answer) leave no bytes behind in the file.
        db.pragma_update(None, "secure_delete", true)
            .map_err(metadata_error)?;
        let after = std::fs::symlink_metadata(&path).map_err(storage)?;
        if after.dev() != metadata.dev() || after.ino() != metadata.ino() {
            return Err(ErrorCode::InvalidConfiguration);
        }
        let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_operations')",[],|r|r.get(0)).map_err(metadata_error)?;
        if !exists {
            return Err(ErrorCode::InvalidConfiguration);
        }
        Ok(Self {
            db,
            runtime_policy: None,
        })
    }
    pub(crate) fn open(path: &Path, configuration: &OwnerConfig) -> Result<Self, ErrorCode> {
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(storage)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(storage)?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA secure_delete=ON;
          CREATE TABLE IF NOT EXISTS configuration(singleton INTEGER PRIMARY KEY CHECK(singleton=1),revision INTEGER NOT NULL,body TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS requests(principal TEXT NOT NULL,request_id TEXT NOT NULL,input_digest TEXT NOT NULL,fingerprint TEXT NOT NULL,reply TEXT NOT NULL,PRIMARY KEY(principal,request_id));
          CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,team_id TEXT NOT NULL,generation INTEGER NOT NULL,active_turn TEXT,state TEXT NOT NULL,profile_id TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS admissions(id INTEGER PRIMARY KEY AUTOINCREMENT,principal TEXT NOT NULL,request_id TEXT NOT NULL,verb TEXT NOT NULL,target TEXT NOT NULL,policy_revision INTEGER NOT NULL,payload TEXT NOT NULL,resolved TEXT NOT NULL,session_id TEXT,UNIQUE(principal,request_id));
          CREATE TABLE IF NOT EXISTS decisions(approval_id TEXT PRIMARY KEY,request_id TEXT NOT NULL,session_id TEXT NOT NULL,generation INTEGER NOT NULL,turn_id TEXT NOT NULL,decision TEXT NOT NULL,payload TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,principal TEXT,request_id TEXT NOT NULL,event TEXT NOT NULL,at INTEGER NOT NULL,carrier_asserted_actor TEXT);
          CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY,session_id TEXT NOT NULL,generation INTEGER NOT NULL,turn_id TEXT NOT NULL,operation_digest TEXT NOT NULL,policy_revision TEXT NOT NULL,expires_at INTEGER NOT NULL,option_id TEXT NOT NULL,consumed INTEGER NOT NULL DEFAULT 0);").map_err(metadata_error)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS runtime_control(singleton INTEGER PRIMARY KEY CHECK(singleton=1),disabled INTEGER NOT NULL CHECK(disabled IN(0,1))); INSERT OR IGNORE INTO runtime_control VALUES(1,0);").map_err(metadata_error)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS caller_receipts(admission_id INTEGER PRIMARY KEY,receipt TEXT NOT NULL); CREATE TABLE IF NOT EXISTS caller_revocations(record_id TEXT NOT NULL,record_revision INTEGER NOT NULL,revoked_at INTEGER NOT NULL,PRIMARY KEY(record_id,record_revision));").map_err(metadata_error)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS owner_record_requests(request_id TEXT PRIMARY KEY,input_digest TEXT NOT NULL,response_revision INTEGER NOT NULL);").map_err(metadata_error)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS session_delegations(principal TEXT NOT NULL,session_id TEXT NOT NULL,generation INTEGER NOT NULL,verb TEXT NOT NULL,team_id TEXT NOT NULL,profile_id TEXT NOT NULL,policy_revision INTEGER NOT NULL,dispatch_admission INTEGER NOT NULL,PRIMARY KEY(principal,session_id,generation,verb));").map_err(metadata_error)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS public_launch_records(
                session_id TEXT NOT NULL, generation INTEGER NOT NULL,
                profile_id TEXT NOT NULL, profile_revision TEXT NOT NULL,
                pid INTEGER NOT NULL, proc_start TEXT NOT NULL, boot_id TEXT NOT NULL, launch_label TEXT,
                PRIMARY KEY(session_id,generation)
             );
             CREATE TABLE IF NOT EXISTS role_holders(
                role TEXT PRIMARY KEY,
                session_address TEXT NOT NULL,
                epoch INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS role_handovers(
                role TEXT PRIMARY KEY,
                from_session TEXT NOT NULL,
                from_epoch INTEGER NOT NULL,
                to_session TEXT NOT NULL,
                initiated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS role_decisions(
                approval_id TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                session_address TEXT NOT NULL,
                epoch INTEGER NOT NULL
             );",
        )
        .map_err(metadata_error)?;
        db.execute_batch(compaction::history::SCHEMA)
            .map_err(metadata_error)?;
        db.execute_batch(compaction::SCHEMA)
            .map_err(metadata_error)?;
        db.execute_batch(session_controls::SCHEMA)
            .map_err(metadata_error)?;
        db.execute_batch(crate::existing_pane::SCHEMA)
            .map_err(metadata_error)?;
        let mut db = db;
        {
            let migration = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(metadata_error)?;
            let present: bool = migration.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('audit') WHERE name='carrier_asserted_actor')",
                [], |row| row.get(0),
            ).map_err(metadata_error)?;
            if !present {
                migration
                    .execute(
                        "ALTER TABLE audit ADD COLUMN carrier_asserted_actor TEXT",
                        [],
                    )
                    .map_err(metadata_error)?;
            }
            let label_column: bool = migration.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('public_launch_records') WHERE name='launch_label')",
                [], |row| row.get(0),
            ).map_err(metadata_error)?;
            if !label_column {
                migration
                    .execute(
                        "ALTER TABLE public_launch_records ADD COLUMN launch_label TEXT",
                        [],
                    )
                    .map_err(metadata_error)?;
            }
            let boot_column: bool = migration.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('public_launch_records') WHERE name='boot_id')",
                [],
                |row| row.get(0),
            ).map_err(metadata_error)?;
            if !boot_column {
                migration.execute(
                    "ALTER TABLE public_launch_records ADD COLUMN boot_id TEXT NOT NULL DEFAULT ''",
                    [],
                ).map_err(metadata_error)?;
            }
            migration
                .execute("DELETE FROM public_launch_records WHERE boot_id=''", [])
                .map_err(metadata_error)?;
            if let Some(boot) = crate::supervisor::launch_boot_id() {
                migration
                    .execute(
                        "DELETE FROM public_launch_records WHERE boot_id<>?1",
                        [boot],
                    )
                    .map_err(metadata_error)?;
            }
            migration
                .execute_batch(
                    "DROP INDEX IF EXISTS public_launch_process;
                 CREATE INDEX IF NOT EXISTS public_launch_boot_process
                    ON public_launch_records(boot_id,pid,proc_start);",
                )
                .map_err(metadata_error)?;
            migration.commit().map_err(metadata_error)?;
        }
        reconcile_control(&mut db, configuration)?;
        crate::execution::initialize(&db)?;
        crate::lifecycle::initialize(&db)?;
        crate::content_delivery::initialize(&db)?;
        crate::approval::initialize(&db)?;
        crate::choice::initialize(&db)?;
        crate::teammate_stall::initialize(&db)?;
        compaction::recover(&db)?;
        Ok(Self {
            db,
            runtime_policy: None,
        })
    }
    #[cfg(test)]
    pub(crate) fn admit(
        &mut self,
        principal: &str,
        input: &str,
        request: &ControlRequest,
        now: i64,
    ) -> Result<ControlReply, ErrorCode> {
        self.admit_clock(
            principal,
            input,
            request,
            &|| Ok((now, now.saturating_mul(1000))),
            None,
            None,
            None,
        )
    }
    pub(crate) fn admit_attested(
        &mut self,
        principal: &crate::auth::TrustedPrincipal,
        input: &str,
        request: &ControlRequest,
        now: i64,
    ) -> Result<ControlReply, ErrorCode> {
        if let Action::Events(args) = &request.action {
            return self.live_events(principal, request, args);
        }
        let caller = self
            .runtime_policy
            .is_some()
            .then(|| self.caller_context(principal));
        self.admit_clock(
            principal.id(),
            input,
            request,
            &|| Ok((now, now.saturating_mul(1000))),
            caller,
            Some(principal),
            None,
        )
    }
    pub(crate) fn admit_attested_bound(
        &mut self,
        principal: &crate::auth::TrustedPrincipal,
        input: &str,
        request: &ControlRequest,
        clock: &dyn crate::control::WallClock,
        deadline: std::time::Instant,
        lead_address: Option<&str>,
    ) -> Result<ControlReply, ErrorCode> {
        if let Action::Events(args) = &request.action {
            return self.live_events(principal, request, args);
        }
        let caller = self
            .runtime_policy
            .is_some()
            .then(|| self.caller_context(principal));
        self.admit_clock(
            principal.id(),
            input,
            request,
            &|| {
                if std::time::Instant::now() >= deadline {
                    Err(ErrorCode::DeadlineExpired)
                } else {
                    Ok((clock.now(), clock.now_ms()))
                }
            },
            caller,
            Some(principal),
            lead_address,
        )
    }
    fn caller_context(
        &self,
        principal: &crate::auth::TrustedPrincipal,
    ) -> Result<crate::caller_policy::TrustedCallerContext, ErrorCode> {
        use crate::caller_policy::TrustedCallerContext;
        let owner_trust = self
            .runtime_policy
            .as_deref()
            .is_some_and(|policy| policy.configuration.owner_trust);
        if owner_trust && principal.remote_caller().is_some() {
            TrustedCallerContext::remote(principal)
        } else if owner_trust {
            TrustedCallerContext::owner(principal)
        } else {
            TrustedCallerContext::from_attestation(principal)
        }
        .map_err(|_| ErrorCode::CallerScopeUnproven)
    }
    pub(crate) fn lookup_attested(
        &mut self,
        principal: &str,
        args: &crate::protocol::LookupArgs,
    ) -> Result<ControlReply, ErrorCode> {
        let tx = self.db.transaction().map_err(metadata_error)?;
        let Some((prior, mut reply)) = replay_stored(&tx, principal, &args.request_id)? else {
            return Err(ErrorCode::NotFound);
        };
        if let Some(spawn) = &args.spawn {
            let mut request = spawn.dispatch(&args.request_id);
            if prior == lead_input_digest(&request)? {
                if reply.dispatch.is_some()
                    && reply.initial_message_id.as_deref() != Some(&spawn.initial_message_id)
                {
                    return Err(ErrorCode::Storage);
                }
                return Ok(reply);
            }
            // Older MCP spawns either prepared an initial message or sent only the brief.
            let Action::Dispatch(dispatch) = &mut request.action else {
                return Err(ErrorCode::MalformedFrame);
            };
            dispatch.requested.replyable_brief_required = false;
            if prior == lead_input_digest(&request)? {
                if reply.dispatch.is_some() {
                    reply.initial_message_id = Some(spawn.initial_message_id.clone());
                }
                return Ok(reply);
            }
            let Action::Dispatch(dispatch) = &mut request.action else {
                return Err(ErrorCode::MalformedFrame);
            };
            dispatch.requested.initial_message = None;
            if prior != input_digest(&request)? && prior != lead_input_digest(&request)? {
                return Err(ErrorCode::RequestConflict);
            }
        }
        Ok(reply)
    }
    #[allow(clippy::too_many_arguments)]
    fn admit_clock(
        &mut self,
        principal: &str,
        input: &str,
        request: &ControlRequest,
        read_clock: &dyn Fn() -> Result<(i64, i64), ErrorCode>,
        caller: Option<Result<crate::caller_policy::TrustedCallerContext, ErrorCode>>,
        attested_principal: Option<&crate::auth::TrustedPrincipal>,
        lead_address: Option<&str>,
    ) -> Result<ControlReply, ErrorCode> {
        if lead_address.is_none()
            && matches!(&request.action, Action::Dispatch(args)
            if args.requested.initial_message.is_some())
        {
            return Err(ErrorCode::MalformedFrame);
        }
        if let Action::Lookup(args) = &request.action {
            return self.lookup_attested(principal, args);
        }
        // The `choice` read is served by the control service, which asks the live runtime; it
        // is never an admission.
        if matches!(request.action, Action::Choice(_)) {
            return Err(ErrorCode::NotSupported);
        }
        let runtime_policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(metadata_error)?;
        compaction::require_free_key(&tx, principal, &request.request_id)?;
        let (now, now_ms) = read_clock()?;
        let clock = &|| read_clock().map(|(seconds, _)| seconds);
        let remote_effect = attested_principal
            .and_then(|principal| principal.remote_caller())
            .filter(|_| is_remote_effect(request));
        if let Some(reply) = replay(&tx, principal, &request.request_id, input)? {
            audit(
                &tx,
                principal,
                &request.request_id,
                "historical_replay",
                now,
            )?;
            tx.commit().map_err(metadata_error)?;
            return Ok(reply);
        }
        if let Some(remote) = remote_effect {
            let config = &runtime_policy
                .as_ref()
                .ok_or(ErrorCode::CallerPolicyStoreUnproven)?
                .configuration;
            let age =
                (config.remote_request_max_age_secs.unwrap_or(86_400) as i64).saturating_mul(1000);
            let skew = (config.remote_clock_skew_secs.unwrap_or(30) as i64).saturating_mul(1000);
            if remote.requested_at < now_ms.saturating_sub(age)
                || remote.requested_at > now_ms.saturating_add(skew)
            {
                return Err(ErrorCode::DeadlineExpired);
            }
        }
        if let Some(tp) = attested_principal {
            if let (Some(stamp), Some(epoch)) = (tp.authority_stamp(), tp.attestor_epoch()) {
                tx.execute(
                    "INSERT INTO verified_callers(principal,attestor_epoch,registration_digest,updated_at) VALUES(?1,?2,?3,?4) ON CONFLICT(principal) DO UPDATE SET attestor_epoch=excluded.attestor_epoch,registration_digest=excluded.registration_digest,updated_at=excluded.updated_at",
                    params![tp.id(), epoch, stamp.registration_digest, now],
                )
                .map_err(metadata_error)?;
            }
        }
        let configuration = config(&tx)?;
        let mut caller_admission = None;
        let mut recorded_decision = None;
        let mut choice_answer = None;
        let has_verified_attribution = attested_principal
            .is_some_and(|tp| tp.authority_stamp().is_some() && tp.attestor_epoch().is_some());
        let outcome = admit_new(
            &tx,
            &configuration,
            principal,
            request,
            now,
            runtime_policy.is_some(),
            has_verified_attribution,
        )
        .and_then(|(target, resolved)| {
            if matches!(&request.action, Action::Dispatch(args) if args.requested.initial_message.is_some()) {
                let selected: crate::capability::ResolvedDispatch =
                    serde_json::from_str(&resolved).map_err(storage)?;
                if runtime_policy.as_ref().is_none_or(|policy| policy.configuration.bus.is_none())
                    || selected.harness == crate::protocol::Harness::Demo
                    || !matches!(selected.environment.backend,
                        crate::protocol::EnvironmentBackend::Headless |
                        crate::protocol::EnvironmentBackend::Multiplexer {
                            adapter: crate::protocol::MultiplexerKind::Tmux
                                | crate::protocol::MultiplexerKind::Herdr
                        })
                {
                    return Err(ErrorCode::ReplyableBriefUnsupported);
                }
            }
            if let Some(policy) = &runtime_policy {
                if !matches!(
                    request.action,
                    Action::Status(_)
                        | Action::Result(_)
                        | Action::Stop(_)
                        | Action::GracefulStop(_)
                ) {
                    let mut selected = if matches!(request.action, Action::Dispatch(_)) {
                        serde_json::from_str(&resolved).map_err(storage)?
                    } else {
                        resolved_for_target(&tx, &target)?
                    };
                    crate::lifecycle::require_action_capability(request, &mut selected)?;
                    policy.require_at(
                        &selected,
                        configuration.revision,
                        clock,
                        runtime_disabled(&tx)?,
                    )?;
                    if let Action::Dispatch(args) = &request.action {
                        if args.requested.base_revision.is_some() {
                            policy.configuration.require_base(&selected.workspace)?;
                        }
                    }
                }
                if remote_effect.is_some()
                    || !matches!(
                        request.action,
                        Action::Status(_)
                            | Action::Result(_)
                            | Action::Stop(_)
                            | Action::GracefulStop(_)
                    )
                {
                    let context = caller
                        .as_ref()
                        .ok_or(ErrorCode::CallerScopeUnproven)?
                        .as_ref()
                        .map_err(|code| *code)?
                        .clone();
                    caller_admission = Some(policy.callers.qualify(
                        &tx,
                        context,
                        configuration.revision,
                        clock()?,
                    )?);
                    let at = clock()?;
                    if request.deadline.is_some_and(|deadline| deadline <= at) {
                        return Err(ErrorCode::DeadlineExpired);
                    }
                }
            }
            if let Action::Approve(args) = &request.action {
                let tp = attested_principal.ok_or(ErrorCode::AttestationUnavailable)?;
                let (Some(stamp), Some(epoch)) = (tp.authority_stamp(), tp.attestor_epoch()) else {
                    return Err(ErrorCode::AttestationUnavailable);
                };
                let Target::Turn {
                    session_id,
                    generation,
                    turn_id,
                } = &target
                else {
                    return Err(ErrorCode::PendingMismatch);
                };
                if same_lineage(
                    &tx,
                    session_id,
                    *generation,
                    tp.id(),
                    tp.binding().peer.pid,
                    Some((stamp.matched_pid, stamp.matched_start.as_str())),
                )? {
                    audit(&tx, tp.id(), &request.request_id, "same_lineage", now)?;
                    return Err(ErrorCode::GrantDenied);
                }
                let at = clock()?;
                let (caller_record_id, caller_record_revision) = match &caller_admission {
                    Some(c) => (Some(c.record_id().to_owned()), Some(c.record_revision())),
                    None => (None, None),
                };
                let auth = crate::approval::AgentAuthorization {
                    approval_id: args.approval_id.clone(),
                    operation_digest: args.operation_digest.clone(),
                    principal: tp.id().to_owned(),
                    attestor_epoch: epoch.to_owned(),
                    registration_digest: stamp.registration_digest.clone(),
                    authorized_at: at,
                    caller_record_id,
                    caller_record_revision,
                };
                let decider = crate::approval::DecisionAuthority::Agent {
                    door: crate::approval::DecisionDoor::Lifecycle,
                    principal: tp.id().to_owned(),
                    attestor_epoch: epoch.to_owned(),
                };
                let (decision, _, _) = record_approval_decision(
                    &tx,
                    &configuration,
                    request,
                    args,
                    ApprovalDecisionContext {
                        session_id,
                        generation: *generation,
                        turn_id,
                        decider,
                        authority: crate::approval::DecisionCallAuthority::Agent(&auth),
                        actor: tp.id(),
                        carrier: None,
                        asserted_actor: None,
                    },
                    clock,
                    runtime_policy.as_deref(),
                )?;
                recorded_decision = Some(decision);
            }
            if matches!(request.action, Action::Choose(_)) {
                choice_answer = Some(crate::choice::prepare_choice(
                    &tx,
                    request,
                    clock,
                    runtime_policy.as_deref(),
                )?);
            }
            Ok((target, resolved))
        });
        let (target, resolved, denial) = match outcome {
            Ok((target, resolved)) => (Some(target), resolved, None),
            Err(code) => (request.target.clone(), String::new(), Some(code)),
        };
        let mut dispatch = None;
        let mut caller_id = None;
        let admission = if denial.is_none() {
            let target = target.as_ref().ok_or(ErrorCode::UnknownTarget)?;
            tx.execute("INSERT INTO admissions(principal,request_id,verb,target,policy_revision,payload,resolved) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![principal,request.request_id,serde_json::to_string(&request.action.verb()).map_err(storage)?,serde_json::to_string(target).map_err(storage)?,sql_u64(configuration.revision)?,serde_json::to_string(request).map_err(storage)?,resolved]).map_err(storage)?;
            let id = tx.last_insert_rowid();
            if caller_admission.is_some() {
                caller_id = Some(id);
            }
            if matches!(request.action, Action::Interrupt(_)) {
                crate::approval::cancel_turn(&tx, target, now)?;
            }
            if let (Action::Choose(args), Some(digest)) = (&request.action, choice_answer.take()) {
                crate::choice::record_choice_decision(&tx, &args.choice_id, id, digest)?;
            }
            let generation = match target {
                Target::Execution { generation, .. } | Target::Turn { generation, .. } => {
                    *generation
                }
                _ => 1,
            };
            if let Action::Dispatch(_) = request.action {
                let template = configuration
                    .defaults
                    .iter()
                    .find(|d| matches!(target,Target::Team {team_id} if d.team_id==*team_id))
                    .ok_or(ErrorCode::InvalidConfiguration)?;
                let session_id = format!("session-{id}");
                tx.execute(
                    "INSERT INTO sessions VALUES(?1,?2,1,NULL,'admitted',?3)",
                    params![&session_id, template.team_id, template.profile_id],
                )
                .map_err(metadata_error)?;
                tx.execute(
                    "UPDATE admissions SET session_id=?1 WHERE id=?2",
                    params![session_id, id],
                )
                .map_err(metadata_error)?;
                for verb in &template.lifecycle_verbs {
                    tx.execute(
                        "INSERT INTO session_delegations VALUES(?1,?2,1,?3,?4,?5,?6,?7)",
                        params![
                            principal,
                            session_id,
                            serde_json::to_string(verb).map_err(storage)?,
                            template.team_id,
                            template.profile_id,
                            sql_u64(configuration.revision)?,
                            id,
                        ],
                    )
                    .map_err(storage)?;
                }
                if let Some(address) = lead_address {
                    tx.execute(
                        "INSERT INTO stall_lead_bindings(session_id,generation,address) VALUES (?1,1,?2)",
                        params![session_id, address],
                    )
                    .map_err(metadata_error)?;
                }
                if matches!(&request.action, Action::Dispatch(args) if args.requested.initial_message.is_some())
                    && template.resolved.environment.backend
                        == crate::protocol::EnvironmentBackend::Headless
                {
                    tx.execute(
                        "INSERT INTO terminal_brief_delivery VALUES (?1,1,?2)",
                        params![
                            session_id,
                            serde_json::to_string(&crate::protocol::BriefDelivery::Pending)
                                .map_err(storage)?
                        ],
                    )
                    .map_err(metadata_error)?;
                }
                dispatch = Some(AdmittedDispatch {
                    session_id,
                    resolved: serde_json::from_str(&resolved).map_err(storage)?,
                    delegated_verbs: template.lifecycle_verbs.clone(),
                });
            }
            if let (
                Action::Stop(_) | Action::GracefulStop(_),
                Target::Execution {
                    session_id,
                    generation: stop_gen,
                },
            ) = (&request.action, target)
            {
                tx.execute(
                    "UPDATE replacements SET state='cancelled' WHERE session_id=?1 AND from_generation=?2 AND state IN('admitted','stopped')",
                    params![session_id, sql_u64(*stop_gen)?],
                )
                .map_err(metadata_error)?;
            }
            if let (
                Action::Replace(args),
                Target::Execution {
                    session_id,
                    generation: from_gen,
                },
            ) = (&request.action, target)
            {
                tx.execute(
                    "UPDATE admissions SET session_id=?1 WHERE id=?2",
                    params![session_id, id],
                )
                .map_err(metadata_error)?;
                tx.execute(
                    "INSERT INTO replacements(admission_id,session_id,from_generation,reason,note,state,record,next_workspace,created_at) VALUES(?1,?2,?3,?4,?5,'admitted',NULL,NULL,?6)",
                    params![
                        id,
                        session_id,
                        sql_u64(*from_gen)?,
                        serde_json::to_string(&args.reason).map_err(storage)?,
                        args.note,
                        now,
                    ],
                )
                .map_err(storage)?;
            }
            Admission::Durable {
                admission_id: format!("admission-{id}"),
                generation,
            }
        } else {
            Admission::NotAdmitted
        };
        let receipt = OperationReceipt {
            request_id: request.request_id.clone(),
            target,
            authorization: match denial {
                Some(code) => Authorization::Denied {
                    code: code.to_string(),
                },
                None => Authorization::Allowed {
                    policy_revision: configuration.revision.to_string(),
                },
            },
            admission,
            submission: Submission::NotAttempted,
            observed_effect: ObservedEffect::NotObserved,
        };
        let pre_launch_failure = if matches!(request.action, Action::Status(_) | Action::Result(_))
        {
            match &receipt.target {
                Some(Target::Execution { session_id, .. } | Target::Turn { session_id, .. }) => {
                    crate::execution::pre_launch_failure(&tx, session_id)?
                }
                _ => None,
            }
        } else {
            None
        };
        let reports = if denial.is_none()
            && matches!(request.action, Action::Status(_) | Action::Result(_))
        {
            Some(crate::execution::journal_reports(
                &tx,
                receipt.target.as_ref().ok_or(ErrorCode::UnknownTarget)?,
                clock()?,
            )?)
        } else {
            None
        };
        let (status, result) = match reports {
            Some((status, result)) => (
                matches!(request.action, Action::Status(_)).then_some(status),
                matches!(request.action, Action::Result(_)).then_some(result),
            ),
            None => (None, None),
        };
        let turn_budget_refusal = if denial.is_none()
            && matches!(request.action, Action::Status(_) | Action::Result(_))
        {
            match receipt.target.as_ref() {
                Some(
                    Target::Execution {
                        session_id,
                        generation,
                    }
                    | Target::Turn {
                        session_id,
                        generation,
                        ..
                    },
                ) => {
                    let raw: Option<String> = tx.query_row(
                        "SELECT command FROM native_operations WHERE session_id=?1 AND generation=?2 AND state='turn_budget_refused'
                         UNION ALL SELECT command FROM native_content WHERE session_id=?1 AND generation=?2 AND state='turn_budget_refused' LIMIT 1",
                         params![session_id, sql_u64(*generation)?], |row| row.get(0),
                    ).optional().map_err(metadata_error)?;
                    raw.map(|raw| serde_json::from_str(&raw).map_err(storage))
                        .transpose()?
                }
                _ => None,
            }
        } else {
            None
        };
        let initial_message_id = match (&request.action, &request.target, lead_address) {
            (Action::Dispatch(args), _, _) if dispatch.is_some() => {
                args.requested.initial_message.clone()
            }
            (
                Action::Status(_),
                Some(Target::Execution {
                    session_id,
                    generation: 1,
                }),
                Some(parent),
            ) if status.is_some() => tx
                .query_row(
                    "SELECT json_extract(a.payload, '$.args.requested.initial_message')
                     FROM admissions a JOIN stall_lead_bindings b ON b.session_id=a.session_id
                     WHERE a.session_id=?1 AND a.verb='\"dispatch\"'
                       AND b.generation=1 AND b.address=?2",
                    params![session_id, parent],
                    |row| row.get::<_, Option<String>>(0),
                )
                .optional()
                .map_err(metadata_error)?
                .flatten(),
            _ => None,
        };
        let reply = ControlReply {
            request_id: request.request_id.clone(),
            replayed: false,
            historical: false,
            initial_message_id,
            turn_budget_refusal,
            events: None,
            receipt,
            lead_address: dispatch.as_ref().and(lead_address).map(str::to_owned),
            dispatch,
            decision: recorded_decision,
            pre_launch_failure,
            status,
            result,
            reconnect: None,
            list: None,
            handoff_receipt: None,
            choice: None,
        };
        tx.execute(
            "INSERT INTO requests VALUES(?1,?2,?3,?4,?5)",
            params![
                principal,
                request.request_id,
                input,
                fingerprint(principal, input, &resolved),
                serde_json::to_string(&reply).map_err(storage)?
            ],
        )
        .map_err(metadata_error)?;
        audit(
            &tx,
            principal,
            &request.request_id,
            if denial.is_some() {
                "denied"
            } else {
                "admitted"
            },
            now,
        )?;
        if let (Some(id), Some(caller)) = (caller_id, caller_admission) {
            tx.execute(
                "INSERT INTO caller_receipts VALUES(?1,?2)",
                params![
                    id,
                    serde_json::to_string(&caller.receipt()).map_err(storage)?
                ],
            )
            .map_err(metadata_error)?;
            let policy = runtime_policy
                .as_deref()
                .ok_or(ErrorCode::CallerReferenceUnavailable)?;
            policy.callers.bind(id, caller)?;
            if let Err(error) = tx.commit() {
                policy.callers.discard(id);
                return Err(metadata_error(error));
            }
        } else {
            tx.commit().map_err(metadata_error)?;
        }
        Ok(reply)
    }
    pub(crate) fn admin(&mut self, command: AdminCommand, now: i64) -> Result<u64, ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(metadata_error)?;
        let mut configuration = config(&tx)?;
        let profile_revocation = matches!(command, AdminCommand::RevokeProfile { .. });
        let record_command = matches!(command, AdminCommand::RevokeCallerQualification { .. });
        let command_digest = hex::encode(Sha256::digest(
            serde_json::to_vec(&command).map_err(storage)?,
        ));
        let (id, expected) = match &command {
            AdminCommand::RevokeCallerQualification {
                request_id,
                expected_revision,
                ..
            }
            | AdminCommand::DisableRuntime {
                request_id,
                expected_revision,
            }
            | AdminCommand::ReplacePolicy {
                request_id,
                expected_revision,
                ..
            }
            | AdminCommand::RevokeProfile {
                request_id,
                expected_revision,
                ..
            }
            | AdminCommand::SetRoleHolder {
                request_id,
                expected_revision,
                ..
            } => (request_id.clone(), *expected_revision),
        };
        let owner_trust = self
            .runtime_policy
            .as_deref()
            .is_some_and(|p| p.configuration.owner_trust);
        if record_command {
            let prior:Option<(String,i64)>=tx.query_row("SELECT input_digest,response_revision FROM owner_record_requests WHERE request_id=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(metadata_error)?;
            if let Some((digest, revision)) = prior {
                if digest != command_digest {
                    return Err(ErrorCode::RequestConflict);
                }
                tx.commit().map_err(metadata_error)?;
                return u64::try_from(revision).map_err(storage);
            }
        }
        if expected != configuration.revision {
            return Err(ErrorCode::RequestConflict);
        }
        match command {
            AdminCommand::RevokeCallerQualification {
                record_id,
                record_revision,
                ..
            } => {
                if id.is_empty()
                    || id.len() > 128
                    || id.chars().any(char::is_control)
                    || record_id.is_empty()
                    || record_id.len() > 128
                    || record_id.chars().any(char::is_control)
                    || record_revision == 0
                {
                    return Err(ErrorCode::MalformedFrame);
                }
                tx.execute(
                    "INSERT OR IGNORE INTO caller_revocations VALUES(?1,?2,?3)",
                    params![record_id, sql_u64(record_revision)?, now],
                )
                .map_err(metadata_error)?;
                tx.execute(
                    "INSERT INTO owner_record_requests VALUES(?1,?2,?3)",
                    params![id, command_digest, sql_u64(configuration.revision)?],
                )
                .map_err(metadata_error)?;
            }
            AdminCommand::DisableRuntime { .. } => {
                crate::approval::disable_pending(&tx)?;
                tx.execute(
                    "UPDATE runtime_control SET disabled=1 WHERE singleton=1",
                    [],
                )
                .map_err(metadata_error)?;
                audit(&tx, "owner-admin", &id, "runtime_disabled", now)?;
                configuration.revision += 1;
            }
            AdminCommand::ReplacePolicy {
                configuration: new, ..
            } => {
                new.validate_with_bridge_and_owner_trust(false, owner_trust)?;
                if new.revision != configuration.revision + 1 {
                    return Err(ErrorCode::InvalidConfiguration);
                }
                configuration = new;
                prune_removed_roles(&tx, &configuration)?;
            }
            AdminCommand::SetRoleHolder {
                role,
                session_address,
                ..
            } => {
                if !crate::approval::is_valid_main_session_address(&session_address) {
                    return Err(ErrorCode::InvalidConfiguration);
                }
                let configured = configuration.approval.as_ref().is_some_and(|p| {
                    p.approvers.iter().any(|s| {
                        matches!(s, crate::approval::ApproverSelector::Role { name } if name == &role)
                    })
                });
                if !configured {
                    return Err(ErrorCode::InvalidConfiguration);
                }
                tx.execute(
                    "INSERT INTO role_holders(role,session_address,epoch,updated_at) VALUES(?1,?2,1,?3)
                     ON CONFLICT(role) DO UPDATE SET session_address=excluded.session_address,epoch=role_holders.epoch+1,updated_at=excluded.updated_at",
                    params![role, session_address, now],
                )
                .map_err(metadata_error)?;
                tx.execute("DELETE FROM role_handovers WHERE role=?1", [&role])
                    .map_err(metadata_error)?;
                audit_with_actor(
                    &tx,
                    "owner-admin",
                    &id,
                    "role_holder_set",
                    now,
                    Some(&session_address),
                )?;
            }
            AdminCommand::RevokeProfile { profile_id, .. } => {
                let profile = configuration
                    .profiles
                    .iter_mut()
                    .find(|p| p.id == profile_id)
                    .ok_or(ErrorCode::ProfileDenied)?;
                profile.enabled = false;
                configuration.revision += 1;
                tx.execute(
                    "UPDATE sessions SET state='unknown' WHERE profile_id=?1 AND state NOT IN('ended','failed')",
                    [profile_id],
                )
                .map_err(metadata_error)?;
            }
        }
        tx.execute(
            "UPDATE configuration SET revision=?1,body=?2 WHERE singleton=1",
            params![
                sql_u64(configuration.revision)?,
                serde_json::to_string(&configuration).map_err(storage)?
            ],
        )
        .map_err(metadata_error)?;
        audit(
            &tx,
            "owner-admin",
            &id,
            if record_command {
                "caller_record_revoked"
            } else {
                "policy_changed"
            },
            now,
        )?;
        tx.commit().map_err(metadata_error)?;
        if profile_revocation {
            if let Some(policy) = &self.runtime_policy {
                policy.advance_owner_eligibility_revision(expected, configuration.revision);
            }
        }
        Ok(configuration.revision)
    }
    pub(crate) fn approval(
        &mut self,
        request: ControlRequest,
        now: i64,
    ) -> Result<ControlReply, ErrorCode> {
        self.approval_with_confirmation(request, now, None)
    }
    pub(crate) fn approval_with_confirmation(
        &mut self,
        request: ControlRequest,
        now: i64,
        confirmation: Option<crate::approval::ApprovalChannelConfirmation>,
    ) -> Result<ControlReply, ErrorCode> {
        self.approval_at(request, confirmation, None, &|| Ok(now))
    }
    pub(crate) fn approval_at(
        &mut self,
        request: ControlRequest,
        confirmation: Option<crate::approval::ApprovalChannelConfirmation>,
        carrier: Option<crate::approval::ApprovalChannelCarrier>,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<ControlReply, ErrorCode> {
        request.validate().map_err(|_| ErrorCode::MalformedFrame)?;
        let (input, asserted_actor) = match &carrier {
            None => (input_digest(&request)?, None),
            Some(carrier) => {
                let actor = carrier.validate()?;
                let bytes = serde_json::to_vec(&(&request, carrier)).map_err(storage)?;
                (hex::encode(Sha256::digest(bytes)), Some(actor))
            }
        };
        let runtime_policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(metadata_error)?;
        let now = clock()?;
        let (historical, replay_principal) = if matches!(
            carrier,
            Some(crate::approval::ApprovalChannelCarrier::Session { .. })
        ) {
            let role_principal: Option<String> = tx
                .query_row(
                    "SELECT principal FROM requests WHERE request_id=?1 AND principal LIKE 'role:%' LIMIT 1",
                    [&request.request_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(metadata_error)?;
            match role_principal {
                Some(p) => (replay(&tx, &p, &request.request_id, &input)?, p),
                None => (None, "approval-channel".to_owned()),
            }
        } else {
            let reply = match replay(&tx, "approval-channel", &request.request_id, &input)? {
                Some(reply) => Some(reply),
                None => replay(&tx, "human-channel", &request.request_id, &input)?,
            };
            (reply, "approval-channel".to_owned())
        };
        if let Some(reply) = historical {
            if matches!(
                carrier,
                Some(crate::approval::ApprovalChannelCarrier::Session { .. })
            ) {
                if let Action::Approve(_) = &request.action {
                    let refused: bool = tx
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM audit WHERE principal=?1 AND request_id=?2 AND event LIKE 'native_decision_refused:%')",
                            params![&replay_principal, &request.request_id],
                            |r| r.get(0),
                        )
                        .map_err(metadata_error)?;
                    if refused {
                        return Err(ErrorCode::GrantDenied);
                    }
                }
            }
            audit_with_actor(
                &tx,
                &replay_principal,
                &request.request_id,
                "historical_replay",
                now,
                asserted_actor,
            )?;
            tx.commit().map_err(metadata_error)?;
            return Ok(reply);
        }
        let Action::Approve(args) = &request.action else {
            return Err(ErrorCode::ApprovalChannelRequired);
        };
        let configuration = config(&tx)?;
        let approval_allowed = configuration.approval.as_ref().is_none_or(|p| {
            p.approvers.iter().any(|s| match &carrier {
                Some(crate::approval::ApprovalChannelCarrier::Session { .. }) => {
                    matches!(s, crate::approval::ApproverSelector::Role { .. })
                }
                _ => matches!(s, crate::approval::ApproverSelector::Operator {}),
            })
        });
        if !approval_allowed {
            return Err(ErrorCode::ApprovalChannelRequired);
        }
        if runtime_disabled(&tx)? {
            return Err(ErrorCode::ProfileDenied);
        }
        if let Some(review) = compaction::prepared_review_by_digest(&tx, &args.approval_id)? {
            let (target_session, target_generation) = match &request.target {
                Some(Target::Turn {
                    session_id,
                    generation,
                    turn_id,
                }) if turn_id == "compact" => (session_id, *generation),
                Some(Target::Execution {
                    session_id,
                    generation,
                }) => (session_id, *generation),
                _ => return Err(ErrorCode::PendingMismatch),
            };
            if target_session != &review.command.execution.session_id
                || target_generation != review.command.execution.generation
            {
                return Err(ErrorCode::PendingMismatch);
            }
            let current = session(&tx, target_session)?;
            if current.0 != target_generation {
                return Err(ErrorCode::StaleGeneration);
            }
            profile(&configuration, &current.2)?;
            if let Some(actor) = asserted_actor {
                match crate::control::forwarded_namespace(actor) {
                    Some(crate::control::ForwardedNamespace::Human) => {
                        let target = request.target.as_ref().ok_or(ErrorCode::PendingMismatch)?;
                        crate::approval::require_remote_approve(&tx, actor, target)?;
                    }
                    Some(crate::control::ForwardedNamespace::Agent) => {
                        return Err(ErrorCode::GrantDenied);
                    }
                    None => {}
                }
            }
            if matches!(request.deadline, Some(d) if d <= now) {
                return Err(ErrorCode::DeadlineExpired);
            }
            if args.expires_at <= now {
                return Err(ErrorCode::DeadlineExpired);
            }
            let confirmation = confirmation
                .as_ref()
                .ok_or(ErrorCode::ApprovalChannelRequired)?;
            confirmation.validate(&request, now)?;
            if args.operation_digest != args.approval_id
                || args.policy_revision != review.policy.to_string()
                || args.expires_at != review.expires / 1000
            {
                return Err(ErrorCode::PendingMismatch);
            }
            let allow = match args.decision {
                crate::protocol::Decision::AllowOnce => {
                    if args.option_id != "allow_once" {
                        return Err(ErrorCode::PendingMismatch);
                    }
                    true
                }
                crate::protocol::Decision::Deny => {
                    if !matches!(args.option_id.as_str(), "reject_once" | "@cancel") {
                        return Err(ErrorCode::PendingMismatch);
                    }
                    false
                }
                crate::protocol::Decision::Escalate => return Err(ErrorCode::MalformedFrame),
            };
            struct MsClock(i64);
            impl crate::control::WallClock for MsClock {
                fn now(&self) -> i64 {
                    self.0 / 1000
                }
                fn now_ms(&self) -> i64 {
                    self.0
                }
            }
            let (decider, audit_principal, asserted_actor_owned): (
                crate::approval::DecisionAuthority,
                String,
                Option<String>,
            ) = match &carrier {
                Some(crate::approval::ApprovalChannelCarrier::Session {
                    address,
                    pid,
                    start_time,
                }) => {
                    if !runtime_policy
                        .as_deref()
                        .is_some_and(|p| p.configuration.owner_trust)
                    {
                        return Err(ErrorCode::GrantDenied);
                    }
                    let (role, epoch) = resolve_role_holder_in_tx(
                        &tx,
                        &configuration,
                        address,
                        *pid,
                        start_time,
                        Some((target_session, target_generation)),
                    )?;
                    (
                        crate::approval::DecisionAuthority::Role {
                            door: crate::approval::DecisionDoor::ApprovalChannel,
                            role: role.clone(),
                            session: address.clone(),
                            epoch,
                        },
                        format!("role:{role}"),
                        Some(address.clone()),
                    )
                }
                _ => (
                    crate::approval::DecisionAuthority::ApprovalChannel {
                        door: crate::approval::DecisionDoor::ApprovalChannel,
                        carrier: carrier.clone(),
                    },
                    "approval-channel".to_owned(),
                    asserted_actor.map(str::to_owned),
                ),
            };
            // `decide_native_permission` receives `now` in whole seconds while `prepare` records
            // millisecond timestamps. If the decision falls in the same second as `prepare`, keep
            // `created_ms` so it is neither before `created_ms` nor ahead of `commit`'s clock.
            let base_ms = now.saturating_mul(1000);
            let now_ms = compaction::prepared_review_by_digest(&tx, &args.approval_id)?.map_or(
                base_ms,
                |r| {
                    let created = r.created_ms();
                    if created > base_ms && created < base_ms.saturating_add(1000) {
                        created
                    } else {
                        base_ms
                    }
                },
            );
            compaction::decide_in_tx(&tx, &args.approval_id, &decider, allow, &MsClock(now_ms))?;
            let reply = ControlReply {
                request_id: request.request_id.clone(),
                replayed: false,
                historical: false,
                dispatch: None,
                lead_address: None,
                initial_message_id: None,
                decision: Some(args.clone()),
                pre_launch_failure: None,
                status: None,
                result: None,
                reconnect: None,
                turn_budget_refusal: None,
                list: None,
                events: None,
                handoff_receipt: None,
                choice: None,
                receipt: OperationReceipt {
                    request_id: request.request_id.clone(),
                    target: request.target.clone(),
                    authorization: Authorization::Allowed {
                        policy_revision: configuration.revision.to_string(),
                    },
                    admission: Admission::Durable {
                        admission_id: format!("decision-{}", args.approval_id),
                        generation: target_generation,
                    },
                    submission: Submission::NotAttempted,
                    observed_effect: ObservedEffect::NotObserved,
                },
            };
            tx.execute(
                "INSERT INTO requests VALUES(?1,?2,?3,?4,?5)",
                params![
                    audit_principal,
                    request.request_id,
                    input,
                    fingerprint(&audit_principal, &input, &args.operation_digest),
                    serde_json::to_string(&reply).map_err(storage)?
                ],
            )
            .map_err(metadata_error)?;
            audit_with_actor(
                &tx,
                &audit_principal,
                &request.request_id,
                "compaction_decision_recorded",
                now,
                asserted_actor_owned.as_deref(),
            )?;
            tx.commit().map_err(metadata_error)?;
            return Ok(reply);
        }
        let Some(Target::Turn {
            session_id,
            generation,
            turn_id,
        }) = &request.target
        else {
            return Err(ErrorCode::PendingMismatch);
        };
        let configuration = config(&tx)?;
        let current = session(&tx, session_id)?;
        if current.0 != *generation {
            return Err(ErrorCode::StaleGeneration);
        }
        if current.1.as_deref() != Some(turn_id) {
            return Err(ErrorCode::StaleTurn);
        }
        profile(&configuration, &current.2)?;
        if let Some(actor) = asserted_actor {
            match crate::control::forwarded_namespace(actor) {
                Some(crate::control::ForwardedNamespace::Human) => {
                    let target = request.target.as_ref().ok_or(ErrorCode::PendingMismatch)?;
                    crate::approval::require_remote_approve(&tx, actor, target)?;
                }
                Some(crate::control::ForwardedNamespace::Agent) => {
                    return Err(ErrorCode::GrantDenied);
                }
                None => {}
            }
        }
        let (decider, actor_owned, asserted_actor_owned): (
            crate::approval::DecisionAuthority,
            String,
            Option<String>,
        ) = match &carrier {
            Some(crate::approval::ApprovalChannelCarrier::Session {
                address,
                pid,
                start_time,
            }) => {
                if !runtime_policy
                    .as_deref()
                    .is_some_and(|p| p.configuration.owner_trust)
                {
                    return Err(ErrorCode::GrantDenied);
                }
                let (role, epoch) = resolve_role_holder_in_tx(
                    &tx,
                    &configuration,
                    address,
                    *pid,
                    start_time,
                    Some((session_id, *generation)),
                )?;
                (
                    crate::approval::DecisionAuthority::Role {
                        door: crate::approval::DecisionDoor::ApprovalChannel,
                        role: role.clone(),
                        session: address.clone(),
                        epoch,
                    },
                    format!("role:{role}"),
                    Some(address.clone()),
                )
            }
            _ => (
                crate::approval::DecisionAuthority::ApprovalChannel {
                    door: crate::approval::DecisionDoor::ApprovalChannel,
                    carrier: carrier.clone(),
                },
                "approval-channel".to_owned(),
                asserted_actor.map(str::to_owned),
            ),
        };
        let (decision, native, at) = record_approval_decision(
            &tx,
            &configuration,
            &request,
            args,
            ApprovalDecisionContext {
                session_id,
                generation: *generation,
                turn_id,
                decider,
                authority: crate::approval::DecisionCallAuthority::ApprovalChannel(
                    confirmation.as_ref(),
                ),
                actor: &actor_owned,
                carrier: carrier.as_ref(),
                asserted_actor: asserted_actor_owned.as_deref(),
            },
            clock,
            runtime_policy.as_deref(),
        )?;
        let reply = ControlReply {
            request_id: request.request_id.clone(),
            replayed: false,
            historical: false,
            dispatch: None,
            lead_address: None,
            initial_message_id: None,
            decision: Some(decision),
            pre_launch_failure: None,
            status: None,
            result: None,
            reconnect: None,
            turn_budget_refusal: None,
            list: None,
            events: None,
            handoff_receipt: None,
            choice: None,
            receipt: OperationReceipt {
                request_id: request.request_id.clone(),
                target: request.target.clone(),
                authorization: Authorization::Allowed {
                    policy_revision: configuration.revision.to_string(),
                },
                admission: Admission::Durable {
                    admission_id: format!("decision-{}", args.approval_id),
                    generation: *generation,
                },
                submission: Submission::NotAttempted,
                observed_effect: ObservedEffect::NotObserved,
            },
        };
        tx.execute(
            "INSERT INTO requests VALUES(?1,?2,?3,?4,?5)",
            params![
                &actor_owned,
                request.request_id,
                input,
                fingerprint(&actor_owned, &input, &args.operation_digest),
                serde_json::to_string(&reply).map_err(storage)?
            ],
        )
        .map_err(metadata_error)?;
        audit_with_actor(
            &tx,
            &actor_owned,
            &request.request_id,
            if native {
                "native_pending_decision_consumed"
            } else {
                "fake_pending_decision_consumed"
            },
            at,
            asserted_actor_owned.as_deref(),
        )?;
        tx.commit().map_err(metadata_error)?;
        Ok(reply)
    }

    pub(crate) fn list_attested(
        &mut self,
        principal: &str,
        request_id: &str,
        args: &crate::protocol::ListArgs,
        now: i64,
    ) -> Result<ControlReply, ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(metadata_error)?;
        let configuration = config(&tx)?;
        let can_dispatch_team = |team_id: &str| {
            configuration.grants.iter().any(|g| {
                g.principal == principal
                    && g.verb == crate::protocol::Verb::Dispatch
                    && matches!(&g.target, crate::auth::GrantTarget::Team { team_id: t } if t == team_id)
            })
        };
        let mut stmt = tx
            .prepare("SELECT id, team_id FROM sessions ORDER BY rowid DESC")
            .map_err(metadata_error)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(metadata_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(metadata_error)?;
        let mut sessions = Vec::new();
        let mut truncated = false;
        let limit = usize::from(args.max_sessions);
        for (session_id, team_id) in rows {
            let Ok(current) = session(&tx, &session_id) else {
                continue;
            };
            if profile(&configuration, &current.2).is_err() {
                continue;
            }
            let target = Target::Execution {
                session_id: session_id.clone(),
                generation: current.0,
            };
            if !has_current_grant(
                &tx,
                &configuration,
                principal,
                crate::protocol::Verb::Status,
                &target,
            )? {
                continue;
            }
            if sessions.len() >= limit {
                truncated = true;
                break;
            }
            let (mut status, _) = crate::execution::journal_reports(
                &tx,
                &Target::Session {
                    session_id: session_id.clone(),
                },
                now,
            )?;
            // The profile label belongs to the direct Status and Result replies.
            status.trust_profile = None;
            let pre_launch_failure = crate::execution::pre_launch_failure(&tx, &session_id)?;
            let resolved_raw: String = tx
                .query_row(
                    "SELECT resolved FROM admissions WHERE session_id=?1 AND verb='\"dispatch\"' ORDER BY id DESC LIMIT 1",
                    [&session_id],
                    |r| r.get(0),
                )
                .map_err(metadata_error)?;
            let resolved: crate::capability::ResolvedDispatch =
                serde_json::from_str(&resolved_raw).map_err(storage)?;
            sessions.push(crate::protocol::SessionSummary {
                team_id,
                backend: resolved.environment.backend.multiplexer_kind(),
                harness: resolved.harness,
                repo_identity: resolved.workspace.repo_identity,
                base_revision: resolved.workspace.base_revision,
                status,
                pre_launch_failure,
            });
        }
        let templates = configuration
            .defaults
            .iter()
            .filter(|d| can_dispatch_team(&d.team_id))
            .filter_map(|d| profile(&configuration, &d.profile_id).ok().map(|p| (d, p)))
            .map(|(d, p)| {
                Ok(crate::protocol::TemplateSummary {
                    team_id: d.team_id.clone(),
                    backend: d.resolved.environment.backend.multiplexer_kind(),
                    harness: d.resolved.harness.clone(),
                    model: d.resolved.model.clone(),
                    repo_identity: d.resolved.workspace.repo_identity.clone(),
                    base_revision: d.resolved.workspace.base_revision.clone(),
                    profile_mode: d.resolved.profile.mode,
                    profile_id: p.id.clone(),
                    policy_revision: configuration.revision.to_string(),
                    template_identity: template_identity(configuration.revision, d, p)?,
                })
            })
            .collect::<Result<Vec<_>, ErrorCode>>()?;
        Ok(ControlReply {
            request_id: request_id.to_owned(),
            replayed: false,
            historical: false,
            receipt: OperationReceipt {
                request_id: request_id.to_owned(),
                target: None,
                authorization: Authorization::Allowed {
                    policy_revision: configuration.revision.to_string(),
                },
                admission: Admission::NotAdmitted,
                submission: Submission::NotAttempted,
                observed_effect: ObservedEffect::NotObserved,
            },
            dispatch: None,
            lead_address: None,
            initial_message_id: None,
            decision: None,
            pre_launch_failure: None,
            status: None,
            result: None,
            reconnect: None,
            turn_budget_refusal: None,
            events: None,
            handoff_receipt: None,
            choice: None,
            list: Some(crate::protocol::ListReport {
                observed_at: now,
                truncated,
                sessions,
                templates,
            }),
        })
    }
}

struct ApprovalDecisionContext<'a> {
    session_id: &'a str,
    generation: u64,
    turn_id: &'a str,
    decider: crate::approval::DecisionAuthority,
    authority: crate::approval::DecisionCallAuthority<'a>,
    actor: &'a str,
    /// The Mission Control carrier that delivered an approval-channel decision, kept on the decision record.
    carrier: Option<&'a crate::approval::ApprovalChannelCarrier>,
    /// The carrier's asserted actor, audited beside the approval channel principal.
    asserted_actor: Option<&'a str>,
}

fn record_approval_decision(
    tx: &Transaction<'_>,
    configuration: &OwnerConfig,
    request: &ControlRequest,
    args: &crate::protocol::ApproveArgs,
    ctx: ApprovalDecisionContext<'_>,
    clock: &dyn Fn() -> Result<i64, ErrorCode>,
    runtime_policy: Option<&crate::runtime_policy::RuntimePolicy>,
) -> Result<(crate::protocol::ApproveArgs, bool, i64), ErrorCode> {
    let ApprovalDecisionContext {
        session_id,
        generation,
        turn_id,
        decider,
        authority,
        actor,
        carrier,
        asserted_actor,
    } = ctx;
    let now = clock()?;
    if request.deadline.is_some_and(|d| d <= now) || args.expires_at <= now {
        return Err(ErrorCode::DeadlineExpired);
    }
    let native = crate::approval::prepare_decision(
        tx,
        request,
        authority,
        clock,
        runtime_policy,
        crate::approval::DecisionPhase::ApprovalChannel,
    )?;
    let pending: Option<PendingRecord> = tx
        .query_row(
            "SELECT session_id,generation,turn_id,operation_digest,policy_revision,expires_at,option_id,consumed FROM approvals WHERE id=?1",
            [&args.approval_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(metadata_error)?;
    let p = pending.ok_or(ErrorCode::PendingMismatch)?;
    if p.7 {
        return Err(ErrorCode::AlreadyConsumed);
    }
    if p.0 != *session_id
        || p.1 != sql_u64(generation)?
        || p.2 != *turn_id
        || p.3 != args.operation_digest
        || p.4 != args.policy_revision
        || p.4 != configuration.revision.to_string()
        || p.5 != args.expires_at
        || p.6 != args.option_id
    {
        return Err(ErrorCode::PendingMismatch);
    }
    let at = clock()?;
    if request.deadline.is_some_and(|deadline| deadline <= at) || args.expires_at <= at {
        return Err(ErrorCode::DeadlineExpired);
    }
    if native {
        crate::approval::prepare_decision(
            tx,
            request,
            authority,
            clock,
            runtime_policy,
            crate::approval::DecisionPhase::ApprovalChannel,
        )?;
    }
    tx.execute(
        "UPDATE approvals SET consumed=1 WHERE id=?1",
        [&args.approval_id],
    )
    .map_err(metadata_error)?;
    if native {
        let changed = tx
            .execute(
                "UPDATE native_pending SET state='decision_recorded' WHERE approval_id=?1 AND state='pending'",
                [&args.approval_id],
            )
            .map_err(metadata_error)?;
        if changed != 1 {
            return Err(ErrorCode::AlreadyConsumed);
        }
    }
    let payload = if native {
        match authority {
            crate::approval::DecisionCallAuthority::ApprovalChannel(confirmation) => {
                serde_json::to_string(&crate::approval::ApprovalChannelDecisionCall {
                    request: request.clone(),
                    confirmation: confirmation
                        .cloned()
                        .ok_or(ErrorCode::ApprovalChannelRequired)?,
                    carrier: carrier.cloned(),
                })
                .map_err(storage)?
            }
            crate::approval::DecisionCallAuthority::Agent(auth) => {
                serde_json::to_string(&crate::approval::AgentDecisionCall {
                    request: request.clone(),
                    authorization: auth.clone(),
                })
                .map_err(storage)?
            }
        }
    } else {
        serde_json::to_string(request).map_err(storage)?
    };
    let stored_decider = match &decider {
        crate::approval::DecisionAuthority::Role { session, .. } => {
            // Store an r19-readable Agent decider in `decisions` (with inert attestor_epoch)
            // and keep `(role, session, epoch)` in `role_decisions` so r19 rollbacks can read `decisions`.
            crate::approval::DecisionAuthority::Agent {
                door: crate::approval::DecisionDoor::ApprovalChannel,
                principal: format!("agent:{session}"),
                attestor_epoch: String::new(),
            }
        }
        other => other.clone(),
    };
    tx.execute(
        "INSERT OR REPLACE INTO decisions VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            args.approval_id,
            request.request_id,
            session_id,
            sql_u64(generation)?,
            turn_id,
            serde_json::to_string(&args.decision).map_err(storage)?,
            payload,
            serde_json::to_string(&stored_decider).map_err(storage)?
        ],
    )
    .map_err(storage)?;
    if let crate::approval::DecisionAuthority::Role {
        role,
        session,
        epoch,
        ..
    } = &decider
    {
        tx.execute(
            "INSERT OR REPLACE INTO role_decisions(approval_id,role,session_address,epoch) VALUES(?1,?2,?3,?4)",
            params![args.approval_id, role, session, sql_u64(*epoch)?],
        )
        .map_err(storage)?;
    } else {
        tx.execute(
            "DELETE FROM role_decisions WHERE approval_id=?1",
            [&args.approval_id],
        )
        .map_err(storage)?;
    }
    match authority {
        crate::approval::DecisionCallAuthority::ApprovalChannel(_) => audit_with_actor(
            tx,
            actor,
            &args.approval_id,
            "native_decision_recorded",
            at,
            asserted_actor,
        )?,
        crate::approval::DecisionCallAuthority::Agent(_) => {
            audit(tx, actor, &args.approval_id, "native_decision_recorded", at)?
        }
    }
    Ok((args.clone(), native, at))
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone)]
pub(crate) struct ProcStat {
    pub(crate) ppid: u32,
    pub(crate) pgrp: i64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) starttime: Option<String>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcStatError {
    NotFound,
    Unreadable,
}

#[cfg(target_os = "linux")]
pub(crate) fn read_proc_stat(pid: u32) -> Result<ProcStat, ProcStatError> {
    let proc_root = std::path::Path::new("/proc");
    read_proc_stat_with(proc_root, pid, || {
        xmsg::process_identity::is_live_owned_pid(proc_root, pid)
    })
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_proc_stat_with(
    proc_root: &Path,
    pid: u32,
    ours: impl Fn() -> bool,
) -> Result<ProcStat, ProcStatError> {
    if pid == 0 {
        return Err(ProcStatError::NotFound);
    }
    let path = proc_root.join(pid.to_string()).join("stat");
    let raw = xmsg::process_identity::read_through_exec(
        std::time::Duration::from_millis(500),
        || std::fs::read_to_string(&path),
        &ours,
    )
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound && !ours() {
            ProcStatError::NotFound
        } else {
            ProcStatError::Unreadable
        }
    })?;
    let (_, rest) = raw.rsplit_once(") ").ok_or(ProcStatError::Unreadable)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    if fields.len() <= 2 {
        return Err(ProcStatError::Unreadable);
    }
    Ok(ProcStat {
        ppid: fields[1].parse().map_err(|_| ProcStatError::Unreadable)?,
        pgrp: fields[2].parse().map_err(|_| ProcStatError::Unreadable)?,
        starttime: fields.get(19).map(|s| (*s).to_owned()),
    })
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn pid_in_execution_lineage_with(
    caller_pid: u32,
    exec_pid: u32,
    mut stat_fn: impl FnMut(u32) -> Result<ProcStat, ProcStatError>,
) -> Result<bool, ErrorCode> {
    let exec_stat = stat_fn(exec_pid).map_err(|_| ErrorCode::AttestationUnavailable)?;
    let caller_stat = stat_fn(caller_pid).map_err(|_| ErrorCode::AttestationUnavailable)?;
    if caller_pid == exec_pid || (exec_stat.pgrp > 0 && caller_stat.pgrp == exec_stat.pgrp) {
        return Ok(true);
    }
    let mut cur = caller_stat.ppid;
    for _ in 0..256 {
        if cur <= 1 {
            break;
        }
        if cur == exec_pid {
            return Ok(true);
        }
        let cur_stat = match stat_fn(cur) {
            Ok(stat) => stat,
            Err(ProcStatError::NotFound) => break,
            Err(ProcStatError::Unreadable) => return Err(ErrorCode::AttestationUnavailable),
        };
        if cur_stat.ppid == cur {
            break;
        }
        cur = cur_stat.ppid;
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
fn pid_in_execution_lineage(caller_pid: u32, exec_pid: u32) -> Result<bool, ErrorCode> {
    pid_in_execution_lineage_with(caller_pid, exec_pid, read_proc_stat)
}

fn same_lineage(
    tx: &Transaction<'_>,
    session_id: &str,
    generation: u64,
    principal: &str,
    caller_pid: Option<u32>,
    matched: Option<(u32, &str)>,
) -> Result<bool, ErrorCode> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (tx, session_id, generation, principal, caller_pid, matched);
        Err(ErrorCode::AttestationUnavailable)
    }
    #[cfg(target_os = "linux")]
    {
        let mut stmt = tx
            .prepare("SELECT address FROM bus_addresses WHERE session_id=?1")
            .map_err(metadata_error)?;
        let addresses: Vec<String> = stmt
            .query_map([session_id], |r| r.get(0))
            .map_err(metadata_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(metadata_error)?;
        if addresses.is_empty() {
            return Err(ErrorCode::AttestationUnavailable);
        }
        if addresses
            .iter()
            .any(|addr| principal == addr || principal.starts_with(&format!("{addr}/")))
        {
            return Ok(true);
        }
        let gen_i64 = sql_u64(generation)?;
        let mut exec_stmt = tx
            .prepare("SELECT diagnostic_pid FROM executions WHERE session_id=?1 AND generation=?2 AND diagnostic_pid IS NOT NULL")
            .map_err(metadata_error)?;
        let exec_pids: Vec<i64> = exec_stmt
            .query_map(params![session_id, gen_i64], |r| r.get(0))
            .map_err(metadata_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(metadata_error)?;
        if !exec_pids.is_empty() {
            let pid = caller_pid.ok_or(ErrorCode::AttestationUnavailable)?;
            for raw_pid in &exec_pids {
                let exec_pid =
                    u32::try_from(*raw_pid).map_err(|_| ErrorCode::AttestationUnavailable)?;
                if pid_in_execution_lineage(pid, exec_pid)? {
                    return Ok(true);
                }
            }
            if let Some((matched_pid, matched_start)) = matched {
                if matched_pid > 0 && !matched_start.is_empty() {
                    match read_proc_stat(matched_pid) {
                        Ok(stat) if stat.starttime.as_deref() == Some(matched_start) => {
                            for raw_pid in &exec_pids {
                                let exec_pid = u32::try_from(*raw_pid)
                                    .map_err(|_| ErrorCode::AttestationUnavailable)?;
                                if pid_in_execution_lineage(matched_pid, exec_pid)? {
                                    return Ok(true);
                                }
                            }
                        }
                        Ok(_) | Err(ProcStatError::NotFound) => {}
                        Err(ProcStatError::Unreadable) => {
                            return Err(ErrorCode::AttestationUnavailable);
                        }
                    }
                }
            }
        }
        Ok(false)
    }
}
pub(crate) fn runtime_disabled(db: &Connection) -> Result<bool, ErrorCode> {
    db.query_row(
        "SELECT disabled FROM runtime_control WHERE singleton=1",
        [],
        |r| r.get(0),
    )
    .map_err(metadata_error)
}

/// Whether the session's dispatch selected a multiplexer environment; a session with no
/// recorded dispatch did not.
pub(crate) fn multiplexer_session(db: &Connection, session: &str) -> Result<bool, ErrorCode> {
    let raw: Option<String> = db
        .query_row(
            "SELECT resolved FROM admissions WHERE session_id=?1 AND verb='\"dispatch\"' ORDER BY id DESC LIMIT 1",
            [session],
            |r| r.get(0),
        )
        .optional()
        .map_err(metadata_error)?;
    let Some(raw) = raw else {
        return Ok(false);
    };
    let resolved: crate::capability::ResolvedDispatch =
        serde_json::from_str(&raw).map_err(storage)?;
    Ok(matches!(
        resolved.environment.backend,
        crate::protocol::EnvironmentBackend::Multiplexer { .. }
    ))
}

pub(crate) fn resolved_for_target(
    db: &Connection,
    target: &Target,
) -> Result<crate::capability::ResolvedDispatch, ErrorCode> {
    let session = match target {
        Target::Session { session_id }
        | Target::Execution { session_id, .. }
        | Target::Turn { session_id, .. } => session_id,
        _ => return Err(ErrorCode::UnknownTarget),
    };
    let raw: String = db.query_row("SELECT resolved FROM admissions WHERE session_id=?1 AND verb='\"dispatch\"' ORDER BY id DESC LIMIT 1", [session], |r| r.get(0))
        .optional().map_err(metadata_error)?.ok_or(ErrorCode::UnknownTarget)?;
    serde_json::from_str(&raw).map_err(storage)
}

pub(crate) fn has_current_grant(
    tx: &Transaction<'_>,
    configuration: &OwnerConfig,
    principal: &str,
    verb: crate::protocol::Verb,
    target: &Target,
) -> Result<bool, ErrorCode> {
    if let Some(lead) = principal.strip_prefix(crate::control::AGENT_PRINCIPAL_PREFIX) {
        match (&verb, target) {
            (Verb::Dispatch, Target::Team { .. }) => {}
            (
                Verb::Stop | Verb::Status,
                Target::Execution {
                    session_id,
                    generation,
                },
            ) => {
                let bound: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM stall_lead_bindings WHERE session_id=?1 AND generation=?2 AND address=?3)",
                    params![session_id, sql_u64(*generation)?, lead],
                    |row| row.get(0),
                ).map_err(metadata_error)?;
                if !bound {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    if verb == Verb::Approve && crate::control::forwarded_namespace(principal).is_none() {
        return Ok(configuration.approval.as_ref().is_some_and(|p| {
            p.approvers.iter().any(|s| {
                matches!(
                    s,
                    crate::approval::ApproverSelector::Agent { principal: ap } if ap == principal
                )
            })
        }));
    }
    if configuration
        .grants
        .iter()
        .any(|g| g.principal == principal && g.verb == verb && g.target.matches(target))
    {
        return Ok(true);
    }
    if verb == crate::protocol::Verb::Approve {
        return Ok(false);
    }
    let (session_id, generation) = match target {
        Target::Execution {
            session_id,
            generation,
        }
        | Target::Turn {
            session_id,
            generation,
            ..
        } => (session_id, *generation),
        _ => return Ok(false),
    };
    let mut query = tx.prepare("SELECT d.principal,d.generation,d.team_id,d.profile_id FROM session_delegations d JOIN sessions s ON s.id=d.session_id WHERE d.session_id=?1 AND d.verb=?2 AND s.team_id=d.team_id AND s.profile_id=d.profile_id").map_err(metadata_error)?;
    let rows = query
        .query_map(
            params![session_id, serde_json::to_string(&verb).map_err(storage)?],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        )
        .map_err(storage)?;
    for row in rows {
        let (holder, delegated_generation, team, profile) = row.map_err(storage)?;
        if holder == principal
            && delegated_generation == sql_u64(generation)?
            && configuration.grants.iter().any(|g| {
                g.principal == holder
                    && g.verb == crate::protocol::Verb::Dispatch
                    && g.target.matches(&Target::Team {
                        team_id: team.clone(),
                    })
            })
            && configuration.defaults.iter().any(|d| {
                d.team_id == team && d.profile_id == profile && d.lifecycle_verbs.contains(&verb)
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn config(tx: &rusqlite::Connection) -> Result<OwnerConfig, ErrorCode> {
    let body: String = tx
        .query_row(
            "SELECT body FROM configuration WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(metadata_error)?;
    serde_json::from_str(&body).map_err(storage)
}
fn replay_stored(
    tx: &Transaction<'_>,
    principal: &str,
    id: &str,
) -> Result<Option<(String, ControlReply)>, ErrorCode> {
    let row: Option<(String, String)> = tx
        .query_row(
            "SELECT input_digest,reply FROM requests WHERE principal=?1 AND request_id=?2",
            params![principal, id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(metadata_error)?;
    match row {
        None => Ok(None),
        Some((prior, body)) => {
            let mut reply: ControlReply = serde_json::from_str(&body).map_err(storage)?;
            let native: Option<String> = tx.query_row(
                "SELECT n.state FROM admissions a JOIN native_operations n ON n.admission_id=a.id
                 WHERE a.principal=?1 AND a.request_id=?2",
                params![principal, id], |row| row.get(0),
            ).optional().map_err(metadata_error)?;
            match native.as_deref() {
                Some("not_written") => reply.receipt.submission = Submission::NotWritten,
                Some("unknown") => reply.receipt.submission = Submission::Unknown,
                _ => {}
            }
            let reconnect:Option<String>=tx.query_row("SELECT n.command FROM admissions a JOIN native_operations n ON n.admission_id=a.id WHERE a.principal=?1 AND a.request_id=?2 AND a.verb='\"resume\"' AND n.state IN('reconnected','reconnect_unknown')",params![principal,id],|r|r.get(0)).optional().map_err(metadata_error)?;
            if let Some(raw) = reconnect {
                reply.reconnect = Some(serde_json::from_str(&raw).map_err(storage)?);
            }
            let refusal: Option<String> = tx.query_row(
                "SELECT n.command FROM admissions a JOIN native_operations n ON a.id=n.admission_id
                 WHERE a.principal=?1 AND a.request_id=?2 AND n.state='turn_budget_refused'",
                params![principal, id], |row| row.get(0),
            ).optional().map_err(metadata_error)?;
            if let Some(raw) = refusal {
                reply.turn_budget_refusal = Some(serde_json::from_str(&raw).map_err(storage)?);
            }
            if let Some(dispatch) = &reply.dispatch {
                reply.pre_launch_failure =
                    crate::execution::pre_launch_failure(tx, &dispatch.session_id)?;
            }
            reply.replayed = true;
            reply.historical = true;
            Ok(Some((prior, reply)))
        }
    }
}
pub(crate) fn replay(
    tx: &Transaction<'_>,
    principal: &str,
    id: &str,
    input: &str,
) -> Result<Option<ControlReply>, ErrorCode> {
    match replay_stored(tx, principal, id)? {
        None => Ok(None),
        Some((prior, reply)) => {
            if prior != input {
                return Err(ErrorCode::RequestConflict);
            }
            Ok(Some(reply))
        }
    }
}
/// Seeds the journal's control copy from the configuration file, adopts the file at a higher
/// revision, and refuses to open on any other difference, so a stale copy is never used silently.
fn reconcile_control(db: &mut Connection, file: &OwnerConfig) -> Result<(), ErrorCode> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)?;
    let body = serde_json::to_string(file).map_err(storage)?;
    let stored: Option<(i64, String)> = tx
        .query_row(
            "SELECT revision,body FROM configuration WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(metadata_error)?;
    match stored {
        None => {
            tx.execute(
                "INSERT INTO configuration VALUES(1,?1,?2)",
                params![sql_u64(file.revision)?, body],
            )
            .map_err(metadata_error)?;
        }
        Some((revision, stored)) => {
            let revision = u64::try_from(revision).map_err(storage)?;
            let stored: serde_json::Value = serde_json::from_str(&stored).map_err(storage)?;
            if let Some(message) = control_conflict(revision, &stored, file)? {
                eprintln!("{message}");
                return Err(ErrorCode::InvalidConfiguration);
            }
            if file.revision > revision {
                tx.execute(
                    "UPDATE configuration SET revision=?1,body=?2 WHERE singleton=1",
                    params![sql_u64(file.revision)?, body],
                )
                .map_err(metadata_error)?;
                prune_removed_roles(&tx, file)?;
                audit(
                    &tx,
                    "owner-config",
                    &format!("configuration-file-revision-{}", file.revision),
                    "policy_changed",
                    crate::runtime_process::unix_now()?,
                )?;
            }
        }
    }
    tx.commit().map_err(metadata_error)
}

/// The start-time refusal for a configuration file whose control section disagrees with the
/// journal's stored copy: a different body at the same revision, or an older revision.
pub(crate) fn control_conflict(
    stored_revision: u64,
    stored: &serde_json::Value,
    file: &OwnerConfig,
) -> Result<Option<String>, ErrorCode> {
    // Read the stored copy through the current type, so a field added with a default since it was
    // written does not count as a change.
    let stored_config: OwnerConfig = serde_json::from_value(stored.clone()).map_err(storage)?;
    let stored = serde_json::to_value(&stored_config).map_err(storage)?;
    let file_value = serde_json::to_value(file).map_err(storage)?;
    if file.revision < stored_revision {
        return Ok(Some(format!(
            "control revision {} in the configuration file is older than the journal's control revision {stored_revision}; refusing to roll the journal back. Carry any runtime admin change (such as a revoked profile, enabled: false) into the file, then set control.revision to {} or higher to adopt it",
            file.revision,
            stored_revision + 1
        )));
    }
    if file.revision > stored_revision {
        // Adoption never re-enables a profile revoked in the journal unless the file re-issues it.
        for revoked in stored_config.profiles.iter().filter(|p| !p.enabled) {
            if file
                .profiles
                .iter()
                .any(|p| p.id == revoked.id && p.enabled && p.revision == revoked.revision)
            {
                return Ok(Some(format!(
                    "profile {} is revoked in the journal but enabled in the configuration file at the same profile revision {}; set enabled: false for it in the file to keep it revoked, or bump that profile's revision to re-enable it deliberately",
                    revoked.id, revoked.revision
                )));
            }
        }
        return Ok(None);
    }
    if file_value == stored {
        return Ok(None);
    }
    let changed: Vec<&str> = file_value
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, value)| stored.get(key.as_str()) != Some(value))
        .map(|(key, _)| key.as_str())
        .collect();
    Ok(Some(format!(
        "control in the configuration file differs from the journal's stored copy at the same revision {stored_revision} (changed: {}); bump control.revision to {} to adopt the file, or apply the change with the ReplacePolicy admin command",
        changed.join(", "),
        stored_revision + 1
    )))
}

pub(crate) fn audit(
    tx: &Transaction<'_>,
    principal: &str,
    id: &str,
    event: &str,
    now: i64,
) -> Result<(), ErrorCode> {
    tx.execute(
        "INSERT INTO audit(principal,request_id,event,at) VALUES(?1,?2,?3,?4)",
        params![principal, id, event, now],
    )
    .map_err(metadata_error)?;
    Ok(())
}
#[allow(dead_code)]
fn approval_audit(
    tx: &Transaction<'_>,
    carrier_asserted_actor: Option<&str>,
    id: &str,
    event: &str,
    now: i64,
) -> Result<(), ErrorCode> {
    audit_with_actor(
        tx,
        "approval-channel",
        id,
        event,
        now,
        carrier_asserted_actor,
    )
}

pub(crate) fn audit_with_actor(
    tx: &Transaction<'_>,
    principal: &str,
    id: &str,
    event: &str,
    now: i64,
    carrier_asserted_actor: Option<&str>,
) -> Result<(), ErrorCode> {
    tx.execute(
        "INSERT INTO audit(principal,request_id,event,at,carrier_asserted_actor)
         VALUES(?1,?2,?3,?4,?5)",
        params![principal, id, event, now, carrier_asserted_actor],
    )
    .map_err(metadata_error)?;
    Ok(())
}

pub(crate) fn prune_removed_roles(
    tx: &Transaction<'_>,
    configuration: &OwnerConfig,
) -> Result<(), ErrorCode> {
    let active_roles: Vec<&str> = configuration
        .approval
        .as_ref()
        .map(|p| {
            p.approvers
                .iter()
                .filter_map(|s| match s {
                    crate::approval::ApproverSelector::Role { name } => Some(name.as_str()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let mut stmt = tx
        .prepare("SELECT role FROM role_holders")
        .map_err(metadata_error)?;
    let existing: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .map_err(metadata_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(metadata_error)?;
    for role in existing {
        if !active_roles.contains(&role.as_str()) {
            tx.execute("DELETE FROM role_holders WHERE role=?1", [&role])
                .map_err(metadata_error)?;
            tx.execute("DELETE FROM role_handovers WHERE role=?1", [&role])
                .map_err(metadata_error)?;
        }
    }
    let mut hstmt = tx
        .prepare("SELECT role FROM role_handovers")
        .map_err(metadata_error)?;
    let pending: Vec<String> = hstmt
        .query_map([], |r| r.get(0))
        .map_err(metadata_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(metadata_error)?;
    for role in pending {
        if !active_roles.contains(&role.as_str()) {
            tx.execute("DELETE FROM role_handovers WHERE role=?1", [&role])
                .map_err(metadata_error)?;
        }
    }
    Ok(())
}

pub(crate) fn verify_live_process(pid: u32, start_time: &str) -> Result<(), ErrorCode> {
    if pid == 0 || start_time.is_empty() {
        return Err(ErrorCode::AttestationUnavailable);
    }
    #[cfg(target_os = "linux")]
    {
        let stat = read_proc_stat(pid).map_err(|_| ErrorCode::AttestationUnavailable)?;
        if stat.starttime.as_deref() != Some(start_time) {
            return Err(ErrorCode::AttestationUnavailable);
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let actual =
            crate::supervisor::process_start(pid).ok_or(ErrorCode::AttestationUnavailable)?;
        if actual.to_string() != start_time {
            return Err(ErrorCode::AttestationUnavailable);
        }
        Ok(())
    }
}

pub(crate) fn verify_session_not_in_parked_lineage(
    tx: &Transaction<'_>,
    session_id: &str,
    generation: u64,
    caller_address: &str,
    caller_pid: u32,
    caller_start_time: &str,
) -> Result<(), ErrorCode> {
    verify_live_process(caller_pid, caller_start_time)?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (tx, session_id, generation, caller_address);
        Err(ErrorCode::AttestationUnavailable)
    }
    #[cfg(target_os = "linux")]
    {
        let mut stmt = tx
            .prepare("SELECT address FROM bus_addresses WHERE session_id=?1")
            .map_err(metadata_error)?;
        let addresses: Vec<String> = stmt
            .query_map([session_id], |r| r.get(0))
            .map_err(metadata_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(metadata_error)?;
        if addresses
            .iter()
            .any(|addr| caller_address == addr || caller_address.starts_with(&format!("{addr}/")))
        {
            return Err(ErrorCode::GrantDenied);
        }
        let gen_i64 = sql_u64(generation)?;
        let mut exec_pids: Vec<u32> = Vec::new();
        let mut diag_stmt = tx
            .prepare("SELECT diagnostic_pid FROM executions WHERE session_id=?1 AND generation=?2 AND diagnostic_pid IS NOT NULL")
            .map_err(metadata_error)?;
        for raw in diag_stmt
            .query_map(params![session_id, gen_i64], |r| r.get::<_, i64>(0))
            .map_err(metadata_error)?
        {
            let pid = u32::try_from(raw.map_err(metadata_error)?)
                .map_err(|_| ErrorCode::AttestationUnavailable)?;
            if pid > 0 && !exec_pids.contains(&pid) {
                exec_pids.push(pid);
            }
        }
        let mut attach_stmt = tx
            .prepare("SELECT record FROM execution_terminals WHERE session_id=?1 AND generation=?2")
            .map_err(metadata_error)?;
        for raw in attach_stmt
            .query_map(params![session_id, gen_i64], |r| r.get::<_, String>(0))
            .map_err(metadata_error)?
        {
            let raw = raw.map_err(metadata_error)?;
            if let Ok(attach) = serde_json::from_str::<crate::protocol::TerminalAttach>(&raw) {
                if attach.pid > 0 && !exec_pids.contains(&attach.pid) {
                    exec_pids.push(attach.pid);
                }
            }
        }
        let mut pub_stmt = tx
            .prepare("SELECT pid FROM public_launch_records WHERE session_id=?1 AND generation=?2")
            .map_err(metadata_error)?;
        for raw in pub_stmt
            .query_map(params![session_id, gen_i64], |r| r.get::<_, i64>(0))
            .map_err(metadata_error)?
        {
            let pid = u32::try_from(raw.map_err(metadata_error)?)
                .map_err(|_| ErrorCode::AttestationUnavailable)?;
            if pid > 0 && !exec_pids.contains(&pid) {
                exec_pids.push(pid);
            }
        }
        if exec_pids.is_empty() {
            return Err(ErrorCode::AttestationUnavailable);
        }
        for exec_pid in exec_pids {
            if pid_in_execution_lineage(caller_pid, exec_pid)? {
                return Err(ErrorCode::GrantDenied);
            }
        }
        Ok(())
    }
}

pub(crate) fn role_holder_in_tx(
    tx: &Transaction<'_>,
    role: &str,
) -> Result<Option<(String, u64)>, ErrorCode> {
    let row: Option<(String, i64)> = tx
        .query_row(
            "SELECT session_address,epoch FROM role_holders WHERE role=?1",
            [role],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(metadata_error)?;
    row.map(|(addr, epoch)| {
        let epoch = u64::try_from(epoch).map_err(storage)?;
        Ok((addr, epoch))
    })
    .transpose()
}

pub(crate) fn resolve_role_holder_in_tx(
    tx: &Transaction<'_>,
    configuration: &OwnerConfig,
    address: &str,
    pid: u32,
    start_time: &str,
    parked: Option<(&str, u64)>,
) -> Result<(String, u64), ErrorCode> {
    if !crate::approval::is_valid_main_session_address(address) {
        return Err(ErrorCode::MalformedFrame);
    }
    verify_live_process(pid, start_time)?;
    if let Some((session_id, generation)) = parked {
        verify_session_not_in_parked_lineage(tx, session_id, generation, address, pid, start_time)?;
    }
    let Some(policy) = configuration.approval.as_ref() else {
        return Err(ErrorCode::GrantDenied);
    };
    for selector in &policy.approvers {
        if let crate::approval::ApproverSelector::Role { name } = selector {
            if let Some((holder, epoch)) = role_holder_in_tx(tx, name)? {
                if holder == address {
                    return Ok((name.clone(), epoch));
                }
            }
        }
    }
    Err(ErrorCode::GrantDenied)
}

impl Journal {
    pub(crate) fn role_action(
        &mut self,
        call: crate::approval::ApprovalChannelRoleCall,
        now: i64,
    ) -> Result<serde_json::Value, ErrorCode> {
        let owner_trust = self
            .runtime_policy
            .as_deref()
            .is_some_and(|p| p.configuration.owner_trust);
        if !owner_trust {
            return Err(ErrorCode::GrantDenied);
        }
        let crate::approval::ApprovalChannelCarrier::Session {
            address,
            pid,
            start_time,
        } = &call.carrier
        else {
            return Err(ErrorCode::GrantDenied);
        };
        call.carrier.validate()?;
        verify_live_process(*pid, start_time)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(metadata_error)?;
        let configuration = config(&tx)?;
        let configured = configuration.approval.as_ref().is_some_and(|p| {
            p.approvers.iter().any(|s| {
                matches!(s, crate::approval::ApproverSelector::Role { name } if name == &call.role)
            })
        });
        if !configured {
            return Err(ErrorCode::GrantDenied);
        }
        let (holder, epoch) = role_holder_in_tx(&tx, &call.role)?.ok_or(ErrorCode::GrantDenied)?;
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Storage)?;
        let audit_id = format!("role-{}-{now}-{}", call.role, hex::encode(nonce));
        let principal = format!("role:{}", call.role);
        let reply = match call.operation {
            crate::approval::RoleOperation::Handover => {
                if holder != *address {
                    return Err(ErrorCode::GrantDenied);
                }
                let successor = call.successor.as_deref().ok_or(ErrorCode::MalformedFrame)?;
                if !crate::approval::is_valid_main_session_address(successor)
                    || successor == address
                {
                    return Err(ErrorCode::MalformedFrame);
                }
                tx.execute(
                    "INSERT OR REPLACE INTO role_handovers(role,from_session,from_epoch,to_session,initiated_at)
                     VALUES(?1,?2,?3,?4,?5)",
                    params![call.role, address, sql_u64(epoch)?, successor, now],
                )
                .map_err(metadata_error)?;
                let actor = format!("{address}->{successor}");
                audit_with_actor(
                    &tx,
                    &principal,
                    &audit_id,
                    "role_handover_initiated",
                    now,
                    Some(&actor),
                )?;
                serde_json::json!({
                    "role": call.role,
                    "holder": address,
                    "epoch": epoch,
                    "successor": successor,
                    "state": "pending",
                })
            }
            crate::approval::RoleOperation::Withdraw => {
                if holder != *address {
                    return Err(ErrorCode::GrantDenied);
                }
                tx.execute("DELETE FROM role_handovers WHERE role=?1", [&call.role])
                    .map_err(metadata_error)?;
                audit_with_actor(
                    &tx,
                    &principal,
                    &audit_id,
                    "role_handover_withdrawn",
                    now,
                    Some(address),
                )?;
                serde_json::json!({
                    "role": call.role,
                    "holder": address,
                    "epoch": epoch,
                    "state": "withdrawn",
                })
            }
            crate::approval::RoleOperation::Accept => {
                let pending: Option<(String, i64, String)> = tx
                    .query_row(
                        "SELECT from_session,from_epoch,to_session FROM role_handovers WHERE role=?1",
                        [&call.role],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()
                    .map_err(metadata_error)?;
                let Some((from_session, from_epoch, to_session)) = pending else {
                    return Err(ErrorCode::PendingMismatch);
                };
                let from_epoch = u64::try_from(from_epoch).map_err(storage)?;
                if holder != from_session || epoch != from_epoch || to_session != *address {
                    return Err(ErrorCode::GrantDenied);
                }
                let next_epoch = epoch + 1;
                tx.execute(
                    "UPDATE role_holders SET session_address=?1,epoch=?2,updated_at=?3 WHERE role=?4",
                    params![address, sql_u64(next_epoch)?, now, call.role],
                )
                .map_err(metadata_error)?;
                tx.execute("DELETE FROM role_handovers WHERE role=?1", [&call.role])
                    .map_err(metadata_error)?;
                let actor = format!("{from_session}->{address}");
                audit_with_actor(
                    &tx,
                    &principal,
                    &audit_id,
                    "role_handover_accepted",
                    now,
                    Some(&actor),
                )?;
                serde_json::json!({
                    "role": call.role,
                    "previous_holder": from_session,
                    "holder": address,
                    "epoch": next_epoch,
                    "state": "accepted",
                })
            }
        };
        tx.commit().map_err(metadata_error)?;
        Ok(reply)
    }
}

pub(crate) fn session(
    tx: &Transaction<'_>,
    id: &str,
) -> Result<(u64, Option<String>, String), ErrorCode> {
    tx.query_row(
        "SELECT generation,active_turn,profile_id FROM sessions WHERE id=?1",
        [id],
        |r| {
            let generation: i64 = r.get(0)?;
            Ok((
                u64::try_from(generation)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, generation))?,
                r.get(1)?,
                r.get(2)?,
            ))
        },
    )
    .optional()
    .map_err(metadata_error)?
    .ok_or(ErrorCode::UnknownTarget)
}
pub(crate) fn profile<'a>(
    config: &'a OwnerConfig,
    id: &str,
) -> Result<&'a crate::control::OwnerProfile, ErrorCode> {
    let p = config
        .profiles
        .iter()
        .find(|p| p.id == id && p.enabled)
        .ok_or(ErrorCode::ProfileDenied)?;
    if p.mode == crate::capability::TrustProfile::Unsafe && !p.owner_selected {
        return Err(ErrorCode::ProfileDenied);
    }
    Ok(p)
}
pub(crate) fn admit_new(
    tx: &Transaction<'_>,
    config: &OwnerConfig,
    principal: &str,
    request: &ControlRequest,
    now: i64,
    runtime_capabilities: bool,
    has_verified_attribution: bool,
) -> Result<(Target, String), ErrorCode> {
    if request.deadline.is_some_and(|d| d <= now) {
        return Err(ErrorCode::DeadlineExpired);
    }
    let (target, resolved) = if let Action::Dispatch(args) = &request.action {
        let candidates: Vec<_> = config
            .defaults
            .iter()
            .filter(|d| {
                request
                    .target
                    .as_ref()
                    .is_none_or(|t| matches!(t,Target::Team {team_id} if *team_id==d.team_id))
            })
            .collect();
        if candidates.len() != 1 {
            return Err(if args.requested.template_identity.is_some() {
                ErrorCode::StaleGeneration
            } else {
                ErrorCode::InvalidConfiguration
            });
        }
        let d = candidates[0];
        require_template_identity(config, d, args.requested.template_identity.as_deref())?;
        let p = profile(config, &d.profile_id)?;
        if d.resolved.environment.host != config.local_host
            || p.project != d.resolved.environment.project
            || p.harness != d.resolved.harness
            || p.environment != d.resolved.environment.id
            || p.mode != d.resolved.profile.mode
        {
            return Err(ErrorCode::ProfileDenied);
        }
        if args
            .requested
            .harness
            .as_ref()
            .is_some_and(|h| *h != d.resolved.harness)
            || args
                .requested
                .model
                .as_ref()
                .is_some_and(|m| *m != d.resolved.model)
            || args
                .requested
                .executor_selector
                .as_ref()
                .is_some_and(|s| *s != d.resolved.environment.executor)
            || args
                .requested
                .environment_selector
                .as_ref()
                .is_some_and(|s| *s != d.resolved.environment.id)
            || args
                .requested
                .workspace
                .as_ref()
                .is_some_and(|w| *w != d.resolved.workspace)
        {
            return Err(ErrorCode::InvalidConfiguration);
        }
        if !runtime_capabilities
            && (!args.requested.required_capabilities.is_empty()
                || !d.resolved.required_capabilities.is_empty())
        {
            return Err(ErrorCode::NotSupported);
        }
        if args.requested.budget.as_ref().is_some_and(|b| {
            b.worker_slots > d.resolved.budget.worker_slots
                || b.reviewer_slots > d.resolved.budget.reviewer_slots
                || b.max_wall_ms > d.resolved.budget.max_wall_ms
                || b.max_content_bytes > d.resolved.budget.max_content_bytes
                || b.exceeds_turn_cap(&d.resolved.budget)
        }) {
            return Err(ErrorCode::ResourceLimit);
        }
        if d.resolved.harness == crate::protocol::Harness::Demo
            && (args.requested.workspace.is_some() || args.requested.base_revision.is_some())
        {
            return Err(ErrorCode::InvalidConfiguration);
        }
        let mut resolved = d.resolved.clone();
        for capability in &args.requested.required_capabilities {
            if !resolved.required_capabilities.contains(capability) {
                resolved.required_capabilities.push(capability.clone());
            }
        }
        if let Some(budget) = &args.requested.budget {
            resolved.budget = budget.clone();
        }
        if let Some(base) = &args.requested.base_revision {
            resolved.workspace.base_revision = base.clone();
        }
        let live: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE state NOT IN('ended','failed')",
                [],
                |r| r.get(0),
            )
            .map_err(metadata_error)?;
        if live >= i64::from(resolved.budget.worker_slots) {
            return Err(ErrorCode::ResourceLimit);
        }
        (
            Target::Team {
                team_id: d.team_id.clone(),
            },
            serde_json::to_string(&resolved).map_err(storage)?,
        )
    } else {
        let target = request.target.as_ref().ok_or(ErrorCode::UnknownTarget)?;
        let id = match target {
            Target::Session { session_id }
            | Target::Execution { session_id, .. }
            | Target::Turn { session_id, .. } => session_id,
            _ => return Err(ErrorCode::UnknownTarget),
        };
        let current = session(tx, id)?;
        profile(config, &current.2)?;
        // A multiplexer pane runs the harness's own TUI: there is no ACP session for a prompt,
        // a turn or a reconnect, whatever the turn or generation named.
        if matches!(
            request.action,
            Action::Send(_) | Action::Steer(_) | Action::Interrupt(_) | Action::Resume(_)
        ) && multiplexer_session(tx, id)?
        {
            return Err(ErrorCode::NotSupported);
        }
        let exact = match target {
            Target::Execution { generation, .. } => Some((*generation, None)),
            Target::Turn {
                generation,
                turn_id,
                ..
            } => Some((*generation, Some(turn_id.as_str()))),
            _ => None,
        };
        if let Some((generation, turn)) = exact {
            use xmsg::client::exact_execution::{matches, Mismatch};
            matches(generation, turn, current.0, current.1.as_deref()).map_err(|reason| {
                match reason {
                    Mismatch::Generation => ErrorCode::StaleGeneration,
                    Mismatch::Turn => ErrorCode::StaleTurn,
                }
            })?;
        }
        if let Action::Send(args) = &request.action {
            if args
                .prefer_live
                .as_ref()
                .is_some_and(|p| p.expected_generation != current.0 || p.deadline <= now)
            {
                return Err(ErrorCode::StaleGeneration);
            }
        }
        if matches!(request.action, Action::Approve(_)) {
            let agent_door_open = config.approval.as_ref().is_some_and(|p| {
                p.approvers
                    .iter()
                    .any(|s| matches!(s, crate::approval::ApproverSelector::Agent { .. }))
            });
            if !agent_door_open {
                return Err(ErrorCode::ApprovalChannelRequired);
            }
            if !has_verified_attribution {
                return Err(ErrorCode::AttestationUnavailable);
            }
            if !matches!(target, Target::Turn { .. }) {
                return Err(ErrorCode::PendingMismatch);
            }
        }
        (
            crate::control::resolved_target(target, current.0),
            String::new(),
        )
    };
    if !has_current_grant(tx, config, principal, request.action.verb(), &target)? {
        return Err(ErrorCode::GrantDenied);
    }
    if !matches!(
        request.action,
        Action::Status(_) | Action::Result(_) | Action::Stop(_) | Action::GracefulStop(_)
    ) && runtime_disabled(tx)?
    {
        return Err(ErrorCode::ProfileDenied);
    }
    if matches!(
        request.action,
        Action::Send(_)
            | Action::Steer(_)
            | Action::Interrupt(_)
            | Action::Resume(_)
            | Action::Replace(_)
    ) {
        let skip_require_available = if config.compact_claude_enabled {
            match &target {
                Target::Execution {
                    session_id,
                    generation,
                }
                | Target::Turn {
                    session_id,
                    generation,
                    ..
                } => {
                    let is_claude = tx
                        .query_row(
                            "SELECT COALESCE(json_extract(resolved,'$.harness')='claude',0) FROM admissions WHERE session_id=?1 AND verb='\"dispatch\"' ORDER BY id DESC LIMIT 1",
                            [session_id],
                            |r| r.get::<_, bool>(0),
                        )
                        .optional()
                        .map_err(metadata_error)?
                        .unwrap_or(false);
                    if is_claude {
                        let active_turn: Option<String> = tx
                            .query_row(
                                "SELECT active_turn FROM sessions WHERE id=?1 AND generation=?2",
                                params![session_id, sql_u64(*generation)?],
                                |r| r.get(0),
                            )
                            .optional()
                            .map_err(metadata_error)?
                            .flatten();
                        let compact_active = active_turn
                            .as_deref()
                            .is_some_and(|turn| turn.starts_with("compact-"));
                        // While a Claude compaction turn is active, only queued Send may be
                        // admitted; once that turn ends (even with outcome Unknown), the
                        // session is usable again while compaction itself remains fenced.
                        !compact_active || matches!(request.action, Action::Send(_))
                    } else {
                        false
                    }
                }
                _ => false,
            }
        } else {
            false
        };
        if !skip_require_available {
            compaction::require_available(tx, &target)?;
        }
    }
    if let (
        Action::Replace(_),
        Target::Execution {
            session_id,
            generation,
        },
    ) = (&request.action, &target)
    {
        let launched: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND state NOT IN('reserved')) OR EXISTS(SELECT 1 FROM pre_launch_failures f JOIN replacements r ON r.admission_id=f.admission_id WHERE r.session_id=?1 AND r.from_generation+1=?2 AND r.state='recorded')",
                params![session_id, sql_u64(*generation)?],
                |r| r.get(0),
            )
            .map_err(metadata_error)?;
        if !launched {
            return Err(ErrorCode::UnknownTarget);
        }
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM replacements WHERE session_id=?1 AND state IN('admitted','stopped'))",
                [session_id],
                |r| r.get(0),
            )
            .map_err(metadata_error)?;
        if exists {
            return Err(ErrorCode::RequestConflict);
        }
    }
    Ok((target, resolved))
}

#[cfg(all(test, target_os = "linux"))]
mod proc_reader_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn read_proc_stat_retries_exec_refuses_when_still_hidden_and_reports_exited_gone() {
        let dir = tempfile::tempdir().unwrap();
        let pid = 4321u32;
        let pid_dir = dir.path().join(pid.to_string());
        std::fs::create_dir_all(&pid_dir).unwrap();
        let stat_path = pid_dir.join("stat");
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            std::fs::write(
                &stat_path,
                format!("{pid} (cmd) S 10 20 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 555 0 0\n"),
            )
            .unwrap();
        });
        let stat = read_proc_stat_with(dir.path(), pid, || true).unwrap();
        assert_eq!(stat.ppid, 10);
        assert_eq!(stat.pgrp, 20);
        writer.join().unwrap();

        // Entry stays hidden past budget while PID still exists: refuse (AttestationUnavailable), never Ok(false).
        let missing_dir = tempfile::tempdir().unwrap();
        let exec_pid = 100u32;
        let caller_pid = 200u32;
        std::fs::create_dir_all(missing_dir.path().join(exec_pid.to_string())).unwrap();
        std::fs::write(
            missing_dir.path().join(exec_pid.to_string()).join("stat"),
            "100 (exec) S 1 100 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 111 0 0\n",
        )
        .unwrap();
        let lineage_res = pid_in_execution_lineage_with(caller_pid, exec_pid, |p| {
            read_proc_stat_with(missing_dir.path(), p, || p == caller_pid)
        });
        assert_eq!(lineage_res, Err(ErrorCode::AttestationUnavailable));

        // Really exited process is still reported gone immediately.
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        let _ = child.wait();
        let t0 = Instant::now();
        assert!(matches!(
            read_proc_stat(dead_pid),
            Err(ProcStatError::NotFound)
        ));
        assert!(t0.elapsed() < Duration::from_millis(50));
    }
}
