//! Owning-node Directory operations. Only the local adapter supplies a traced registration.
use super::writes::{self, Authority, Target};
use crate::{agent::CallerTrace, error::AppError, http::AppState, registry::Session};
use serde_json::{json, Value};
use wire::{label_result, LabelError, LabelReceipt, LabelResult, LabelSource, SetSelfLabelRequest};

#[allow(dead_code, clippy::large_enum_variant)]
pub mod wire {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/proto/generated/rust/xmsg/directory/v1/xmsg.directory.v1.rs"
    ));
}

impl From<writes::Error> for LabelError {
    fn from(e: writes::Error) -> Self {
        match e {
            writes::Error::Invalid => Self::Invalid,
            writes::Error::Denied => Self::Denied,
            writes::Error::ReservedService => Self::ReservedService,
            writes::Error::HumanLabelPinned => Self::HumanLabelPinned,
            writes::Error::StaleRegistration => Self::StaleRegistration,
            writes::Error::RevisionConflict => Self::RevisionConflict,
            writes::Error::RequestConflict => Self::RequestConflict,
            writes::Error::Unavailable => Self::Unavailable,
        }
    }
}

pub(crate) fn source(value: &str) -> LabelSource {
    match value {
        "owner" => LabelSource::Owner,
        "launch" => LabelSource::Launch,
        "self" => LabelSource::Self_,
        "inherited" => LabelSource::Inherited,
        "cwd" => LabelSource::Cwd,
        "legacy" => LabelSource::Legacy,
        _ => LabelSource::Unspecified,
    }
}

pub(crate) fn spelling(source: LabelSource) -> &'static str {
    match source {
        LabelSource::Owner => "owner",
        LabelSource::Launch => "launch",
        LabelSource::Self_ => "self",
        LabelSource::Inherited => "copy",
        LabelSource::Cwd => "cwd",
        LabelSource::Legacy => "legacy",
        LabelSource::Unspecified => "unknown",
    }
}

impl From<writes::Receipt> for LabelReceipt {
    fn from(r: writes::Receipt) -> Self {
        Self {
            address: r.address,
            label: r.label,
            source: source(&r.source) as i32,
            revision: r.revision as u64,
            changed: r.changed,
        }
    }
}

pub(crate) fn error(e: LabelError) -> Value {
    let code = e
        .as_str_name()
        .trim_start_matches("LABEL_ERROR_")
        .to_ascii_lowercase();
    json!({"status":"error","error":code,"detail":format!("label request refused ({code})")})
}

pub(crate) fn receipt(r: LabelReceipt) -> Value {
    json!({"status":"ok","address":r.address,"label":r.label,"source":spelling(r.source()),"revision":r.revision,"changed":r.changed})
}

struct Caller {
    session: Session,
    registration: String,
    owner: Option<(i64, String)>,
}

impl Caller {
    fn target(&self) -> Target<'_> {
        Target {
            session: &self.session,
            registration: &self.registration,
            codex_owner: self.owner.as_ref().map(|(p, s)| (*p, s.as_str())),
        }
    }

    fn show(&self, state: &AppState) -> Result<LabelReceipt, LabelError> {
        let db = state.db.lock().map_err(|_| LabelError::Unavailable)?;
        let session = &self.session;
        if !super::caller::unique(&state.local(), &db, session) {
            return Err(LabelError::Denied);
        }
        if crate::agent::lookup_current_reg(state, &db, session, self.target().codex_owner)
            .map_err(|_| LabelError::Unavailable)?
            .as_deref()
            != Some(&self.registration)
        {
            return Err(LabelError::StaleRegistration);
        }
        let pin = super::read(&db, &session.harness, &session.session_id)
            .map_err(|_| LabelError::Unavailable)?
            .filter(|pin| pin.witness == self.registration)
            .ok_or(LabelError::StaleRegistration)?;
        Ok(LabelReceipt {
            address: format!("{}@{}", session.session_id, state.node_name),
            label: pin.label,
            source: source(&pin.source) as i32,
            revision: pin.revision as u64,
            changed: false,
        })
    }
    fn describe(&self, state: &AppState) -> wire::Capabilities {
        let supported = if self.show(state).is_ok() {
            vec![wire::Operation::SetSelfLabel as i32]
        } else {
            Vec::new()
        };
        wire::Capabilities { supported }
    }

    fn set_self_label(&self, state: &AppState, req: SetSelfLabelRequest) -> LabelResult {
        let result = match writes::set(
            state,
            self.target(),
            Authority::WholeSession {
                expected: req.expected_revision,
            },
            &req.operation_id,
            &req.label,
        ) {
            Ok(r) => label_result::Result::Receipt(r.into()),
            Err(e) => label_result::Result::Error(LabelError::from(e) as i32),
        };
        LabelResult {
            result: Some(result),
        }
    }
}

pub(crate) enum Op {
    Describe,
    Show,
    Set(SetSelfLabelRequest),
}

pub(crate) fn handle(
    state: &AppState,
    trace: Result<CallerTrace, AppError>,
    meta: [Option<String>; 3],
    op: Op,
) -> Value {
    let [session, thread, turn] = meta;
    let caller = match trace {
        Ok(CallerTrace::SessionWithReg(s, registration))
            if session.is_none() && thread.is_none() && turn.is_none() =>
        {
            if !matches!(s.harness.as_str(), "claude" | "agy" | "pi")
                || !crate::claim::is_instance_ref(&s.session_id)
                || registration.is_empty()
            {
                return error(LabelError::Denied);
            }
            Caller {
                session: s,
                registration,
                owner: None,
            }
        }
        Ok(CallerTrace::CodexOwner {
            owner_pid,
            owner_starttime,
        }) if session.is_some() && session == thread => {
            let Ok((s, registration)) = crate::agent::resolve_codex_mcp_caller_with_reg(
                state,
                owner_pid,
                &owner_starttime,
                session.as_deref(),
                thread.as_deref(),
                turn.as_deref(),
                false,
            ) else {
                return error(LabelError::Unattested);
            };
            if s.session_id.contains('/') {
                return error(LabelError::Denied);
            }
            Caller {
                session: s,
                registration,
                owner: Some((owner_pid.into(), owner_starttime)),
            }
        }
        _ if matches!(op, Op::Describe) => return json!({"status":"ok","capabilities":[]}),
        Ok(CallerTrace::Session(_)) => return error(LabelError::Unsupported),
        _ => return error(LabelError::Unattested),
    };
    match op {
        Op::Describe => {
            let caps = caller.describe(state);
            let names = if caps
                .supported
                .contains(&(wire::Operation::SetSelfLabel as i32))
            {
                vec![crate::client::CAP_LABEL_V2]
            } else {
                vec![]
            };
            json!({"status":"ok","capabilities":names})
        }
        Op::Show => caller.show(state).map(receipt).unwrap_or_else(error),
        Op::Set(request) => match caller.set_self_label(state, request).result {
            Some(label_result::Result::Receipt(r)) => receipt(r),
            Some(label_result::Result::Error(code)) => {
                error(LabelError::try_from(code).unwrap_or(LabelError::Unavailable))
            }
            None => error(LabelError::Unavailable),
        },
    }
}
