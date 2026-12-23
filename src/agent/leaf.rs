use super::{AgentFrame, AppError, AppState};

#[derive(serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Opening {
    BindService {
        name: String,
        registration_id: String,
    },
}

pub(super) struct Binding {
    name: String,
    token: u64,
    pub(super) generation: std::sync::Arc<crate::svc::RegistrationGeneration>,
}

fn denied() -> AppError {
    AppError::NotRecipient("an active leaf service binding is required".into())
}

impl Binding {
    fn open(state: &AppState, line: &str) -> Result<Self, AppError> {
        let Opening::BindService {
            name,
            registration_id,
        } = crate::surface::parse_frame(line)?;
        let admission = state
            .fed_state
            .as_ref()
            .and_then(|fed| fed.leaf_principal.as_ref())
            .ok_or_else(denied)?;
        if !admission.admits(&name) {
            return Err(denied());
        }
        let (token, generation) = Self::active(state, &name)?;
        if generation.id != registration_id {
            return Err(denied());
        }
        Ok(Self {
            name,
            token,
            generation,
        })
    }

    fn active(
        state: &AppState,
        name: &str,
    ) -> Result<(u64, std::sync::Arc<crate::svc::RegistrationGeneration>), AppError> {
        let store = state.svc_store.read().map_err(|_| denied())?;
        let service = store.get(name).ok_or_else(denied)?;
        if !crate::svc::is_svc_session_alive(&state.agy_config.proc_root, service) {
            return Err(denied());
        }
        let generation = service
            .liveness
            .as_ref()
            .and_then(|live| live.generation.clone())
            .ok_or_else(denied)?;
        Ok((service.token, generation))
    }

    fn check(&self, state: &AppState) -> Result<(), AppError> {
        if Self::active(state, &self.name)?.0 != self.token {
            return Err(denied());
        }
        Ok(())
    }
}

pub(super) async fn dispatch(
    state: &std::sync::Arc<AppState>,
    peer: &crate::process::PeerCred,
    binding: &mut Option<Binding>,
    line: &str,
) -> Result<serde_json::Value, AppError> {
    let Some(bound) = binding else {
        let admitted = Binding::open(state, line)?;
        let address = format!("{}@{}", admitted.name, state.node_name);
        *binding = Some(admitted);
        return Ok(serde_json::json!({"status":"ok","address":address}));
    };
    bound.check(state)?;
    let frame = super::parse_agent_frame(line)?;
    let caller = crate::surface::service_session(&bound.name);
    let response = match frame {
        AgentFrame::Replies {
            message_id,
            after,
            wait,
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
            ..
        } => {
            let read = crate::surface::replies_for_caller(
                state,
                &caller,
                &message_id,
                after.unwrap_or(0),
                wait.unwrap_or(0),
            );
            let rows = tokio::select! {
                _ = bound.generation.retired() => return Err(denied()),
                result = read => result?,
            };
            serde_json::json!({"status":"ok","replies":rows})
        }
        AgentFrame::SendService { .. }
        | AgentFrame::Send {
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
            ..
        }
        | AgentFrame::Reply {
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
            ..
        }
        | AgentFrame::List {
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
            ..
        }
        | AgentFrame::Inbox {
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
            ..
        }
        | AgentFrame::Attach {
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
            ..
        }
        | AgentFrame::ReadAttachment {
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
            ..
        }
        | AgentFrame::ReleaseAwaited {
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
            ..
        } => super::handle_agent_frame_with_caller(state, peer, frame, Some(caller)).await?,
        _ => return Err(denied()),
    };
    bound.check(state)?;
    Ok(response)
}
