use super::*;
use crate::{
    labels::management::{Edit, Request},
    owner_attested_send::Actor,
};

impl Issuer {
    pub(in crate::mission_control) fn advertises_labels(&self, record: &Record) -> bool {
        record.class == Class::Browser
            && record.parent_record.is_none()
            && record.on_behalf_of.is_none()
            && record
                .grants
                .has_permission(crate::mission_control::authority::Permission::ObserveFull)
            && self
                .commands
                .remote_client()
                .is_some_and(|client| client.has_label_source(None))
            && self
                .authority
                .locked()
                .ok()
                .is_some_and(|state| state.send_display_identity(record).ok().flatten().is_some())
    }

    fn label_actor(&self, record: &Record, edit: &Edit) -> Result<Actor, Refusal> {
        let state = self.authority.locked()?;
        let current = state.command_record(&record.record_id)?;
        if current.policy_generation != record.policy_generation
            || state.node_masked(&edit.node)
            || !current
                .grants
                .has_permission(crate::mission_control::authority::Permission::ObserveFull)
        {
            return Err(Refusal::NOT_FOUND);
        }
        let allowed = match &current.grants {
            Grants::Owner => true,
            Grants::Granted { scope, .. } => scope.iter().any(|s| match s {
                Scope::Fleet => true,
                Scope::Node { node } => node == &edit.node,
                Scope::Session { node, endpoint } => {
                    node == &edit.node && endpoint == &edit.endpoint
                }
                Scope::Attention | Scope::Executor { .. } | Scope::LiveView { .. } => false,
            }),
            Grants::Community | Grants::Machine { .. } | Grants::Delegated { .. } => false,
        };
        if !allowed {
            return Err(Refusal::NOT_FOUND);
        }
        state.send_actor(&current)?.ok_or(Refusal::NOT_FOUND)
    }

    pub(super) async fn manage_label(
        self: &Arc<Self>,
        record: &Record,
        id: Option<u32>,
        edit: Edit,
    ) -> Result<Reply, Refusal> {
        let actor = self.label_actor(record, &edit)?;
        let client = self.commands.remote_client().ok_or(Refusal::UNAVAILABLE)?;
        if !client.has_label_source(Some(&edit.node)) {
            return Err(Refusal::NOT_FOUND);
        }
        self.commands.charge(record, self.commands.now())?;
        let _slot = self.commands.work_slot(&record.record_id, &self.config)?;
        let request = Request {
            edit,
            actor,
            issued_at: crate::storage::now_epoch_secs(),
        };
        let issuer = self.clone();
        let original = record.clone();
        let guard = request.edit.clone();
        let verified = request.actor.clone();
        let result = client
            .set_owner_label(&request, move || {
                issuer
                    .label_actor(&original, &guard)
                    .is_ok_and(|a| a == verified)
            })
            .await;
        if self.label_actor(record, &request.edit)? != request.actor {
            return Err(Refusal::NOT_FOUND);
        }
        let mut body = json!({"type":"label_result","request_id":request.edit.request_id,"id":id,"status":"error","error":"unknown"});
        match result {
            Ok(reply)
                if reply["status"] == "ok"
                    && reply["address"] == request.edit.endpoint
                    && reply["source"] == "owner"
                    && reply["label"] == request.edit.label
                    && reply["changed"].is_boolean()
                    && reply["revision"].as_u64()
                        == request
                            .edit
                            .expected_revision
                            .checked_add(u64::from(reply["changed"] == true)) =>
            {
                body["status"] = json!("ok");
                body.as_object_mut().unwrap().remove("error");
                for key in ["address", "source", "label", "revision", "changed"] {
                    body[key] = reply[key].clone();
                }
                let actor = &request.actor;
                let name = actor
                    .display_name
                    .as_deref()
                    .filter(|s| crate::owner_attested_send::valid_display_name(s))
                    .unwrap_or(&actor.subject);
                body["actor"] = json!(format!("{name} via Mission Control"));
            }
            Ok(reply) if reply["status"] == "error" => {
                if let Some(
                    code @ ("invalid" | "denied" | "unavailable" | "reserved_service"
                    | "revision_conflict" | "request_conflict" | "stale_registration"
                    | "unsupported"),
                ) = reply["error"].as_str()
                {
                    body["error"] = json!(code);
                }
            }
            Err(code) => body["error"] = json!(code),
            _ => {}
        }
        Ok(Reply::new(body, None, None))
    }
}
