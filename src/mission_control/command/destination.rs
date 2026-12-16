use super::*;
use crate::fed::messaging::wire as mail;
use crate::owner_attested_send::Author;
use sha2::{Digest, Sha256};

impl Commands {
    pub(super) async fn destination(
        &self,
        key: &str,
        author: Author,
        text: Option<&str>,
    ) -> SendOutcome {
        let Some(plane_a::SendConfig::Contracts(nodes)) = &self.send else {
            return SendOutcome::EffectUnknown;
        };
        let Some(net) = self.remote_client.get() else {
            return SendOutcome::EffectUnknown;
        };
        let Some(origin) = net.origin.clone() else {
            return SendOutcome::EffectUnknown;
        };
        let Some(addr) = nodes.get(&author.node) else {
            return SendOutcome::Refused("denied");
        };
        let Some(source) = net.sources.iter().find(|s| s.node == author.node) else {
            return SendOutcome::Refused("denied");
        };
        let Some(channel) = source.messaging_channel(*addr).await else {
            return SendOutcome::EffectUnknown;
        };
        let mut client = mail::messaging_client::MessagingClient::new(channel);
        let actor = mail::OidcActor {
            issuer: author.actor.issuer,
            subject: author.actor.subject,
            display_name: author.actor.display_name,
        };
        let target = mail::ExactTarget {
            node: author.node,
            endpoint: author.endpoint,
            state_epoch: author.state_epoch,
            incarnation: author.incarnation,
        };
        let workload = "mission-control";
        let response = if let Some(body) = text {
            let Some((local, _)) = target.endpoint.rsplit_once('@') else {
                return SendOutcome::Refused("denied");
            };
            let now = crate::storage::now_epoch_secs();
            client
                .submit(mail::SubmitRequest {
                    asserted_origin: origin.clone(),
                    principal: Some(mail::submit_request::Principal::Service(workload.into())),
                    intent_id: key.into(),
                    body: body.as_bytes().to_vec(),
                    target: local.into(),
                    thread_id: key.into(),
                    created_at: now,
                    exact_target: Some(target.clone()),
                    owner: Some(mail::OwnerAttestation {
                        actor: Some(actor.clone()),
                        message_id: key.into(),
                        body_sha256: Sha256::digest(body.as_bytes()).to_vec(),
                        issued_at: now,
                        expires_at: now + 300,
                    }),
                    ..Default::default()
                })
                .await
        } else {
            client
                .lookup(mail::LookupRequest {
                    asserted_origin: origin.clone(),
                    intent_id: key.into(),
                    principal: Some(mail::lookup_request::Principal::Service(workload.into())),
                    actor: Some(actor.clone()),
                    exact_target: Some(target.clone()),
                })
                .await
        };
        let receipt = match response {
            Ok(r) => r.into_inner(),
            Err(e) if e.code() == tonic::Code::PermissionDenied => {
                return SendOutcome::Refused("denied")
            }
            Err(_) => return SendOutcome::EffectUnknown,
        };
        if receipt.origin != origin || receipt.intent_id != key {
            return SendOutcome::EffectUnknown;
        }
        match receipt.acceptance() {
            mail::Acceptance::Refused => return SendOutcome::Refused("denied"),
            mail::Acceptance::Gap => return SendOutcome::Gap,
            mail::Acceptance::Committed
                if !receipt.commit_id.is_empty()
                    && receipt.exact_target.as_ref() == Some(&target)
                    && receipt.workload.as_deref() == Some(workload)
                    && receipt.actor.as_ref().is_some_and(|a| {
                        a.issuer == actor.issuer && a.subject == actor.subject
                    }) => {}
            _ => return SendOutcome::EffectUnknown,
        }
        let delivery = match receipt.delivery() {
            mail::Delivery::Delivered => "delivered",
            mail::Delivery::Queued => "queued",
            mail::Delivery::Failed => "failed",
            mail::Delivery::Pending => "pending",
            mail::Delivery::Gap => "gap",
            _ => "unknown",
        };
        SendOutcome::Destination(
            json!({"id":key,"address":target.endpoint,"commit_id":receipt.commit_id,"delivery":delivery}),
        )
    }
}

impl Issuer {
    pub(super) async fn refresh_destination(
        &self,
        record: &Record,
        reply: &mut Reply,
    ) -> Result<(), Refusal> {
        let Some(StoredCommandRequest::Send(send)) = &reply.request else {
            return Ok(());
        };
        if reply.body["outcome"] == "refused"
            || reply.body["code"] == "pending"
            || reply.body["type"] != "receipt"
        {
            return Ok(());
        }
        let key = executor_request_id(
            &record.principal,
            reply.body["request_id"]
                .as_str()
                .ok_or(Refusal::UNAVAILABLE)?,
        );
        let record = record.clone();
        let actor = self
            .run_authority(move |authority| authority.locked()?.owner_send_actor(&record))
            .await?
            .ok_or(Refusal::FORBIDDEN)?;
        let t = &send.target;
        let author = Author {
            actor,
            node: t.node.clone(),
            endpoint: t.endpoint.clone(),
            state_epoch: t.state_epoch.clone(),
            incarnation: t.incarnation,
        };
        let result = self.commands.destination(&key, author, None).await;
        let body = reply.body.as_object_mut().ok_or(Refusal::UNAVAILABLE)?;
        body.remove("message");
        body.remove("code");
        let (outcome, code) = match result {
            SendOutcome::Destination(value) => {
                body.insert("message".into(), value);
                ("admitted", None)
            }
            SendOutcome::Refused(_) => ("refused", Some("denied")),
            SendOutcome::Gap => ("effect_unknown", Some("destination_gap")),
            _ => ("effect_unknown", Some("outcome_unknown")),
        };
        body.insert("outcome".into(), json!(outcome));
        if let Some(code) = code {
            body.insert("code".into(), json!(code));
        }
        Ok(())
    }
}
