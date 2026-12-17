mod contract {
    mod sessions {
        pub(super) mod v1 {
            pub use crate::session_reads::wire::*;
        }
    }
    pub mod teams {
        #[allow(clippy::large_enum_variant)]
        pub mod v1 {
            include!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/proto/generated/rust/xmsg/teams/v1/xmsg.teams.v1.rs"
            ));
        }
    }
}

pub use contract::teams::v1;

#[cfg(feature = "mail-grpc")]
pub(crate) mod rpc {
    tonic::include_proto!("xmsg.teams.v1");
}

#[cfg(feature = "mail-grpc")]
pub(crate) mod control_rpc {
    tonic::include_proto!("xmsg.sessions.v1");
}

use crate::session_reads::wire::{ExecutionRef, LaunchFailure, OperationKey};
use sha2::{Digest, Sha256};
use v1::{BriefRef, Handback, HandbackFailure, HandbackLookup, LaunchLookup, LaunchRequest};

const MAX_ID_BYTES: usize = 256;
const MAX_REGISTRATION_BYTES: usize = 128;
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_ID_BYTES && !value.chars().any(char::is_control)
}

fn valid_key(key: Option<&OperationKey>) -> bool {
    key.is_some_and(|key| valid_id(&key.operation_id))
}

fn valid_brief(brief: &BriefRef) -> bool {
    valid_id(&brief.authority_node) && valid_id(&brief.message_id) && brief.body_digest.len() == 32
}

fn valid_execution(execution: Option<&ExecutionRef>) -> bool {
    execution.is_some_and(|execution| {
        execution.generation > 0
            && execution.turn_id.is_none()
            && execution
                .session
                .as_ref()
                .is_some_and(|session| valid_id(&session.node) && valid_id(&session.session_id))
    })
}

impl v1::Capabilities {
    pub fn supports_cross_host_teams(&self) -> bool {
        self.replyable_launch && self.durable_handback && self.exact_stop
    }
}

impl LaunchLookup {
    pub fn validate(&self) -> Result<(), LaunchFailure> {
        if !valid_key(self.key.as_ref())
            || !self.brief.as_ref().is_some_and(valid_brief)
            || !self.lead.as_ref().is_some_and(|lead| {
                (1..=MAX_REGISTRATION_BYTES).contains(&lead.registration_binding.len())
                    && lead.session.as_ref().is_some_and(|session| {
                        valid_id(&session.node) && valid_id(&session.session_id)
                    })
            })
        {
            return Err(LaunchFailure::Invalid);
        }
        Ok(())
    }
}

impl LaunchRequest {
    pub fn lookup(&self) -> LaunchLookup {
        LaunchLookup {
            key: self.key.clone(),
            brief: self.brief.clone(),
            lead: self.lead.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), LaunchFailure> {
        self.lookup().validate()?;
        let brief = self.brief.as_ref().ok_or(LaunchFailure::Invalid)?;
        if !valid_id(&self.node)
            || !valid_id(&self.template_id)
            || !(1..=MAX_TEXT_BYTES).contains(&self.text.len())
            || Sha256::digest(self.text.as_bytes())[..] != brief.body_digest
        {
            return Err(LaunchFailure::Invalid);
        }
        Ok(())
    }
}

impl HandbackLookup {
    pub fn validate(&self) -> Result<(), HandbackFailure> {
        if !valid_key(self.launch_key.as_ref())
            || !valid_execution(self.execution.as_ref())
            || !self.brief.as_ref().is_some_and(valid_brief)
        {
            return Err(HandbackFailure::Invalid);
        }
        Ok(())
    }
}

impl Handback {
    pub fn lookup(&self) -> HandbackLookup {
        HandbackLookup {
            launch_key: self.launch_key.clone(),
            execution: self.execution.clone(),
            brief: self.brief.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), HandbackFailure> {
        self.lookup().validate()?;
        if !valid_id(&self.reply_id) || self.text.len() > MAX_TEXT_BYTES {
            return Err(HandbackFailure::Invalid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_reads::wire::SessionRef;

    #[test]
    fn teams_grpc_address_does_not_replace_the_legacy_peer_address() {
        let (_, _, pin) = crate::fed::generate_self_signed_ed25519("test").unwrap();
        let canonical = crate::node::node_name_from_pin(&pin).unwrap();
        let config = |grpc_address: Option<&str>| {
            let mut peer = serde_json::json!({
                "address": "legacy.example:7788",
                "pin": pin,
                "allow": ["observe", "execute"],
            });
            if let Some(grpc_address) = grpc_address {
                peer["grpc_address"] = serde_json::json!(grpc_address);
            }
            crate::fed::PeersMap::load_from_json(&serde_json::json!({"peer": peer}).to_string())
        };
        let with_grpc = config(Some("[::1]:7789")).unwrap();
        assert_eq!(with_grpc.grpc_address("peer"), Some("[::1]:7789"));
        assert_eq!(with_grpc.grpc_address(&canonical), Some("[::1]:7789"));
        assert_eq!(
            with_grpc.get_peer_config("peer").unwrap().address,
            "legacy.example:7788"
        );
        assert_eq!(config(None).unwrap().grpc_address("peer"), None);
        for invalid in ["", "host:0", "host", "https://host:42", "user@host:42"] {
            assert!(config(Some(invalid)).is_err(), "{invalid}");
        }
    }

    #[test]
    fn teams_wire_checks_exact_bounds_before_admission() {
        let text = "a bounded brief";
        let key = Some(OperationKey {
            operation_id: "operation-1".into(),
        });
        let brief = Some(BriefRef {
            authority_node: "origin".into(),
            message_id: "brief-1".into(),
            body_digest: Sha256::digest(text).to_vec(),
        });
        let mut launch = LaunchRequest {
            key: key.clone(),
            node: "destination".into(),
            template_id: "codex-worker".into(),
            brief: brief.clone(),
            lead: Some(v1::LeadRef {
                session: Some(SessionRef {
                    node: "origin".into(),
                    session_id: "lead-1".into(),
                }),
                registration_binding: vec![1],
            }),
            text: text.into(),
        };
        assert_eq!(launch.validate(), Ok(()));
        launch.text.push('!');
        assert_eq!(launch.validate(), Err(LaunchFailure::Invalid));
        launch.text.pop();
        launch.brief.as_mut().unwrap().body_digest.pop();
        assert_eq!(launch.validate(), Err(LaunchFailure::Invalid));
        launch.brief = brief.clone();
        launch.lead.as_mut().unwrap().registration_binding.clear();
        assert_eq!(launch.validate(), Err(LaunchFailure::Invalid));
        launch.lead.as_mut().unwrap().registration_binding = vec![1];
        launch.key.as_mut().unwrap().operation_id.clear();
        assert_eq!(launch.validate(), Err(LaunchFailure::Invalid));
        launch.key = key.clone();
        launch.template_id = "a".repeat(MAX_ID_BYTES + 1);
        assert_eq!(launch.validate(), Err(LaunchFailure::Invalid));
        launch.template_id = "codex-worker".into();
        launch.text = "a".repeat(MAX_TEXT_BYTES + 1);
        launch.brief.as_mut().unwrap().body_digest = Sha256::digest(&launch.text).to_vec();
        assert_eq!(launch.validate(), Err(LaunchFailure::Invalid));

        let mut completion = Handback {
            launch_key: key,
            execution: Some(ExecutionRef {
                session: Some(SessionRef {
                    node: "destination".into(),
                    session_id: "worker-1".into(),
                }),
                generation: 3,
                turn_id: None,
            }),
            brief,
            reply_id: "reply-1".into(),
            text: "a".repeat(MAX_TEXT_BYTES),
        };
        assert_eq!(completion.validate(), Ok(()));
        completion.text.push('a');
        assert_eq!(completion.validate(), Err(HandbackFailure::Invalid));
        completion.text.pop();
        completion.execution.as_mut().unwrap().generation = 0;
        assert_eq!(completion.validate(), Err(HandbackFailure::Invalid));
        completion.execution.as_mut().unwrap().generation = 3;
        completion.execution.as_mut().unwrap().turn_id = Some("turn".into());
        assert_eq!(completion.validate(), Err(HandbackFailure::Invalid));
        completion.execution.as_mut().unwrap().turn_id = None;
        completion.reply_id.clear();
        assert_eq!(completion.validate(), Err(HandbackFailure::Invalid));

        for capabilities in [
            [false, true, true],
            [true, false, true],
            [true, true, false],
            [true, true, true],
        ] {
            let [replyable_launch, durable_handback, exact_stop] = capabilities;
            assert_eq!(
                v1::Capabilities {
                    replyable_launch,
                    durable_handback,
                    exact_stop,
                }
                .supports_cross_host_teams(),
                capabilities.into_iter().all(|enabled| enabled)
            );
        }
    }
}
