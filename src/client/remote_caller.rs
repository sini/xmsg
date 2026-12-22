/// Forwarded human and native agent principals occupy distinct namespaces.
pub const REMOTE_PRINCIPAL_PREFIX: &str = "remote:";
pub const AGENT_PRINCIPAL_PREFIX: &str = "agent:";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardedNamespace {
    Human,
    Agent,
}

pub fn forwarded_namespace(principal: &str) -> Option<ForwardedNamespace> {
    if principal.starts_with(REMOTE_PRINCIPAL_PREFIX) {
        Some(ForwardedNamespace::Human)
    } else if principal.starts_with(AGENT_PRINCIPAL_PREFIX) {
        Some(ForwardedNamespace::Agent)
    } else {
        None
    }
}

/// The remote principal a node daemon presents for a call it forwards from an authenticated
/// peer: `remote:<peer>/<iss>#<sub>` or `agent:<instance>@<peer>`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteCaller {
    pub principal: String,
    pub peer: String,
    /// Immutable Unix milliseconds at the collector for an effect request.
    pub requested_at: i64,
}
impl RemoteCaller {
    pub fn principal_peer(principal: &str) -> Option<&str> {
        if principal.len() > 1024 || principal.chars().any(char::is_control) {
            return None;
        }
        let peer = match forwarded_namespace(principal)? {
            ForwardedNamespace::Agent => {
                let address = principal.strip_prefix(AGENT_PRINCIPAL_PREFIX)?;
                let (instance, peer) = address.split_once('@')?;
                if !super::is_instance_ref(instance) {
                    return None;
                }
                peer
            }
            ForwardedNamespace::Human => {
                let (peer, subject) = principal
                    .strip_prefix(REMOTE_PRINCIPAL_PREFIX)?
                    .split_once('/')?;
                let (issuer, subject) = subject.split_once('#')?;
                if issuer.is_empty() || subject.is_empty() {
                    return None;
                }
                peer
            }
        };
        (!peer.is_empty()
            && peer.len() <= 253
            && !peer
                .chars()
                .any(|c| matches!(c, '/' | '#' | '@') || c.is_whitespace()))
        .then_some(peer)
    }

    pub fn valid(&self) -> bool {
        self.requested_at > 0 && Self::principal_peer(&self.principal) == Some(self.peer.as_str())
    }
}
