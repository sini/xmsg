/// The prefix of every principal a node daemon names for a forwarded call.
pub const REMOTE_PRINCIPAL_PREFIX: &str = "remote:";
/// The remote principal a node daemon presents for a call it forwards from an authenticated
/// peer: `principal` is `remote:<peer>/<iss>#<sub>`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteCaller {
    pub principal: String,
    pub peer: String,
    /// Immutable Unix milliseconds at the collector for an effect request.
    pub requested_at: i64,
}
impl RemoteCaller {
    pub fn valid(&self) -> bool {
        let peer_ok = !self.peer.is_empty()
            && self.peer.len() <= 253
            && !self
                .peer
                .chars()
                .any(|c| c == '/' || c == '#' || c.is_whitespace() || c.is_control());
        let rest = self
            .principal
            .strip_prefix(REMOTE_PRINCIPAL_PREFIX)
            .and_then(|rest| rest.split_once('/'));
        peer_ok
            && self.principal.len() <= 1024
            && !self.principal.chars().any(char::is_control)
            && self.requested_at > 0
            && rest.is_some_and(|(peer, subject)| {
                peer == self.peer
                    && subject
                        .split_once('#')
                        .is_some_and(|(iss, sub)| !iss.is_empty() && !sub.is_empty())
            })
    }
}
