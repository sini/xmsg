//! Identity and membership for an already authorized conversation.
//! Inputs come from the authenticated observation route, not a browser or display label.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const HISTORY_PAGE_VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Xmsg,
    Harness,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceIdentity {
    pub origin: String,
    pub source: String,
    pub stream: StreamKind,
    pub incarnation: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    PageV1,
    Unsupported,
    Unavailable,
}

impl Capability {
    pub fn from_advertisement(version: Option<u8>, reachable: bool) -> Self {
        if !reachable {
            Self::Unavailable
        } else if version == Some(HISTORY_PAGE_VERSION) {
            Self::PageV1
        } else {
            Self::Unsupported
        }
    }
}

/// Provenance supplied after the existing observation transport authenticates a response.
pub enum AuthenticatedOrigin<'a> {
    Direct(&'a str),
    Relayed { leaf: &'a str },
}

impl AuthenticatedOrigin<'_> {
    /// Accept an advertised source only if it belongs to the authenticated origin.
    pub fn bind(self, advertised: SourceIdentity) -> Option<SourceIdentity> {
        let expected = match self {
            Self::Direct(node) => node,
            Self::Relayed { leaf } => leaf,
        };
        (advertised.origin == expected).then_some(advertised)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct MembershipChange {
    pub added: Vec<SourceIdentity>,
    pub removed: Vec<SourceIdentity>,
}

#[derive(Default)]
pub struct Membership {
    members: BTreeSet<SourceIdentity>,
}

impl Membership {
    /// Apply a complete, currently authorized membership snapshot.
    ///
    /// Callers retain an unavailable origin in the snapshot while it is still authorized.
    pub fn replace(&mut self, current: BTreeSet<SourceIdentity>) -> MembershipChange {
        let change = MembershipChange {
            added: current.difference(&self.members).cloned().collect(),
            removed: self.members.difference(&current).cloned().collect(),
        };
        self.members = current;
        change
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lane(origin: &str, incarnation: &str) -> SourceIdentity {
        SourceIdentity {
            origin: origin.into(),
            source: "stable-source".into(),
            stream: StreamKind::Xmsg,
            incarnation: incarnation.into(),
        }
    }

    #[test]
    fn a_relay_cannot_replace_the_authoritative_leaf() {
        let identity = lane("leaf.node", "one");
        assert_eq!(
            AuthenticatedOrigin::Relayed { leaf: "leaf.node" }.bind(identity.clone()),
            Some(identity)
        );
        assert!(AuthenticatedOrigin::Relayed { leaf: "leaf.node" }
            .bind(lane("hub.node", "one"))
            .is_none());
        assert!(AuthenticatedOrigin::Direct("other.node")
            .bind(lane("leaf.node", "one"))
            .is_none());
    }

    #[test]
    fn new_origin_adds_a_lane_without_replacing_existing_history() {
        let first = lane("source.a", "one");
        let second = lane("source.b", "one");
        let mut membership = Membership::default();
        assert_eq!(
            membership.replace([first.clone()].into()).added,
            vec![first.clone()]
        );
        let changed = membership.replace([first, second.clone()].into());
        assert_eq!(changed.added, vec![second]);
        assert!(changed.removed.is_empty());
    }

    #[test]
    fn replaced_incarnation_withdraws_old_lane_and_capability_is_versioned() {
        let first = lane("source.a", "one");
        let replacement = lane("source.a", "two");
        let mut membership = Membership::default();
        membership.replace([first.clone()].into());
        let changed = membership.replace([replacement.clone()].into());
        assert_eq!(changed.added, vec![replacement]);
        assert_eq!(changed.removed, vec![first]);
        assert_eq!(
            Capability::from_advertisement(Some(HISTORY_PAGE_VERSION), true),
            Capability::PageV1
        );
        assert_eq!(
            Capability::from_advertisement(Some(2), true),
            Capability::Unsupported
        );
        assert_eq!(
            Capability::from_advertisement(None, true),
            Capability::Unsupported
        );
        assert_eq!(
            Capability::from_advertisement(Some(HISTORY_PAGE_VERSION), false),
            Capability::Unavailable
        );
    }
}
