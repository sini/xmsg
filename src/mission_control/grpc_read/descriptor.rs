use super::directory::{activity, Activity, Endpoint, Kind, Registration, TranscriptPage};
use super::{
    ActivityState, EndpointDescriptor, EndpointKind, RegistrationState, TranscriptPageCapability,
};
pub(super) fn project(e: EndpointDescriptor) -> Endpoint {
    let kind = match e.kind {
        EndpointKind::Instance => Kind::Instance,
        EndpointKind::Subagent => Kind::Subagent,
        EndpointKind::Service => Kind::Service,
        EndpointKind::Unknown => Kind::Unknown,
    };
    let registration = match e.state {
        RegistrationState::Registered => Registration::Registered,
        RegistrationState::Released => Registration::Released,
        RegistrationState::Seen => Registration::Seen,
        RegistrationState::Unknown => Registration::Unknown,
    };
    let transcript_page = e.transcript_page.map(|cap| match cap {
        TranscriptPageCapability::PageV1 => TranscriptPage::V1 as i32,
        TranscriptPageCapability::Unavailable => TranscriptPage::Unavailable as i32,
    });
    let activity = e.activity.map(|a| Activity {
        state: match a.state {
            ActivityState::Unknown => activity::State::Unknown,
            ActivityState::Working => activity::State::Working,
            ActivityState::Idle => activity::State::Idle,
            ActivityState::Blocked => activity::State::Blocked,
        }
        .into(),
        block: a.block.map(|b| b.as_str().into()),
        reason: a.reason.map(|r| r.as_str().into()),
        state_epoch: a.state_epoch,
        incarnation: a.incarnation,
        revision: a.revision,
        changed_at: a.changed_at,
        fresh_at: a.fresh_at,
    });
    Endpoint {
        id: e.id,
        node: e.node,
        kind: kind.into(),
        harness: e.harness.as_str().into(),
        registration: registration.into(),
        transcript_page,
        activity,
        source_at: e.source_at,
        label: e.label,
        activity_stale: None,
        oversized: false,
    }
}
