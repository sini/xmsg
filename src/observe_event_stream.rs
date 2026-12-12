use serde::{Deserialize, Serialize};

pub(crate) const CAPABILITY_HEADER: &str = "x-xmsg-observe-events-stream";
pub(crate) const PATH: &str = "/fed/v2/observe/events/stream";
pub(crate) const FRAME_BYTES: usize = crate::observe_export::MAX_BYTES + 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Frame {
    Page {
        page: serde_json::Value,
        boundary: bool,
    },
    Heartbeat {
        node: String,
        epoch: String,
        scope: String,
        next: i64,
    },
    Denied,
}
