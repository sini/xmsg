use super::{internal, watch, Node};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use tonic::{Request, Response, Status};
use xmsg::activity::{ActivityState, ActivityStatus};
use xmsg::observe_collector_store::Store;
use xmsg::observe_export::{
    EndpointDescriptor, EndpointKind, RegistrationState, SnapshotAvailability,
    TranscriptPageCapability,
};

mod wire {
    tonic::include_proto!("xmsg.directory.v1");
}
use wire::{
    directory_server::{Directory, DirectoryServer},
    update::{Gap, Result as Change},
    *,
};

pub fn server(node: Node) -> DirectoryServer<Node> {
    DirectoryServer::new(node)
}

pub fn seed(store: &Store, seq: i64, now: i64) {
    let at = now;
    let mut declared = serde_json::json!({
        "id":"22222222-2222-4222-8222-222222222222@journal","node":"journal",
        "kind":"instance","harness":"papertrail","state":"registered","source_at":at,
        "activity":{"state":if seq%2==0{"working"}else{"idle"},"state_epoch":"b".repeat(32),
            "incarnation":1,"revision":seq,"changed_at":at,"fresh_at":at}
    });
    if seq % 3 != 1 {
        declared["transcript_page"] = serde_json::json!(if seq % 3 == 2 {
            "page_v1"
        } else {
            "unavailable"
        });
    }
    let snapshot=serde_json::from_value(serde_json::json!({
        "v":2,"node":"journal","scope":"a".repeat(64),"observed_at":at,
        "endpoints":[declared,{"id":"inbox@journal","node":"journal","kind":"service","harness":"unknown","state":"registered"}],
        "truncated":false,"available":if seq%2==0{"available"}else{"partial"},
        "activity":{"status":"enabled","complete":seq%2==0}
    })).unwrap();
    store.ingest_snapshot("journal", snapshot).unwrap();
}

fn project(e: EndpointDescriptor) -> Endpoint {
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
    }
}

fn selected(s: &Selection) -> bool {
    s.source_id == "journal" && s.scope_id == "public"
}

impl Node {
    fn inventory(&self, selection: &Selection, after: Option<&[u8]>) -> Result<Change, Status> {
        let reset = Change::Gap(Gap::ResetRequired.into());
        if !selected(selection) {
            return Ok(reset);
        }
        let view = self
            .store
            .view(Some(&selection.source_id), 0)
            .map_err(internal)?
            .pop()
            .ok_or_else(|| Status::not_found("source"))?;
        if view.history_hidden {
            return Ok(reset);
        }
        let cursor = view
            .cursor
            .ok_or_else(|| Status::unavailable("no source"))?;
        let epoch = cursor
            .epoch
            .ok_or_else(|| Status::unavailable("no epoch"))?;
        let snapshot = view
            .latest_snapshot
            .ok_or_else(|| Status::unavailable("no inventory"))?
            .snapshot;
        if cursor.scope.as_ref() != Some(&snapshot.scope) || snapshot.scope != "a".repeat(64) {
            return Ok(reset);
        }
        let db = Connection::open(&self.tokens).map_err(internal)?;
        let scope = &selection.scope_id;
        let digest = Sha256::digest(serde_json::to_vec(&snapshot).map_err(internal)?).to_vec();
        if let Some(token) = after {
            let prior: Option<(String, Vec<u8>)> = db
                .query_row(
                    "SELECT epoch,digest FROM directory_tokens WHERE token=? AND source=? AND scope=?",
                    params![token, selection.source_id, scope],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(internal)?;
            let Some((old, revision)) = prior else {
                return Ok(reset);
            };
            if old != epoch {
                return Ok(Change::Gap(Gap::EpochChanged.into()));
            }
            if revision == digest {
                return Ok(Change::Ready(token.to_vec()));
            }
        }
        let token = db
            .query_row(
                "INSERT INTO directory_tokens VALUES(randomblob(32),?,?,?,?)
             ON CONFLICT(source,scope,epoch,digest) DO UPDATE SET digest=excluded.digest RETURNING token",
                params![selection.source_id, scope, epoch, digest],
                |r| r.get(0),
            )
            .map_err(internal)?;
        let coverage = match snapshot.available {
            SnapshotAvailability::Available if !snapshot.truncated => inventory::Coverage::Complete,
            SnapshotAvailability::Unavailable => inventory::Coverage::Unavailable,
            _ => inventory::Coverage::Partial,
        };
        Ok(Change::Replacement(Inventory {
            endpoints: snapshot.endpoints.into_iter().map(project).collect(),
            after: token,
            observed_at: snapshot.observed_at,
            coverage: coverage.into(),
            truncated: snapshot.truncated,
            activity_complete: snapshot.activity.status == ActivityStatus::Enabled
                && snapshot.activity.complete,
        }))
    }
}

#[tonic::async_trait]
impl Directory for Node {
    type WatchStream = tokio_stream::wrappers::ReceiverStream<Result<Update, Status>>;
    async fn snapshot(&self, request: Request<Selection>) -> Result<Response<Inventory>, Status> {
        match self.inventory(request.get_ref(), None)? {
            Change::Replacement(data) => Ok(Response::new(data)),
            _ => Err(Status::not_found("selection")),
        }
    }
    async fn watch(&self, request: Request<Resume>) -> Result<Response<Self::WatchStream>, Status> {
        let Resume {
            selection,
            mut after,
        } = request.into_inner();
        let selection = selection.ok_or_else(|| Status::invalid_argument("missing selection"))?;
        let node = self.clone();
        let changes = self.changes.subscribe();
        let mut starting = true;
        let update = |result| Update {
            result: Some(result),
        };
        let stream = watch::subscribe(
            changes,
            move || {
                let result = node.inventory(&selection, Some(&after))?;
                let terminal = matches!(result, Change::Gap(_));
                let mut frames = vec![];
                if let Change::Replacement(data) = &result {
                    after = data.after.clone();
                }
                if !matches!(result, Change::Ready(_)) {
                    frames.push(update(result));
                }
                if starting && !terminal {
                    frames.push(update(Change::Ready(after.clone())));
                }
                starting = false;
                Ok(watch::Batch {
                    frames,
                    more: false,
                    terminal,
                })
            },
            update(Change::Gap(Gap::Lagged.into())),
        );
        Ok(Response::new(stream))
    }
}
