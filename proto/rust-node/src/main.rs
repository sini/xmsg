//! Loopback conformance node. Only the disposable fixture's public selection is served.
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
};
use tokio_stream::{wrappers::TcpListenerStream, Stream, StreamExt};
use tonic::{Request, Response, Status};
use xmsg::observe_collector_store::{NodePolicy, Store};

mod directory;
mod watch;

mod wire {
    tonic::include_proto!("xmsg.history.v1");
}
use wire::{
    frame::Result as Item,
    history_server::{History, HistoryServer},
    *,
};

#[derive(Clone)]
struct Node {
    store: Arc<Store>,
    changes: tokio::sync::broadcast::Sender<()>,
    tokens: PathBuf,
    stall: bool,
}

fn seed(dir: &Path, mode: &str) -> Store {
    let (advance, last, epoch) = match mode {
        "live" => (0, 4, "ep1"),
        "resume" => (3600, 6, "ep1"),
        "stall" => (0, 4, "ep1"),
        "late" => (3600, 6, "ep1"),
        "expire" => (9 * 86400, 7, "ep1"),
        "rotate" => (10 * 86400, 1, "ep2"),
        _ => panic!("unknown fixture phase"),
    };
    let now = 1_795_001_000 + advance;
    let store = Store::open(
        &dir.join("collector"),
        vec![NodePolicy {
            node: "journal".into(),
            labels: false,
            supported: true,
            relay: None,
        }],
        Arc::new(move || now),
    )
    .unwrap();
    let before = store.cursor("journal").unwrap();
    let start = if mode == "rotate" { 0 } else { before.next };
    let last = if mode == "expire" {
        start + 1
    } else {
        last.max(start)
    };
    ingest(&store, start, last, epoch, now);
    directory::seed(&store, last, now);
    store.maintain().unwrap();
    store
}

fn ingest(store: &Store, start: i64, last: i64, epoch: &str, now: i64) {
    let before = store.cursor("journal").unwrap();
    let events: Vec<_> = (start + 1..=last)
        .map(|seq| {
            serde_json::json!({
                "sequence": seq, "source_at": now, "observed_at": now, "persisted_at": now,
                "kind": "message_recorded", "from": "a@journal", "to": "b@journal",
                "message_id": format!("m-{seq}"), "thread_id": "t-1", "available": "not_recorded"
            })
        })
        .collect();
    let page = serde_json::from_value(serde_json::json!({
        "v": 2, "node": "journal", "epoch": epoch, "scope": "a".repeat(64),
        "events": events, "next": last, "has_more": false, "gaps": [], "available": true
    }))
    .unwrap();
    store.ingest_page("journal", &before, page).unwrap();
}

fn drive(node: Node) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(1);
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            if tx.blocking_send(line.unwrap()).is_err() {
                return;
            }
        }
    });
    tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            let count = match command.as_str() {
                "append" => 1,
                "burst" => watch::BUFFER * 2,
                _ => panic!("unknown fixture command"),
            };
            for _ in 0..count {
                let before = node.store.cursor("journal").unwrap();
                let now = node.store.epoch_now();
                ingest(
                    &node.store,
                    before.next,
                    before.next + 1,
                    before.epoch.as_deref().unwrap(),
                    now,
                );
                directory::seed(&node.store, before.next + 1, now);
                let _ = node.changes.send(());
            }
            println!("APPLIED {}", node.store.cursor("journal").unwrap().next);
        }
    });
}

fn internal(_: impl std::fmt::Debug) -> Status {
    Status::internal("fixture storage failed")
}

fn selection(source: &Source) -> bool {
    source.source_id == "journal" && source.scope_id == "public"
}

fn gap(reason: Gap) -> Vec<Item> {
    vec![Item::Gap(reason.into())]
}

impl Node {
    fn read(&self, request: PageRequest) -> Result<Vec<Item>, Status> {
        if !(1..=100).contains(&request.limit) {
            return Err(Status::invalid_argument("limit"));
        }
        let pos = request
            .position
            .ok_or_else(|| Status::invalid_argument("position"))?;
        let source = pos
            .source
            .ok_or_else(|| Status::invalid_argument("source"))?;
        if !selection(&source) {
            return Ok(gap(Gap::ResetRequired));
        }
        let mut view = self
            .store
            .view(Some(&source.source_id), usize::MAX)
            .map_err(internal)?
            .pop()
            .ok_or_else(|| Status::not_found("source"))?;
        if view.history_hidden {
            return Ok(gap(Gap::ResetRequired));
        }
        let cursor = view
            .cursor
            .ok_or_else(|| Status::unavailable("no cursor"))?;
        if cursor.scope.as_deref() != Some(&"a".repeat(64)) {
            return Ok(gap(Gap::ResetRequired));
        }
        let epoch = cursor
            .epoch
            .ok_or_else(|| Status::unavailable("no epoch"))?;
        let db = Connection::open(&self.tokens).map_err(internal)?;
        let after = if pos.after.is_empty() {
            None
        } else {
            let row: Option<(String, i64)> = db
                .query_row(
                    "SELECT epoch,seq FROM tokens WHERE token=? AND source=? AND scope=?",
                    params![pos.after, source.source_id, source.scope_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(internal)?;
            let Some((prior, seq)) = row else {
                return Ok(gap(Gap::ResetRequired));
            };
            if prior != epoch {
                return Ok(gap(Gap::EpochChanged));
            }
            Some(seq)
        };
        view.events
            .retain(|e| e.epoch == epoch && after.is_none_or(|n| e.event.sequence > n));
        view.events.sort_by_key(|e| e.event.sequence);
        // This fixture writes contiguous sequences in one unfiltered source.
        if let Some(n) = after {
            if view.truncated
                && n < cursor.next
                && view.events.first().map(|e| e.event.sequence) != Some(n + 1)
            {
                return Ok(gap(Gap::Retention));
            }
        }
        let token = |seq: i64| {
            db.query_row(
                "INSERT INTO tokens VALUES(randomblob(32),?,?,?,?)
                 ON CONFLICT(source,scope,epoch,seq) DO UPDATE SET seq=excluded.seq
                 RETURNING token",
                params![source.source_id, source.scope_id, epoch, seq],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .map_err(internal)
        };
        let more = view.events.len() > request.limit as usize;
        let mut last = after.unwrap_or(cursor.next);
        let mut frames = Vec::new();
        for row in view.events.into_iter().take(request.limit as usize) {
            last = row.event.sequence;
            let id = serde_json::to_vec(&(&source.source_id, &epoch, last)).map_err(internal)?;
            frames.push(Item::Event(Event {
                source_sequence: None,
                event_id: Sha256::digest(id).to_vec(),
                body: serde_json::to_vec(&row.event).map_err(internal)?,
                after: token(last)?,
            }));
        }
        frames.push(Item::End(PageEnd {
            after: token(last)?,
            has_more: more,
        }));
        Ok(frames)
    }
}

type Frames = Pin<Box<dyn Stream<Item = Result<Frame, Status>> + Send>>;
#[tonic::async_trait]
impl History for Node {
    type WatchTranscriptStream =
        tokio_stream::wrappers::ReceiverStream<Result<TranscriptFrame, Status>>;
    async fn bodies(&self, _: Request<BodiesRequest>) -> Result<Response<BodiesResponse>, Status> {
        Err(Status::unimplemented("Bodies requires the collector"))
    }
    async fn transcript_page(
        &self,
        _: Request<TranscriptPageRequest>,
    ) -> Result<Response<TranscriptPageResponse>, Status> {
        Err(Status::unimplemented(
            "TranscriptPage requires the collector",
        ))
    }
    async fn watch_transcript(
        &self,
        _: Request<WatchTranscriptRequest>,
    ) -> Result<Response<Self::WatchTranscriptStream>, Status> {
        Err(Status::unimplemented(
            "WatchTranscript requires the collector",
        ))
    }
    async fn latest(&self, _: Request<LatestRequest>) -> Result<Response<Window>, Status> {
        Err(Status::unimplemented("Latest requires the collector"))
    }
    type PageStream = Frames;
    type WatchStream = Frames;
    async fn describe(&self, req: Request<Source>) -> Result<Response<Capabilities>, Status> {
        if !selection(req.get_ref()) {
            return Err(Status::not_found("selection"));
        }
        Ok(Response::new(Capabilities {
            supported: vec![Operation::Page.into(), Operation::Watch.into()],
        }))
    }
    async fn page(&self, req: Request<PageRequest>) -> Result<Response<Frames>, Status> {
        let items = self.read(req.into_inner())?;
        let stream = tokio_stream::iter(
            items
                .into_iter()
                .map(|item| Ok(Frame { result: Some(item) })),
        );
        if self.stall {
            return Ok(Response::new(Box::pin(
                stream.take(1).chain(tokio_stream::pending()),
            )));
        }
        Ok(Response::new(Box::pin(stream)))
    }
    async fn watch(&self, request: Request<Resume>) -> Result<Response<Frames>, Status> {
        let mut pos = request.into_inner();
        let changes = self.changes.subscribe();
        let node = self.clone();
        let mut starting = true;
        let frame = |result| Frame {
            result: Some(result),
        };
        let stream = watch::subscribe(
            changes,
            move || {
                let items = if pos.after.is_empty() {
                    gap(Gap::ResetRequired)
                } else {
                    node.read(PageRequest {
                        position: Some(pos.clone()),
                        limit: watch::BUFFER as u32,
                    })?
                };
                let mut batch = watch::Batch {
                    frames: vec![],
                    more: false,
                    terminal: false,
                };
                for item in items {
                    match item {
                        Item::Event(event) => {
                            pos.after = event.after.clone();
                            batch.frames.push(frame(Item::Event(event)));
                        }
                        Item::End(end) => {
                            batch.more = end.has_more;
                            if starting && !batch.more {
                                batch.frames.push(frame(Item::Ready(pos.after.clone())));
                                starting = false;
                            }
                        }
                        Item::Gap(reason) => {
                            batch.terminal = true;
                            batch.frames.push(frame(Item::Gap(reason)));
                        }
                        Item::Ready(_) => unreachable!(),
                    }
                }
                Ok(batch)
            },
            frame(Item::Gap(Gap::Lagged.into())),
        );
        Ok(Response::new(Box::pin(stream)))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let dir = PathBuf::from(std::env::args().nth(1).unwrap());
    let mode = std::env::args().nth(2).unwrap();
    let tokens = dir.join("tokens.db");
    Connection::open(&tokens).unwrap().execute_batch(
        "CREATE TABLE IF NOT EXISTS tokens(token BLOB PRIMARY KEY,source TEXT,scope TEXT,epoch TEXT,seq INTEGER,UNIQUE(source,scope,epoch,seq));
         CREATE TABLE IF NOT EXISTS directory_tokens(token BLOB PRIMARY KEY,source TEXT,scope TEXT,epoch TEXT,digest BLOB,UNIQUE(source,scope,epoch,digest))"
    ).unwrap();
    let node = Node {
        store: Arc::new(seed(&dir, &mode)),
        changes: tokio::sync::broadcast::channel(watch::BUFFER).0,
        tokens,
        stall: mode == "stall",
    };
    if matches!(mode.as_str(), "live" | "resume") {
        drive(node.clone());
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("{}", listener.local_addr().unwrap());
    tonic::transport::Server::builder()
        .add_service(directory::server(node.clone()))
        .add_service(HistoryServer::new(node))
        .serve_with_incoming(TcpListenerStream::new(listener))
        .await
        .unwrap();
}
