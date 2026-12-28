"""Independent generated-Python client proving all six READ surfaces resume without gaps or duplicates.

Only generated protobuf/gRPC stubs cross the wire. Effect and checkpoint are committed in one
SQLite transaction keyed by (service, operation, source_id, scope_id, actor_view, projection).
"""

import hashlib
import json
import sqlite3
import sys

import grpc
from xmsg.attention.v1 import attention_pb2 as a
from xmsg.attention.v1.attention_pb2_grpc import AttentionStub
from xmsg.directory.v1 import directory_pb2 as d
from xmsg.directory.v1.directory_pb2_grpc import DirectoryStub
from xmsg.history.v1 import history_pb2 as h
from xmsg.history.v1.history_pb2_grpc import HistoryStub
from xmsg.observe.v1 import observe_pb2 as o
from xmsg.observe.v1.observe_pb2_grpc import ObserveExportStub


class BearerAuth(grpc.UnaryUnaryClientInterceptor, grpc.UnaryStreamClientInterceptor):
    def __init__(self, bearer: str):
        self.bearer = bearer

    def intercept_unary_unary(self, continuation, details, message):
        meta = (("authorization", "Bearer " + self.bearer),)
        return continuation(details._replace(metadata=meta), message)

    intercept_unary_stream = intercept_unary_unary


def init_db(db: sqlite3.Connection) -> None:
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS checkpoints (
            service TEXT NOT NULL,
            operation TEXT NOT NULL,
            source_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            actor_view TEXT NOT NULL,
            projection TEXT NOT NULL,
            cursor BLOB NOT NULL,
            PRIMARY KEY (service, operation, source_id, scope_id, actor_view, projection)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS history_events (
            source_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            event_id BLOB NOT NULL,
            body BLOB NOT NULL,
            PRIMARY KEY (source_id, scope_id, event_id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS history_bodies (
            source_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            message_id TEXT NOT NULL,
            item_id TEXT NOT NULL,
            status INTEGER NOT NULL,
            text BLOB NOT NULL,
            truncated INTEGER NOT NULL,
            PRIMARY KEY (source_id, scope_id, message_id, item_id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS transcript_rows (
            source_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            incarnation TEXT NOT NULL,
            row_key TEXT NOT NULL,
            payload BLOB NOT NULL,
            PRIMARY KEY (source_id, scope_id, incarnation, row_key)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS attention_items (
            source_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            item_id TEXT NOT NULL,
            oversized INTEGER NOT NULL,
            PRIMARY KEY (source_id, scope_id, item_id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS attention_changes (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            op TEXT NOT NULL,
            item_id TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS directory_endpoints (
            source_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            endpoint_id TEXT NOT NULL,
            label TEXT NOT NULL,
            PRIMARY KEY (source_id, scope_id, endpoint_id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS directory_changes (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            op TEXT NOT NULL,
            endpoint_id TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS export_events (
            source_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            projection TEXT NOT NULL,
            event_id TEXT NOT NULL,
            truncated INTEGER NOT NULL,
            PRIMARY KEY (source_id, scope_id, projection, event_id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS duplicate_counts (
            service TEXT NOT NULL,
            source_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            count INTEGER NOT NULL,
            PRIMARY KEY (service, source_id, scope_id)
        )
        """
    )
    db.commit()


def record_duplicate(db: sqlite3.Connection, service: str, source_id: str, scope_id: str) -> None:
    db.execute(
        """
        INSERT INTO duplicate_counts (service, source_id, scope_id, count)
        VALUES (?, ?, ?, 1)
        ON CONFLICT(service, source_id, scope_id) DO UPDATE SET count = count + 1
        """,
        (service, source_id, scope_id),
    )


def get_duplicates(db: sqlite3.Connection, service: str, source_id: str, scope_id: str) -> int:
    row = db.execute(
        "SELECT count FROM duplicate_counts WHERE service=? AND source_id=? AND scope_id=?",
        (service, source_id, scope_id),
    ).fetchone()
    return int(row[0]) if row else 0


def load_cursor(
    db: sqlite3.Connection,
    service: str,
    operation: str,
    source_id: str,
    scope_id: str,
    actor_view: str = "",
    projection: str = "",
) -> bytes:
    row = db.execute(
        """
        SELECT cursor FROM checkpoints
        WHERE service=? AND operation=? AND source_id=? AND scope_id=? AND actor_view=? AND projection=?
        """,
        (service, operation, source_id, scope_id, actor_view, projection),
    ).fetchone()
    return bytes(row[0]) if row else b""


def save_cursor(
    db: sqlite3.Connection,
    service: str,
    operation: str,
    source_id: str,
    scope_id: str,
    cursor: bytes,
    actor_view: str = "",
    projection: str = "",
) -> None:
    db.execute(
        """
        INSERT OR REPLACE INTO checkpoints
            (service, operation, source_id, scope_id, actor_view, projection, cursor)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (service, operation, source_id, scope_id, actor_view, projection, cursor),
    )


def history_channel(address: str, bearer: str) -> grpc.Channel:
    plain = grpc.insecure_channel(address)
    return grpc.intercept_channel(plain, BearerAuth(bearer))


def run_history_page(
    stub: HistoryStub,
    db: sqlite3.Connection,
    source_id: str,
    scope_id: str,
    limit: int = 2,
    crash_on_event_index: int | None = None,
) -> None:
    source = h.Source(source_id=source_id, scope_id=scope_id)
    supported = stub.Describe(source, timeout=5).supported
    if h.OPERATION_WATCH not in supported:
        print("UNSUPPORTED Watch", flush=True)
    if h.OPERATION_PAGE not in supported:
        raise RuntimeError("UNSUPPORTED Page")

    cursor = load_cursor(db, "history", "Page", source_id, scope_id)
    seen_events = 0
    while True:
        req = h.PageRequest(position=h.Resume(source=source, after=cursor), limit=limit)
        end = None
        for frame in stub.Page(req, timeout=10):
            if end is not None:
                raise ValueError("frame after PageEnd")
            kind = frame.WhichOneof("result")
            if kind == "gap":
                raise ValueError(f"continuity gap {frame.gap}")
            if kind == "end":
                end = frame.end
            elif kind == "event" and frame.event.after and frame.event.event_id:
                seen_events += 1
                if crash_on_event_index is not None and seen_events == crash_on_event_index:
                    # Receive B and exit before committing B or advancing checkpoint.
                    print(f"RECEIVED_BEFORE_COMMIT {frame.event.event_id.hex()}", flush=True)
                    sys.exit(70)
                event = frame.event
                with db:
                    exists = db.execute(
                        "SELECT 1 FROM history_events WHERE source_id=? AND scope_id=? AND event_id=?",
                        (source_id, scope_id, event.event_id),
                    ).fetchone()
                    if exists:
                        record_duplicate(db, "history", source_id, scope_id)
                    else:
                        db.execute(
                            "INSERT INTO history_events (source_id, scope_id, event_id, body) VALUES (?, ?, ?, ?)",
                            (source_id, scope_id, event.event_id, event.body),
                        )
                    save_cursor(db, "history", "Page", source_id, scope_id, event.after)
                cursor = event.after
                print("APPLIED", event.event_id.hex(), flush=True)
            else:
                raise ValueError(f"invalid frame {kind}")
        if end is None or not end.after:
            raise ValueError("incomplete page: missing PageEnd")
        with db:
            save_cursor(db, "history", "Page", source_id, scope_id, end.after)
        print("PAGE_END", flush=True)
        if not end.has_more:
            return
        if end.after == req.position.after:
            raise ValueError("no progress on Page")
        cursor = end.after


def run_history_watch(
    stub: HistoryStub,
    db: sqlite3.Connection,
    source_id: str,
    scope_id: str,
    stop_after_count: int | None = None,
    crash_after_ready_or_event: bool = False,
) -> None:
    source = h.Source(source_id=source_id, scope_id=scope_id)
    supported = stub.Describe(source, timeout=5).supported
    if h.OPERATION_WATCH not in supported:
        print("UNSUPPORTED Watch", flush=True)
        raise RuntimeError("UNSUPPORTED Watch")

    cursor = load_cursor(db, "history", "Watch", source_id, scope_id)
    if not cursor:
        cursor = load_cursor(db, "history", "Page", source_id, scope_id)

    applied = 0
    stream = stub.Watch(h.Resume(source=source, after=cursor), timeout=60)
    try:
        for frame in stream:
            kind = frame.WhichOneof("result")
            if kind == "ready":
                # Ready never advances the checkpoint.
                print("READY", flush=True)
                continue
            if kind == "gap":
                print(f"GAP {frame.gap}", flush=True)
                raise ValueError(f"continuity gap {frame.gap}")
            if kind == "event" and frame.event.after and frame.event.event_id:
                if crash_after_ready_or_event:
                    print(f"RECEIVED_BEFORE_COMMIT {frame.event.event_id.hex()}", flush=True)
                    sys.exit(70)
                event = frame.event
                with db:
                    exists = db.execute(
                        "SELECT 1 FROM history_events WHERE source_id=? AND scope_id=? AND event_id=?",
                        (source_id, scope_id, event.event_id),
                    ).fetchone()
                    if exists:
                        record_duplicate(db, "history", source_id, scope_id)
                    else:
                        db.execute(
                            "INSERT INTO history_events (source_id, scope_id, event_id, body) VALUES (?, ?, ?, ?)",
                            (source_id, scope_id, event.event_id, event.body),
                        )
                    save_cursor(db, "history", "Watch", source_id, scope_id, event.after)
                applied += 1
                print("APPLIED", event.event_id.hex(), flush=True)
                if stop_after_count is not None and applied >= stop_after_count:
                    return
            else:
                raise ValueError(f"invalid watch frame {kind}")
    finally:
        stream.cancel()


def run_history_latest(
    stub: HistoryStub,
    db: sqlite3.Connection,
    source_ids: list[str],
    scope_id: str,
    limit: int,
) -> None:
    sources = [h.Source(source_id=s, scope_id=scope_id) for s in source_ids]
    # Capture source heads and page older entries using the exact same `before` token.
    before = b""
    collected = []
    while True:
        win = stub.Latest(h.LatestRequest(sources=sources, before=before, limit=limit), timeout=10)
        if win.HasField("gap"):
            raise ValueError(f"latest gap {win.gap}")
        for row in win.newest_first:
            collected.append((row.source_id, json.loads(row.body)["message_id"], row.received_at))
        if not before:
            # Persist each watch_from cursor separately in one SQLite transaction.
            with db:
                for wf in win.watch_from:
                    save_cursor(
                        db,
                        "history",
                        "Watch",
                        wf.source.source_id,
                        wf.source.scope_id,
                        wf.after,
                    )
            before = win.before
        if not win.truncated:
            break
    print("LATEST", json.dumps(collected), flush=True)


def run_bodies(mode: str, address: str, db: sqlite3.Connection, payload: dict) -> None:
    bearer = payload["bearer"]
    unauth_bearer = payload["unauth_bearer"]
    node = payload["node"]
    masked_node = payload["masked_node"]
    unauth_node = payload["unauth_node"]
    endpoint = payload["endpoint"]
    state_epoch = payload["state_epoch"]

    stub = HistoryStub(history_channel(address, bearer))
    unauth_stub = HistoryStub(history_channel(address, unauth_bearer))

    if mode == "bodies-default-off":
        caps = stub.Describe(h.Source(source_id=node, scope_id="node"), timeout=5)
        assert h.OPERATION_BODIES not in caps.supported, list(caps.supported)
        try:
            stub.Bodies(
                h.BodiesRequest(
                    items=[
                        h.BodyQuery(
                            item_id="off-1",
                            source=h.Source(source_id=node, scope_id="node"),
                            message_id="m-1",
                        )
                    ]
                ),
                timeout=5,
            )
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.UNIMPLEMENTED, exc.code()
        else:
            raise AssertionError("expected UNIMPLEMENTED when History.Bodies is default-off")
        print("DEFAULT_OFF_OK", flush=True)
        return

    if mode == "bodies-enabled":
        caps = stub.Describe(h.Source(source_id=node, scope_id="node"), timeout=5)
        assert h.OPERATION_BODIES in caps.supported, list(caps.supported)

        # Seed a History Page/Watch checkpoint to prove Bodies retries never touch History checkpoints.
        with db:
            save_cursor(db, "history", "Page", node, "node", b"page-token-1")
            save_cursor(db, "history", "Watch", node, "node", b"watch-token-1")

        # Two distinct item_ids for one authorized message_id + missing + cap_disabled + deferred + masked.
        req = h.BodiesRequest(
            items=[
                h.BodyQuery(
                    item_id="auth-ok-1",
                    source=h.Source(source_id=node, scope_id="node"),
                    message_id="m-ok",
                ),
                h.BodyQuery(
                    item_id="auth-ok-2",
                    source=h.Source(source_id=node, scope_id="node"),
                    message_id="m-ok",
                ),
                h.BodyQuery(
                    item_id="auth-missing",
                    source=h.Source(source_id=node, scope_id="node"),
                    message_id="m-missing",
                ),
                h.BodyQuery(
                    item_id="auth-cap-disabled",
                    source=h.Source(source_id=node, scope_id="node"),
                    message_id="m-cap-disabled",
                ),
                h.BodyQuery(
                    item_id="auth-deferred",
                    source=h.Source(source_id=node, scope_id="node"),
                    message_id="m-deferred",
                ),
                h.BodyQuery(
                    item_id="masked-present",
                    source=h.Source(source_id=masked_node, scope_id="node"),
                    message_id="m-ok",
                ),
                h.BodyQuery(
                    item_id="masked-absent",
                    source=h.Source(source_id=masked_node, scope_id="node"),
                    message_id="m-nonexistent",
                ),
                h.BodyQuery(
                    item_id="receipt-mismatch",
                    source=h.Source(source_id=node, scope_id="node"),
                    message_id="m-ok",
                    receipt=h.RecipientReceipt(
                        sender="s@node",
                        recipient=endpoint,
                        state_epoch=state_epoch,
                        incarnation=999,
                    ),
                ),
            ]
        )
        # First call simulates a lost response before DB commit; keyed retry must replay cleanly.
        _lost = stub.Bodies(req, timeout=5)
        resp = stub.Bodies(req, timeout=5)
        by_id = {r.item_id: r for r in resp.results}
        assert by_id["auth-ok-1"].status == h.BODY_STATUS_OK
        assert by_id["auth-ok-2"].status == h.BODY_STATUS_OK
        assert by_id["auth-ok-1"].body.text == b"hello body"
        assert by_id["auth-ok-2"].body.text == b"hello body"
        assert by_id["auth-missing"].status == h.BODY_STATUS_NOT_FOUND
        assert by_id["auth-cap-disabled"].status == h.BODY_STATUS_CAPTURE_DISABLED
        assert by_id["auth-deferred"].status == h.BODY_STATUS_DEFERRED
        assert by_id["masked-present"].status == h.BODY_STATUS_DENIED
        assert by_id["masked-absent"].status == h.BODY_STATUS_DENIED
        assert by_id["receipt-mismatch"].status == h.BODY_STATUS_DENIED
        for k in ("auth-missing", "auth-cap-disabled", "auth-deferred", "masked-present", "masked-absent", "receipt-mismatch"):
            assert not by_id[k].HasField("body"), k

        with db:
            for r in resp.results:
                text = r.body.text if r.HasField("body") else b""
                trunc = 1 if (r.HasField("body") and r.body.truncated) else 0
                db.execute(
                    """
                    INSERT OR REPLACE INTO history_bodies
                        (source_id, scope_id, message_id, item_id, status, text, truncated)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (node, "node", "batch", r.item_id, r.status, text, trunc),
                )

        # History checkpoints must remain untouched after Bodies retry.
        assert load_cursor(db, "history", "Page", node, "node") == b"page-token-1"
        assert load_cursor(db, "history", "Watch", node, "node") == b"watch-token-1"

        # Duplicate item_id and batch > 32 (33 items) must be INVALID_ARGUMENT.
        for bad_req in (
            h.BodiesRequest(
                items=[
                    h.BodyQuery(item_id="dup", source=h.Source(source_id=node, scope_id="node"), message_id="m-ok"),
                    h.BodyQuery(item_id="dup", source=h.Source(source_id=node, scope_id="node"), message_id="m-ok"),
                ]
            ),
            h.BodiesRequest(
                items=[
                    h.BodyQuery(item_id=f"i-{i}", source=h.Source(source_id=node, scope_id="node"), message_id="m-ok")
                    for i in range(33)
                ]
            ),
        ):
            try:
                stub.Bodies(bad_req, timeout=5)
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.INVALID_ARGUMENT, exc.code()
            else:
                raise AssertionError("expected INVALID_ARGUMENT")

        # Unauthorized reader must receive item-level DENIED without releasing any body bytes.
        unauth_resp = unauth_stub.Bodies(
            h.BodiesRequest(
                items=[
                    h.BodyQuery(
                        item_id="unauth-1",
                        source=h.Source(source_id=unauth_node, scope_id="node"),
                        message_id="m-ok",
                    )
                ]
            ),
            timeout=5,
        )
        assert len(unauth_resp.results) == 1
        assert unauth_resp.results[0].item_id == "unauth-1"
        assert unauth_resp.results[0].status == h.BODY_STATUS_DENIED
        assert not unauth_resp.results[0].HasField("body")

        print("BODIES_ENABLED_OK", flush=True)
        return

    if mode == "bodies-revoked":
        try:
            resp = stub.Bodies(
                h.BodiesRequest(
                    items=[
                        h.BodyQuery(
                            item_id="rev-1",
                            source=h.Source(source_id=node, scope_id="node"),
                            message_id="m-ok",
                        )
                    ]
                ),
                timeout=5,
            )
        except grpc.RpcError as exc:
            assert exc.code() in (grpc.StatusCode.PERMISSION_DENIED, grpc.StatusCode.UNAUTHENTICATED), exc.code()
        else:
            assert len(resp.results) == 1 and resp.results[0].status == h.BODY_STATUS_DENIED
            assert not resp.results[0].HasField("body")
        print("BODIES_REVOKED_OK", flush=True)
        return


def run_transcripts(mode: str, address: str, db: sqlite3.Connection, payload: dict) -> None:
    bearer = payload["bearer"]
    unauth_bearer = payload["unauth_bearer"]
    node = payload["node"]
    masked_node = payload["masked_node"]
    unauth_node = payload["unauth_node"]
    session = payload["session"]
    incarnation = payload["incarnation"]
    scope_id = f"session/{session}@{node}"

    stub = HistoryStub(history_channel(address, bearer))
    unauth_stub = HistoryStub(history_channel(address, unauth_bearer))
    src = h.Source(source_id=node, scope_id=scope_id)

    if mode == "transcripts-default-off":
        caps = stub.Describe(h.Source(source_id=node, scope_id="node"), timeout=5)
        assert h.OPERATION_TRANSCRIPT_PAGE not in caps.supported
        assert h.OPERATION_WATCH_TRANSCRIPT not in caps.supported
        for fn in (
            lambda: stub.TranscriptPage(h.TranscriptPageRequest(source=src, limit=10), timeout=5),
            lambda: list(stub.WatchTranscript(h.WatchTranscriptRequest(source=src), timeout=5)),
        ):
            try:
                fn()
                raise AssertionError("expected UNIMPLEMENTED")
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.UNIMPLEMENTED, exc.code()
        print("DEFAULT_OFF_OK", flush=True)
        return

    if mode == "transcripts-page":
        caps = stub.Describe(h.Source(source_id=node, scope_id="node"), timeout=5)
        assert h.OPERATION_TRANSCRIPT_PAGE in caps.supported
        assert h.OPERATION_WATCH_TRANSCRIPT in caps.supported
        for call in (
            lambda: unauth_stub.TranscriptPage(h.TranscriptPageRequest(source=src, limit=1), timeout=5),
            lambda: unauth_stub.TranscriptPage(
                h.TranscriptPageRequest(
                    source=h.Source(source_id=unauth_node, scope_id=f"session/{session}@{unauth_node}"),
                    limit=1,
                ),
                timeout=5,
            ),
            lambda: stub.TranscriptPage(
                h.TranscriptPageRequest(
                    source=h.Source(source_id=masked_node, scope_id=f"session/{session}@{masked_node}"),
                    limit=1,
                ),
                timeout=5,
            ),
        ):
            try:
                call()
                raise AssertionError("expected PERMISSION_DENIED")
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.PERMISSION_DENIED, exc.code()

        cursor = load_cursor(db, "history", "TranscriptPage", node, scope_id)
        crash_on_second = bool(payload.get("crash_on_second"))
        pages = 0
        while True:
            page = stub.TranscriptPage(
                h.TranscriptPageRequest(
                    source=src,
                    cursor=cursor,
                    limit=1,
                    order=h.TRANSCRIPT_ORDER_NEWEST_FIRST,
                    live_before=h.TranscriptCheckpoint(incarnation=incarnation, offset=200),
                ),
                timeout=5,
            )
            assert page.status == h.TRANSCRIPT_STATUS_OK, page
            pages += 1
            if crash_on_second and pages == 2:
                print("RECEIVED_BEFORE_COMMIT_PAGE2", flush=True)
                sys.exit(70)
            with db:
                for ev in page.events:
                    row_key = (
                        f"page:{ev.transport_id}"
                        if ev.HasField("transport_id") and ev.transport_id
                        else f"page:{hashlib.sha256(ev.SerializeToString(deterministic=True)).hexdigest()}"
                    )
                    payload_bytes = (
                        ev.content.text.encode()
                        if hasattr(ev.content, "text")
                        else b"page"
                    )
                    exists = db.execute(
                        "SELECT 1 FROM transcript_rows WHERE source_id=? AND scope_id=? AND incarnation=? AND row_key=?",
                        (node, scope_id, incarnation, row_key),
                    ).fetchone()
                    if exists:
                        record_duplicate(db, "transcripts", node, scope_id)
                    else:
                        db.execute(
                            "INSERT INTO transcript_rows (source_id, scope_id, incarnation, row_key, payload) VALUES (?, ?, ?, ?, ?)",
                            (node, scope_id, incarnation, row_key, payload_bytes),
                        )
                if page.next_cursor:
                    save_cursor(db, "history", "TranscriptPage", node, scope_id, page.next_cursor)
            if not page.has_more or (payload.get("max_pages") and pages >= payload["max_pages"]):
                break
            assert page.next_cursor and page.next_cursor != cursor
            cursor = page.next_cursor
        print("TRANSCRIPTS_PAGE_OK", flush=True)
        return

    if mode == "transcripts-watch":
        raw_cp = load_cursor(db, "history", "WatchTranscript", node, scope_id)
        if raw_cp:
            cp_obj = json.loads(raw_cp.decode())
            after = h.TranscriptCheckpoint(incarnation=cp_obj["incarnation"], offset=cp_obj["offset"])
        else:
            after = h.TranscriptCheckpoint(incarnation=incarnation, offset=100)

        crash_before_commit = bool(payload.get("crash_before_commit"))
        expect_gap = bool(payload.get("expect_gap"))
        stream = stub.WatchTranscript(
            h.WatchTranscriptRequest(source=src, after=after, timestamps=True),
            timeout=5,
        )
        for frame in stream:
            kind = frame.WhichOneof("result")
            if kind == "ready":
                # Never advance checkpoint on Ready.
                continue
            if kind == "gap":
                if expect_gap:
                    print("TRANSCRIPTS_GAP_OK", flush=True)
                    return
                raise AssertionError(f"unexpected transcript gap {frame.gap}")
            if kind == "row":
                if crash_before_commit:
                    print(f"RECEIVED_BEFORE_COMMIT {frame.row.checkpoint.offset}", flush=True)
                    sys.exit(70)
                cp_bytes = json.dumps(
                    {"incarnation": frame.row.checkpoint.incarnation, "offset": frame.row.checkpoint.offset}
                ).encode()
                row_key = f"watch:{frame.row.checkpoint.offset}"
                payload_bytes = (
                    frame.row.event.content.text.encode()
                    if frame.row.HasField("event") and hasattr(frame.row.event.content, "text")
                    else b"watch"
                )
                with db:
                    exists = db.execute(
                        "SELECT 1 FROM transcript_rows WHERE source_id=? AND scope_id=? AND incarnation=? AND row_key=?",
                        (node, scope_id, frame.row.checkpoint.incarnation, row_key),
                    ).fetchone()
                    if exists:
                        record_duplicate(db, "transcripts", node, scope_id)
                    else:
                        db.execute(
                            "INSERT INTO transcript_rows (source_id, scope_id, incarnation, row_key, payload) VALUES (?, ?, ?, ?, ?)",
                            (node, scope_id, frame.row.checkpoint.incarnation, row_key, payload_bytes),
                        )
                    save_cursor(db, "history", "WatchTranscript", node, scope_id, cp_bytes)
            else:
                raise AssertionError(f"unexpected frame {kind}")
        if expect_gap:
            raise AssertionError("expected gap on incarnation change")
        print("TRANSCRIPTS_WATCH_OK", flush=True)
        return

    if mode == "transcripts-verify":
        control_db = sqlite3.connect(payload["control_db"])
        dups = get_duplicates(db, "transcripts", node, scope_id)
        assert dups == 0, f"expected 0 transcript duplicates, got {dups}"
        got = [
            (r[0], bytes(r[1]))
            for r in db.execute(
                "SELECT row_key, payload FROM transcript_rows WHERE source_id=? AND scope_id=? ORDER BY rowid",
                (node, scope_id),
            ).fetchall()
        ]
        ctrl = [
            (r[0], bytes(r[1]))
            for r in control_db.execute(
                "SELECT row_key, payload FROM transcript_rows WHERE source_id=? AND scope_id=? ORDER BY rowid",
                (node, scope_id),
            ).fetchall()
        ]
        assert len(got) >= 3, f"expected >=3 transcript rows (page + watch), got {got}"
        assert got == ctrl, f"transcript mismatch: got={got} ctrl={ctrl}"
        print("EXACT", flush=True)
        return

    if mode == "transcripts-revoked":
        stream = stub.WatchTranscript(h.WatchTranscriptRequest(source=src), timeout=5)
        first = next(stream)
        assert first.WhichOneof("result") == "row"
        try:
            next(stream)
            raise AssertionError("expected PERMISSION_DENIED after revocation")
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.PERMISSION_DENIED, exc.code()
        print("REVOKED_OK", flush=True)
        return


def run_attention(mode: str, address: str, db: sqlite3.Connection, payload: dict) -> None:
    bearer = payload["bearer"]
    node = payload["node"]
    second_node = payload.get("second_node", "second.node")
    stub = AttentionStub(history_channel(address, bearer))
    sel = a.Selection(source_id=node, scope_id="attention")

    if mode == "attention-default-off":
        caps = stub.Describe(sel, timeout=5)
        assert a.OPERATION_PAGE not in caps.supported
        assert a.OPERATION_WATCH not in caps.supported
        for call in (
            lambda: stub.Page(a.PageRequest(selection=sel, limit=10, order=a.ORDER_NEWEST_FIRST), timeout=5),
            lambda: list(stub.Watch(a.WatchRequest(selection=sel), timeout=5)),
        ):
            try:
                call()
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.UNIMPLEMENTED, exc.code()
            else:
                raise AssertionError("expected UNIMPLEMENTED")
        print("DEFAULT_OFF_OK", flush=True)
        return

    if mode == "attention-denied":
        for call in (
            lambda: stub.Page(a.PageRequest(selection=sel, limit=10, order=a.ORDER_NEWEST_FIRST), timeout=5),
            lambda: list(stub.Watch(a.WatchRequest(selection=sel), timeout=5)),
        ):
            try:
                call()
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.PERMISSION_DENIED, exc.code()
            else:
                raise AssertionError("expected PERMISSION_DENIED on Attention")
        print("DENIED_OK", flush=True)
        return

    if mode == "attention-page":
        caps = stub.Describe(sel, timeout=5)
        assert a.OPERATION_PAGE in caps.supported
        assert a.OPERATION_WATCH in caps.supported
        cursor = load_cursor(db, "attention", "Page", node, "attention")
        watch_cursor = load_cursor(db, "attention", "Watch", node, "attention")
        while True:
            resp = stub.Page(
                a.PageRequest(selection=sel, cursor=cursor, limit=2, order=a.ORDER_NEWEST_FIRST),
                timeout=5,
            )
            assert resp.has_more == bool(resp.next_cursor)
            with db:
                for item in resp.items:
                    exists = db.execute(
                        "SELECT 1 FROM attention_items WHERE source_id=? AND scope_id=? AND item_id=?",
                        (node, "attention", item.id),
                    ).fetchone()
                    if exists:
                        record_duplicate(db, "attention", node, "attention")
                    else:
                        db.execute(
                            "INSERT INTO attention_items (source_id, scope_id, item_id, oversized) VALUES (?, ?, ?, ?)",
                            (node, "attention", item.id, 1 if item.oversized else 0),
                        )
                    db.execute(
                        "INSERT INTO attention_changes (source_id, scope_id, op, item_id) VALUES (?, ?, 'page', ?)",
                        (node, "attention", item.id),
                    )
                if not watch_cursor and resp.watch_cursor:
                    watch_cursor = resp.watch_cursor
                    save_cursor(db, "attention", "Watch", node, "attention", watch_cursor)
                if resp.next_cursor:
                    save_cursor(db, "attention", "Page", node, "attention", resp.next_cursor)
            if not resp.has_more:
                break
            cursor = resp.next_cursor

        print("ATTENTION_PAGE_OK", flush=True)
        return

    if mode == "attention-watch":
        cursor = load_cursor(db, "attention", "Watch", node, "attention")
        crash_on_id = payload.get("crash_on_id")
        stop_after = payload.get("stop_after")
        applied = 0
        stream = stub.Watch(a.WatchRequest(selection=sel, after=cursor), timeout=10)
        try:
            for frame in stream:
                kind = frame.WhichOneof("result")
                if kind == "ready":
                    # Never advance checkpoint on Ready.
                    continue
                if kind == "gap":
                    raise AssertionError(f"attention gap {frame.gap}")
                if kind == "delta":
                    dlt = frame.delta
                    dk = dlt.WhichOneof("change")
                    item_id = dlt.upsert.id if dk == "upsert" else dlt.clear.id
                    if crash_on_id and item_id == crash_on_id:
                        print(f"RECEIVED_BEFORE_COMMIT {item_id}", flush=True)
                        sys.exit(70)
                    with db:
                        if dk == "upsert":
                            exists = db.execute(
                                "SELECT 1 FROM attention_items WHERE source_id=? AND scope_id=? AND item_id=?",
                                (node, "attention", dlt.upsert.id),
                            ).fetchone()
                            if exists:
                                record_duplicate(db, "attention", node, "attention")
                            else:
                                db.execute(
                                    "INSERT INTO attention_items (source_id, scope_id, item_id, oversized) VALUES (?, ?, ?, ?)",
                                    (node, "attention", dlt.upsert.id, 1 if dlt.upsert.oversized else 0),
                                )
                            db.execute(
                                "INSERT INTO attention_changes (source_id, scope_id, op, item_id) VALUES (?, ?, 'upsert', ?)",
                                (node, "attention", dlt.upsert.id),
                            )
                        elif dk == "clear":
                            db.execute(
                                "DELETE FROM attention_items WHERE source_id=? AND scope_id=? AND item_id=?",
                                (node, "attention", dlt.clear.id),
                            )
                            db.execute(
                                "INSERT INTO attention_changes (source_id, scope_id, op, item_id) VALUES (?, ?, 'clear', ?)",
                                (node, "attention", dlt.clear.id),
                            )
                        if dlt.resume_cursor:
                            save_cursor(db, "attention", "Watch", node, "attention", dlt.resume_cursor)
                    applied += 1
                    if stop_after is not None and applied >= stop_after:
                        break
        finally:
            stream.cancel()
        print("ATTENTION_WATCH_OK", flush=True)
        return

    if mode == "attention-verify":
        expected = payload["expected"]
        dups = get_duplicates(db, "attention", node, "attention")
        assert dups == 0, f"expected 0 attention duplicates, got {dups}"
        rows = db.execute(
            "SELECT item_id FROM attention_items WHERE source_id=? AND scope_id=? ORDER BY item_id",
            (node, "attention"),
        ).fetchall()
        assert [r[0] for r in rows] == sorted(expected), ([r[0] for r in rows], expected)
        changes = db.execute(
            "SELECT op, item_id FROM attention_changes WHERE source_id=? AND scope_id=? ORDER BY seq",
            (node, "attention"),
        ).fetchall()
        if "expected_changes" in payload:
            exp_changes = [tuple(c) for c in payload["expected_changes"]]
            assert changes == exp_changes, (changes, exp_changes)
        if "control_db" in payload:
            ctrl_db = sqlite3.connect(payload["control_db"])
            ctrl_changes = ctrl_db.execute(
                "SELECT op, item_id FROM attention_changes WHERE source_id=? AND scope_id=? ORDER BY seq",
                (node, "attention"),
            ).fetchall()
            assert changes == ctrl_changes, (changes, ctrl_changes)
        print("EXACT", flush=True)
        return


def run_directory(mode: str, address: str, db: sqlite3.Connection, payload: dict) -> None:
    bearer = payload["bearer"]
    node = payload["node"]
    stub = DirectoryStub(history_channel(address, bearer))
    sel = d.Selection(source_id=node, scope_id="directory")

    if mode == "directory-default-off":
        caps = stub.Describe(d.Selection(source_id=node, scope_id="node"), timeout=5)
        assert d.OPERATION_PAGE not in caps.supported
        assert d.OPERATION_WATCH_DELTAS not in caps.supported
        for call in (
            lambda: stub.Page(d.PageRequest(selection=sel, limit=10, order=d.ORDER_NEWEST_FIRST), timeout=5),
            lambda: list(stub.WatchDeltas(d.WatchRequest(selection=sel), timeout=5)),
        ):
            try:
                call()
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.UNIMPLEMENTED, exc.code()
            else:
                raise AssertionError("expected UNIMPLEMENTED")
        print("DEFAULT_OFF_OK", flush=True)
        return

    if mode == "directory-denied":
        for call in (
            lambda: stub.Page(d.PageRequest(selection=sel, limit=10, order=d.ORDER_NEWEST_FIRST), timeout=5),
            lambda: list(stub.WatchDeltas(d.WatchRequest(selection=sel), timeout=5)),
        ):
            try:
                call()
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.PERMISSION_DENIED, exc.code()
            else:
                raise AssertionError("expected PERMISSION_DENIED on Directory")
        print("DENIED_OK", flush=True)
        return

    if mode == "directory-page":
        caps = stub.Describe(d.Selection(source_id=node, scope_id="node"), timeout=5)
        assert d.OPERATION_PAGE in caps.supported
        assert d.OPERATION_WATCH_DELTAS in caps.supported
        staged = []
        cursor = b""
        watch_cursor = b""
        while True:
            resp = stub.Page(d.PageRequest(selection=sel, cursor=cursor, limit=2, order=d.ORDER_NEWEST_FIRST), timeout=5)
            assert resp.has_more == bool(resp.next_cursor)
            if not watch_cursor and resp.watch_cursor:
                watch_cursor = resp.watch_cursor
            for ep in resp.endpoints:
                staged.append((ep.id, ep.label))
            if not resp.has_more:
                break
            cursor = resp.next_cursor
        with db:
            db.execute("DELETE FROM directory_endpoints WHERE source_id=? AND scope_id=?", (node, "directory"))
            for ep_id, label in staged:
                db.execute(
                    "INSERT INTO directory_endpoints (source_id, scope_id, endpoint_id, label) VALUES (?, ?, ?, ?)",
                    (node, "directory", ep_id, label),
                )
                db.execute(
                    "INSERT INTO directory_changes (source_id, scope_id, op, endpoint_id) VALUES (?, ?, 'page', ?)",
                    (node, "directory", ep_id),
                )
            save_cursor(db, "directory", "WatchDeltas", node, "directory", watch_cursor)
        print("DIRECTORY_PAGE_OK", flush=True)
        return

    if mode == "directory-watch-deltas":
        cursor = load_cursor(db, "directory", "WatchDeltas", node, "directory")
        crash_on_id = payload.get("crash_on_id")
        stop_after = payload.get("stop_after")
        applied = 0
        stream = stub.WatchDeltas(d.WatchRequest(selection=sel, after=cursor), timeout=10)
        try:
            for frame in stream:
                kind = frame.WhichOneof("result")
                if kind == "ready":
                    continue
                if kind == "gap":
                    raise AssertionError(f"directory gap {frame.gap}")
                if kind == "delta":
                    dlt = frame.delta
                    dk = dlt.WhichOneof("change")
                    ep_id = (
                        dlt.upsert.id
                        if dk == "upsert"
                        else (dlt.remove.id if dk == "remove" else dlt.node.node)
                    )
                    if crash_on_id and ep_id == crash_on_id:
                        print(f"RECEIVED_BEFORE_COMMIT {ep_id}", flush=True)
                        sys.exit(70)
                    with db:
                        if dk == "upsert":
                            exists = db.execute(
                                "SELECT 1 FROM directory_endpoints WHERE source_id=? AND scope_id=? AND endpoint_id=?",
                                (node, "directory", dlt.upsert.id),
                            ).fetchone()
                            if exists:
                                record_duplicate(db, "directory", node, "directory")
                            else:
                                db.execute(
                                    "INSERT INTO directory_endpoints (source_id, scope_id, endpoint_id, label) VALUES (?, ?, ?, ?)",
                                    (node, "directory", dlt.upsert.id, dlt.upsert.label),
                                )
                            db.execute(
                                "INSERT INTO directory_changes (source_id, scope_id, op, endpoint_id) VALUES (?, ?, 'upsert', ?)",
                                (node, "directory", dlt.upsert.id),
                            )
                        elif dk == "remove":
                            db.execute(
                                "DELETE FROM directory_endpoints WHERE source_id=? AND scope_id=? AND endpoint_id=?",
                                (node, "directory", dlt.remove.id),
                            )
                            db.execute(
                                "INSERT INTO directory_changes (source_id, scope_id, op, endpoint_id) VALUES (?, ?, 'remove', ?)",
                                (node, "directory", dlt.remove.id),
                            )
                        if dlt.resume_cursor:
                            save_cursor(db, "directory", "WatchDeltas", node, "directory", dlt.resume_cursor)
                    applied += 1
                    if stop_after is not None and applied >= stop_after:
                        break
        finally:
            stream.cancel()
        print("DIRECTORY_WATCH_OK", flush=True)
        return

    if mode == "directory-verify":
        expected = payload["expected"]
        dups = get_duplicates(db, "directory", node, "directory")
        assert dups == 0, f"expected 0 directory duplicates, got {dups}"
        rows = db.execute(
            "SELECT endpoint_id FROM directory_endpoints WHERE source_id=? AND scope_id=? ORDER BY endpoint_id",
            (node, "directory"),
        ).fetchall()
        assert [r[0] for r in rows] == sorted(expected), ([r[0] for r in rows], expected)
        changes = db.execute(
            "SELECT op, endpoint_id FROM directory_changes WHERE source_id=? AND scope_id=? ORDER BY seq",
            (node, "directory"),
        ).fetchall()
        if "expected_changes" in payload:
            exp_changes = [tuple(c) for c in payload["expected_changes"]]
            assert changes == exp_changes, (changes, exp_changes)
        if "control_db" in payload:
            ctrl_db = sqlite3.connect(payload["control_db"])
            ctrl_changes = ctrl_db.execute(
                "SELECT op, endpoint_id FROM directory_changes WHERE source_id=? AND scope_id=? ORDER BY seq",
                (node, "directory"),
            ).fetchall()
            assert changes == ctrl_changes, (changes, ctrl_changes)
        print("EXACT", flush=True)
        return


def run_export(mode: str, address: str, db: sqlite3.Connection, payload: dict) -> None:
    bearer = payload["bearer"]
    unauth_bearer = payload["unauth_bearer"]
    node = payload["node"]
    masked_node = payload["masked_node"]
    unauth_node = payload["unauth_node"]
    stub = ObserveExportStub(history_channel(address, bearer))
    unauth_stub = ObserveExportStub(history_channel(address, unauth_bearer))
    src = o.ExportSource(source_id=node, scope_id="node")
    proj = o.ExportProjection(labels=True, include_transcript_page=False, include_session_metadata=False)
    proj_key = "labels=1"

    if mode == "export-default-off":
        caps = stub.Describe(src, timeout=5)
        assert len(caps.supported) == 0
        for call in (
            lambda: stub.ExportSnapshot(o.ExportSnapshotRequest(source=src, projection=proj), timeout=5),
            lambda: stub.ExportPage(o.ExportPageRequest(source=src, limit=10, projection=proj), timeout=5),
            lambda: list(stub.WatchExport(o.WatchExportRequest(source=src, projection=proj), timeout=5)),
        ):
            try:
                call()
                raise AssertionError("expected UNIMPLEMENTED")
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.UNIMPLEMENTED, exc.code()
        print("DEFAULT_OFF_OK", flush=True)
        return

    if mode == "export-page":
        caps = stub.Describe(src, timeout=5)
        assert set(caps.supported) == {
            o.EXPORT_OPERATION_SNAPSHOT,
            o.EXPORT_OPERATION_PAGE,
            o.EXPORT_OPERATION_WATCH,
        }
        for call in (
            lambda: unauth_stub.Describe(src, timeout=5),
            lambda: unauth_stub.ExportPage(
                o.ExportPageRequest(source=o.ExportSource(source_id=unauth_node, scope_id="node"), limit=1),
                timeout=5,
            ),
            lambda: stub.ExportSnapshot(
                o.ExportSnapshotRequest(source=o.ExportSource(source_id=masked_node, scope_id="node")),
                timeout=5,
            ),
        ):
            try:
                call()
                raise AssertionError("expected PERMISSION_DENIED")
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.PERMISSION_DENIED, exc.code()

        watermark = load_cursor(db, "observe_export", "Snapshot", node, "node", projection=proj_key)
        if not watermark:
            snap = stub.ExportSnapshot(o.ExportSnapshotRequest(source=src, projection=proj), timeout=5)
            assert snap.status == o.EXPORT_STATUS_OK
            watermark = snap.watermark_token
            with db:
                save_cursor(db, "observe_export", "Snapshot", node, "node", watermark, projection=proj_key)
                save_cursor(db, "observe_export", "WatchExport", node, "node", watermark, projection=proj_key)

        cursor = load_cursor(db, "observe_export", "ExportPage", node, "node", projection=proj_key)
        crash_on_visible = bool(payload.get("crash_on_visible"))
        partial_batches = 0
        while True:
            page = stub.ExportPage(
                o.ExportPageRequest(
                    source=src,
                    cursor=cursor,
                    limit=5,
                    order=o.EXPORT_ORDER_NEWEST_FIRST,
                    live_before=watermark,
                    projection=proj,
                ),
                timeout=5,
            )
            if page.status == o.EXPORT_STATUS_PARTIAL_PROGRESS:
                assert len(page.events) == 0 and page.has_more and page.next_cursor != cursor
                partial_batches += 1
                with db:
                    save_cursor(db, "observe_export", "ExportPage", node, "node", page.next_cursor, projection=proj_key)
                cursor = page.next_cursor
            elif page.status == o.EXPORT_STATUS_OK:
                if crash_on_visible and page.events:
                    print("RECEIVED_BEFORE_COMMIT_EXPORT_PAGE", flush=True)
                    sys.exit(70)
                with db:
                    for ev in page.events:
                        ev_id = ev.message_id or str(ev.seq)
                        exists = db.execute(
                            "SELECT 1 FROM export_events WHERE source_id=? AND scope_id=? AND projection=? AND event_id=?",
                            (node, "node", proj_key, ev_id),
                        ).fetchone()
                        if exists:
                            record_duplicate(db, "observe_export", node, "node")
                        else:
                            db.execute(
                                "INSERT INTO export_events (source_id, scope_id, projection, event_id, truncated) VALUES (?, ?, ?, ?, ?)",
                                (node, "node", proj_key, ev_id, 1 if ev.truncated else 0),
                            )
                    if page.next_cursor:
                        save_cursor(db, "observe_export", "ExportPage", node, "node", page.next_cursor, projection=proj_key)
                if not page.has_more:
                    break
                cursor = page.next_cursor
            else:
                raise AssertionError(f"unexpected status {page}")
        print(f"EXPORT_PAGE_OK partial={partial_batches}", flush=True)
        return

    if mode == "export-watch":
        after = load_cursor(db, "observe_export", "WatchExport", node, "node", projection=proj_key)
        crash_before_commit = bool(payload.get("crash_before_commit"))
        stream = stub.WatchExport(o.WatchExportRequest(source=src, after=after, projection=proj), timeout=5)
        for frame in stream:
            kind = frame.WhichOneof("result")
            if kind == "ready_token":
                # Ready watermark must not advance applied cursor.
                continue
            if kind == "gap":
                raise AssertionError(f"export gap {frame.gap}")
            if kind == "row":
                if crash_before_commit:
                    print("RECEIVED_BEFORE_COMMIT_EXPORT_WATCH", flush=True)
                    sys.exit(70)
                with db:
                    ev_id = frame.row.event.message_id or str(frame.row.event.seq)
                    exists = db.execute(
                        "SELECT 1 FROM export_events WHERE source_id=? AND scope_id=? AND projection=? AND event_id=?",
                        (node, "node", proj_key, ev_id),
                    ).fetchone()
                    if exists:
                        record_duplicate(db, "observe_export", node, "node")
                    else:
                        db.execute(
                            "INSERT INTO export_events (source_id, scope_id, projection, event_id, truncated) VALUES (?, ?, ?, ?, ?)",
                            (node, "node", proj_key, ev_id, 1 if frame.row.event.truncated else 0),
                        )
                    if frame.row.resume_token:
                        save_cursor(db, "observe_export", "WatchExport", node, "node", frame.row.resume_token, projection=proj_key)
            else:
                raise AssertionError(f"unexpected frame {kind}")
        print("EXPORT_WATCH_OK", flush=True)
        return

    if mode == "export-verify":
        ctrl_db = sqlite3.connect(payload["control_db"])
        dups = get_duplicates(db, "observe_export", node, "node")
        assert dups == 0, f"expected 0 export duplicates, got {dups}"
        got = db.execute(
            "SELECT event_id, truncated FROM export_events WHERE source_id=? AND scope_id=? AND projection=? ORDER BY rowid",
            (node, "node", proj_key),
        ).fetchall()
        ctrl = ctrl_db.execute(
            "SELECT event_id, truncated FROM export_events WHERE source_id=? AND scope_id=? AND projection=? ORDER BY rowid",
            (node, "node", proj_key),
        ).fetchall()
        assert len(got) >= 3, f"expected >=3 export events (2 page + 1 watch), got {got}"
        assert got == ctrl, f"export mismatch: got={got} ctrl={ctrl}"
        print("EXACT", flush=True)
        return

    if mode == "export-revoked":
        stream = stub.WatchExport(o.WatchExportRequest(source=src, projection=proj), timeout=5)
        first = next(stream)
        assert first.WhichOneof("result") == "row"
        try:
            next(stream)
            raise AssertionError("expected PERMISSION_DENIED after revocation")
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.PERMISSION_DENIED, exc.code()
        print("REVOKED_OK", flush=True)
        return


def main() -> None:
    mode = sys.argv[1]
    address = sys.argv[2]
    db_path = sys.argv[3]
    db = sqlite3.connect(db_path)
    init_db(db)

    if mode.startswith("bodies-"):
        payload = json.loads(sys.stdin.read())
        run_bodies(mode, address, db, payload)
        return
    if mode.startswith("transcripts-"):
        payload = json.loads(sys.stdin.read())
        run_transcripts(mode, address, db, payload)
        return
    if mode.startswith("attention-"):
        payload = json.loads(sys.stdin.read())
        run_attention(mode, address, db, payload)
        return
    if mode.startswith("directory-"):
        payload = json.loads(sys.stdin.read())
        run_directory(mode, address, db, payload)
        return
    if mode.startswith("export-"):
        payload = json.loads(sys.stdin.read())
        run_export(mode, address, db, payload)
        return

    bearer = sys.stdin.readline().strip()
    channel = history_channel(address, bearer)
    stub = HistoryStub(channel)

    try:
        if mode == "history-page":
            source_id = sys.argv[4]
            scope_id = sys.argv[5]
            limit = int(sys.argv[6])
            crash_idx = int(sys.argv[7]) if len(sys.argv) > 7 and sys.argv[7] != "none" else None
            run_history_page(stub, db, source_id, scope_id, limit=limit, crash_on_event_index=crash_idx)
        elif mode == "history-watch":
            source_id = sys.argv[4]
            scope_id = sys.argv[5]
            stop_after = int(sys.argv[6]) if len(sys.argv) > 6 and sys.argv[6] != "none" else None
            crash_next = len(sys.argv) > 7 and sys.argv[7] == "crash"
            run_history_watch(stub, db, source_id, scope_id, stop_after_count=stop_after, crash_after_ready_or_event=crash_next)
        elif mode == "history-latest":
            scope_id = sys.argv[4]
            limit = int(sys.argv[5])
            source_ids = sys.argv[6:]
            run_history_latest(stub, db, source_ids, scope_id, limit)
        elif mode == "history-verify":
            source_id = sys.argv[4]
            scope_id = sys.argv[5]
            expected = json.loads(sys.argv[6])
            dups = get_duplicates(db, "history", source_id, scope_id)
            assert dups == 0, f"expected 0 duplicates, got {dups}"
            rows = db.execute(
                "SELECT event_id, body FROM history_events WHERE source_id=? AND scope_id=? ORDER BY rowid",
                (source_id, scope_id),
            ).fetchall()
            got = [json.loads(body)["message_id"] for _, body in rows]
            assert got == expected, f"got {got}, expected {expected}"
            assert len({eid for eid, _ in rows}) == len(expected)
            print("EXACT", flush=True)
        else:
            raise ValueError(f"unknown mode {mode}")
    except grpc.RpcError as exc:
        if exc.code() == grpc.StatusCode.UNAVAILABLE:
            print("INTERRUPTED", flush=True)
            sys.exit(75)
        if exc.code() in (grpc.StatusCode.PERMISSION_DENIED, grpc.StatusCode.UNAUTHENTICATED):
            print("DENIED", exc.code().name, flush=True)
            sys.exit(77)
        raise


if __name__ == "__main__":
    main()
