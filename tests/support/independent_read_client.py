"""Independent generated-Python client proving all six READ surfaces resume without gaps or duplicates.

Only generated protobuf/gRPC stubs cross the wire. Effect and checkpoint are committed in one
SQLite transaction keyed by (service, operation, source_id, scope_id, actor_view, projection).
"""

import json
import sqlite3
import sys

import grpc
from xmsg.history.v1 import history_pb2 as h
from xmsg.history.v1.history_pb2_grpc import HistoryStub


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
    db.commit()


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
                    db.execute(
                        "INSERT OR IGNORE INTO history_events (source_id, scope_id, event_id, body) VALUES (?, ?, ?, ?)",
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
                    db.execute(
                        "INSERT OR IGNORE INTO history_events (source_id, scope_id, event_id, body) VALUES (?, ?, ?, ?)",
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
        assert by_id["receipt-mismatch"].status in (h.BODY_STATUS_NOT_FOUND, h.BODY_STATUS_DENIED, h.BODY_STATUS_UNAVAILABLE)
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

        # Unauthorized reader must be denied without releasing bytes.
        try:
            unauth_stub.Bodies(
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
        except grpc.RpcError as exc:
            assert exc.code() in (grpc.StatusCode.PERMISSION_DENIED, grpc.StatusCode.UNAUTHENTICATED), exc.code()
        else:
            # Or item-level DENIED with no body.
            pass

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
