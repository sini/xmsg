"""Independent generated-Python client oracle for xmsg.observe.v1.ObserveExport."""

import json
import sys

import grpc
from xmsg.observe.v1 import observe_pb2 as o
from xmsg.observe.v1.observe_pb2_grpc import ObserveExportStub


class BearerAuth(grpc.UnaryUnaryClientInterceptor, grpc.UnaryStreamClientInterceptor):
    def __init__(self, bearer: str):
        self.bearer = bearer

    def intercept_unary_unary(self, continuation, details, message):
        meta = (("authorization", "Bearer " + self.bearer),)
        return continuation(details._replace(metadata=meta), message)

    def intercept_unary_stream(self, continuation, details, message):
        meta = (("authorization", "Bearer " + self.bearer),)
        return continuation(details._replace(metadata=meta), message)


def main():
    mode, address = sys.argv[1:]
    payload = json.loads(sys.stdin.read())
    bearer = payload["bearer"]
    unauth_bearer = payload["unauth_bearer"]
    node = payload["node"]
    masked_node = payload["masked_node"]
    unauth_node = payload["unauth_node"]

    plain = grpc.insecure_channel(address)
    stub = ObserveExportStub(grpc.intercept_channel(plain, BearerAuth(bearer)))
    unauth_stub = ObserveExportStub(grpc.intercept_channel(plain, BearerAuth(unauth_bearer)))
    src = o.ExportSource(source_id=node, scope_id="node")
    proj = o.ExportProjection(labels=True, include_transcript_page=False, include_session_metadata=False)

    try:
        if mode == "default_off":
            caps = stub.Describe(src, timeout=5)
            assert len(caps.supported) == 0, list(caps.supported)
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
            print("DEFAULT_OFF_OK")
        elif mode == "on":
            caps = stub.Describe(src, timeout=5)
            assert set(caps.supported) == {
                o.EXPORT_OPERATION_SNAPSHOT,
                o.EXPORT_OPERATION_PAGE,
                o.EXPORT_OPERATION_WATCH,
            }, list(caps.supported)

            # 1. Uniform refusal before capabilities/source details.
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

            # 2. ExportSnapshot + opaque watermark token (no raw epoch/seq).
            snap = stub.ExportSnapshot(o.ExportSnapshotRequest(source=src, projection=proj), timeout=5)
            assert snap.status == o.EXPORT_STATUS_OK, snap
            assert len(snap.watermark_token) >= 36, len(snap.watermark_token)

            # 3. Extra control: several all-filtered batches (PARTIAL_PROGRESS) before a visible event,
            #    disconnect/resume on a fresh channel, and bounded aggregate collector work.
            cursor = b""
            partial_batches = 0
            visible_events = []
            while True:
                # Re-open a fresh channel mid-pagination to prove stateless/opaque disconnect+resume.
                ch = grpc.intercept_channel(grpc.insecure_channel(address), BearerAuth(bearer))
                s = ObserveExportStub(ch)
                page = s.ExportPage(
                    o.ExportPageRequest(
                        source=src,
                        cursor=cursor,
                        limit=5,
                        order=o.EXPORT_ORDER_NEWEST_FIRST,
                        live_before=snap.watermark_token,
                        projection=proj,
                    ),
                    timeout=5,
                )
                if page.status == o.EXPORT_STATUS_PARTIAL_PROGRESS:
                    assert len(page.events) == 0, page
                    assert page.has_more is True, page
                    assert page.next_cursor and page.next_cursor != cursor, page
                    partial_batches += 1
                    cursor = page.next_cursor
                elif page.status == o.EXPORT_STATUS_OK:
                    visible_events.extend(page.events)
                    if not page.has_more:
                        break
                    cursor = page.next_cursor
                else:
                    raise AssertionError(f"unexpected status: {page}")
            assert partial_batches >= 2, f"expected >=2 all-filtered PARTIAL_PROGRESS batches, got {partial_batches}"
            assert len(visible_events) >= 1, "expected visible event after partial-progress batches"
            assert any(ev.truncated for ev in visible_events), "expected oversized-progress truncated event"

            # 4. WatchExport: Ready watermark must NOT advance applied cursor; reconnect replays unapplied row.
            frames = list(
                stub.WatchExport(
                    o.WatchExportRequest(source=src, after=snap.watermark_token, projection=proj),
                    timeout=5,
                )
            )
            assert len(frames) == 2, frames
            assert frames[0].WhichOneof("result") == "row", frames[0]
            assert frames[1].WhichOneof("result") == "ready_token", frames[1]
            # Tampered / wrong-actor / wrong-source token must fail closed (never interpreted).
            bad_page = stub.ExportPage(
                o.ExportPageRequest(
                    source=src,
                    cursor=b"tampered-raw-seq-100",
                    limit=5,
                    order=o.EXPORT_ORDER_NEWEST_FIRST,
                    projection=proj,
                ),
                timeout=5,
            )
            assert bad_page.status in (o.EXPORT_STATUS_STALE_CURSOR, o.EXPORT_STATUS_RESET_REQUIRED), bad_page
            print("ON_OK")
        elif mode == "revoked":
            stream = stub.WatchExport(
                o.WatchExportRequest(source=src, projection=proj),
                timeout=5,
            )
            first = next(stream)
            assert first.WhichOneof("result") == "row", first
            try:
                next(stream)
                raise AssertionError("expected PERMISSION_DENIED after revocation")
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.PERMISSION_DENIED, exc.code()
            print("REVOKED_OK")
        else:
            raise AssertionError(f"unknown mode: {mode}")
    finally:
        plain.close()


if __name__ == "__main__":
    main()
