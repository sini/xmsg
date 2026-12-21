"""Independent generated-Python client oracle for xmsg.history.v1.History.{TranscriptPage,WatchTranscript}."""

import json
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
    session = payload["session"]
    incarnation = payload["incarnation"]
    scope_id = f"session/{session}@{node}"

    plain = grpc.insecure_channel(address)
    stub = HistoryStub(grpc.intercept_channel(plain, BearerAuth(bearer)))
    unauth_stub = HistoryStub(grpc.intercept_channel(plain, BearerAuth(unauth_bearer)))

    try:
        if mode == "default_off":
            caps = stub.Describe(h.Source(source_id=node, scope_id="node"), timeout=5)
            assert h.OPERATION_TRANSCRIPT_PAGE not in caps.supported, list(caps.supported)
            assert h.OPERATION_WATCH_TRANSCRIPT not in caps.supported, list(caps.supported)
            for fn in (
                lambda: stub.TranscriptPage(
                    h.TranscriptPageRequest(
                        source=h.Source(source_id=node, scope_id=scope_id),
                        limit=10,
                    ),
                    timeout=5,
                ),
                lambda: list(
                    stub.WatchTranscript(
                        h.WatchTranscriptRequest(
                            source=h.Source(source_id=node, scope_id=scope_id),
                        ),
                        timeout=5,
                    )
                ),
            ):
                try:
                    fn()
                    raise AssertionError("expected UNIMPLEMENTED")
                except grpc.RpcError as exc:
                    assert exc.code() == grpc.StatusCode.UNIMPLEMENTED, exc.code()
            print("DEFAULT_OFF_OK")
        elif mode == "on":
            caps = stub.Describe(h.Source(source_id=node, scope_id="node"), timeout=5)
            assert h.OPERATION_TRANSCRIPT_PAGE in caps.supported, list(caps.supported)
            assert h.OPERATION_WATCH_TRANSCRIPT in caps.supported, list(caps.supported)

            # Authorized tail-first TranscriptPage with live_before fence.
            page1 = stub.TranscriptPage(
                h.TranscriptPageRequest(
                    source=h.Source(source_id=node, scope_id=scope_id),
                    limit=1,
                    order=h.TRANSCRIPT_ORDER_NEWEST_FIRST,
                    live_before=h.TranscriptCheckpoint(incarnation=incarnation, offset=200),
                ),
                timeout=5,
            )
            assert page1.status == h.TRANSCRIPT_STATUS_OK, page1
            assert len(page1.events) == 1, page1
            assert page1.has_more is True, page1
            assert page1.next_cursor == b"page-2", page1

            # Unauthorized token or unentitled/masked node fails uniformly with PERMISSION_DENIED.
            for call in (
                lambda: unauth_stub.TranscriptPage(
                    h.TranscriptPageRequest(
                        source=h.Source(source_id=node, scope_id=scope_id),
                        limit=1,
                    ),
                    timeout=5,
                ),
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

            # WatchTranscript delivers row + ready watermark.
            frames = list(
                stub.WatchTranscript(
                    h.WatchTranscriptRequest(
                        source=h.Source(source_id=node, scope_id=scope_id),
                        after=h.TranscriptCheckpoint(incarnation=incarnation, offset=100),
                        timestamps=True,
                    ),
                    timeout=5,
                )
            )
            assert len(frames) == 2, frames
            assert frames[0].WhichOneof("result") == "row", frames[0]
            assert frames[0].row.checkpoint.offset == 200, frames[0]
            assert frames[1].WhichOneof("result") == "ready", frames[1]
            assert frames[1].ready.offset == 200, frames[1]
            print("ON_OK")
        elif mode == "revoked":
            stream = stub.WatchTranscript(
                h.WatchTranscriptRequest(
                    source=h.Source(source_id=node, scope_id=scope_id),
                ),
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
