"""Independent generated-Python client oracle for xmsg.attention.v1.Attention."""

import json
import sys

import grpc
from xmsg.attention.v1 import attention_pb2 as a
from xmsg.attention.v1.attention_pb2_grpc import AttentionStub


class BearerAuth(grpc.UnaryUnaryClientInterceptor, grpc.UnaryStreamClientInterceptor):
    def __init__(self, bearer: str):
        self.bearer = bearer

    def _meta(self, details):
        meta = (("authorization", "Bearer " + self.bearer),)
        return details._replace(metadata=meta)

    def intercept_unary_unary(self, continuation, details, message):
        return continuation(self._meta(details), message)

    def intercept_unary_stream(self, continuation, details, message):
        return continuation(self._meta(details), message)


def make_stub(address: str, bearer: str) -> tuple[grpc.Channel, AttentionStub]:
    plain = grpc.insecure_channel(address)
    channel = grpc.intercept_channel(plain, BearerAuth(bearer))
    return plain, AttentionStub(channel)


def assert_page_consistency(resp: a.PageResponse):
    assert resp.has_more == bool(resp.next_cursor), (
        f"inconsistent has_more={resp.has_more} next_cursor={resp.next_cursor!r}"
    )
    if resp.status == a.PAGE_STATUS_TRUNCATED:
        assert resp.items or resp.next_cursor, "empty TRUNCATED page with unchanged cursor"


def run_default_off(stub: AttentionStub, node: str):
    caps = stub.Describe(a.Selection(source_id=node, scope_id="attention"), timeout=5)
    assert a.OPERATION_PAGE not in caps.supported
    assert a.OPERATION_WATCH not in caps.supported
    for call in (
        lambda: stub.Page(
            a.PageRequest(
                selection=a.Selection(source_id=node, scope_id="attention"),
                limit=10,
                order=a.ORDER_NEWEST_FIRST,
            ),
            timeout=5,
        ),
        lambda: list(
            stub.Watch(
                a.WatchRequest(selection=a.Selection(source_id=node, scope_id="attention")),
                timeout=5,
            )
        ),
    ):
        try:
            call()
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.UNIMPLEMENTED, exc.code()
        else:
            raise AssertionError("expected UNIMPLEMENTED when Attention is default-off")
    print("DEFAULT_OFF_OK")


def run_paging_and_fence(stub: AttentionStub, node: str, expected_ids: list[str], expect_oversized_id: str):
    seen: list[str] = []
    cursor = b""
    prev_cursor = None
    watch_cursor = b""
    while True:
        resp = stub.Page(
            a.PageRequest(
                selection=a.Selection(source_id=node, scope_id="attention"),
                cursor=cursor,
                limit=2,
                order=a.ORDER_NEWEST_FIRST,
            ),
            timeout=5,
        )
        assert_page_consistency(resp)
        assert resp.status in (
            a.PAGE_STATUS_OK,
            a.PAGE_STATUS_TRUNCATED,
            a.PAGE_STATUS_OVERSIZED,
        ), resp.status
        if not watch_cursor:
            watch_cursor = resp.watch_cursor
        for item in resp.items:
            seen.append(item.id)
            if item.id == expect_oversized_id:
                assert item.oversized, f"expected oversized summary for {item.id}"
        if not resp.has_more:
            break
        assert resp.next_cursor != prev_cursor, "cursor stalled"
        prev_cursor = cursor
        cursor = resp.next_cursor
    assert seen == expected_ids, f"expected {expected_ids}, got {seen}"
    assert watch_cursor, "missing watch_cursor"
    print("PAGING_AND_FENCE_OK")


def run_stale_after_mutation(stub: AttentionStub, node: str, page1_cursor: bytes):
    resp = stub.Page(
        a.PageRequest(
            selection=a.Selection(source_id=node, scope_id="attention"),
            cursor=page1_cursor,
            limit=2,
            order=a.ORDER_NEWEST_FIRST,
        ),
        timeout=5,
    )
    assert resp.status in (a.PAGE_STATUS_STALE_CURSOR, a.PAGE_STATUS_RESET_REQUIRED), resp.status
    print("STALE_FENCE_OK")


def run_watch_applied_resume(stub: AttentionStub, node: str, start_after: bytes, max_frames: int):
    applied: dict[str, a.AttentionItem] = {}
    applied_count = 0
    persisted_cursor = start_after
    saw_ready = False
    for frame in stub.Watch(
        a.WatchRequest(
            selection=a.Selection(source_id=node, scope_id="attention"),
            after=persisted_cursor,
        ),
        timeout=5,
    ):
        kind = frame.WhichOneof("result")
        if kind == "ready":
            # Never advance persisted_cursor merely on ready.
            saw_ready = True
            if applied_count >= max_frames:
                break
        elif kind == "delta":
            delta = frame.delta
            ckind = delta.WhichOneof("change")
            if ckind == "upsert":
                applied[delta.upsert.id] = delta.upsert
                applied_count += 1
            elif ckind == "clear":
                applied.pop(delta.clear.id, None)
                applied_count += 1
            # Advance persisted_cursor only when applying a delta atomically.
            if delta.resume_cursor:
                persisted_cursor = delta.resume_cursor
            if saw_ready and applied_count >= max_frames:
                break
        elif kind == "gap":
            print(f"GAP:{frame.gap}")
            return
    assert saw_ready or applied_count
    print(f"WATCH_OK:{applied_count}:{persisted_cursor.hex()}")


def run_describe_uniform_refusal(stub: AttentionStub, denied_node: str, absent_node: str):
    codes = []
    for target in (denied_node, absent_node):
        try:
            stub.Describe(a.Selection(source_id=target, scope_id="attention"), timeout=5)
        except grpc.RpcError as exc:
            codes.append((exc.code(), exc.details()))
        else:
            raise AssertionError(f"expected PERMISSION_DENIED for {target}")
    assert codes[0] == codes[1], f"Describe varied between denied and absent: {codes}"
    assert codes[0][0] == grpc.StatusCode.PERMISSION_DENIED, codes[0]
    print("DESCRIBE_UNIFORM_OK")


def run_two_source_fleet(stub: AttentionStub, sources: list[dict]):
    cursors: dict[str, bytes] = {}
    for entry in sources:
        node = entry["node"]
        expected = entry["expected_ids"]
        seen: list[str] = []
        cursor = b""
        while True:
            resp = stub.Page(
                a.PageRequest(
                    selection=a.Selection(source_id=node, scope_id="attention"),
                    cursor=cursor,
                    limit=2,
                    order=a.ORDER_NEWEST_FIRST,
                ),
                timeout=5,
            )
            assert_page_consistency(resp)
            if not cursors.get(node) and resp.next_cursor:
                cursors[node] = resp.next_cursor
            for item in resp.items:
                assert item.node == node, f"wrong node {item.node} for {node}"
                seen.append(item.id)
            if not resp.has_more:
                break
            cursor = resp.next_cursor
        assert seen == expected, f"source {node}: expected {expected}, got {seen}"
    # Cross-source cursor reuse must be rejected or marked stale, never return other source's items.
    if len(sources) >= 2 and sources[0]["node"] in cursors:
        src_a = sources[0]["node"]
        src_b = sources[1]["node"]
        try:
            resp = stub.Page(
                a.PageRequest(
                    selection=a.Selection(source_id=src_b, scope_id="attention"),
                    cursor=cursors[src_a],
                    limit=2,
                    order=a.ORDER_NEWEST_FIRST,
                ),
                timeout=5,
            )
            assert resp.status in (a.PAGE_STATUS_STALE_CURSOR, a.PAGE_STATUS_RESET_REQUIRED), resp.status
            assert not resp.items, "cross-source cursor leaked items"
        except grpc.RpcError as exc:
            assert exc.code() in (
                grpc.StatusCode.INVALID_ARGUMENT,
                grpc.StatusCode.FAILED_PRECONDITION,
                grpc.StatusCode.PERMISSION_DENIED,
            ), exc.code()
    print("TWO_SOURCE_FLEET_OK")


def run_scope_and_resume_mutation(address: str, payload: dict):
    node = payload["node"]
    plain_a, stub_a = make_stub(address, payload["bearer"])
    plain_other, stub_other = make_stub(address, payload["other_bearer"])
    try:
        p1 = stub_a.Page(
            a.PageRequest(
                selection=a.Selection(source_id=node, scope_id="attention"),
                limit=1,
                order=a.ORDER_NEWEST_FIRST,
            ),
            timeout=5,
        )
        assert_page_consistency(p1)
        assert p1.next_cursor, "expected next_cursor from page 1"

        # 1. Tampered cursor
        tampered = bytearray(p1.next_cursor)
        tampered[-1] ^= 0xFF
        try:
            r = stub_a.Page(
                a.PageRequest(
                    selection=a.Selection(source_id=node, scope_id="attention"),
                    cursor=bytes(tampered),
                    limit=1,
                    order=a.ORDER_NEWEST_FIRST,
                ),
                timeout=5,
            )
            assert r.status in (a.PAGE_STATUS_STALE_CURSOR, a.PAGE_STATUS_RESET_REQUIRED), r.status
        except grpc.RpcError as exc:
            assert exc.code() in (
                grpc.StatusCode.INVALID_ARGUMENT,
                grpc.StatusCode.FAILED_PRECONDITION,
            ), exc.code()

        # 2. Wrong order with same cursor
        try:
            r = stub_a.Page(
                a.PageRequest(
                    selection=a.Selection(source_id=node, scope_id="attention"),
                    cursor=p1.next_cursor,
                    limit=1,
                    order=a.ORDER_OLDEST_FIRST,
                ),
                timeout=5,
            )
            assert r.status in (a.PAGE_STATUS_STALE_CURSOR, a.PAGE_STATUS_RESET_REQUIRED), r.status
        except grpc.RpcError as exc:
            assert exc.code() in (
                grpc.StatusCode.INVALID_ARGUMENT,
                grpc.StatusCode.FAILED_PRECONDITION,
            ), exc.code()

        # 3. Wrong scope with same cursor
        try:
            r = stub_a.Page(
                a.PageRequest(
                    selection=a.Selection(source_id=node, scope_id="other"),
                    cursor=p1.next_cursor,
                    limit=1,
                    order=a.ORDER_NEWEST_FIRST,
                ),
                timeout=5,
            )
            assert r.status in (a.PAGE_STATUS_STALE_CURSOR, a.PAGE_STATUS_RESET_REQUIRED), r.status
        except grpc.RpcError as exc:
            assert exc.code() in (
                grpc.StatusCode.INVALID_ARGUMENT,
                grpc.StatusCode.PERMISSION_DENIED,
                grpc.StatusCode.FAILED_PRECONDITION,
            ), exc.code()

        # 4. Wrong actor replaying bearer's cursor
        try:
            r = stub_other.Page(
                a.PageRequest(
                    selection=a.Selection(source_id=node, scope_id="attention"),
                    cursor=p1.next_cursor,
                    limit=1,
                    order=a.ORDER_NEWEST_FIRST,
                ),
                timeout=5,
            )
            assert r.status in (a.PAGE_STATUS_STALE_CURSOR, a.PAGE_STATUS_RESET_REQUIRED), r.status
        except grpc.RpcError as exc:
            assert exc.code() in (
                grpc.StatusCode.INVALID_ARGUMENT,
                grpc.StatusCode.PERMISSION_DENIED,
                grpc.StatusCode.FAILED_PRECONDITION,
            ), exc.code()
    finally:
        plain_a.close()
        plain_other.close()
    print("SCOPE_AND_RESUME_MUTATION_OK")


def run_revocation_buffered(stub: AttentionStub, node: str, forbidden_id: str):
    seen_forbidden = False
    signaled_ready = False
    try:
        for frame in stub.Watch(
            a.WatchRequest(selection=a.Selection(source_id=node, scope_id="attention")),
            timeout=5,
        ):
            kind = frame.WhichOneof("result")
            if kind == "ready" and not signaled_ready:
                print("WATCH_READY", flush=True)
                signaled_ready = True
            elif kind == "delta":
                delta = frame.delta
                if delta.WhichOneof("change") == "upsert" and delta.upsert.id == forbidden_id:
                    seen_forbidden = True
    except grpc.RpcError as exc:
        assert exc.code() == grpc.StatusCode.PERMISSION_DENIED, exc.code()
    else:
        raise AssertionError("expected PERMISSION_DENIED on revoked Watch stream")
    assert not seen_forbidden, f"revoked Watch released forbidden item {forbidden_id}"
    print("REVOCATION_BUFFERED_OK")


def main():
    mode, address = sys.argv[1:]
    payload = json.loads(sys.stdin.read())
    if mode == "scope_and_resume_mutation":
        run_scope_and_resume_mutation(address, payload)
        return
    plain, stub = make_stub(address, payload["bearer"])
    try:
        if mode == "default_off":
            run_default_off(stub, payload["node"])
        elif mode == "paging_and_fence":
            run_paging_and_fence(
                stub,
                payload["node"],
                payload["expected_ids"],
                payload.get("oversized_id", ""),
            )
        elif mode == "stale_after_mutation":
            run_stale_after_mutation(stub, payload["node"], bytes.fromhex(payload["cursor_hex"]))
        elif mode == "watch_applied_resume":
            run_watch_applied_resume(
                stub,
                payload["node"],
                bytes.fromhex(payload["after_hex"]),
                payload.get("max_frames", 1),
            )
        elif mode == "describe_uniform":
            run_describe_uniform_refusal(stub, payload["denied_node"], payload["absent_node"])
        elif mode == "two_source_fleet":
            run_two_source_fleet(stub, payload["sources"])
        elif mode == "revocation_buffered":
            run_revocation_buffered(stub, payload["node"], payload["forbidden_id"])
        else:
            raise ValueError(f"unknown mode: {mode}")
    finally:
        plain.close()


if __name__ == "__main__":
    main()
