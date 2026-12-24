"""Independent generated-Python client oracle for xmsg.directory.v1.Directory."""

import json
import sys
import time

import grpc
from xmsg.directory.v1 import directory_pb2 as d
from xmsg.directory.v1.directory_pb2_grpc import DirectoryStub

MAX_WATCH_FRAME_BYTES = 64 * 1024
MAX_RESET_RETRIES = 4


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


def make_stub(address: str, bearer: str) -> tuple[grpc.Channel, DirectoryStub]:
    plain = grpc.insecure_channel(address)
    channel = grpc.intercept_channel(plain, BearerAuth(bearer))
    return plain, DirectoryStub(channel)


def assert_page_consistency(resp: d.PageResponse):
    assert resp.has_more == bool(resp.next_cursor), (
        f"inconsistent has_more={resp.has_more} next_cursor={resp.next_cursor!r}"
    )
    if resp.status == d.PAGE_STATUS_TRUNCATED:
        assert resp.endpoints or resp.next_cursor, "empty TRUNCATED page with unchanged cursor"


def assert_read_only(stub: DirectoryStub, node: str):
    caps = stub.Describe(d.Selection(source_id=node, scope_id="node"), timeout=5)
    assert d.OPERATION_SET_SELF_LABEL not in caps.supported
    try:
        stub.SetSelfLabel(d.SetSelfLabelRequest(operation_id="disabled", label="review"), timeout=5)
    except grpc.RpcError as exc:
        assert exc.code() == grpc.StatusCode.UNIMPLEMENTED, exc.code()
    else:
        raise AssertionError("read-only collector accepted SetSelfLabel")
    return caps


def run_default_off(stub: DirectoryStub, node: str):
    caps = assert_read_only(stub, node)
    assert d.OPERATION_PAGE not in caps.supported
    assert d.OPERATION_WATCH_DELTAS not in caps.supported
    for call in (
        lambda: stub.Page(
            d.PageRequest(
                selection=d.Selection(source_id=node, scope_id="directory"),
                limit=10,
                order=d.ORDER_NEWEST_FIRST,
            ),
            timeout=5,
        ),
        lambda: list(
            stub.WatchDeltas(
                d.WatchRequest(selection=d.Selection(source_id=node, scope_id="directory")),
                timeout=5,
            )
        ),
    ):
        try:
            call()
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.UNIMPLEMENTED, exc.code()
        else:
            raise AssertionError("expected UNIMPLEMENTED from disabled Directory operation")
    print("DEFAULT_OFF_OK")


def fetch_complete_snapshot(
    stub: DirectoryStub,
    node: str,
    limit: int = 2,
    order: int = d.ORDER_NEWEST_FIRST,
    max_resets: int = MAX_RESET_RETRIES,
) -> tuple[dict[str, d.Endpoint], list[str], bytes, bool]:
    """Finish all pages before returning; never return a partial roster as complete."""
    backoff_secs = 0.02
    for _attempt in range(max_resets + 1):
        roster: dict[str, d.Endpoint] = {}
        ordered_ids: list[str] = []
        cursor = b""
        prev_cursor = None
        watch_cursor = b""
        reset_needed = False
        while True:
            resp = stub.Page(
                d.PageRequest(
                    selection=d.Selection(source_id=node, scope_id="directory"),
                    cursor=cursor,
                    limit=limit,
                    order=order,
                ),
                timeout=5,
            )
            assert_page_consistency(resp)
            if resp.status in (d.PAGE_STATUS_STALE_CURSOR, d.PAGE_STATUS_RESET_REQUIRED):
                reset_needed = True
                break
            assert resp.status in (d.PAGE_STATUS_OK, d.PAGE_STATUS_TRUNCATED), resp.status
            if not watch_cursor:
                watch_cursor = resp.watch_cursor
            for ep in resp.endpoints:
                assert ep.ByteSize() <= MAX_WATCH_FRAME_BYTES, (
                    f"endpoint {ep.id} exceeded frame cap: {ep.ByteSize()}"
                )
                roster[ep.id] = ep
                ordered_ids.append(ep.id)
            if not resp.has_more:
                return roster, ordered_ids, watch_cursor, True
            assert resp.next_cursor != prev_cursor, "cursor stalled"
            prev_cursor = cursor
            cursor = resp.next_cursor
        if reset_needed:
            time.sleep(backoff_secs)
            backoff_secs = min(backoff_secs * 2, 0.25)
    # Bounded reset policy exhausted: never report a partial roster as complete.
    return {}, [], b"", False


def run_paging_and_fence(stub: DirectoryStub, node: str, expected_ids: list[str], oversized_id: str):
    caps = assert_read_only(stub, node)
    assert d.OPERATION_PAGE in caps.supported and d.OPERATION_WATCH_DELTAS in caps.supported
    roster, ordered_ids, watch_cursor, complete = fetch_complete_snapshot(stub, node, limit=2)
    assert complete, "expected complete snapshot"
    assert ordered_ids == expected_ids, f"expected {expected_ids}, got {ordered_ids}"
    if oversized_id:
        assert roster[oversized_id].oversized, f"expected oversized summary for {oversized_id}"
        assert not roster[oversized_id].HasField("activity"), "oversized summary leaked activity"
    assert watch_cursor, "missing watch_cursor"
    print("PAGING_AND_FENCE_OK")


def run_stale_after_mutation(stub: DirectoryStub, node: str, page1_cursor: bytes):
    resp = stub.Page(
        d.PageRequest(
            selection=d.Selection(source_id=node, scope_id="directory"),
            cursor=page1_cursor,
            limit=2,
            order=d.ORDER_NEWEST_FIRST,
        ),
        timeout=5,
    )
    assert resp.status in (d.PAGE_STATUS_STALE_CURSOR, d.PAGE_STATUS_RESET_REQUIRED), resp.status
    print("STALE_FENCE_OK")


def run_watch_applied_resume(stub: DirectoryStub, node: str, start_after: bytes, max_deltas: int):
    applied: dict[str, d.Endpoint] = {}
    applied_count = 0
    persisted_cursor = start_after
    saw_ready = False
    for frame in stub.WatchDeltas(
        d.WatchRequest(
            selection=d.Selection(source_id=node, scope_id="directory"),
            after=persisted_cursor,
        ),
        timeout=5,
    ):
        assert frame.ByteSize() <= MAX_WATCH_FRAME_BYTES, f"frame exceeded cap: {frame.ByteSize()}"
        kind = frame.WhichOneof("result")
        if kind == "ready":
            # Never advance persisted_cursor merely on ready.
            saw_ready = True
            if applied_count >= max_deltas:
                break
        elif kind == "delta":
            delta = frame.delta
            ckind = delta.WhichOneof("change")
            if ckind == "upsert":
                applied[delta.upsert.id] = delta.upsert
                applied_count += 1
            elif ckind == "remove":
                applied.pop(delta.remove.id, None)
                applied_count += 1
            elif ckind == "node":
                applied_count += 1
            # Atomic per-source applied-cursor update.
            if delta.resume_cursor:
                persisted_cursor = delta.resume_cursor
            if saw_ready and applied_count >= max_deltas:
                break
        elif kind == "gap":
            print(f"GAP:{frame.gap}")
            return
    assert saw_ready or applied_count
    print(f"WATCH_OK:{applied_count}:{persisted_cursor.hex()}")


def run_describe_uniform_refusal(stub: DirectoryStub, denied_node: str, absent_node: str):
    codes = []
    for target in (denied_node, absent_node):
        try:
            stub.Describe(d.Selection(source_id=target, scope_id="directory"), timeout=5)
        except grpc.RpcError as exc:
            codes.append((exc.code(), exc.details()))
        else:
            raise AssertionError(f"expected PERMISSION_DENIED for {target}")
    assert codes[0] == codes[1], f"Describe varied between denied and absent: {codes}"
    assert codes[0][0] == grpc.StatusCode.PERMISSION_DENIED, codes[0]
    print("DESCRIBE_UNIFORM_OK")


def run_two_source_fleet(stub: DirectoryStub, sources: list[dict]):
    per_source_state: dict[str, dict] = {}
    for entry in sources:
        node = entry["node"]
        roster, ordered_ids, watch_cursor, complete = fetch_complete_snapshot(stub, node, limit=2)
        assert complete, f"source {node} incomplete"
        assert ordered_ids == entry["expected_ids"], f"source {node}: {ordered_ids}"
        for ep in roster.values():
            assert ep.node == node, f"wrong node {ep.node} for {node}"
        per_source_state[node] = {"cursor": watch_cursor, "ids": ordered_ids}

    if len(sources) >= 2:
        src_a = sources[0]["node"]
        src_b = sources[1]["node"]
        try:
            resp = stub.Page(
                d.PageRequest(
                    selection=d.Selection(source_id=src_b, scope_id="directory"),
                    cursor=per_source_state[src_a]["cursor"],
                    limit=2,
                    order=d.ORDER_NEWEST_FIRST,
                ),
                timeout=5,
            )
            assert resp.status in (d.PAGE_STATUS_STALE_CURSOR, d.PAGE_STATUS_RESET_REQUIRED), resp.status
            assert not resp.endpoints, "cross-source cursor leaked endpoints"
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
            d.PageRequest(
                selection=d.Selection(source_id=node, scope_id="directory"),
                limit=1,
                order=d.ORDER_NEWEST_FIRST,
            ),
            timeout=5,
        )
        assert_page_consistency(p1)
        assert p1.next_cursor, "expected next_cursor from page 1"

        # 1. Tampered cursor
        tampered = bytearray(p1.next_cursor)
        tampered[-1] ^= 0xFF
        r = stub_a.Page(
            d.PageRequest(
                selection=d.Selection(source_id=node, scope_id="directory"),
                cursor=bytes(tampered),
                limit=1,
                order=d.ORDER_NEWEST_FIRST,
            ),
            timeout=5,
        )
        assert r.status in (d.PAGE_STATUS_STALE_CURSOR, d.PAGE_STATUS_RESET_REQUIRED), r.status

        # 2. Wrong order with same cursor
        r = stub_a.Page(
            d.PageRequest(
                selection=d.Selection(source_id=node, scope_id="directory"),
                cursor=p1.next_cursor,
                limit=1,
                order=d.ORDER_OLDEST_FIRST,
            ),
            timeout=5,
        )
        assert r.status in (d.PAGE_STATUS_STALE_CURSOR, d.PAGE_STATUS_RESET_REQUIRED), r.status

        # 3. Wrong actor replaying bearer's cursor
        try:
            r = stub_other.Page(
                d.PageRequest(
                    selection=d.Selection(source_id=node, scope_id="directory"),
                    cursor=p1.next_cursor,
                    limit=1,
                    order=d.ORDER_NEWEST_FIRST,
                ),
                timeout=5,
            )
            assert r.status in (d.PAGE_STATUS_STALE_CURSOR, d.PAGE_STATUS_RESET_REQUIRED), r.status
        except grpc.RpcError as exc:
            assert exc.code() in (
                grpc.StatusCode.INVALID_ARGUMENT,
                grpc.StatusCode.PERMISSION_DENIED,
                grpc.StatusCode.FAILED_PRECONDITION,
            ), exc.code()

        # 4. Oversized source_id / cursor rejected with INVALID_ARGUMENT
        for bad_call in (
            lambda: stub_a.Describe(
                d.Selection(source_id="x" * 300, scope_id="directory"), timeout=5
            ),
            lambda: stub_a.Page(
                d.PageRequest(
                    selection=d.Selection(source_id=node, scope_id="directory"),
                    cursor=b"y" * 5000,
                    limit=1,
                    order=d.ORDER_NEWEST_FIRST,
                ),
                timeout=5,
            ),
        ):
            try:
                bad_call()
            except grpc.RpcError as exc:
                assert exc.code() in (
                    grpc.StatusCode.INVALID_ARGUMENT,
                    grpc.StatusCode.PERMISSION_DENIED,
                ), exc.code()
            else:
                raise AssertionError("expected error for oversized id/cursor")
    finally:
        plain_a.close()
        plain_other.close()
    print("SCOPE_AND_RESUME_MUTATION_OK")


def run_revocation_and_scope_change(stub: DirectoryStub, node: str, forbidden_id: str):
    seen_forbidden = False
    saw_synthetic_tombstone = False
    signaled_ready = False
    try:
        for frame in stub.WatchDeltas(
            d.WatchRequest(selection=d.Selection(source_id=node, scope_id="directory")),
            timeout=5,
        ):
            rkind = frame.WhichOneof("result")
            if rkind == "ready" and not signaled_ready:
                print("WATCH_READY", flush=True)
                signaled_ready = True
            elif rkind == "delta":
                delta = frame.delta
                ckind = delta.WhichOneof("change")
                if ckind == "upsert" and delta.upsert.id == forbidden_id:
                    seen_forbidden = True
                elif ckind == "remove" and delta.remove.id == forbidden_id:
                    saw_synthetic_tombstone = True
            elif rkind == "gap":
                assert frame.gap in (
                    d.Update.GAP_SCOPE_CHANGED,
                    d.Update.GAP_RESET_REQUIRED,
                ), frame.gap
                print("REVOCATION_SCOPE_CHANGE_OK")
                return
    except grpc.RpcError as exc:
        assert exc.code() == grpc.StatusCode.PERMISSION_DENIED, exc.code()
    else:
        raise AssertionError("expected PERMISSION_DENIED or GAP_SCOPE_CHANGED on revoked WatchDeltas")
    assert not seen_forbidden, f"revoked WatchDeltas released forbidden endpoint {forbidden_id}"
    assert not saw_synthetic_tombstone, "scope change synthesized remove tombstone"
    print("REVOCATION_SCOPE_CHANGE_OK")


def run_busy_roster_churn(stub: DirectoryStub, node: str, expect_complete: bool):
    roster, _ordered_ids, watch_cursor, complete = fetch_complete_snapshot(
        stub, node, limit=16, max_resets=4
    )
    if expect_complete:
        assert complete, "expected complete roster under normal churn"
        assert watch_cursor, "missing watch_cursor after churn convergence"
        print(f"BUSY_CHURN_COMPLETE:{len(roster)}")
    else:
        assert not complete, "unstable projection unexpectedly reported complete"
        assert not roster, "partial roster was not cleared on bounded reset exhaustion"
        print("BUSY_CHURN_BOUNDED_RESET_OK")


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
                payload.get("max_deltas", 1),
            )
        elif mode == "describe_uniform":
            run_describe_uniform_refusal(stub, payload["denied_node"], payload["absent_node"])
        elif mode == "two_source_fleet":
            run_two_source_fleet(stub, payload["sources"])
        elif mode == "revocation_and_scope_change":
            run_revocation_and_scope_change(stub, payload["node"], payload["forbidden_id"])
        elif mode == "busy_roster_churn":
            run_busy_roster_churn(stub, payload["node"], payload.get("expect_complete", True))
        else:
            raise ValueError(f"unknown mode: {mode}")
    finally:
        plain.close()


if __name__ == "__main__":
    main()
