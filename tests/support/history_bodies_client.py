"""Independent generated-Python client oracle for xmsg.history.v1.History.Bodies."""

import json
import sys

import grpc
from xmsg.history.v1 import history_pb2 as h
from xmsg.history.v1.history_pb2_grpc import HistoryStub


class BearerAuth(grpc.UnaryUnaryClientInterceptor):
    def __init__(self, bearer: str):
        self.bearer = bearer

    def intercept_unary_unary(self, continuation, details, message):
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
    endpoint = payload["endpoint"]
    state_epoch = payload["state_epoch"]

    plain = grpc.insecure_channel(address)
    channel = grpc.intercept_channel(plain, BearerAuth(bearer))
    stub = HistoryStub(channel)
    unauth_stub = HistoryStub(grpc.intercept_channel(plain, BearerAuth(unauth_bearer)))

    try:
        if mode == "default_off":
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
            print("DEFAULT_OFF_OK")
            return

        if mode == "mixed_and_controls":
            caps = stub.Describe(h.Source(source_id=node, scope_id="node"), timeout=5)
            assert h.OPERATION_BODIES in caps.supported, list(caps.supported)

            resp = stub.Bodies(
                h.BodiesRequest(
                    items=[
                        h.BodyQuery(
                            item_id="auth-ok-1",
                            source=h.Source(source_id=node, scope_id="node"),
                            message_id="m-ok",
                        ),
                        h.BodyQuery(
                            item_id="auth-ok-dup",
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
                            item_id="wuci-ok",
                            source=h.Source(source_id=node, scope_id=f"session/{endpoint}"),
                            message_id="m-wuci",
                            receipt=h.RecipientReceipt(
                                sender=endpoint,
                                recipient=f"peer@{unauth_node}",
                                state_epoch=state_epoch,
                                incarnation=1,
                            ),
                        ),
                        h.BodyQuery(
                            item_id="wuci-wrong-session",
                            source=h.Source(source_id=node, scope_id=f"session/{endpoint}"),
                            message_id="m-wuci",
                            receipt=h.RecipientReceipt(
                                sender=f"other@{node}",
                                recipient=f"peer@{unauth_node}",
                                state_epoch=state_epoch,
                                incarnation=1,
                            ),
                        ),
                    ]
                ),
                timeout=5,
            )
            by_id = {r.item_id: r for r in resp.results}
            assert len(by_id) == len(resp.results) == 9
            assert by_id["auth-ok-1"].status == h.BODY_STATUS_OK
            assert by_id["auth-ok-1"].body.text == b"hello body"
            assert by_id["auth-ok-dup"].status == h.BODY_STATUS_OK
            assert by_id["auth-ok-dup"].body.text == b"hello body"
            assert by_id["auth-missing"].status == h.BODY_STATUS_NOT_FOUND
            assert not by_id["auth-missing"].HasField("body")
            assert by_id["auth-cap-disabled"].status == h.BODY_STATUS_CAPTURE_DISABLED
            assert by_id["auth-deferred"].status == h.BODY_STATUS_DEFERRED
            # Masked and unauthorized controls are completely indistinguishable (DENIED, no body).
            unauth_resp = unauth_stub.Bodies(
                h.BodiesRequest(
                    items=[
                        h.BodyQuery(
                            item_id="unauth-present",
                            source=h.Source(source_id=node, scope_id="node"),
                            message_id="m-ok",
                        )
                    ]
                ),
                timeout=5,
            )
            assert len(unauth_resp.results) == 1
            assert unauth_resp.results[0].item_id == "unauth-present"
            assert unauth_resp.results[0].status == h.BODY_STATUS_DENIED
            assert not unauth_resp.results[0].HasField("body")
            assert by_id["masked-present"].status == h.BODY_STATUS_DENIED
            assert by_id["masked-absent"].status == h.BODY_STATUS_DENIED
            assert not by_id["masked-present"].HasField("body")
            assert not by_id["masked-absent"].HasField("body")
            # wuci sender readback preserves exact binding.
            assert by_id["wuci-ok"].status == h.BODY_STATUS_OK
            assert by_id["wuci-ok"].body.text == b"wuci sender body"
            assert by_id["wuci-wrong-session"].status == h.BODY_STATUS_DENIED

            # Cap: > 32 items -> INVALID_ARGUMENT.
            too_many = [
                h.BodyQuery(
                    item_id=f"cap-{i}",
                    source=h.Source(source_id=node, scope_id="node"),
                    message_id="m-ok",
                )
                for i in range(33)
            ]
            try:
                stub.Bodies(h.BodiesRequest(items=too_many), timeout=5)
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.INVALID_ARGUMENT, exc.code()
            else:
                raise AssertionError("expected INVALID_ARGUMENT for >32 items")

            # Duplicate item_id in the same request -> INVALID_ARGUMENT.
            try:
                stub.Bodies(
                    h.BodiesRequest(
                        items=[
                            h.BodyQuery(
                                item_id="dup-id",
                                source=h.Source(source_id=node, scope_id="node"),
                                message_id="m-ok",
                            ),
                            h.BodyQuery(
                                item_id="dup-id",
                                source=h.Source(source_id=node, scope_id=f"session/{endpoint}"),
                                message_id="m-wuci",
                            ),
                        ]
                    ),
                    timeout=5,
                )
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.INVALID_ARGUMENT, exc.code()
            else:
                raise AssertionError("expected INVALID_ARGUMENT for duplicate item_id")
            print("MIXED_AND_CONTROLS_OK")
            return

        if mode == "revoked":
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
                assert exc.code() in (
                    grpc.StatusCode.UNAUTHENTICATED,
                    grpc.StatusCode.PERMISSION_DENIED,
                ), exc.code()
            else:
                assert all(
                    r.status == h.BODY_STATUS_DENIED and not r.HasField("body")
                    for r in resp.results
                ), resp.results
            print("REVOKED_OK")
            return

        raise ValueError(f"unknown mode: {mode}")
    finally:
        channel.close()
        plain.close()


if __name__ == "__main__":
    main()
