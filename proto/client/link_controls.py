"""Generated Controls payloads and an old Link peer with only the original Forward RPC."""

from concurrent.futures import ThreadPoolExecutor

import grpc
from xmsg.federation.v1 import link_pb2 as link, link_pb2_grpc as rpc
from xmsg.sessions.v1 import control_pb2 as controls, session_pb2 as sessions


def typed_payloads():
    actor = link.ControlOrigin(
        issuer="https://issuer.example", subject="operator", presenter="collector",
        requested_at_unix_ms=1000, deadline_unix_ms=9000,
    )
    key = controls.OperationKey(operation_id="one")
    command = controls.Command(key=key, stop=sessions.ExecutionRef(
        session=sessions.SessionRef(node="destination", session_id="session"), generation=7))
    approval = controls.Approval(command=command, intent=b"opaque", expires_unix_ms=8000)
    receipt = controls.CommandReceipt(command=command, effect=controls.EFFECT_ADMITTED)
    for action, value, phase, result in (
        ("prepare", command, link.CONTROL_PHASE_PREPARE, controls.CommandResult(prepared=approval)),
        ("commit", approval, link.CONTROL_PHASE_COMMIT, controls.CommandResult(receipt=receipt)),
        ("lookup", key, link.CONTROL_PHASE_LOOKUP, controls.CommandResult(receipt=receipt)),
    ):
        request = link.ControlInput(actor=actor, **{action: value})
        decoded = link.ControlInput.FromString(request.SerializeToString())
        assert decoded.WhichOneof("operation") == action and getattr(decoded, action) == value
        response = link.ControlOutput(phase=phase, key=key, result=result)
        assert link.ControlOutput.FromString(response.SerializeToString()) == response

    probe = link.ControlProbe(challenge=b"\x01" * 16, min_version=1, max_version=1, expires_unix_ms=9000)
    probe_req = link.ControlInput(probe=probe)
    decoded_probe = link.ControlInput.FromString(probe_req.SerializeToString())
    assert decoded_probe.WhichOneof("operation") == "probe" and not decoded_probe.HasField("actor")
    caps = link.ControlCapabilities(challenge=probe.challenge, version=1, supported_actions=[], expires_unix_ms=9000)
    probe_resp = link.ControlOutput(phase=link.CONTROL_PHASE_PROBE, capabilities=caps)
    assert link.ControlOutput.FromString(probe_resp.SerializeToString()) == probe_resp


def old_peer():
    # Fixed pre-extension mail bytes guard the old method path and field numbers.
    golden = bytes.fromhex("0a080a016112016228011203120178")
    request = link.MailCall(route=link.Routing(origin="a", destination="b", method=link.METHOD_SUBMIT),
                            request=link.Protected(ciphertext=b"x"))
    assert request.SerializeToString() == golden
    seen = []

    def forward(payload, context):
        seen.append(payload)
        return payload

    server = grpc.server(ThreadPoolExecutor(max_workers=1))
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(
        "xmsg.federation.v1.Link", {"Forward": grpc.unary_unary_rpc_method_handler(forward)}),))
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as channel:
            client = rpc.LinkStub(channel)
            assert client.Forward(request, timeout=5).SerializeToString() == golden
            for invoke in (
                lambda: client.ForwardControl(link.ControlCall(), timeout=5),
                lambda: next(client.AttachControl(iter([link.ControlCall()]), timeout=5)),
            ):
                try:
                    invoke()
                except grpc.RpcError as error:
                    assert error.code() == grpc.StatusCode.UNIMPLEMENTED
                else:
                    raise AssertionError("old Link peer accepted a control")
            assert seen == [golden]
    finally:
        server.stop(0).wait()


if __name__ == "__main__":
    typed_payloads()
    old_peer()
    print("Link Controls: generated payloads, legacy mail and unsupported RPCs passed")
