"""Run the pinned controls.exercise against the executor test subprocess."""
import argparse
import json
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor

import grpc
from controls import c, exercise, rpc, s


def execution_to_wire(value):
    return {
        "node": value.session.node,
        "session_id": value.session.session_id,
        "generation": value.generation,
        "turn_id": value.turn_id if value.HasField("turn_id") else None,
    }


def execution_from_wire(value):
    reference = s.ExecutionRef(
        session=s.SessionRef(node=value["node"], session_id=value["session_id"]),
        generation=value["generation"],
    )
    if value["turn_id"] is not None:
        reference.turn_id = value["turn_id"]
    return reference


def command_to_wire(value):
    verb = value.WhichOneof("action")
    return {
        "operation_id": value.key.operation_id,
        "action": {verb: execution_to_wire(getattr(value, verb))} if verb else None,
    }


def command_from_wire(value):
    (verb, execution), = value["action"].items()
    return c.Command(
        key=c.OperationKey(operation_id=value["operation_id"]),
        **{verb: execution_from_wire(execution)},
    )


def approval_to_wire(value):
    return {
        "command": command_to_wire(value.command),
        "intent": list(value.intent),
        "expires_unix_ms": value.expires_unix_ms,
    }


def result_from_wire(value):
    (kind, result), = value.items()
    if kind == "prepared":
        return c.CommandResult(prepared=c.Approval(
            command=command_from_wire(result["command"]),
            intent=bytes(result["intent"]),
            expires_unix_ms=result["expires_unix_ms"],
        ))
    if kind == "receipt":
        return c.CommandResult(receipt=c.CommandReceipt(
            command=command_from_wire(result["command"]),
            effect=getattr(c, "EFFECT_" + result["effect"].upper()),
        ))
    if kind == "failure":
        return c.CommandResult(failure=getattr(c, "COMMAND_FAILURE_" + result.upper()))
    raise AssertionError(f"unknown executor result {kind}")


class Executor(rpc.ControlsServicer):
    def __init__(self, child):
        self.child = child
        self.lock = threading.Lock()
        self.current = execution_from_wire(self.call("current"))
        self._generation = self.current.generation
        self._turn = self.current.turn_id
        self._now = None
        self.now = None
        self.lose_response = False
        self.lost = set()

    def call(self, action, **inputs):
        with self.lock:
            self.child.stdin.write(json.dumps({"action": action, **inputs}) + "\n")
            self.child.stdin.flush()
            for line in self.child.stdout:
                _, prefix, response = line.partition("CONTROL ")
                if prefix:
                    return json.loads(response)
            raise AssertionError(f"executor fixture exited during {action}")

    def sync(self):
        if self.now != self._now:
            self.call("clock", now=self.now)
            self._now = self.now
        if self.current.generation != self._generation:
            self.current.CopyFrom(execution_from_wire(self.call(
                "replace", generation=self.current.generation,
            )))
        elif self.current.turn_id != self._turn:
            self.current.CopyFrom(execution_from_wire(self.call("next_turn")))
        self._generation = self.current.generation
        self._turn = self.current.turn_id

    @property
    def effects(self):
        return [command_from_wire(row) for row in self.call("effects")]

    def Prepare(self, command, _context):
        self.sync()
        if command.WhichOneof("action") is None:
            return c.CommandResult(failure=c.COMMAND_FAILURE_INVALID)
        return result_from_wire(self.call("prepare", command=command_to_wire(command)))

    def Commit(self, approval, context):
        self.sync()
        result = result_from_wire(self.call("commit", approval=approval_to_wire(approval)))
        key = approval.command.key.operation_id
        if result.HasField("receipt") and self.lose_response and key not in self.lost:
            self.lost.add(key)
            context.abort(grpc.StatusCode.UNAVAILABLE, "fixture dropped the observed handoff response")
        return result

    def Lookup(self, key, _context):
        self.sync()
        return result_from_wire(self.call("lookup", operation_id=key.operation_id))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("executor_test_binary")
    args = parser.parse_args()
    import os

    binary = [
        args.executor_test_binary,
        "--exact", "supervisor::tests::fixture_process_entrypoint",
        "--ignored", "--nocapture",
    ]
    env = dict(os.environ, XMSG_EXECUTOR_FIXTURE_ROLE="session-controls")
    with subprocess.Popen(binary, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
        server = grpc.server(ThreadPoolExecutor(max_workers=1))
        try:
            owner = Executor(child)
            rpc.add_ControlsServicer_to_server(owner, server)
            port = server.add_insecure_port("127.0.0.1:0")
            assert port
            server.start()
            exercise(owner, f"127.0.0.1:{port}")
        finally:
            server.stop(0).wait()
            child.stdin.close()
            assert child.wait(timeout=20) == 0


if __name__ == "__main__":
    main()
