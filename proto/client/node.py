"""Static loopback source. The first process stalls inside an unfinished page."""

from concurrent.futures import ThreadPoolExecutor
import sys
import threading

import grpc
from xmsg.history.v1 import history_pb2 as pb
from xmsg.history.v1 import history_pb2_grpc as rpc

TOKENS = [b"", b"elm", b"birch", b"ash", b"oak"]


class History(rpc.HistoryServicer):
    def Describe(self, request, context):
        return pb.Capabilities(supported=[pb.OPERATION_PAGE])

    def Page(self, request, context):
        position = request.position
        if position.source != pb.Source(source_id="journal", scope_id="public") or position.after not in TOKENS:
            yield pb.Frame(gap=pb.GAP_RESET_REQUIRED)
            return
        if not 1 <= request.limit <= 100:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "invalid limit")
        start = TOKENS.index(position.after)
        stop = min(start + request.limit, len(TOKENS) - 1)
        for index in range(start + 1, stop + 1):
            yield pb.Frame(event=pb.Event(event_id=bytes([index]), body=b"row", after=TOKENS[index]))
            if sys.argv[1] == "stall":
                threading.Event().wait(15)
                return
        yield pb.Frame(end=pb.PageEnd(after=TOKENS[stop], has_more=stop < len(TOKENS) - 1))


server = grpc.server(ThreadPoolExecutor(max_workers=2))
rpc.add_HistoryServicer_to_server(History(), server)
port = server.add_insecure_port("127.0.0.1:0")
server.start()
print(f"127.0.0.1:{port}", flush=True)
server.wait_for_termination()
