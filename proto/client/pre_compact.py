"""Reconstruct the exact pre-Compact descriptors pinned at 5bcb9d89."""

from hashlib import sha256
from types import SimpleNamespace

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from xmsg.sessions.v1 import control_pb2 as c
from xmsg.sessions.v1 import decision_history_pb2 as h
from xmsg.sessions.v1 import session_pb2 as s


def remove(container, name):
    item = next(entry for entry in container if entry.name == name)
    container.remove(item)


def session_schema():
    file = descriptor_pb2.FileDescriptorProto()
    s.DESCRIPTOR.CopyToProto(file)
    status = next(m for m in file.message_type if m.name == "ExecutionStatus")
    remove(status.field, "context")
    for name in ("ContextStatus", "ContextMarkerRef", "CompactCapability", "ContextOccupancy"):
        remove(file.message_type, name)
    for name in ("CompactUnsupportedReason", "WindowBasis", "OccupancySource", "OccupancySupport"):
        remove(file.enum_type, name)
    assert sha256(file.SerializeToString(deterministic=True)).hexdigest() == (
        "507953412f93a3f541ea8d4c0691081006cf6bf5e47b82496ae141963bbc7f5f"
    )
    return file


def control_schema():
    file = descriptor_pb2.FileDescriptorProto()
    c.DESCRIPTOR.CopyToProto(file)
    command = next(m for m in file.message_type if m.name == "Command")
    result = next(m for m in file.message_type if m.name == "CommandResult")
    remove(command.field, "compact")
    remove(result.field, "compaction")
    for name in ("CompactArgs", "CompactionDetail", "CompactPrepared", "CompactAdmitted",
                 "CompactCompleted", "CompactUnsupported", "CompactRefused"):
        remove(file.message_type, name)
    assert sha256(file.SerializeToString(deterministic=True)).hexdigest() == (
        "07be9a3d62cb580003b9eee2091a7f22c338f25918362f166d8b3afee4892c21"
    )
    return file


def bindings():
    pool = descriptor_pool.DescriptorPool()
    sessions = pool.Add(session_schema())
    pool.AddSerializedFile(h.DESCRIPTOR.serialized_pb)
    controls = pool.Add(control_schema())
    return SimpleNamespace(**{
        name: message_factory.GetMessageClass(desc)
        for file in (sessions, controls) for name, desc in file.message_types_by_name.items()
    })
