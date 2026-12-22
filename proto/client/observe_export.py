"""Generated-Python conformance fixture for xmsg.observe.v1.ObserveExport."""

from xmsg.observe.v1 import observe_pb2 as o


def roundtrip(msg):
    cls = type(msg)
    out = cls()
    out.ParseFromString(msg.SerializeToString())
    return out


def main():
    # 1. Presence-aware order and opaque tokens (no raw epoch/seq fields on wire).
    req = roundtrip(
        o.ExportPageRequest(
            source=o.ExportSource(source_id="leaf-a", scope_id="node"),
            cursor=b"opaque-cursor-1",
            limit=25,
            order=o.EXPORT_ORDER_NEWEST_FIRST,
            live_before=b"opaque-fence-token",
            projection=o.ExportProjection(labels=True),
        )
    )
    assert req.order == o.EXPORT_ORDER_NEWEST_FIRST
    assert req.cursor == b"opaque-cursor-1"
    assert req.live_before == b"opaque-fence-token"

    # 2. Scan-cap partial progress: empty authorized batch continues via opaque next_cursor (not RESET).
    partial = roundtrip(
        o.ExportPageResponse(
            source_id="leaf-a",
            status=o.EXPORT_STATUS_PARTIAL_PROGRESS,
            events=[],
            next_cursor=b"opaque-cursor-beyond-examined",
            has_more=True,
            oversized_records=0,
        )
    )
    assert partial.status == o.EXPORT_STATUS_PARTIAL_PROGRESS
    assert len(partial.events) == 0
    assert partial.has_more is True
    assert partial.next_cursor == b"opaque-cursor-beyond-examined"

    # 3. Snapshot watermark + WatchExport frames (applied row token vs ready_token vs scope/retention gap).
    snap = roundtrip(
        o.ExportSnapshotResponse(
            source_id="leaf-a",
            status=o.EXPORT_STATUS_OK,
            available=o.EXPORT_AVAILABILITY_AVAILABLE,
            truncated=False,
            endpoints=[
                o.ExportEndpoint(
                    id="11111111-1111-4111-8111-111111111111@leaf-a",
                    node="leaf-a",
                    kind="instance",
                    harness="codex",
                    state="registered",
                    label="worker-1",
                )
            ],
            watermark_token=b"opaque-watermark-1",
        )
    )
    assert snap.watermark_token == b"opaque-watermark-1"
    assert len(snap.endpoints) == 1

    row_frame = roundtrip(
        o.ExportFrame(
            row=o.ExportRow(
                resume_token=b"opaque-applied-row-1",
                event=o.ExportEvent(
                    observed_at=1700000000,
                    kind="message",
                    available=o.EXPORT_AVAILABILITY_AVAILABLE,
                    truncated=True,
                ),
            )
        )
    )
    assert row_frame.WhichOneof("result") == "row"
    assert row_frame.row.resume_token == b"opaque-applied-row-1"
    assert row_frame.row.event.truncated is True

    ready_frame = roundtrip(o.ExportFrame(ready_token=b"opaque-ready-watermark"))
    assert ready_frame.WhichOneof("result") == "ready_token"

    scope_gap = roundtrip(o.ExportFrame(gap=o.EXPORT_GAP_SCOPE_CHANGED))
    assert scope_gap.WhichOneof("result") == "gap"
    assert scope_gap.gap == o.EXPORT_GAP_SCOPE_CHANGED

    print("PASS observe_export proto fixture")


if __name__ == "__main__":
    main()
