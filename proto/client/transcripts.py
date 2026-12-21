"""Generated-client contract probes for History.TranscriptPage and WatchTranscript."""

from xmsg.history.v1 import history_pb2 as h


def check_page_request(req):
    assert req.source.source_id and req.source.scope_id
    assert len(req.cursor) <= 4096
    assert 1 <= req.limit <= 200
    assert req.order in (
        h.TRANSCRIPT_ORDER_UNSPECIFIED,
        h.TRANSCRIPT_ORDER_NEWEST_FIRST,
        h.TRANSCRIPT_ORDER_OLDEST_FIRST,
    )
    if req.HasField("live_before"):
        assert req.live_before.incarnation and req.live_before.offset >= 0


def check_page_response(req, rep):
    check_page_request(req)
    assert rep.status != h.TRANSCRIPT_STATUS_UNSPECIFIED
    if rep.status in (
        h.TRANSCRIPT_STATUS_DENIED,
        h.TRANSCRIPT_STATUS_UNSUPPORTED,
        h.TRANSCRIPT_STATUS_UNAVAILABLE,
        h.TRANSCRIPT_STATUS_RESET_REQUIRED,
        h.TRANSCRIPT_STATUS_RATE_LIMITED,
        h.TRANSCRIPT_STATUS_STALE_CURSOR,
    ):
        assert not rep.events and not rep.next_cursor and not rep.has_more
        if rep.status == h.TRANSCRIPT_STATUS_DENIED:
            # Uniform refusal before capability or source details.
            assert not rep.source_id and not rep.HasField("gap")
        return
    assert rep.source_id == req.source.source_id
    assert len(rep.events) <= req.limit
    assert len(rep.next_cursor) <= 4096


def stitch_and_resume():
    src = h.Source(source_id="ws1", scope_id="00000000-0000-4000-8000-000000000001")
    # Order enum is presence-aware (UNSPECIFIED != NEWEST_FIRST != OLDEST_FIRST).
    req_default = h.TranscriptPageRequest(source=src, limit=50)
    req_oldest = h.TranscriptPageRequest(
        source=src, limit=50, order=h.TRANSCRIPT_ORDER_OLDEST_FIRST
    )
    assert req_default.order == h.TRANSCRIPT_ORDER_UNSPECIFIED
    assert req_oldest.order == h.TRANSCRIPT_ORDER_OLDEST_FIRST
    assert req_default.SerializeToString() != req_oldest.SerializeToString()

    # Exclusive handoff fence: Watch Ready at offset 100, history page live_before=100.
    fence = h.TranscriptCheckpoint(incarnation="01J00000000000000000000001", offset=100)
    page_req = h.TranscriptPageRequest(
        source=src, limit=50, order=h.TRANSCRIPT_ORDER_NEWEST_FIRST, live_before=fence
    )
    page_rep = h.TranscriptPageResponse(
        source_id="ws1",
        status=h.TRANSCRIPT_STATUS_OK,
        events=[
            h.TranscriptEvent(kind=h.TRANSCRIPT_EVENT_KIND_MESSAGE, role=h.TRANSCRIPT_ROLE_ASSISTANT)
        ],
        has_more=False,
    )
    check_page_response(page_req, page_rep)

    # Ready vs APPLIED cursor: client persists last applied row (offset 101), not Ready (100).
    watch_req = h.WatchTranscriptRequest(source=src, after=fence, timestamps=True)
    assert watch_req.after.offset == 100
    frames = [
        h.TranscriptFrame(ready=fence),
        h.TranscriptFrame(
            row=h.TranscriptRow(
                checkpoint=h.TranscriptCheckpoint(incarnation=fence.incarnation, offset=101),
                event=h.TranscriptEvent(kind=h.TRANSCRIPT_EVENT_KIND_MESSAGE),
            )
        ),
    ]
    applied = fence
    seen = set()
    for frame in frames:
        which = frame.WhichOneof("result")
        if which == "ready":
            # Ready never advances applied cursor.
            assert frame.ready == fence
        elif which == "row":
            pos = (frame.row.checkpoint.incarnation, frame.row.checkpoint.offset)
            assert pos[1] > applied.offset
            if pos not in seen:
                seen.add(pos)
                applied = frame.row.checkpoint
    assert applied.offset == 101

    # Gap variants and uniform DENIED refusal.
    for gap in (
        h.TRANSCRIPT_GAP_RETENTION,
        h.TRANSCRIPT_GAP_EPOCH_CHANGED,
        h.TRANSCRIPT_GAP_RESET_REQUIRED,
        h.TRANSCRIPT_GAP_LAGGED,
        h.TRANSCRIPT_GAP_IDENTITY_MISSING,
    ):
        assert h.TranscriptFrame(gap=gap).WhichOneof("result") == "gap"

    denied = h.TranscriptPageResponse(status=h.TRANSCRIPT_STATUS_DENIED)
    check_page_response(page_req, denied)
    unsupported = h.TranscriptPageResponse(source_id="ws1", status=h.TRANSCRIPT_STATUS_UNSUPPORTED)
    check_page_response(page_req, unsupported)
    stale = h.TranscriptPageResponse(status=h.TRANSCRIPT_STATUS_STALE_CURSOR)
    check_page_response(h.TranscriptPageRequest(source=src, cursor=b"bad", limit=10), stale)


if __name__ == "__main__":
    stitch_and_resume()
