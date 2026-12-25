# History page and continuity

[xmsg.history.v1](xmsg/history/v1/history.proto) is an experimental public gRPC contract.
The staged native collector and the standalone fixture serve this family. Existing Mission Control WebSocket clients and stored v1 bytes stay unchanged.

## Contract

1. **Discovery.** Describe lists the operations supported for a source and scope.
   An omitted operation in a successful list is unsupported. A failed description leaves
   support unknown. Ignore unknown operation numbers. Support never implies permission.
   A call to an unimplemented method returns gRPC UNIMPLEMENTED.
2. **Page.** The source owns ordering and retention. Supply a stable source ID, an
   authorized scope ID and a limit of 1–100 visible events. Start with empty after for
   the earliest retained visible event. Each Event has a nonempty stable ID within the
   source, opaque body and nonempty exclusive continuation. A successful page sends
   zero to limit events in order, one PageEnd, then OK. PageEnd.after covers all scanned
   records, including invisible ones. If has_more is true, it must advance even on an
   empty page. False means caught up at the source fence.
3. **Recovery.** The reader must commit each visible effect with its continuation
   atomically, then save the page checkpoint on successful termination. Resume from
   the last committed token on a new connection. For example, after committing A
   and losing the stream before B, ask for Page after A. The next event is B.
   A missing end or non-OK status never proves completion. Clients must not derive
   offsets from tokens. A source must bind tokens to the effective reader, selection,
   source and epoch. Permission is checked at the source on every call.
4. **Breaks.** Instead of a successful page, a source can terminate with a typed
   Gap and OK, without PageEnd. Retention loss, epoch change and invalid selection
   require explicit reset. Never silently restart or treat an unknown frame as success.
   Optional Watch continues after a nonempty checkpoint in the same order, emitting
   events until cancellation, failure or a terminal gap. It has no PageEnd.
5. **Live handoff.** Subscribe to changes before reading the catch-up fence.
   Emit only events strictly after the supplied checkpoint, then a single
   ready frame carrying the last emitted continuation. If there is no backlog,
   echo the input token. Ready cannot advance a reader's checkpoint. A reader
   reconnects on a new channel with its last durably applied token, including
   when the previous stream ended before ready. On LAGGED, stop the stream and
   resume from that token. If retention overtook it, surface RETENTION and
   explicitly select a new starting point.

## Session labels v2

The registering node owns the label. A display name can be shared and never
establishes identity, a grant, or service ownership. A write can change only
the whole session attested on the channel. In particular, the caller cannot
submit a target, a label source, an owner flag or an acting service.

- [Directory](xmsg/directory/v1/directory.proto) reserves
  `OPERATION_SET_SELF_LABEL = 4`. Require it in a successful Describe before
  calling SetSelfLabel. Omission means unsupported. A failed Describe leaves
  support unknown. Both cases preclude a write. No gRPC server advertises
  `OPERATION_SET_SELF_LABEL` yet (`SetSelfLabel` is planned; read-only
  collectors return UNIMPLEMENTED even with Page and WatchDeltas enabled),
  while local `agent.sock` `label_v2` self-labels, CLI `xmsg label`, MCP
  `label`, and Mission Control owner edits (`label_manage_v2`) are live.
- Supply a stable operation ID, a canonical label and optionally the expected
  label revision. Omission differs from zero. The authority binds the key
  to the caller and registration. Repeating the same input returns its
  receipt. A changed input under that key conflicts. An owner or explicit
  launch label takes precedence. Only the receipt arm of LabelResult with
  a recognized source proves success. Never infer success from a missing
  arm, unspecified error, or lost reply.
- Existing Endpoint.label (9) remains optional. Read clients must key rows
  by endpoint identity and tolerate identical labels. No label is inferred
  from a missing field. SubmitRequest.label (9) still describes the sender.
- [Messaging](xmsg/messaging/v1/messaging.proto) reserves CommitReceipt field
  11 for resolution_failure on ACCEPTANCE_REFUSED with no commit ID. Submit,
  SubmitAwaited and Lookup share the receipt. A complete view with multiple
  live matches yields AMBIGUOUS. Return authorized candidates ordered by
  full address, each with its label. An opaque continuation is generated for
  paging that snapshot (a client reader endpoint to fetch page 2+ is planned).
  `disclosure_incomplete` means policy withheld entries even after
  the final page. Neither one visible row nor an empty page authorizes a
  retry. A deliberate choice uses a new intent and an exact address.
- NO_LISTENER means a known pin with no live holder. NOT_FOUND means no
  known match. UNAVAILABLE means coverage could not establish a result.
  Legacy readers still see a refusal. Missing detail never proves delivery.

The [independent fixture](client/labels.py) checks a frozen earlier wire
projection and current generated Python messages. The standalone Rust node
also exercises legacy Snapshot and Watch alongside the refused write.

## Directory snapshot and watch

[Directory](xmsg/directory/v1/directory.proto) is a state view. Snapshot and
Watch use a source and visibility scope. Each update replaces the entire
authorized inventory. Unobserved intermediate inventories can coalesce.
Only a complete inventory establishes absence. Partial coverage, truncation
and unavailable activity must remain visible to the consumer.

A replacement does not end a Directory Watch. When a Python reader
needs only the first replacement, keep the call handle and cancel it in
`finally` before leaving the channel context. This also runs when
processing raises or the loop returns early. A channel can carry other
calls, so closing it is not a substitute for releasing this watch.

```python
with grpc.secure_channel(address, credentials) as channel:
    call = DirectoryStub(channel).Watch(resume, timeout=60)
    try:
        for update in call:
            if update.HasField("gap"):
                handle_gap(update.gap)
                break
            if update.HasField("replacement"):
                apply_and_save(update.replacement)
                break
    finally:
        call.cancel()
```

- Treat omitted transcript_page as unknown. UNAVAILABLE explicitly denies
  support and V1 advertises the operation. Neither harness name nor activity
  grants the operation. An endpoint can have no activity descriptor at all.
- Save the opaque inventory token with the replacement it represents. Watch
  sends a newer replacement when needed, then ready carrying the matching
  token. Identical observations produce no duplicate replacement. Multiple
  different descriptors can share a timestamp.
- History and Directory tokens are disjoint. Unknown, wrong-source and
  wrong-scope tokens yield RESET_REQUIRED. Epoch changes invalidate the old
  inventory. On LAGGED, reopen with the last applied token or take a new
  snapshot. Directory can give the latest state without reconstructing each
  transition.
- Staged `Directory.Describe`, `Directory.Page`, and `Directory.WatchDeltas`
  (default off): newest-first `(sort_key, id)` cursor-paged roster reads and
  incremental `DirectoryDelta` (`upsert`, `remove`, `node`) streaming over
  `Order` / `BoundCursor` (reusing `transcript_contract` binding, `64` items /
  `256 KiB` page cap, `64 KiB` watch frame cap, `16 KiB` detail cap with
  `oversized = true` summaries). When disabled, `Describe` omits
  `OPERATION_PAGE` / `OPERATION_WATCH_DELTAS` and `Page` / `WatchDeltas` return
  `UNIMPLEMENTED`.

## Attention page and watch

[xmsg.attention.v1](xmsg/attention/v1/attention.proto) (`Attention`) is a staged,
default-off public gRPC contract (`Describe`, `Page`, `Watch`) for Mission Control
attention items and coverage state.

- `Describe` lists `OPERATION_PAGE` and `OPERATION_WATCH` only when enabled; when
  disabled, `Describe` returns empty capabilities and `Page`/`Watch` return
  `UNIMPLEMENTED`. Denied and absent sources return identical `PERMISSION_DENIED`.
- Cursors (`BoundCursor`) are opaque and cryptographically bound to selection
  scope, projection digest (actor, grants, masks), epoch, and ordering.
- `Page` fences pages to a single logical snapshot + watermark (explicit
  `STALE_CURSOR` / `RESET_REQUIRED` on eviction or epoch change), caps responses at
  64 items / 256 KiB, and degrades items whose detail exceeds 16 KiB to
  `oversized = true` summaries so paging always makes progress.
- `Watch` streams atomic `AttentionDelta` (`upsert` / `clear`) with per-delta
  `resume_cursor`; clients advance their persisted cursor only on applying a delta,
  never merely on `ready`. Mid-stream revocation or masking stops release
  immediately with `PERMISSION_DENIED` without releasing buffered frames.

## Reproduce

From the repository root with Nix and the locked dependencies available, run

```sh
nix build -L --no-link -f proto/default.nix check
out=$(nix build --no-link --print-out-paths -f proto/default.nix generated)
diff -ru "$out/rust" proto/generated/rust
diff -ru "$out/ts" proto/generated/ts
```

To refresh bindings, replace the two generated directories with their counterparts
from the output. The lock pins protoc, Prost, protobuf-es and the Python gRPC toolchain.
Use Rust messages with prost and the TypeScript service descriptor with @bufbuild/protobuf.
The Python stubs are generated in the Nix output only. No workspace dependency is needed.

[read.py](client/read.py) uses the generated Python API, gRPC and SQLite. The
[fixture](client/fixture.py) kills the [loopback node](client/node.py) after the
first durable event, restarts both processes and verifies exact IDs and page ends.
It also checks a changed scope and a missing Watch method. The node has one fixed
public selection and a static event set. It exercises neither production admission
nor real retention, epoch rotation or live Watch.

## Session reads

[Sessions](xmsg/sessions/v1/session.proto) owns execution identity and observed status.
Lookup takes a nonempty (node, session_id). A status identifies the exact positive
generation and, when active and known, the turn. GetExecution with no turn selects
that generation, with a turn it must also match that turn. Return the exact retained
status or STALE when superseded. Never report a successor as the requested execution.
Generation must survive restarts without reuse. Denial, unsupported operation and
missing session are separate failures. UNKNOWN means a known execution lacks
current evidence. Missing or unspecified results never authorize an effect.
An inbox without runtime evidence cannot claim RUNNING. The definitions are a
provider contract. This repository's history fixture does not serve session reads.

## In-place context compaction (planned, unsupported)

History v1 `TranscriptEvent.context_compacted` (9) uses an ordinary
`MESSAGE` envelope. Replace its fallback text with one divider when
the typed field is present. Never infer the boundary from text. Deduplicate
on the exact executor source and marker ID, matching the Sessions marker
reference. Resume from the last applied row. The source can return an
explicit gap if it cannot establish continuity.

The independent [compaction consumer](client/compact_roundtrip.py) runs
against a disposable executor test process. Use the generated Python
bindings and Python environment described above. Set `XMSG_COMPACT_FIXTURE` to the library test executable printed by
`cargo test --manifest-path extensions/executor/Cargo.toml --lib --no-run`
and `XMSG_COMPACT_CLIENT` to `proto/client/compact_roundtrip.py`. Run
`cargo test --locked --features mc-contracts --lib compact_generated_roundtrip -- --ignored`
on Linux. The contract census runs this test with the generated Python client,
a loopback Rust gRPC server and a private executor socket with a test attestor.
The script checks the approval channel, lost reply, manager restart, scoped
Lookup, epoch, both History paths and old-reader compatibility. Its
`--wire-only` mode checks the predecessor descriptor without an executor.
No production endpoint participates.

The Session Manager owns this operation. Read the exact execution with
Sessions.GetExecution. ExecutionStatus.context (3) may carry a positive
context epoch, a last marker reference and a CompactCapability. All current
providers report SUPPORT_UNSUPPORTED with NO_ADAPTER. An older manager
can omit the field. Missing, unknown or unspecified support cannot authorize
a call. An unavailable read leaves support unknown.

A future eligible client needs a current idle execution, a verified epoch,
an explicit support indication, a nonempty capability revision and a known
approval requirement. No runtime is eligible today. The manager must
authenticate the actor, check the scoped compaction grant and enforce any
separate human approval before a write. Neither Stop nor Replace permission
implies permission to compact.

Controls.Command.compact (7) uses the existing actor-scoped OperationKey.
CompactArgs carries the exact execution without a turn, expected_context_epoch,
opaque capability_revision and an operator or context-pressure reason.
Do not send text, keystrokes or a slash command. Never substitute Resume,
Replace or an ordinary prompt. The existing Prepare, Commit and Lookup
methods keep their wire paths.

CommandResult.compaction (5) supplements the legacy result. Pre-admission
unsupported is COMMAND_FAILURE_UNSUPPORTED and has no receipt revision.
Recorded details bind the key, execution, expected epoch and receipt revision.
Prepared may carry a pending decision. Admitted records submission phase.
Refused carries the failure and a typed reason. Only a confirmed receipt
with matched completion evidence can report a single epoch increment and
an execution-bound marker. An empty acknowledgement or an unrelated
automatic boundary cannot confirm the request. After the submission
barrier, reconcile unknown through Lookup using the original key. Never
replay an effect. No adapter, epoch or history publication is enabled here.

The [compatibility probe](client/compaction.py) uses hash-pinned predecessor
descriptors and synthetic loopback peers. It checks legacy Stop, an absent
capability, unknown support, an old decoder receiving the new action and
round trips for each detail arm.

## Session controls

Execution actions in [Controls](xmsg/sessions/v1/control.proto) use the same ExecutionRef as Sessions.
The session manager owns targeting, permission, expiry, effect and reconciliation.
Mission Control displays the owner's prepared command and sends the reviewed
approval unchanged. No browser connection ID, role or provider name is an actor.

1. Prepare has no runtime effect. Execution actions require a nonempty operation ID and an exact
   execution. Stop omits the turn. Interrupt requires the current nonempty turn.
   Key the record by authenticated actor and operation ID across reconnects.
   Compare the action, node, session, generation and turn presence/value as domain
   fields. Identical prepare returns the existing state. Changed intent conflicts.
   A permission decision identifies the exact turn and a single pending approval
   revision. It accepts only allow once or deny. Prepare may furnish a bounded
   review detail with a typed action, item kinds, redaction or omission markers,
   and optional counts. A repeated Prepare must check current review authority
   and re-resolve the same pending revision before including detail.
2. Commit requires the exact issued approval. Before first handoff, recheck
   permission, expiry (now must precede expiry), generation and turn at the
   resource owner. A stale or expired approval causes zero effects. Freeze the
   target at handoff and persist the reservation before calling the provider.
   A duplicate commit returns existing state, even after target replacement.
   Review detail is outside Approval. Commit carries only the issued approval,
   and receipts carry no review detail.
3. Lookup requires current read authority and omits review detail. A missing response or missing record
   cannot establish failure. Reconnect and look up the same key. Never automatically
   reissue an uncertain effect. UNKNOWN may settle on matching provider evidence.
   ADMITTED records acceptance only. CONFIRMED requires positive evidence of the
   requested effect. Interrupt can remain UNKNOWN indefinitely without evidence
   that the targeted turn is quiescent. A cancelled response alone cannot prove
   this. Stop requires an observed end of the exact execution for confirmation.
   A successor stopping never settles the earlier interrupt. REFUSED establishes that the provider declined without acting.
   Missing and unspecified outcomes are never successful.

The loopback control fixture uses synthetic time, identity and provider evidence.
It tests the wire boundary and state transitions only. No production command,
admission, storage or WebSocket behavior changes.

## Planned public Requests

This staged contract runs in a disposable fixture. Production listeners and
native adapter integration remain outside the proof. A peer uses the public Sessions service with
its own authenticated identity and scoped delegation. It needs no browser cookie,
Mission Control route, terminal access or harness SDK. The source owns pending
state and settlement. Classification policy belongs to the client.

### Read a pending set and follow it

Call [Requests.Watch](xmsg/sessions/v1/requests.proto) with the configured
`source_id`, an authorized `scope_id` and no position. The scope selects a
subset of current authority. It cannot expand it.

1. Freeze a source watermark and enumerate outstanding revisions as of that cut,
   newest first by stable source order. Each call returns one snapshot frame of
   at most 50 rows and 64 KiB encoded, including the cursor. Zero page size means
   50\. Reject a larger request. A nonempty `next_before` ends the call. Pass it
   back as `before` to fetch the next older page. Use an indexed seek and a
   bounded change log. Never materialize the whole set to serve a page.
2. Stage the pages by exact reference. The last page, possibly empty, has no
   continuation. Its stream emits Ready with the checkpoint at the original cut,
   then all subsequent changes in source order. Install the set and checkpoint
   together. Discard incomplete snapshots on loss of their fence. A page cursor
   cannot resume live changes. An interrupted final page can be requested again
   with its input cursor. A lost initial call restarts the snapshot.
3. Apply each change and its `after` atomically. Reconnect with that token on a
   fresh channel. Replay strictly after it. On resume, `Ready.after` must equal
   the last replayed change token byte for byte, or the supplied `after` if
   replay was empty. Persist it only after applying every preceding change
   durably. Reject an unexpected advance. On interruption resume from the
   last durably applied token. Reapplying the same
   revision updates one row. Remove an old revision before publishing its
   replacement. Removal ends the pending revision without implying an outcome.
   Decision withdrawal leaves the authorized row visible as observe-only and
   clears choices and any prepared approval. A later upsert can restore capability.
4. Bind opaque tokens (1–4096 bytes) to direction, source, epoch, effective read
   scope, authenticated actor and frozen selection. Never treat a token as a
   credential. Recheck visibility before release. Denial clears protected state
   without returning source metadata. A changed visibility fence invalidates
   staged and cached data. Send a terminal gap for retention, epoch change,
   bounded-buffer overflow or reset. Stop acting, discard stale state and
   obtain a fresh snapshot. Never advance on a gap or infer no pending work
   from a disconnect. Do not silently drop changes or resume across scopes.

Immediately before releasing each page (including a cache hit) and Ready,
recheck membership and row and policy-fact visibility against the frozen
selection. Lost membership terminates with `PERMISSION_DENIED` and no data,
metadata or cursor. For an admitted peer whose visibility changed, return
only `RESET_REQUIRED`. Discard staged and previously protected state. Never
send a cached page or Ready under a superseded visibility fence.

### Decide one exact revision

A [RequestRef](xmsg/sessions/v1/decision_history.proto) consists of a canonical
source, an exact target, a source-issued native request ID and an immutable
revision. Use the registered endpoint with state epoch and positive incarnation
for a hook. Use the exact execution with positive generation and actual turn
for a turn-bound provider. Never synthesize a turn. IDs and revisions are
nonempty opaque bytes, at most 128 each. A semantic change of action, target,
resource, options or expiry requires a new revision.

The typed action and single-request resource scope describe the source's
attested projection. A resource reference is opaque and scoped to that source.
A withheld or unknown projection, expired request, missing capability, unknown
enum or unsupported choice is never actionable. Only DECIDE with an explicitly
allowed choice is eligible. Detail access and observation confer no decision
rights. Deferral makes no command call. Local policy and the ordinary terminal
fallback remain in force on timeout or disconnect.

`PendingRequest.policy_facts` carries at most eight typed entries, one per
kind, and at most 256 encoded bytes including tags and lengths. Release each
fact only under current review policy. Reject duplicate or oversized sets.
The example abstains on missing, unknown or withheld evidence.

For one READ of one FILE, `PolicyFact.workspace_relation` conveys a source-attested
fact about the resolved object relative to the registered session workspace.
The source binds both identities and the relation to the request revision,
rechecks them on Prepare and Commit, and invalidates stale preparations.
A lexical prefix or caller-supplied path cannot establish containment. Return
`WITHHELD` whenever review visibility is absent, even if the underlying fact
is unknown. For an entitled reader use `UNAVAILABLE` if the source cannot
establish one relation, including ambiguous or multi-target operations.
No raw path, arguments or workspace name travel in this enum.

The [generated-client example](client/request_policy.py) chooses allow once
for INSIDE and deny for OUTSIDE when both are eligible. It abstains for
withheld, unavailable, absent or unrecognized values. These are synthetic
wire vectors for both target forms. Running the same policy against actual
adapters remains a separate acceptance check.

Use [Controls](xmsg/sessions/v1/control.proto) with a fresh actor-scoped operation
key and `decide_request` (tag 6). Older servers must refuse unknown actions.
Never downgrade to tag 4 or a terminal command. Prepare validates the current
actor, delegation, source, exact revision, scope, choice and expiry. Compare
the echoed command and return the exact Approval to Commit. Revalidate at the
effect boundary, including the original delegation. A decision permission
withdrawal invalidates outstanding preparations even if later restored.

Reserve one winner per revision across actors and operation keys. Bind the
operation to the authenticated actor, delegation and immutable command.
Conflicting reuse fails. An identical retry returns the existing outcome.
After response loss use Lookup on the original key. Never repeat an ambiguous
adapter effect. Only matching evidence confirms an answer. Persist the terminal
outcome and its single immutable fact atomically. A local fallback winning the
race cannot produce a successful remote answer.

For an authorized auditor, [DecisionHistory.Page](xmsg/sessions/v1/decision_history.proto)
returns the same request reference and source-verified opaque actor reference,
plus the verified delegation reference for a delegated decision. Match source,
target, revision, outcome and stable event ID. The outer target must equal the
reference target. Neither a display label nor a missing field proves attribution.
A classifier acts as itself. Never report a browser-owner click on its behalf.
Do not return credentials or raw tool arguments. Existing held-Send facts have
no request evidence.

## Planned held Send decline

`Command.decline_held_intent` (action 5) goes to the original Send authority.
No execution or turn is selected. The authenticated caller supplies a fresh
operation ID and echoes the authority’s exact, nonempty values.

| Field           | Contract                                                                                                                              |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `authority_id`  | Configured canonical identity, at most 128 UTF-8 bytes, no control characters. Never interpret it as a caller-selected network route. |
| `hold_id`       | Opaque bytes, at most 64. Current receipt IDs use `r_` followed by 32 lowercase hexadecimal digits.                                   |
| `hold_revision` | Opaque 32-byte source revision. Never expose the request or body digest.                                                              |

Resolve the original resource, endpoint and generation from the held row.
At Prepare, Commit and Lookup verify the current actor, device, masking
fence and effective resource scope. A current owner may decline a delegate’s
hold within that owner’s scope. Everyone else requires explicit scoped
`decline_held`. Creation, Send access, visibility and a reviewer label do
not confer this permission. Browser, native and independent clients receive
the same decision. No grant is provisioned by this schema.

Bind the operation key to the actor, authority, original resource, command,
hold and revision. Reject changed input under the same key. Commit echoes
the exact Approval and checks expiry. A single conditional transaction wins
against release or expiry, marks the original Send refused with reason
`declined`, confirms this operation and records one terminal fact. No Send
or executor call occurs. After a lost reply, look up the original key.
Commit, Lookup and history never contain review detail. Unrecognized oneof
arms decode as unset on older bindings. Consumers must explicitly return
`COMMAND_FAILURE_UNSUPPORTED` before dispatch, never assume success.
Existing binaries need that consumer check. Protobuf cannot supply it.

## Planned per-source decision history

[DecisionHistory.Page](xmsg/sessions/v1/decision_history.proto) reads immutable
terminal decisions from one configured source. It does not expose raw audit
records. A fact carries only a stable opaque event ID, exact authorized
target, typed kind and outcome, settled time and permitted display attribution.
Use a positive, witnessed execution generation or endpoint incarnation and
state epoch. Omit the filter for all authorized targets. Never infer missing
targets, order or completeness across sources.

Use a nonempty canonical source ID with the authority ID bounds above.
Times are nonnegative signed 64-bit Unix milliseconds. Supply both endpoints
of a half-open window of at most 30 days, or neither for the last 30 days.
Request 1–50 facts. Cap the encoded response at 64 KiB and opaque tokens
at 4 KiB. The first page freezes the window and high watermark. Page newest
first by stable source sequence. Bind continuation to source, epoch, actor,
effective visibility, filter and frozen window. Keep that selection on every
page. Apply facts and the cursor together, deduplicating by source and event
ID. Recheck authorization before releasing data or the retention floor.

| Status                           | Client action                                                                                         |
| -------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `MORE`                           | Verify source identity and apply the page with its required advancing cursor.                         |
| `COMPLETE`                       | End this source window only. No next cursor.                                                          |
| `GAP`                            | Show incomplete coverage. An optional next cursor resumes only after the client acknowledges the gap. |
| `RESET_REQUIRED`                 | Discard the incompatible continuation and start a new selection explicitly.                           |
| `UNAVAILABLE` or transport error | Keep the last applied cursor. No advance or inferred empty result.                                    |
| `DENIED`                         | Clear protected data. Return no source metadata, floor, facts or cursor.                              |
| `UNSUPPORTED` or `INVALID`       | Report the limitation without advancing. Unknown status is never success.                             |

A client combining sources keeps separate coverage and cursors and bounds
parallelism and elapsed time. For example, a complete local page and an
offline peer still give partial fleet coverage. The generated-client
[contract probes](client/decisions.py) include a callable decline exercise
for an implementing authority. The offline check exercises decoding and
negative vectors, without claiming a deployed service.

### Staged Rust server bindings

With `mc-contracts`, the generated server traits are
`session_reads::rpc::requests_server::Requests`,
`session_reads::rpc::controls_server::Controls` and
`session_reads::rpc::decision_history_server::DecisionHistory`.
All use the checked-in `session_reads::wire` messages. Check them with
`cargo check --locked --features mc-contracts --lib` and the pinned
`PROTOC`. This generates no listener or route. The collector read listener
remains read-only. A Mission Control decline must use command admission.

### Disposable Requests service

The [Rust source](../src/session_reads/requests.rs) serves one configured
source, scope and exact target. It takes an authenticated peer from transport
extensions and rechecks current scope at release. The fixture alone supplies
the loopback test identity. The source keeps at most 256 pending rows, 256
changes and 2,048 ephemeral cursor records. Change and cursor retention is
five minutes. On eviction or restart, a missing cursor requires reset.
The adapter must attest the exact native request and compare the object and
workspace again while answering it. Without this witness the row is read-only.

Use a dedicated SQLite database for that target. The source claims the
revision before the adapter call. If the final authority or preparation
check fails before invocation, it records a refusal for that operation and
releases its reservation. Other eligible actors can still answer the same
pending revision. A crash after claim or an uncertain native effect leaves
UNKNOWN and retains the reservation. Only
a witnessed answer commits a terminal fact with its receipt. The staged
history projection returns this actor's own decisions. Durable receipt
pruning, recovery of unresolved claims and a production transport binding
are outside this fixture.

The [independent Python client](client/request_peer.py) uses generated RPCs
only. Its test driver changes synthetic adapter state over stdio. It discards
a Commit response before application delivery and reconnects for Lookup.
Run the Linux contract census or use the focused command from the repository
root with Cargo and Nix:

```sh
export PROTOC="$(nix build --no-link --print-out-paths -f proto/default.nix protobuf)/bin/protoc"
export PYTHONPATH="$(nix build --no-link --print-out-paths -f proto/default.nix generated)/python"
export XMSG_READ_PYTHON="$(nix build --no-link --print-out-paths -f proto/default.nix python)/bin/python"
cargo test --locked --features mc-contracts --lib -- --ignored --exact session_reads::requests::tests::public_request_peer
```

### Staged Claude permission hook

The Claude adapter represents a single live `PermissionRequest` invocation.
Its decision capability is scoped to Claude Code 2.1.347. The hook host
withdraws the request when the invocation ends before submission. The adapter
consumes the response channel once, and a successful submission remains
`UNKNOWN` on Commit and Lookup. Claude Code 2.1.347 omits `tool_use_id` from
`PermissionRequest`, so a later result cannot be uniquely correlated by
`prompt_id` or input digest.

The generated Python classifier fixture uses a disposable one-shot channel to
verify this receipt and replay behavior. Native Claude hook registration is
outside that fixture.

## Collector process integration

Build with `read-grpc` and opt in with `observe-collector --read-grpc-listen`
on loopback. For an ephemeral port, pass `--read-grpc-listen 127.0.0.1:0`
and read the `read-grpc <address>` line on stderr after each start. The
line reports a bind, not readiness. Use an existing Mission Control bearer. Select the configured
source by node name and use scope ID `node`, its original `public` alias or a
narrower `session/<endpoint@node>`. These identifiers select data within the
verified grant. The matching projection and current masks govern release.

The collector seeks by storage key, epoch and exclusive sequence, inspecting up
to 64 records and one lookahead per window. It can return a smaller page than
requested, including a filtered empty page with a fresh continuation. History
bodies contain projected event metadata without the source sequence. Directory
uses the hub's node index and projects a full replacement. A transaction wakeup
covers ingest and retention. Publication wakeups cover the in-memory projection.
Readers also wake on revocation. Each stream queues four frames and can return
LAGGED after a burst. Tokens are random 32-byte references with a 900-second
lifetime and a collector-wide cap of 8,192. Record and source invalidation
fence previously issued tokens.

Run `proto/collector-test/check.sh` with Nix, Cargo and the locked dependencies.
It launches the actual collector with synthetic local providers. A test-only
interceptor attaches an admin-issued bearer from stdin to the original readers.
The test kills the process, reopens persisted state, verifies grant parity
against WebSocket and checks live withdrawal. No production identity is needed.

## Rust interoperability fixture

Run `proto/rust-node/check.sh` from the repository root with Nix, Cargo and
a C toolchain. The standalone locked crate builds a tonic node against the
local xmsg library. Nix supplies protoc and the generated Python environment.
Cargo may fetch locked crates on first use. Set `CARGO_NET_OFFLINE=true` to
require a populated cache. The Linux fast lane runs this same cross-language
test as `proto-rust-node` in the dependency group. The separate generation
check verifies the checked-in bindings without compiling the server.

The driver creates disposable storage, kills the Rust process after the first
commit and restarts it with the same collector and a newer simulated clock.
The unchanged Python reader sees retained rows and late arrivals. An older
checkpoint crosses a real retention deletion, while a caught-up reader can
still continue. Rotating the source epoch invalidates the earlier token.

The [independent watch reader](read-client/watch.py) reopens the original Page
reader's SQLite database. The driver changes the collector between Page and
Watch, kills the server after a live commit, resumes in a separate process and
overflows a four-slot notification ring. Each subscriber has a four-frame
output queue. A separate stalled-reader test drains that queue before checking
for one terminal gap. Directory samples the stored snapshot with the same
declared provider reporting absent, available and unavailable page support.

Only loopback and one synthetic public selection are served. The adapter reads
the actual collector Store view and uses a separate SQLite token map. Its gap
check assumes the fixture's contiguous unfiltered sequence. It does not model
filtered production views, admission or token reclamation. Fixture ingestion
uses controlled stdin commands. Its notifications run after each store update.
History uses the collector's bounded retained view for catch-up. For the production collector path see the separate integration above.
The Rust service is a test binary and adds no listener to the daemon.

## Required Linux contract tests

The existing Linux `checks.tests` also runs the [independent two-node proof](peer-test/README.md).
Its separate `contract-tests.log` checks the exact additions to the default Cargo
test inventory for the library, enrollment, direct mail and collector targets.
The pin in `ci/contract-tests.json` lists each test once. The `mc-contracts`
section contains only additions beyond the union of `read-grpc` and `mail-grpc`.
Update the pin with any change to those tests. The combined run selects the exact
names, including the two Python-backed tests normally marked ignored. The default
ordinary census remains independent.

The rollback tests use the candidate fixture's compatible HTTP v2 endpoint.
They exercise process replacement and persistent custody. A real rollback
still needs evidence from the intended old binary and fleet configuration.

## Direct Messaging.Submit

[Messaging v1](xmsg/messaging/v1/messaging.proto) is a staged library adapter.
Build with `--features mail-grpc` and protoc available for the library.
The separate `mc-contracts` feature adds an opt-in daemon listener and the
Mission Control adapter. Both are disabled by default. Run `cargo test --locked --features mail-grpc --test gate_xf5_fed_send_retry_trace`
for the real HTTP and tonic listeners on disposable loopback peers.

1. The authenticated peer's canonical node must match asserted_origin. A local
   nickname is insufficient. Current peer membership, source address, Send,
   principal and target policy apply on replay too. The body is UTF-8. Supply
   a principal, nonempty intent ID, target and thread. A service-only expiry is
   absolute Unix time in seconds. No forwarding, attachments or ACKs on this RPC.
2. The destination commits the message and receipt in one SQLite transaction
   before handoff. The operation key is origin plus intent ID, subject to the
   existing globally unique message ID. A different origin cannot reuse an ID.
   Bind the principal and label, target, body, thread, service mode and deadline.
   Transport creation time can change. Changed intent returns ALREADY_EXISTS.
3. Recover by repeating Submit unchanged, including after a dropped response.
   COMMITTED returns the same commit ID and current delivery observation. Another
   Submit never invokes the provider again for a committed intent. Queued work
   remains owned by its original queue. UNKNOWN cannot prove failure. GAP means
   missing acceptance evidence, or missing delivery history when the commit ID
   survives. FAILED permits a deliberate resend under a new ID. Never infer an
   exactly-once effect from acceptance. Before acceptance a retry can still act.
4. Atomic custody includes a pending destination job with the payload, peer and
   target binding. PENDING means it can still be claimed by the destination. On
   restart the destination rechecks peer policy, target identity and deadline.
   A claim consumes that job and records UNKNOWN before the provider call.
   A crash after claim, including between claim and first I/O, cannot establish
   whether the provider acted. A definite pre-write inbox connection failure
   restores the original pending job under its existing commit. A same-intent
   submit only reads that acceptance. Writes, timeouts, and other ambiguous
   failures leave UNKNOWN and never restore a pending job. Provider queues
   keep their own work.
5. The receipt index retains the digest and routing metadata independently of the
   ordinary message TTL. It does not retain body text. Pruning this index needs a
   separate replay horizon contract. No automatic pruning is provided here.

Pending owner-attributed work retains the verified attestation. Recovery checks
it again against current owner policy, expiry and endpoint incarnation. Missing
or stale proof fails the handoff instead of stripping attribution. A definitive
missing, gone or expired target releases the pending payload and retains the
failure receipt. Temporary unavailability defers the job.

## Outbound-only source through one hub

[Link v1](xmsg/federation/v1/link.proto) is a staged library service. Run
`cargo test --locked --features mail-grpc --test gate_xf5_fed_send_retry_trace link_tests`
with protoc available. No daemon setting starts this route.

1. The source dials its configured hub with mutual TLS. Each Attach carries one
   MailCall followed by client half-close. The hub checks the connected peer's
   canonical node and forwarding permission, then sends only that sealed call to
   its configured destination over mutual TLS. The hub cannot issue a receipt.
   A destination must authorize the relaying hub and independently enroll the
   original endpoint for Send. It opens the original principal and intent there,
   applies ordinary policy and uses the same durable acceptance as direct Submit.
2. Only the route is visible to the hub. The payload is a serialized SubmitRequest
   or CommitReceipt. Use the existing message/status HPKE domains respectively.
   The associated data starts with ASCII `xmsg.federation.v1/mail`, NUL and one
   byte (0 request, 1 result), then source and destination UTF-8 strings each
   prefixed by a u32 byte length, a random 16-byte link incarnation, u64 call ID,
   i32 method, i64 Unix expiry in milliseconds and two u64 endpoint generations
   (source, destination). All integers are big-endian.
   Append the exact 64-byte request signature for a result. Sign the existing
   envelope transcript (domain, associated data, encapsulated key and SHA-256
   of ciphertext) with the endpoint's dedicated Ed25519 key. Both generations
   come from verified, peer-scoped endpoint records. An unverified
   transport error is never a destination receipt.
3. The staged server admits at most 16 active operations per listener. A frame
   is limited to the node body limit plus 8192 bytes. The caller gives each
   attempt five seconds and makes at most four attempts, with independent jitter
   in the upper half of 50, 100 and 200 ms backoff windows. Use a new incarnation
   on every attempt. Once a Submit may have left the source, only RECONCILE is
   permitted. It checks the same sealed intent and reads existing custody state
   without resolving a target or enqueuing work. An absent record yields GAP.
   Exhaustion leaves the outcome unresolved. Resume later with `link::reconcile`.
4. Overlap permits an outstanding call to use its original generation until
   retirement or expiry. If either end rotates while Submit is in flight,
   discard the stale response and reconcile the same intent under current keys.
   An old operation never re-enters Submit to recover a receipt.

## Endpoint enrollment and rotation

This is an opt-in library workflow for one hub and two endpoints. The existing
federation certificate attests the node. Neither the hub's word nor a human
login can enroll another node. Existing principal and target checks still apply
when the destination processes mail.

1. **Inventory first.** Call `link::dry_run(&state, &intended_nodes)` on each
   endpoint with canonical remote node names, including correspondents hidden
   behind a default route. The result covers configured peers, admitted leaves
   and those names. It reads policy and publication metadata without issuing keys
   or contacting peers. Ignore an intermediary's own entry if it only forwards.
   It cannot infer who uses an unknown remote mailbox or prove route availability.
2. **Approve both correspondents.** A leaf knowing only its hub needs the exact
   destination federation identity. A destination knowing only its hub needs the
   source identity. Use the existing trusted CA bundle plus exact URI or the
   existing verified pin and grant Send for the necessary principal and target.
   Keep forward and relayed permissions on the respective hops. A route cannot
   supply a trust anchor. Leave original-IP requirements, relay plaintext filters,
   multi-hop and outbound-only destinations on their supported paths until
   equivalent enforcement is available.
3. **Enroll once per endpoint.** Construct `link::Keys::new(private_dir, peer)`
   with the canonical peer name. At the receiver call
   `keys.enroll(&state, expires_at, None).await`, then on the outbound source
   call `keys.enroll(&state, expires_at, Some("hub")).await`. Expiry is absolute
   Unix seconds within the issuing certificate's validity. A repeated enrollment
   keeps the installed generation. ExchangeKeys forwards only public, signed
   records, no private material. The hub can delay the exchange but cannot
   substitute its own binding. Endpoints store private files in an owner-only
   directory, separate from the public records in the pairing authority database.
4. **Rotate with overlap.** Call `keys.rotate(&state, expires_at)` at the
   rotating end. Run `keys.synchronize(&state, "hub").await` from the source
   and verify the new generations before retirement. Then call
   `keys.revoke_through(&state, old_generation)` on the issuer and synchronize
   again. Retirement is local until a peer receives the signed update. A
   disconnected peer cannot learn an immediate revocation. Never treat a
   failed sync as fleet-wide retirement. The authority keeps the high-water
   mark and rejects rollback, same-generation key changes and retired generations
   across reopen. Retirement disables use and does not erase local private files.
   A federation certificate replacement requires fresh endpoint publication.
5. **Verify.** With protoc available, run `cargo test --locked --features mail-grpc --test enroll_hub endpoint_publications` and the LINK tests above. The first
   uses separate federation CA bundles, a dynamically admitted outbound-only
   leaf and a real destination inbox. The second covers pinned peers, overlap,
   retirement, lost responses and rotation during Submit. No fleet activation
   or automatic peer approval is included.

### Public record format

KeyPublication carries the existing deterministic CBOR RecordPayload in tagged
COSE Sign1, using ES256 or Ed25519 under the current federation identity. External
AAD is ASCII `xmsg-e2e-record/1/link`, NUL, then origin and destination prefixed by
their u32 UTF-8 lengths, the u64 retirement floor and a 32-byte exchange nonce.
Integers are big-endian. The response echoes the nonce under its own signature.
The node's URI (or pinned canonical name), certificate chain, lifetime, separate
X25519 and Ed25519 public keys, key IDs and generation are inside the signed
record. No delegation entries are accepted. Endpoints reject a missing or stale
record rather than deriving mail keys from a hop credential.

## Declared session launch

The staged [Launches contract](xmsg/sessions/v1/launch.proto) uses Protobuf
over direct federation mTLS at `/fed/v2/sessions/launches/create` and
`/fed/v2/sessions/launches/lookup`. The current actor key is the authenticated
peer. Bind the operation ID to the destination, declared template, optional
brief and return address. A changed intent conflicts. Recover uncertainty
with Lookup on the original key. Use the admitted execution for GetExecution.
Admission alone proves neither worker readiness nor a reply. This adapter
does not provide relay carriage or native gRPC launch transport.

## Messaging actor and destination lookup

The staged Messaging service authenticates a node through federation. A workload occupies the
principal field. An OIDC user is the issuer and subject inside the workload's
attestation, never an instance principal. For an owner send the configured
attesting workload binds the message ID, SHA-256 body digest, validity
interval and exact target. The target is the canonical node, qualified endpoint,
state epoch and incarnation. A stale binding must never follow a successor.

Lookup is read-only and must recheck the caller's current authority for the
original origin, principal, user and target. Only COMMITTED carries a destination
commit ID. An accepted job may be pending, queued, delivered, failed, unresolved
or missing delivery evidence. REFUSED is an explicit rejection. UNKNOWN and
GAP do not establish failure or authorize a new delivery. Display names are
presentation fields. Only the configured leaf may assert an approved issuer/subject pair on its
configured service principal. The default binding is `mission-control`.
This uses the same trust relationship as the owner-attested v1 route.
No free-form label or instance ID proves a human identity. Both typed fields
must be present together. The target uses the source's exact activity binding.
The final check runs after connecting and before writing the provider line.

Lookup needs the original origin, principal, intent ID and, for an owner send,
the original issuer/subject pair and target. No message body or new Submit is
needed. The destination binds a digest of the receipt holder in the acceptance
transaction. It rechecks the current peer and Send policy before returning the
commit ID. Reads after target replacement describe the old intent only. A
missing historical binding and a different authorized holder's record both
yield GAP. A revoked target grant yields REFUSED before record resolution.
A target-scoped owner lookup must name the exact original target. A verified holder may still see the
commit ID with DELIVERY_GAP after message expiry. A refused read never returns
a commit ID. No second acceptance or provider invocation occurs on Lookup.

## Latest history and backward windows

Call History.Latest with one to eight distinct authorized sources, a limit of
1–64 and an empty before token. The collector captures all source heads while
holding the store lock. Results are newest first by collector receipt second,
canonical source ID and source sequence, all descending. This is a stable
collector order. It makes no causal ordering claim across nodes.

Pass the returned opaque before token with the same selection for earlier rows.
The token fixes the original high-water marks and the exclusive ordering boundary.
No later append enters that window, even in the same receipt second. A filtered
window may be empty and still offer a continuation. An empty before in the reply
means no more retained rows. Newest-first rows carry the projected exchange
metadata and the same stable event ID as Page and Watch.

Use each returned watch_from checkpoint to subscribe after that source's captured
head. Resume with the last committed event token on reconnect. The optional
source_sequence is original event metadata for a full owner view, never a cursor.
A changed source epoch, intervening retention loss, unavailable source, expired
window or changed access must never look like an empty successful window.
The collector returns a typed gap or a non-OK status. The retained_from value
is in Unix seconds. Older windows expire with the original cut, at most 900
seconds, and the collector retains at most 2,048 continuation records.

## Batched message body reads (`History.Bodies`)

`History.Bodies` is a bounded batched keyed fetch (1–32 items, 16 KiB input
budget, 256 KiB output budget) on `xmsg.history.v1.History`. It is default-off;
`History.Describe` advertises `OPERATION_BODIES` only when enabled, and old
peers or disabled endpoints return `UNIMPLEMENTED` (`BODY_STATUS_UNSUPPORTED`)
with no silent downgrade to private JSON. Each `BodyQuery` carries a caller
`item_id` echoed verbatim on `BodyResult` so duplicate and mixed-scope queries
stay unambiguous. Unauthorized or masked callers receive uniform `BODY_STATUS_DENIED`
with no body and cannot distinguish absent vs present or capture-disabled
items; specific statuses (`BODY_STATUS_CAPTURE_DISABLED`, `BODY_STATUS_RATE_LIMITED`,
`BODY_STATUS_DEFERRED`, `BODY_STATUS_NOT_FOUND`) are returned only for
already-authorized items, and a final pre-return grant/mask recheck scrubs all
bodies if revoked mid-read.

Directory inventories also expose the projected roster's status, delivery,
last source, success and activity times in milliseconds, activity authority,
route via a hub, source gaps and endpoint activity staleness. Preserve missing
values. In particular, a stale activity observation cannot imply current work.

## Staged cross-host Teams handback

The [Teams contract](xmsg/teams/v1/teams.proto) uses direct mTLS. Before launch,
the lead checks that the destination advertises replyable launch, durable
handback, and exact Stop. Missing support refuses the request before dispatch.
Launch and lookup bind the verified lead authority, exact lead registration,
original brief ID and digest, destination, and operation key. The destination
uses the declared template and returns the admitted execution without a turn ID.

The destination publishes its durable marked completion to the lead.
LookupHandback is a read-only recovery path that returns the canonical stored
reply ID for the launch key, original brief, and exact execution. The same join
checks the originating authority, destination, exact execution, and brief for
push and recovery, then records the canonical reply ID. If push precedes the
admitted launch receipt, the lead reconciles the launch binding before joining.
There is at most one completion for the original assignment. Replays of that
completion return the stored receipt, and changed content or a different reply
ID conflicts. Ordinary message replies do not complete a Teams assignment.
Exact Stop uses Sessions Controls and its independent authorization check.

Both endpoints serve Describe. Only the destination serves Launch, LookupLaunch
and LookupHandback for the authenticated origin. Only the original lead
authority accepts PublishHandback from the bound destination. The destination
derives the actor from the authenticated origin and verified lead instance.
The registration binding is opaque. The execution session ID is the executor's
ID and does not assert a native harness address.

On this direct endpoint, attach the original brief message ID as
`xmsg-teams-brief` metadata on each Sessions Controls Prepare, Commit and
Lookup. Use a single operation ID for that Stop and its recovery. The
destination resolves the actor and execution from the matching launch. Only
Stop on the exact generation without a turn is accepted. After an uncertain
Commit, use Lookup. A missing receipt is not evidence that the worker exited.
