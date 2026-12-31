#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { CLIENT_DEFAULTS, MAX_CHANNEL_ROWS, RosterStore, shouldResetBackoff, exactReplyKey, transcriptKey, bodyTextKey, selectReceiptBody } from "../web/mc-roster/src/projection.ts";
import { DecodeError, decodeDescriptor, decodeServerMessage, parseStrictJson } from "../web/mc-roster/src/protocol.ts";
import { endpointStatus, formatPendingAction, STALE_WORKING_SECS } from "../web/mc-roster/src/status.ts";
import { isTransientClientError, isTransientLiveGap } from "../web/mc-roster/src/socket-retry.ts";
import { sourceForSinkCheck } from "../web/mc-roster/sink-check.mjs";
import { ConversationsView, endpointHasFallbackShortId, endpointTitle, listAgents, sessionCardLines, splitUnavailable, textFailure } from "../web/mc-roster/src/conversations.ts";
import { applyExistingStopError, applyExistingStopResult, endpointSelection } from "../web/mc-roster/src/session-panel.ts";
import "../web/mc-roster/src/main.ts";
const MissionControlClient = globalThis.__mcClientClass;

import { listConversations, pickerGroups, rowText } from "../web/mc-next/src/model.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const vecDir = path.join(repoRoot, "tests/vectors/mission-control/v1");

function loadVec(name) {
  return fs.readFileSync(path.join(vecDir, `${name}.json`), "utf8");
}

test("the negotiated descriptor declares one closed transcript page capability", () => {
  const golden = JSON.parse(loadVec("transcript-page-descriptor"));
  assert.equal(decodeDescriptor(golden).transcript_page, "page_v1");
  const { transcript_page, ...old } = golden;
  assert.equal(decodeDescriptor(old).transcript_page, undefined);
  assert.equal(decodeDescriptor({ ...old, transcript_page: "unavailable" }).transcript_page, "unavailable");
  assert.throws(() => decodeDescriptor({ ...old, transcript_page: "execute" }), DecodeError);
});

test("WR-2 static banned-sink check on web/mc-roster/src", () => {
  const srcDir = path.join(repoRoot, "web/mc-roster/src");
  const banned = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
    /javascript:/i,
    /\bcreateContextualFragment\b/,
    /\bsetHTMLUnsafe\b/,
    /\bparseHTMLUnsafe\b/,
    /\bDOMParser\b/,
    /\bsetAttribute\s*\(\s*["']style["']/i,
    /\.style\./,
    /\bsetAttribute\s*\(\s*["'](?:href|src)["']\s*,\s*(?=\S)(?!["'])/,
    /\bsetAttribute\s*\(\s*["']style["']/,
    /\.(?:href|src)\s*=\s*(?=\S)(?!["'])/,
    /\.style\./,
  ];
  for (const f of fs.readdirSync(srcDir)) {
    if (!f.endsWith(".ts")) continue;
    const text = sourceForSinkCheck(f, fs.readFileSync(path.join(srcDir, f), "utf8"));
    for (const pat of banned) {
      assert.equal(pat.test(text), false, `banned sink ${pat} found in ${f}`);
    }
  }
});

test("WR-3 WS-valid S->C vectors decode and apply cleanly", () => {
  const store = new RosterStore();
  store.allocSub("fleet");
  store.allocSub("attention");
  const n1 = store.allocSub("node", "laptop");

  for (const name of ["V-H2", "V-S3", "V-P1", "V-E1", "V-E2", "V-E3", "V-T1", "V-X1"]) {
    const raw = loadVec(name);
    const msg = decodeServerMessage(raw);
    store.applyMessage(msg, Buffer.byteLength(raw), 1000);
  }

  // Legal seq gap causes no reset
  const seqGapEvent = JSON.stringify({
    v: 1,
    type: "event",
    sub: n1.sub,
    seq: 2050,
    cursor: "cur_after_gap",
    at: 1795000002000,
    delta: { kind: "node_status", node: "laptop", status: "healthy", delivery: "live", history_hidden: false },
  });
  store.applyMessage(decodeServerMessage(seqGapEvent), 200, 2000);
  assert.equal(n1.synced, true, "legal seq gap must not reset sub");

  // V-G1 resets sub n1
  const vg1 = loadVec("V-G1");
  store.applyMessage(decodeServerMessage(vg1), Buffer.byteLength(vg1), 2100);
  assert.equal(n1.synced, false, "V-G1 reset=true must reset sub");

  // V-P2+sub and V-E4+sub (WS attention vectors)
  const vp2 = JSON.parse(loadVec("V-P2"));
  vp2.sub = "att";
  const vp2Msg = decodeServerMessage(JSON.stringify(vp2));
  store.applyMessage(vp2Msg, 512, 1000);
  assert.equal(store.attention.size, 1, "V-P2+sub attention item must be applied");

  const ve4 = JSON.parse(loadVec("V-E4"));
  ve4.sub = "att";
  const ve4Msg = decodeServerMessage(JSON.stringify(ve4));
  store.applyMessage(ve4Msg, 256, 1000);
  assert.equal(store.attention.size, 0, "V-E4+sub attention_cleared must clear item");
});

test("mixed-version EndpointDescriptor decodes with and without session metadata", () => {
  const snap = JSON.parse(loadVec("V-P1"));
  snap.sub = "fleet";
  const baseMsg = decodeServerMessage(JSON.stringify(snap));
  assert.equal(baseMsg.type, "snapshot");
  const hello = JSON.parse(loadVec("V-H2"));
  hello.capabilities.push("endpoint_custom_title");
  assert.deepEqual(decodeServerMessage(JSON.stringify(hello)).capabilities, hello.capabilities);
  const withMeta = structuredClone(snap);
  withMeta.nodes[0].endpoints[0].descriptor.custom_title = "Custom title";
  withMeta.nodes[0].endpoints[0].descriptor.label = "reviewer";
  withMeta.nodes[0].endpoints[0].descriptor.summary_title = "Auto Summary";
  withMeta.nodes[0].endpoints[0].descriptor.model = "claude-sonnet-4-6";
  withMeta.nodes[0].endpoints[0].descriptor.effort = "high";
  withMeta.nodes[0].endpoints[0].descriptor.terminal = "herdr";
  withMeta.nodes[0].endpoints[0].descriptor.started_at = 1795000000;
  withMeta.nodes[0].endpoints[0].descriptor.last_active_at = 1795000050;
  const metaMsg = decodeServerMessage(JSON.stringify(withMeta));
  assert.equal(metaMsg.nodes[0].endpoints[0].descriptor.model, "claude-sonnet-4-6");
  assert.equal(metaMsg.nodes[0].endpoints[0].descriptor.terminal, "herdr");

  const base = { id: "00000000-cccc-4111-8111-111111111111@node", node: "node", kind: "instance", harness: "claude", state: "registered" };
  const metadata = metaMsg.nodes[0].endpoints[0].descriptor;
  assert.equal(metadata.custom_title, "Custom title");
  assert.equal(metadata.label, "reviewer");
  assert.equal(metadata.summary_title, "Auto Summary");
  assert.throws(() => decodeDescriptor({ ...base, custom_title: 42 }), DecodeError);
  assert.equal(endpointHasFallbackShortId({ ...base, custom_title: "Title" }), false);
  assert.equal(endpointTitle({ ...base, custom_title: " ", label: "Explicit" }), "Explicit");
  const store = new RosterStore();
  store.nodes.set("node", { node: "node", status: "healthy", endpoints: [
    { descriptor: { ...metadata, ...base } },
    { descriptor: { ...base, id: "summary@node", summary_title: "Summary" } },
    { descriptor: { ...base, id: "custom@node", custom_title: "Custom only" } },
  ] });
  for (const sessions of [listAgents(store), listConversations(store)]) {
    const named = sessions.find((s) => s.id === base.id);
    assert.equal(named.name, "Custom title");
    assert.equal(named.label, "reviewer");
    assert.equal(sessions.find((s) => s.id === "summary@node").label, null);
    assert.equal(sessions.find((s) => s.id === "custom@node").label, null);
  }
  assert.equal(endpointTitle({ ...base, label: "Explicit", summary_title: "Summary" }), "Summary");
  assert.equal(endpointTitle({ ...base, harness: "codex", label: "Explicit", summary_title: "Summary" }), "Explicit");
  const fromSummary = sessionCardLines({ ...base, label: "reviewer", summary_title: "Summary" }, 1030_000);
  assert.equal(fromSummary.title, "Summary");
  assert.equal(fromSummary.details, "claude · Label: reviewer");
  const fromCustom = sessionCardLines({ ...base, custom_title: "Title", label: "reviewer", summary_title: "Summary" }, 1030_000);
  assert.equal(fromCustom.title, "Title");
  assert.equal(fromCustom.details, "claude · Label: reviewer");
  assert.equal(endpointTitle({ ...base, summary_title: "Summary", context: { repo: "id:my-repo", updated_at: 1, generation: 1, stale: false } }), "Summary");
  assert.equal(endpointTitle({ ...base, context: { repo: "id:my-repo", worktree: "wt-1", updated_at: 1, generation: 1, stale: false } }), "wt-1");
  assert.equal(endpointTitle({ ...base, context: { repo: "id:my-repo", updated_at: 1, generation: 1, stale: false } }), "my-repo");
  assert.equal(endpointTitle(base), "claude · 00000000");

  const card = sessionCardLines({
    ...base,
    summary_title: "Card Title",
    model: "claude-sonnet-4-6",
    effort: "high",
    terminal: "herdr",
    last_active_at: 1000,
    context: { repo: "id:xmsg-design", branch: "feat/cards", pr: "873", updated_at: 1000, generation: 1, stale: false },
  }, 1030_000);
  assert.equal(card.title, "Card Title");
  assert.equal(card.repoBranch, "xmsg-design · feat/cards");
  assert.equal(card.pr, "873");
  assert.equal(card.details, "claude · claude-sonnet-4-6 (high) · herdr · 30s ago");
});

test("WR-3 WS-invalid S->C vectors and synthetic cells throw DecodeError (-> 4400)", () => {
  for (const name of ["V-I13", "V-I14", "V-I24", "V-C2", "V-C4", "V-C5", "V-C6", "V-C7", "V-C8", "V-C9", "V-C10", "V-C11"]) {
    assert.throws(() => decodeServerMessage(loadVec(name)), DecodeError, `${name} must be refused`);
  }

  // Oversize (> max_server_message_bytes)
  const big = JSON.stringify({ v: 1, type: "tick", server_at: 1 }) + " ".repeat(300_000);
  assert.throws(() => decodeServerMessage(big, 262_144), DecodeError, "oversize must throw");

  // Depth 17
  let nested = "1";
  for (let i = 0; i < 17; i++) nested = `[${nested}]`;
  assert.throws(() => parseStrictJson(nested), DecodeError, "depth 17 must throw");

  // Duplicate key
  assert.throws(() => parseStrictJson('{"a":1,"a":2}'), DecodeError, "duplicate key must throw");

  // Unknown enum (hostile activity.reason)
  const hostileEnum = JSON.stringify({
    v: 1,
    type: "snapshot",
    sub: "fleet",
    part: 0,
    final: true,
    stream_epoch: "9f1c0e5a7b3d2c4e8f6a1b0c9d8e7f6a",
    cursor: "c1",
    server_at: 1795000000100,
    truncated: false,
    nodes: [
      {
        node: "laptop",
        status: "healthy",
        delivery: "live",
        history_hidden: false,
        endpoints: [
          {
            descriptor: { id: "a@laptop", node: "laptop", kind: "instance", harness: "claude", state: "seen" },
            activity: {
              state: "unknown",
              reason: "<script>alert(1)</script>",
              state_epoch: "0a1b",
              incarnation: 1,
              revision: 1,
              changed_at: 100,
              fresh_at: 100,
            },
          },
        ],
        endpoints_truncated: false,
        exchanges: [],
        source_gaps: [],
      },
    ],
  });
  assert.throws(() => decodeServerMessage(hostileEnum), DecodeError, "hostile activity.reason must throw");

  // Out-of-order, wrong-epoch, over-snapshot_max_bytes multipart
  const store = new RosterStore();
  store.snapshotMaxBytes = 500;
  store.allocSub("fleet");
  const p0 = decodeServerMessage(
    JSON.stringify({
      v: 1,
      type: "snapshot",
      sub: "fleet",
      part: 0,
      final: false,
      stream_epoch: "e1",
      server_at: 100,
      nodes: [],
    }),
  );
  store.applyMessage(p0, 300, 100);
  // Out-of-order part 2
  assert.throws(
    () =>
      store.applyMessage(
        decodeServerMessage(
          JSON.stringify({
            v: 1,
            type: "snapshot",
            sub: "fleet",
            part: 2,
            final: true,
            stream_epoch: "e1",
            cursor: "c",
            server_at: 100,
            truncated: false,
            nodes: [],
          }),
        ),
        100,
        100,
      ),
    DecodeError,
  );
  // Wrong epoch
  assert.throws(
    () =>
      store.applyMessage(
        decodeServerMessage(
          JSON.stringify({
            v: 1,
            type: "snapshot",
            sub: "fleet",
            part: 1,
            final: true,
            stream_epoch: "e2",
            cursor: "c",
            server_at: 100,
            truncated: false,
            nodes: [],
          }),
        ),
        100,
        100,
      ),
    DecodeError,
  );
  // Over snapshot_max_bytes
  assert.throws(
    () =>
      store.applyMessage(
        decodeServerMessage(
          JSON.stringify({
            v: 1,
            type: "snapshot",
            sub: "fleet",
            part: 1,
            final: true,
            stream_epoch: "e1",
            cursor: "c",
            server_at: 100,
            truncated: false,
            nodes: [],
          }),
        ),
        300,
        100,
      ),
    DecodeError,
  );
});

test("WR-4b / WR-5a / WR-5d projection invariants (removed_retained, retired sub, 4403 cursor clear)", () => {
  const store = new RosterStore();
  store.wsOpen = true;
  store.allocSub("fleet");
  store.applyMessage(
    decodeServerMessage(
      JSON.stringify({
        v: 1,
        type: "snapshot",
        sub: "fleet",
        part: 0,
        final: true,
        stream_epoch: "ep1",
        cursor: "c_fleet_1",
        server_at: 1000,
        truncated: false,
        nodes: [
          {
            node: "old-node",
            status: "removed_retained",
            delivery: "live",
            history_hidden: false,
            endpoints: [],
            endpoints_truncated: false,
            exchanges: [],
            source_gaps: [],
          },
        ],
      }),
    ),
    512,
    1000,
  );
  // m10: fleet of only removed_retained nodes reads Unknown
  assert.equal(store.connectionBadge(1000), "Unknown");

  // m11: late snapshot for a retired n<k> detail sub is ignored
  const n1 = store.allocSub("node", "old-node");
  store.retireSub(n1.sub);
  const applied = store.applyMessage(
    decodeServerMessage(
      JSON.stringify({
        v: 1,
        type: "snapshot",
        sub: n1.sub,
        part: 0,
        final: true,
        stream_epoch: "ep_n1",
        cursor: "c_n1",
        server_at: 1050,
        truncated: false,
        nodes: [
          {
            node: "old-node",
            status: "healthy",
            delivery: "live",
            history_hidden: false,
            endpoints: [],
            endpoints_truncated: false,
            exchanges: [],
            source_gaps: [],
          },
        ],
      }),
    ),
    512,
    1050,
  );
  assert.equal(applied, false, "late snapshot for retired detail sub must be ignored");
  assert.equal(store.nodes.get("old-node")?.status, "removed_retained");

  // m15 / n03: 4403 reauth clears cursors on EVERY sub (fleet, attention, node)
  const attSub = store.allocSub("attention");
  attSub.cursor = "c_att";
  attSub.streamEpoch = "ep_att";
  attSub.synced = true;
  const nodeSub = store.allocSub("node", "old-node");
  nodeSub.cursor = "c_n";
  nodeSub.streamEpoch = "ep_n";
  nodeSub.synced = true;
  store.clearAllForReauth();
  assert.ok(store.subs.size >= 3);
  for (const rec of store.subs.values()) {
    assert.equal(rec.cursor, undefined, `sub ${rec.sub} cursor must be cleared`);
    assert.equal(rec.streamEpoch, undefined, `sub ${rec.sub} streamEpoch must be cleared`);
    assert.equal(rec.synced, false, `sub ${rec.sub} synced must be cleared`);
  }
});

test("SP13 connection-state erratum: non-delivering delayed + eligible live -> Live; empty fleet + 1006 -> Reconnecting", () => {
  for (const nonDelivering of ["loading", "denied", "unsupported_outbound_only", "unsupported_transport"]) {
    const store = new RosterStore();
    store.wsOpen = true;
    store.allocSub("fleet");
    store.applyMessage(
      decodeServerMessage(
        JSON.stringify({
          v: 1,
          type: "snapshot",
          sub: "fleet",
          part: 0,
          final: true,
          stream_epoch: "ep_sp13",
          cursor: "c_sp13",
          server_at: 2000,
          truncated: false,
          nodes: [
            {
              node: "non-deliv",
              status: nonDelivering,
              delivery: "delayed",
              history_hidden: false,
              endpoints: [],
              endpoints_truncated: false,
              exchanges: [],
              source_gaps: [],
            },
            {
              node: "live-node",
              status: "healthy",
              delivery: "live",
              history_hidden: false,
              endpoints: [],
              endpoints_truncated: false,
              exchanges: [],
              source_gaps: [],
            },
          ],
        }),
      ),
      512,
      2000,
    );
    assert.equal(
      store.connectionBadge(2000),
      "Live",
      `non-delivering (${nonDelivering}) delayed + eligible live must read Live`,
    );
  }

  // (2) empty fleet, then 1006 -> Reconnecting
  const emptyStore = new RosterStore();
  emptyStore.wsOpen = true;
  emptyStore.allocSub("fleet");
  emptyStore.applyMessage(
    decodeServerMessage(
      JSON.stringify({
        v: 1,
        type: "snapshot",
        sub: "fleet",
        part: 0,
        final: true,
        stream_epoch: "ep_empty",
        cursor: "c_empty",
        server_at: 3000,
        truncated: false,
        nodes: [],
      }),
    ),
    256,
    3000,
  );
  assert.equal(emptyStore.connectionBadge(3000), "Unknown");
  emptyStore.wsOpen = false;
  emptyStore.reconnecting = true;
  assert.equal(
    emptyStore.connectionBadge(3100),
    "Reconnecting",
    "empty fleet after 1006 close must read Reconnecting",
  );
});

test("SP defaults table and 2*tick / stale_after_ms projection invariants", () => {
  // Exact spec defaults table (xmsg-tmjs-session-protocol.md §2.9 / §2.12 / lines 903-922)
  assert.deepEqual(CLIENT_DEFAULTS, {
    tick_interval_ms: 15_000,
    stale_after_ms: 45_000,
    max_server_message_bytes: 262_144,
    snapshot_max_bytes: 4 * 1024 * 1024,
    reconnect_base_ms: 1_000,
    reconnect_cap_ms: 30_000,
  });

  const store = new RosterStore();
  assert.equal(store.tickIntervalMs, 15_000);
  assert.equal(store.staleAfterMs, 45_000);
  assert.equal(store.maxServerMessageBytes, 262_144);
  assert.equal(store.snapshotMaxBytes, 4 * 1024 * 1024);

  store.wsOpen = true;
  store.allocSub("fleet");
  store.applyMessage(
    decodeServerMessage(
      JSON.stringify({
        v: 1,
        type: "snapshot",
        sub: "fleet",
        part: 0,
        final: true,
        stream_epoch: "ep_t",
        cursor: "c_t",
        server_at: 10_000,
        truncated: false,
        nodes: [
          {
            node: "n1",
            status: "healthy",
            delivery: "live",
            history_hidden: false,
            endpoints: [],
            endpoints_truncated: false,
            exchanges: [],
            source_gaps: [],
          },
        ],
      }),
    ),
    256,
    10_000,
  );
  // Within 2 * tick_interval_ms (30,000 ms) -> Live
  assert.equal(store.connectionBadge(40_000), "Live");
  // Silent past 2 * tick_interval_ms (30,001 ms) and < stale_after_ms (45,000 ms) -> Unknown (age kept)
  assert.equal(store.connectionBadge(40_001), "Unknown");
  assert.equal(store.lastServerMessageAtMs, 10_000);
  // Silent >= stale_after_ms (45,000 ms) -> Stale
  assert.equal(store.connectionBadge(55_000), "Stale");

});

function makeSyncedStore(nodes, t0 = 10_000) {
  const store = new RosterStore();
  store.noteDialAttempt(t0);
  store.wsOpen = true;
  store.allocSub("fleet");
  store.applyMessage(
    decodeServerMessage(
      JSON.stringify({
        v: 1,
        type: "snapshot",
        sub: "fleet",
        part: 0,
        final: true,
        stream_epoch: "ep_wr5",
        cursor: "c_wr5",
        server_at: t0,
        truncated: false,
        nodes,
      }),
    ),
    256,
    t0,
  );
  return store;
}

function mkNode(node, status, delivery) {
  return {
    node,
    status,
    delivery,
    history_hidden: false,
    endpoints: [],
    endpoints_truncated: false,
    exchanges: [],
    source_gaps: [],
  };
}

test("WR-5 connection-state precedence truth table and monotonic silence origin", () => {
  const t0 = 10_000;

  // Row 1: Latched 4409 -> Unknown (beats silence >= stale_after_ms and Live fleet).
  const row1 = makeSyncedStore([mkNode("n1", "healthy", "live")], t0);
  row1.stoppedIncompatible = true;
  assert.equal(row1.connectionBadge(t0), "Unknown");
  assert.equal(row1.connectionBadge(t0 + 60_000), "Unknown");

  // Row 2: Latched re-authenticate -> Unknown (beats silence >= stale_after_ms).
  const row2 = makeSyncedStore([mkNode("n1", "healthy", "live")], t0);
  row2.stoppedAuth = true;
  row2.clearAllForReauth();
  assert.equal(row2.connectionBadge(t0), "Unknown");
  assert.equal(row2.connectionBadge(t0 + 60_000), "Unknown");
  assert.equal(row2.lastServerMessageAtMs, t0);

  // Row 3: Transport can remain stale without ending its reconnect attempts.
  const row3 = new RosterStore();
  row3.noteDialAttempt(t0);
  row3.reconnecting = true;
  assert.equal(row3.connectionBadge(t0), "Reconnecting");
  assert.equal(row3.connectionBadge(t0 + 45_000), "Stale");
  row3.resetForManualReconnect();
  row3.noteDialAttempt(t0 + 46_000);
  assert.equal(row3.connectionBadge(t0 + 46_000), "Unknown");

  // Row 4: silence >= stale_after_ms -> Stale across all non-latched transport states,
  // including before any server message arrives (origin = firstDialAtMs).
  const initialDial = new RosterStore();
  initialDial.noteDialAttempt(t0);
  assert.equal(initialDial.connectionBadge(t0 + 44_999), "Unknown");
  assert.equal(initialDial.connectionBadge(t0 + 45_000), "Stale");

  const reconnectingNoMsg = new RosterStore();
  reconnectingNoMsg.noteDialAttempt(t0);
  reconnectingNoMsg.reconnecting = true;
  assert.equal(reconnectingNoMsg.connectionBadge(t0 + 44_999), "Reconnecting");
  assert.equal(reconnectingNoMsg.connectionBadge(t0 + 45_000), "Stale");

  const openUnsynced = new RosterStore();
  openUnsynced.noteDialAttempt(t0);
  openUnsynced.wsOpen = true;
  openUnsynced.allocSub("fleet");
  assert.equal(openUnsynced.connectionBadge(t0 + 44_999), "Unknown");
  assert.equal(openUnsynced.connectionBadge(t0 + 45_000), "Stale");

  // Row 5: Not open & reconnecting, silence < stale_after_ms -> Reconnecting.
  const row5 = makeSyncedStore([mkNode("n1", "healthy", "live")], t0);
  row5.wsOpen = false;
  row5.reconnecting = true;
  assert.equal(row5.connectionBadge(t0 + 10_000), "Reconnecting");

  // Row 6: Initial dial / 1000 idle close, silence < stale_after_ms -> Unknown.
  const idleClosed = makeSyncedStore([mkNode("n1", "healthy", "live")], t0);
  idleClosed.wsOpen = false;
  idleClosed.reconnecting = false;
  assert.equal(idleClosed.connectionBadge(t0 + 1_000), "Unknown");

  // Row 7: Open & !synced (even with retained nodes, or after gap{reset}), silence < stale_after_ms -> Unknown.
  const openUnsyncedRetained = makeSyncedStore([mkNode("n1", "healthy", "live")], t0);
  openUnsyncedRetained.subs.get("fleet").synced = false;
  assert.equal(openUnsyncedRetained.connectionBadge(t0), "Unknown");

  const gapped = makeSyncedStore([mkNode("n1", "healthy", "live")], t0);
  gapped.applyMessage(
    decodeServerMessage(
      JSON.stringify({ v: 1, type: "gap", sub: "fleet", reason: "cursor_expired", unknown_loss: true, reset: true }),
    ),
    64,
    t0 + 5_000,
  );
  assert.equal(gapped.connectionBadge(t0 + 5_000), "Unknown");

  // Row 8: Open & synced & 2*tick < silence < stale_after_ms -> Unknown (lastRealEventAtMs kept).
  const row8 = makeSyncedStore([mkNode("n1", "healthy", "live")], t0);
  assert.equal(row8.connectionBadge(t0 + 30_000), "Live");
  assert.equal(row8.connectionBadge(t0 + 30_001), "Unknown");
  assert.equal(row8.lastRealEventAtMs, t0);

  // Tick updates silence clock but NOT lastRealEventAtMs.
  row8.applyMessage(decodeServerMessage(JSON.stringify({ v: 1, type: "tick", server_at: t0 + 35_000 })), 32, t0 + 35_000);
  assert.equal(row8.connectionBadge(t0 + 35_000), "Live");
  assert.equal(row8.lastRealEventAtMs, t0);

  // Rows 9-12: Open & synced & silence <= 2*tick.
  assert.equal(makeSyncedStore([mkNode("n1", "healthy", "live")], t0).connectionBadge(t0), "Live");
  assert.equal(
    makeSyncedStore([mkNode("n1", "healthy", "live"), mkNode("n2", "healthy", "delayed")], t0).connectionBadge(t0),
    "Delayed",
  );
  assert.equal(makeSyncedStore([mkNode("n1", "loading", "delayed")], t0).connectionBadge(t0), "Delayed");
  assert.equal(makeSyncedStore([mkNode("n1", "removed_retained", "delayed")], t0).connectionBadge(t0), "Unknown");

  // Backoff reset requires 60 s open AND synced (not synced alone).
  assert.equal(shouldResetBackoff(false, true, 60_000), false);
  assert.equal(shouldResetBackoff(true, false, 60_000), false);
  assert.equal(shouldResetBackoff(true, true, 59_999), false);
  assert.equal(shouldResetBackoff(true, true, 60_000), true);
});

// The export enums the hub carries unchanged inside descriptor, event and source_gaps, as the
// collector serializes them (src/observe_export.rs). src/mission_control/tests.rs checks these
// lists against the Rust variants, so this cell tracks the producer, not the client's own sets.
const EXPORT_VOCAB = {
  registrationState: ["registered", "released", "seen", "unknown"],
  endpointKind: ["instance", "subagent", "service", "unknown"],
  eventKind: [
    "message_recorded",
    "recipient_resolved",
    "arrival",
    "outcome_changed",
    "reply_recorded",
    "reply_push_outcome_changed",
    "record_removed",
    "record_transferred",
    "activity_changed",
    "gap",
    "unknown",
  ],
  outcome: [
    "delivered",
    "queued",
    "pending",
    "failed",
    "done",
    "accepted",
    "relayed",
    "stored",
    "pushed",
    "push_failed",
    "sender_gone",
    "expired",
    "unknown",
  ],
  reason: [
    "epoch_changed",
    "cursor_ahead",
    "cursor_evicted",
    "queue_loss",
    "sequence_gap",
    "writer_restart",
    "writer_unavailable",
    "scope_changed",
    "policy_filtered",
    "source_filtered",
    "expired",
    "capture_unavailable",
    "capture_overflow",
    "outbound",
    "queue_transfer",
    "unknown",
  ],
  availability: ["not_recorded", "retained_at_capture"],
};

function collectorShapedNodeSnapshot(sub, overrides = {}) {
  const v = { ...EXPORT_VOCAB, ...overrides };
  const endpoints = [];
  for (const state of v.registrationState) {
    for (const kind of v.endpointKind) {
      endpoints.push({
        descriptor: { id: `${state}-${kind}@live-j5`, node: "live-j5", kind, harness: "claude", state, source_at: 1795000000 },
      });
    }
  }
  const exchanges = v.eventKind.map((kind, i) => ({
    event: {
      sequence: i + 1,
      observed_at: 1795000000,
      persisted_at: 1795000000,
      kind,
      from: "a@live-j5",
      to: "b@live-j5",
      outcome: v.outcome[i % v.outcome.length],
      reason: v.reason[i % v.reason.length],
      available: v.availability[i % v.availability.length],
    },
  }));
  // Every remaining outcome and reason also appears on some event.
  for (const [i, outcome] of v.outcome.entries()) {
    exchanges.push({ event: { sequence: 100 + i, observed_at: 1, persisted_at: 1, kind: "outcome_changed", outcome, available: "not_recorded" } });
  }
  for (const [i, reason] of v.reason.entries()) {
    exchanges.push({ event: { sequence: 200 + i, observed_at: 1, persisted_at: 1, kind: "gap", reason, available: "not_recorded" } });
  }
  return JSON.stringify({
    v: 1,
    type: "snapshot",
    sub,
    part: 0,
    final: true,
    stream_epoch: "9f1c0e5a7b3d2c4e8f6a1b0c9d8e7f6a",
    cursor: "c_vocab",
    server_at: 1795000000100,
    truncated: false,
    nodes: [
      {
        node: "live-j5",
        status: "healthy",
        delivery: "delayed",
        last_success_at: 1795000000000,
        history_hidden: false,
        endpoints,
        endpoints_truncated: false,
        exchanges,
        source_gaps: v.reason.map((reason) => ({ reason, unknown_loss: false })),
      },
    ],
  });
}

test("export vocabulary: a collector-shaped snapshot with every export enum value decodes and applies", () => {
  const store = new RosterStore();
  const n = store.allocSub("node", "live-j5");
  const raw = collectorShapedNodeSnapshot(n.sub);
  store.applyMessage(decodeServerMessage(raw), Buffer.byteLength(raw), 1000);
  assert.equal(n.synced, true);
  const nv = store.nodes.get("live-j5");
  const states = new Set(nv.endpoints.map((e) => e.descriptor.state));
  assert.deepEqual([...states].sort(), [...EXPORT_VOCAB.registrationState].sort());
  assert.equal(nv.endpoints.length, EXPORT_VOCAB.registrationState.length * EXPORT_VOCAB.endpointKind.length);
  assert.equal(nv.source_gaps.length, EXPORT_VOCAB.reason.length);

  // The decoder still fails closed on anything outside the export vocabulary.
  for (const [field, bad] of [
    ["registrationState", ["live"]],
    ["registrationState", ["parked"]],
    ["registrationState", ["closed"]],
    ["endpointKind", ["agent"]],
    ["eventKind", ["send"]],
    ["outcome", ["rate_limited"]],
    ["reason", ["slow_consumer"]],
    ["availability", ["masked"]],
  ]) {
    assert.throws(
      () => decodeServerMessage(collectorShapedNodeSnapshot("n9", { [field]: bad })),
      DecodeError,
      `${field}=${bad[0]} must be refused`,
    );
  }
});

test("X4 / G-3: channel merges fleet exchanges by message_id, keeps source_gap, dedups replay, caps at MAX_CHANNEL_ROWS", async () => {
  const store = new RosterStore();
  store.allocSub("fleet");
  const fleetSnap = JSON.stringify({
    v: 1,
    type: "snapshot",
    sub: "fleet",
    part: 0,
    final: true,
    stream_epoch: "e-x4",
    cursor: "c-x4-0",
    server_at: 1795000000000,
    truncated: false,
    nodes: [
      {
        node: "n1",
        status: "healthy",
        delivery: "live",
        history_hidden: false,
        endpoints: [],
        endpoints_truncated: false,
        exchanges: [],
        source_gaps: [],
      },
      {
        node: "n2",
        status: "healthy",
        delivery: "live",
        history_hidden: false,
        endpoints: [],
        endpoints_truncated: false,
        exchanges: [],
        source_gaps: [],
      },
    ],
  });
  store.applyMessage(decodeServerMessage(fleetSnap), Buffer.byteLength(fleetSnap), 1000);

  const sendEx = (seq, node, kind, messageId, from, to, threadId, replayed = false) => {
    const raw = JSON.stringify({
      v: 1,
      type: "event",
      sub: "fleet",
      seq,
      cursor: `c-${seq}`,
      at: 1795000000000 + seq * 1000,
      replayed,
      delta: {
        kind: "exchange",
        node,
        event: {
          sequence: seq,
          source_at: 1795000000000 + seq * 1000,
          observed_at: 1795000000000 + seq * 1000,
          persisted_at: 1795000000000 + seq * 1000,
          kind,
          from,
          to,
          message_id: messageId,
          thread_id: threadId,
          outcome: "delivered",
          available: "not_recorded",
        },
      },
    });
    store.applyMessage(decodeServerMessage(raw), Buffer.byteLength(raw), 1000 + seq * 1000);
  };

  // G-3: two fleet-sub exchange deltas for one message_id -> one channel row with two stages.
  sendEx(1, "n1", "message_recorded", "msg-1", "a@n1", "c@n2", "t-1");
  sendEx(2, "n2", "arrival", "msg-1", "a@n1", "c@n2", "t-1");
  assert.equal(store.channelRows.length, 1);
  assert.equal(store.channelRows[0].rowKind, "message");
  assert.equal(store.channelRows[0].stages.length, 2);
  assert.deepEqual(
    store.channelRows[0].stages.map((s) => `${s.node}:${s.kind}`),
    ["n1:message_recorded", "n2:arrival"],
  );

  // G-4 uses the channel's merged row with production ExportEvent units (Unix seconds).
  const { trafficEdges } = await import("../web/mc-roster/src/traffic-graph.ts");
  const channel = store.channelRows.map((row) => ({ ...row, first_at: row.first_at / 1000 }));
  const edges = trafficEdges(channel, 1795000002000, 900000);
  assert.equal(edges.length, 1);
  assert.deepEqual([edges[0].from, edges[0].to, edges[0].count], ["a@n1", "c@n2", 1]);
  assert.deepEqual([...edges[0].kinds].sort(), [["arrival", 1], ["message_recorded", 1]]);
  assert.deepEqual(trafficEdges(channel, 1795000002000, 999), []);

  // Replay of same (node, sequence, kind) does not duplicate stages.
  sendEx(2, "n2", "arrival", "msg-1", "a@n1", "c@n2", "t-1", true);
  assert.equal(store.channelRows.length, 1);
  assert.equal(store.channelRows[0].stages.length, 2);

  // Third exchange with a new message_id -> two message rows.
  sendEx(3, "n1", "message_recorded", "msg-2", "a@n1", "b@n1", "t-1");
  assert.equal(store.channelRows.length, 2);

  // source_gap -> one gap row.
  const gapRaw = JSON.stringify({
    v: 1,
    type: "event",
    sub: "fleet",
    seq: 4,
    cursor: "c-4",
    at: 1795000004000,
    delta: {
      kind: "source_gap",
      node: "n1",
      gap: { reason: "sequence_gap", unknown_loss: true },
    },
  });
  store.applyMessage(decodeServerMessage(gapRaw), Buffer.byteLength(gapRaw), 5000);
  assert.equal(store.channelRows.length, 3);
  assert.equal(store.channelRows[2].rowKind, "gap");
  assert.equal(store.channelRows[2].node, "n1");
  assert.equal(store.channelRows[2].reason, "sequence_gap");

  // Ring cap at MAX_CHANNEL_ROWS (2000).
  for (let i = 0; i < MAX_CHANNEL_ROWS; i++) {
    sendEx(10 + i, "n1", "message_recorded", `cap-${i}`, "a@n1", "b@n1", "t-cap");
  }
  assert.equal(store.channelRows.length, MAX_CHANNEL_ROWS);
  assert.equal(store.channelTruncated, true);

  // gap { reset: true } on fleet clears channel rows.
  const resetRaw = JSON.stringify({
    v: 1,
    type: "gap",
    sub: "fleet",
    reason: "scope_changed",
    unknown_loss: true,
    reset: true,
  });
  store.applyMessage(decodeServerMessage(resetRaw), Buffer.byteLength(resetRaw), 9000);
  assert.equal(store.channelRows.length, 0);
  assert.equal(store.channelTruncated, false);
});

test("X1 groups fleet endpoints and projects attention", async () => {
  const { buildTree, hostGroup } = await import("../web/mc-roster/src/tree.ts");
  const store = new RosterStore();
  store.allocSub("fleet");
  store.allocSub("attention");
  for (const [name, sub] of [["V-P1", "fleet"], ["V-P2", "att"]]) {
    const raw = JSON.stringify({ ...JSON.parse(loadVec(name)), sub });
    store.applyMessage(decodeServerMessage(raw), Buffer.byteLength(raw), 1000);
  }
  const [host] = buildTree(store, false);
  assert.equal(host.label, "laptop");
  assert.equal(host.nodes[0].node.node, "laptop");
  assert.equal(host.nodes[0].endpoints[0].entry.descriptor.id, "claude-1@laptop");
  assert.deepEqual(host.nodes[0].endpoints[0].attention, ["blocked_permission"]);
  assert.equal(hostGroup("alice.workstation").label, "workstation");
  assert.equal(hostGroup("genie-guard.genie").label, "ns:genie");
  assert.equal(hostGroup("abcdefghijklmnop").label, "host unknown");
  assert.notEqual(hostGroup("abcdefghijklmnop").key, hostGroup("bcdefghijklmnopq").key);
  store.capabilities = ["executor"];
  store.executors.set("laptop", { sessions: [{ session_id: "managed" }] });
  assert.deepEqual(buildTree(store, true)[0].nodes[0].sessions, []);
  assert.equal(buildTree(store, false)[0].nodes[0].sessions[0].session_id, "managed");
});

test("X1 executor subscriptions fit the cap and follow visible expansions", async () => {
  const { executorTargets } = await import("../web/mc-roster/src/tree.ts");
  const store = new RosterStore();
  const expanded = new Set();
  for (let i = 0; i < 20; i++) {
    const node = `agent.host${i}`;
    store.nodes.set(node, { node, status: "healthy", history_hidden: false });
    expanded.add(node);
  }
  store.selectedNode = "agent.host9";
  const hosts = new Set(["host:host0"]);
  const targets = executorTargets(store, expanded, hosts, false, 16);
  assert.equal(targets.length, 13);
  assert.equal(targets[0], store.selectedNode);
  assert.ok(!targets.includes("agent.host0"));
  expanded.delete(store.selectedNode);
  assert.ok(!executorTargets(store, expanded, hosts, false, 16).includes(store.selectedNode));
  assert.equal(executorTargets(store, new Set(), hosts, false, 16).length, 0);
  assert.equal(executorTargets(store, expanded, hosts, false, 5).length, 2);
  store.executorRejections.set("agent.host1", "not_found_or_denied");
  assert.ok(!executorTargets(store, expanded, hosts, true, 16).includes("agent.host1"));
});

test("NV-2/NV-6 live_rows decodes strictly and a reset gap ends the live view", () => {
  const rows = [
    { cursor: 1, kind: "message", text: "hi" },
    { cursor: 2, kind: "unsupported", text: "unsupported update (plan)" },
  ];
  const ok = decodeServerMessage(
    JSON.stringify({ v: 1, type: "live_rows", sub: "live", generation: 1, cursor: 2, available: "ok", rows }),
  );
  assert.deepEqual(ok.rows, rows);
  for (const bad of [
    { v: 1, type: "live_rows", sub: "live", generation: 1, cursor: 1, available: "ok", rows: [{ cursor: 1, kind: "html", text: "x" }] },
    { v: 1, type: "live_rows", sub: "live", generation: 1, cursor: 1, available: "ok", rows: [{ cursor: 1, kind: "message", text: "x", raw: {} }] },
    { v: 1, type: "live_rows", sub: "live", generation: 1, cursor: 1, available: "<b>", rows: [] },
    { v: 1, type: "live_rows", sub: "live", generation: 0, cursor: 1, available: "ok", rows: [] },
  ]) {
    assert.throws(() => decodeServerMessage(JSON.stringify(bad)), DecodeError);
  }
  const store = new RosterStore();
  store.live = { sub: "live", node: "n", sessionId: "s", generation: 1, subscribeId: 5, rows: [], available: null, ended: null };
  store.applyMessage(ok, 0, 0);
  store.applyMessage(ok, 0, 0);
  assert.deepEqual(store.live.rows.map((r) => r.cursor), [1, 2], "a repeated page must not duplicate rows");
  const gap = decodeServerMessage(
    JSON.stringify({ v: 1, type: "gap", sub: "live", reason: "generation_changed", unknown_loss: false, reset: true }),
  );
  store.applyMessage(gap, 0, 0);
  assert.equal(store.live.ended, "generation_changed");
  store.applyMessage(
    decodeServerMessage(JSON.stringify({ v: 1, type: "live_rows", sub: "live", generation: 2, cursor: 3, available: "ok", rows: [{ cursor: 3, kind: "message", text: "new generation" }] })),
    0,
    0,
  );
  assert.equal(store.live.rows.length, 2, "rows after the fence must not render");
});

test("NV-6 C2: a frame from an earlier live view never lands in the current one", () => {
  const store = new RosterStore();
  store.live = { sub: "live-9", node: "n", sessionId: "session-b", generation: 2, subscribeId: 9, rows: [], available: null, ended: null };
  const frame = (sub, generation, text) =>
    decodeServerMessage(
      JSON.stringify({ v: 1, type: "live_rows", sub, generation, cursor: 5, available: "ok", rows: [{ cursor: 5, kind: "message", text }] }),
    );
  store.applyMessage(frame("live-3", 2, "EARLIER-VIEW-SUB"), 0, 0);
  store.applyMessage(frame("live-9", 1, "EARLIER-GENERATION"), 0, 0);
  assert.equal(store.live.rows.length, 0, "a stale frame was shown");
  store.applyMessage(frame("live-9", 2, "CURRENT"), 0, 0);
  assert.deepEqual(store.live.rows.map((r) => r.text), ["CURRENT"]);
});

test("X2 scopes session exchanges and inline attention to the selected address", async () => {
  const { sessionPanel } = await import("../web/mc-roster/src/session-panel.ts");
  const store = new RosterStore();
  const address = "agent@laptop";
  const endpoints = [{ descriptor: { id: address } }];
  const own = { event: { from: address, to: "peer@elsewhere" } };
  const incoming = { event: { from: "peer@elsewhere", to: address } };
  const other = { event: { from: "other@laptop", to: "peer@elsewhere" } };
  store.nodes.set("laptop", { node: "laptop", endpoints, exchanges: [own, other, incoming] });
  const item = { id: "open", node: "laptop", endpoint: address, kind: "blocked_permission" };
  store.attention.set("open", item);
  store.attention.set("other", { ...item, id: "other", node: "elsewhere" });
  store.attention.set("closed", { ...item, id: "closed", endpoint: "other@laptop" });
  const selection = { kind: "endpoint", id: address, key: "fixture" };
  const owner = sessionPanel(store, "laptop", selection, false);
  assert.deepEqual(owner.exchanges, [own, incoming]);
  assert.deepEqual(owner.requests, [item]);
  assert.deepEqual(sessionPanel(store, "laptop", selection, true).exchanges, []);
  assert.equal(sessionPanel(store, "laptop", { ...selection, id: "other@laptop" }, false), null);
  store.nodes.get("laptop").history_hidden = true;
  assert.equal(sessionPanel(store, "laptop", selection, false), null);
});

test("X2 uses the executor generation and never projects an executor for viewers", async () => {
  const { sessionPanel } = await import("../web/mc-roster/src/session-panel.ts");
  const store = new RosterStore();
  store.capabilities = ["executor"];
  store.nodes.set("laptop", { node: "laptop", endpoints: [], exchanges: [] });
  const approval = { tool_label: "execute", expires_at: 101 };
  store.executors.set("laptop", { available: { state: "ok" }, sessions: [
    { session_id: "same", generation: 1, address: "old@laptop", attention: { state: "working" } },
    { session_id: "same", generation: 2, address: "new@laptop", attention: { state: "awaiting_approval", pending_approval: approval } },
  ] });
  const selection = { kind: "executor", id: "same", generation: 2, key: "fixture" };
  const owner = sessionPanel(store, "laptop", selection, false);
  assert.equal(owner.address, "new@laptop");
  assert.equal(owner.approval, approval);
  assert.equal(sessionPanel(store, "laptop", selection, true), null);
  assert.equal(sessionPanel(store, "laptop", { ...selection, generation: 3 }, false), null);
  assert.equal(sessionPanel(store, "laptop", { ...selection, generation: 1 }, false).approval, undefined);
});

test("X6: history_page backfills channelRows chronologically, deduplicates live events, and tracks before/retained_from", () => {
  const store = new RosterStore();
  store.allocSub("fleet");
  const fleetSnap = JSON.stringify({
    v: 1, type: "snapshot", sub: "fleet", part: 0, final: true,
    stream_epoch: "e-x6", cursor: "c-x6", server_at: 1795001000000, truncated: false,
    nodes: [{ node: "n1", status: "healthy", delivery: "live", history_hidden: false, endpoints: [], endpoints_truncated: false, exchanges: [], source_gaps: [] }],
  });
  store.applyMessage(decodeServerMessage(fleetSnap), Buffer.byteLength(fleetSnap), 1000);

  // Live event at t=1795000900 arrives first.
  const liveRaw = JSON.stringify({
    v: 1, type: "event", sub: "fleet", seq: 1, cursor: "c-1", at: 1795000900000,
    delta: {
      kind: "exchange", node: "n1",
      event: {
        sequence: 10, source_at: 1795000900, observed_at: 1795000900, persisted_at: 1795000900,
        kind: "message_recorded", from: "a@n1", to: "b@n1", message_id: "m-live", available: "not_recorded",
      },
    },
  });
  store.applyMessage(decodeServerMessage(liveRaw), Buffer.byteLength(liveRaw), 2000);

  // History page backfills older message m-old (t=1795000100) + duplicate m-live.
  const histRaw = JSON.stringify({
    v: 1, type: "history_page", re: 5, before: "cur-older", retained_from: 1795000000000, truncated: true,
    items: [
      {
        kind: "exchange", node: "n1",
        event: {
          sequence: 10, source_at: 1795000900, observed_at: 1795000900, persisted_at: 1795000900,
          kind: "message_recorded", from: "a@n1", to: "b@n1", message_id: "m-live", available: "not_recorded",
        },
      },
      {
        kind: "exchange", node: "n1",
        event: {
          sequence: 1, source_at: 1795000100, observed_at: 1795000100, persisted_at: 1795000100,
          kind: "message_recorded", from: "a@n1", to: "other node", message_id: "m-old", available: "not_recorded",
        },
      },
    ],
  });
  store.beginHistory(5, "before");
  store.applyMessage(decodeServerMessage(histRaw), Buffer.byteLength(histRaw), 3000);
  assert.equal(store.historyLoaded, true);
  assert.equal(store.historyCursor, "cur-older");
  assert.equal(store.historyRetainedFrom, 1795000000000);
  assert.equal(store.channelRows.length, 2);
  assert.equal(store.channelRows[0].message_id, "m-old");
  assert.equal(store.channelRows[1].message_id, "m-live");
  assert.equal(store.channelRows[1].stages.length, 1);
});

test("X7: transcript decodes strictly and stores replies on demand", () => {
  const store = new RosterStore();
  const helloRaw = JSON.stringify({
    v: 1, type: "hello", re: 1, protocol: 1,
    capabilities: ["observe", "activity", "transcript"],
    connection: "live", actor: { principal: "p_1", display: "owner", class: "browser" }, lease_expires_at: 9999999,
    server_at: 1000,
    limits: {
      max_client_message_bytes: 16384,
      max_server_message_bytes: 262144,
      max_json_depth: 16,
      subscriptions_per_connection: 16,
      tick_interval_ms: 15000,
    },
  });
  store.applyMessage(decodeServerMessage(helloRaw), Buffer.byteLength(helloRaw), 1000);
  assert.equal(store.capabilities.includes("transcript"), true);

  const trRaw = JSON.stringify({
    v: 1, type: "transcript", re: 4, node: "n1", message_id: "m-1",
    replies: [{
      seq: 1, message_id: "m-1", created_at: 1795000200,
      replier_session_id: "b", text: "ack from b", truncated: false,
    }],
    has_more: false,
  });
  store.applyMessage(decodeServerMessage(trRaw), Buffer.byteLength(trRaw), 2000);
  const tState = store.transcripts.get(transcriptKey("n1", "m-1"));
  assert.equal(tState?.loading, false);
  assert.equal(tState?.replies?.length, 1);
  assert.equal(tState?.replies?.[0].text, "ack from b");

  assert.throws(
    () => decodeServerMessage(JSON.stringify({ v: 1, type: "transcript", re: 4, node: "n1", message_id: "m-1", replies: [], has_more: false, extra: 1 })),
    DecodeError,
  );
});

test("message_body decodes strictly and stores one body (or none) on demand", () => {
  const store = new RosterStore();
  const raw = JSON.stringify({
    v: 1, type: "message_body", re: 5, node: "n1", message_id: "m-1",
    body: { created_at: 1795000200, text: "hello from a", truncated: true },
  });
  store.applyMessage(decodeServerMessage(raw), Buffer.byteLength(raw), 2000);
  const state = store.messageBodies.get(transcriptKey("n1", "m-1"));
  assert.equal(state?.loading, false);
  assert.equal(state?.body?.text, "hello from a");
  assert.equal(state?.body?.truncated, true);
  const none = JSON.stringify({ v: 1, type: "message_body", re: 6, node: "n1", message_id: "m-2", body: null });
  store.applyMessage(decodeServerMessage(none), Buffer.byteLength(none), 2000);
  assert.equal(store.messageBodies.get(transcriptKey("n1", "m-2"))?.body, null);
  for (const bad of [
    { v: 1, type: "message_body", re: 5, node: "n1", message_id: "m-1", body: null, extra: 1 },
    { v: 1, type: "message_body", re: 5, node: "n1", message_id: "m-1", body: { created_at: 1, text: "x", truncated: false, html: "<b>" } },
    { v: 1, type: "message_body", re: 5, node: "n1", message_id: "m-1", body: { created_at: 1, text: 7, truncated: false } },
  ]) {
    assert.throws(() => decodeServerMessage(JSON.stringify(bad)), DecodeError);
  }
});

test("tmux metadata is decoded for executor snapshots and rejects invalid wire values", () => {
  const command = "tmux -S '/run/user/1000/xmsg-tmux' attach -t xmsg-test";
  const session = {
    session_id: "session-1", generation: 1, team_id: "test", harness: "codex",
    repo_identity: "repo", base_revision: "a".repeat(40), state: "working",
    attention: { state: "working", stop_reason: null, not_supported: [], refused_permissions: 0 },
    ready: true, address: null, observed_at: 1,
  };
  const template = {
    team_id: "test", harness: "codex", model: { provider: "local", name: "model" },
    repo_identity: "repo", base_revision: "a".repeat(40), profile_mode: "safe",
  };
  const decode = (sessionFields, templateFields) => decodeServerMessage(JSON.stringify({
    v: 1, type: "snapshot", sub: "exec", part: 0, final: true, stream_epoch: "test",
    cursor: "cursor", server_at: 1, truncated: false, nodes: [],
    executor: {
      node: "local", delivery: "live", observed_at: 1, available: { state: "ok" },
      truncated: false, sessions: [{ ...session, ...sessionFields }], templates: [{ ...template, ...templateFields }],
    },
  })).executor;

  const latest = decode({ backend: "tmux", attach_command: command }, { backend: "tmux" });
  assert.equal(latest.sessions[0].attach_command, command);
  assert.equal(latest.sessions[0].backend, "tmux");
  assert.equal(latest.templates[0].backend, "tmux");

  const legacy = decode({}, {});
  assert.equal(legacy.sessions[0].attach_command, undefined);
  assert.equal(legacy.templates[0].backend, undefined);
  const failure = { code: "startup_timeout", phase: "initialize", exit_status: null };
  assert.deepEqual(decode({ startup_failure: failure }, {}).sessions[0].startup_failure, failure);
  assert.throws(() => decode({ startup_failure: { ...failure, local_log: true } }, {}), DecodeError);
  assert.throws(() => decode({ attach_command: ["tmux"] }, {}), DecodeError);
  assert.throws(() => decode({}, { backend: "unknown" }), DecodeError);
});

test("pending_approval.action decodes strictly and labels the request", () => {
  const decodeAction = (action) => decodeServerMessage(JSON.stringify({
    v: 1, type: "snapshot", sub: "exec", part: 0, final: true, stream_epoch: "test",
    cursor: "cursor", server_at: 1, truncated: false, nodes: [],
    executor: {
      node: "local", delivery: "live", observed_at: 1, available: { state: "ok" }, truncated: false,
      sessions: [{
        session_id: "s", generation: 1, team_id: "t", harness: "claude", repo_identity: "r",
        base_revision: "a".repeat(40), state: "working", ready: true, address: null, observed_at: 1,
        attention: {
          state: "awaiting_approval", stop_reason: null, not_supported: [], refused_permissions: 0,
          pending_approval: { tool_label: "fetch", expires_at: 9, approval_ref: "a", ...(action ? { action } : {}) },
        },
      }],
      templates: [],
    },
  })).executor.sessions[0].attention.pending_approval;
  assert.equal(formatPendingAction(decodeAction(undefined)), "");
  assert.equal(formatPendingAction(decodeAction({ subject: "h.example", more: 0 })), "h.example");
  assert.equal(formatPendingAction(decodeAction({ subject: "curl", more: 3 })), "curl +3");
  assert.equal(formatPendingAction(decodeAction({ more: 0, withheld: true })), "host withheld: inspect in the session");
  assert.throws(() => decodeAction({ subject: "x", more: 0, title: "t" }), DecodeError);
  assert.throws(() => decodeAction({ subject: "x", more: 1000 }), DecodeError);
});

test("attention.blocked decodes owner_onboarding_required strictly and rejects unknown fields", () => {
  const baseSession = {
    session_id: "session-onb", generation: 1, team_id: "test", harness: "agy",
    repo_identity: "repo", base_revision: "a".repeat(40), state: "starting",
    attention: { state: "unknown", stop_reason: null, not_supported: [], refused_permissions: 0 },
    ready: false, address: null, observed_at: 1,
  };
  const decodeBlocked = (blocked) => decodeServerMessage(JSON.stringify({
    v: 1, type: "snapshot", sub: "exec", part: 0, final: true, stream_epoch: "test",
    cursor: "cursor", server_at: 1, truncated: false, nodes: [],
    executor: {
      node: "local", delivery: "live", observed_at: 1, available: { state: "ok" },
      truncated: false,
      sessions: [{
        ...baseSession,
        attention: { ...baseSession.attention, ...(blocked === undefined ? {} : { blocked }) },
      }],
      templates: [],
    },
  })).executor.sessions[0].attention.blocked;

  assert.equal(decodeBlocked(undefined), undefined);
  assert.equal(decodeBlocked(null), undefined);
  for (const screen of ["theme", "terms", "login"]) {
    assert.deepEqual(
      decodeBlocked({ reason: "owner_onboarding_required", screen }),
      { reason: "owner_onboarding_required", screen },
    );
  }
  assert.throws(() => decodeBlocked({ reason: "owner_onboarding_required", screen: "terms", extra: 1 }), DecodeError);
  assert.throws(() => decodeBlocked({ reason: "other", screen: "terms" }), DecodeError);
  assert.throws(() => decodeBlocked({ reason: "owner_onboarding_required", screen: "other" }), DecodeError);
});

test("attention.stall decodes every executor reason and labels each Requests row", async () => {
  const { STALL_LABELS } = await import("../web/mc-roster/src/protocol.ts");
  const decodeStall = (reason) => decodeServerMessage(JSON.stringify({
    v: 1, type: "snapshot", sub: "exec", part: 0, final: true, stream_epoch: "test",
    cursor: "cursor", server_at: 1, truncated: false, nodes: [],
    executor: {
      node: "local", delivery: "live", observed_at: 1, available: { state: "ok" }, truncated: false,
      sessions: [{
        session_id: "session-stall", generation: 1, team_id: "test", harness: "codex",
        repo_identity: "repo", base_revision: "a".repeat(40), state: "background",
        attention: {
          state: "turn_ended", stop_reason: "end_turn", not_supported: [], refused_permissions: 0,
          stall: { reason, last_activity: 1 },
        },
        ready: true, address: null, observed_at: 1,
      }],
      templates: [],
    },
  })).executor.sessions[0].attention.stall.reason;
  for (const [reason, label] of [
    ["idle_unfinished", "idle with unfinished work"],
    ["awaiting_choice", "needs a human: choice"],
    ["unrecognized", "needs attention"],
    ["provider_refusal", "provider refusal"],
    ["process_exit", "process exited"],
  ]) {
    assert.equal(STALL_LABELS[decodeStall(reason)], label);
  }
  assert.throws(() => decodeStall("not_a_wire_reason"), DecodeError);
});

test("shared route: views and session-identity selections round-trip; live links and junk are not routes", async () => {
  const { formatRoute, parseRoute } = await import("../web/mc-roster/src/route.ts");
  const cases = [
    { view: "conversations", selection: null },
    { view: "conversations", selection: { kind: "thread", thread: "t:a/b c" } },
    { view: "roster", selection: { kind: "agent", node: "alice.box", id: "7f3c@alice.box" } },
    { view: "requests", selection: { kind: "session", node: "n1", session: "s-1", generation: 3 } },
    { view: "workspace", selection: { kind: "agent", node: "alice.box", id: "7f3c@alice.box" } },
  ];
  for (const route of cases) assert.deepEqual(parseRoute(formatRoute(route)), route);
  assert.equal(formatRoute(cases[2]), "#/fleet/agent/alice.box/7f3c%40alice.box");
  assert.equal(formatRoute(cases[4]), "#/workspace/agent/alice.box/7f3c%40alice.box");
  assert.deepEqual(parseRoute("#/workspace"), { view: "workspace", selection: null });
  assert.equal(parseRoute("#/workspaces"), null);
  assert.deepEqual(parseRoute("#/workspace/agent/n"), { view: "workspace", selection: null });
  assert.equal(parseRoute("#live/n/s/1"), null);
  assert.equal(parseRoute(""), null);
  assert.equal(parseRoute("#/nope"), null);
  assert.deepEqual(parseRoute("#/fleet/session/n/s/0"), { view: "roster", selection: null });
  assert.deepEqual(parseRoute("#/fleet/agent/%E0%A4%A/x"), { view: "roster", selection: null });
});

test("status vocabulary: one reading per session, with its verified time; delayed needs an old report", async () => {
  const { endpointStatus, nodeSignal } = await import("../web/mc-roster/src/status.ts");
  const node = { node: "n", status: "healthy", delivery: "delayed", history_hidden: false, endpoints: [],
    endpoints_truncated: false, exchanges: [], source_gaps: [] };
  const act = (state, extra = {}) => ({ state, state_epoch: "e", incarnation: 1, revision: 1, changed_at: 10, fresh_at: 20, ...extra });
  const ep = (activity, d = {}) => ({ descriptor: { id: "a@n", node: "n", kind: "instance", harness: "claude", state: "registered", ...d }, activity });
  assert.equal(endpointStatus(ep(act("working")), node, false).status, "running");
  assert.equal(endpointStatus(ep(act("working")), node, false, 20 + 1799).status, "running");
  assert.equal(endpointStatus(ep(act("working")), node, false, 20 + 1800).status, "unknown");
  assert.equal(endpointStatus(ep(act("working", { reason: "background" })), node, false, 20 + 1800).status, "unknown");
  assert.equal(endpointStatus(ep(act("working", { reason: "background" })), node, false).status, "background");
  assert.equal(endpointStatus(ep(act("blocked", { block: "input" })), node, false).status, "needs_human");
  assert.equal(endpointStatus(ep(act("idle")), node, false).status, "idle");
  const stale = endpointStatus(ep(act("idle")), node, true);
  assert.deepEqual([stale.status, stale.verifiedAt], ["offline", 20000]);
  assert.equal(endpointStatus(ep(undefined), node, false).status, "unknown");

  const store = new RosterStore();
  store.nodeOrder = ["n"];
  store.nodes.set("n", { ...node, last_source_at: 1_000_000 - 2000 });
  assert.equal(nodeSignal(store, 1_000_000).state, "live", "a fresh report under a delayed label is on time");
  store.nodes.set("n", { ...node, last_source_at: 1_000_000 - 120_000 });
  const late = nodeSignal(store, 1_000_000);
  assert.equal(late.state, "delayed");
  assert.match(late.text, /n \(delayed, last report 2m ago\)/);
});

test("conversation delivery: replied beats delivered, failures name their outcome, accepted is not delivered", async () => {
  const { deliveryOf } = await import("../web/mc-roster/src/conversations.ts");
  const stage = (outcome, at, kind = "arrival") => ({ node: "n", kind, sequence: at, observed_at: at, persisted_at: at, outcome, available: "not_recorded" });
  const row = (stages, extra = {}) => ({ rowKind: "message", key: "k", message_id: "m", stages, first_at: 1, latest_at: 1, available: "not_recorded", ...extra });
  const sent = row([stage("accepted", 1, "message_recorded")]);
  assert.equal(deliveryOf(sent, [sent]).state, "queued");
  const delivered = row([stage("accepted", 1), stage("delivered", 2)]);
  assert.equal(deliveryOf(delivered, [delivered]).state, "delivered");
  const reply = row([stage("pushed", 3)], { key: "r", reply_id: 1 });
  assert.equal(deliveryOf(delivered, [delivered, reply]).state, "replied");
  assert.deepEqual(deliveryOf(row([stage("delivered", 1), stage("push_failed", 2)]), []), { state: "failed", detail: "push failed" });
  assert.equal(deliveryOf(row([]), []).state, "sent");
});

test("status vocabulary: an executor held at an owner onboarding screen needs a human", async () => {
  const { executorStatus } = await import("../web/mc-roster/src/status.ts");
  const row = {
    session_id: "s", generation: 1, team_id: "t", harness: "agy", repo_identity: "r", base_revision: "a".repeat(40),
    state: "starting", ready: false, address: null, observed_at: 5,
    attention: { state: "unknown", stop_reason: null, not_supported: [], refused_permissions: 0,
      blocked: { reason: "owner_onboarding_required", screen: "terms" } },
  };
  assert.deepEqual(executorStatus(row, true), { status: "needs_human", label: "Needs owner: agy terms screen", verifiedAt: 5 });
  assert.equal(executorStatus({ ...row, attention: { ...row.attention, blocked: undefined } }, true).status, "running");
});

test("browser send: the receipt message and the send presentation decode strictly", () => {
  const receipt = {
    v: 1, type: "receipt", re: 3, request_id: "a".repeat(32), receipt_id: "r_1", outcome: "admitted", at: 1,
    message: { id: "m1", address: "5a1e0c2d-0000-4000-8000-0000000000a1@n1" },
  };
  const decoded = decodeServerMessage(JSON.stringify(receipt), 262144, true);
  assert.deepEqual(decoded.message, receipt.message);
  for (const message of [{ ...receipt.message, principal: "p" }, { id: 7, address: "a@n" }, "m1"]) {
    assert.throws(() => decodeServerMessage(JSON.stringify({ ...receipt, message }), 262144, true), DecodeError);
  }
  const prepared = {
    v: 1, type: "prepared", re: 2, request_id: "a".repeat(32), intent: "i", expires_at: 1, digest: "sha256:x",
    presentation: {
      verb: "send", node: "n1", endpoint: "5a1e0c2d-0000-4000-8000-0000000000a1@n1", incarnation: 3,
      state_epoch: "0a1b2c3d4e5f60718293a4b5c6d7e8f9", params: [{ name: "text", value: "hi" }],
    },
  };
  assert.equal(decodeServerMessage(JSON.stringify(prepared), 262144, true).presentation.endpoint, prepared.presentation.endpoint);
  for (const presentation of [
    { ...prepared.presentation, from: "mission-control" },
    { ...prepared.presentation, params: [{ name: "brief", value: "hi" }] },
    { ...prepared.presentation, endpoint: undefined },
  ]) {
    assert.throws(() => decodeServerMessage(JSON.stringify({ ...prepared, presentation }), 262144, true), DecodeError);
  }
});

test("workspace: agents group by host then node in roster order; a selection resolves only to a visible agent", async () => {
  const { blockerOf, groupWorkspaces, needOf, workspaceAgent } = await import("../web/mc-roster/src/workspace.ts");
  // Only a live reading of a person-shaped wait is a blocker; a decision needs an executor approval reference.
  const empty = { capabilities: ["executor", "commands"], executors: new Map(), attention: new Map() };
  const at = (status, label = status) => ({ node: "n", id: "a@n", status: { status, label } });
  for (const status of ["background", "idle", "running", "unknown"]) assert.equal(blockerOf(empty, at(status), false, 0), null);
  const stale = { ...empty, attention: new Map([["x", { node: "n", endpoint: "a@n", kind: "blocked_input", since: 5 }]]) };
  assert.equal(blockerOf(stale, at("offline", "stale"), false, 0), null);
  assert.deepEqual(blockerOf(stale, at("needs_human", "needs input"), false, 0), { what: "input request", since: 5, decide: undefined });
  const approval = (ref) => ({ ...empty, executors: new Map([["n", { available: { state: "ok" }, sessions: [{
    session_id: "s", generation: 4, address: "a@n",
    attention: { state: "awaiting_approval", pending_approval: { tool_label: "Bash", expires_at: 10, ...(ref ? { approval_ref: ref } : {}) } },
  }] }]]) });
  assert.deepEqual(blockerOf(approval("r"), at("running"), false, 0).decide, { session: "s", generation: 4 });
  assert.equal(blockerOf(approval(null), at("running"), false, 0).decide, undefined);
  assert.equal(blockerOf(approval("r"), at("running"), false, 20_000).decide, undefined);
  assert.equal(blockerOf(approval("r"), at("running"), true, 0), null);
  assert.deepEqual(needOf(at("offline", "stale"), null, false), { need: "lost", text: "Lost contact" });
  assert.deepEqual(needOf(at("background"), null, false), { need: "background", text: "Waiting on background work" });
  assert.equal(needOf(at("needs_human"), { what: "input request" }, false).need, "answer");
  assert.equal(needOf(at("needs_human"), { what: "input request" }, true).need, "waiting");
  const a = (node, id, host) => ({ node, id, host, name: id });
  // Insertion order is neither host nor node order, so both sorts are exercised.
  const agents = [a("alice.ws", "w1@alice.ws", "ws"), a("bob.box", "c1@bob.box", "box"),
    a("alice.box", "b1@alice.box", "box"), a("alice.box", "b2@alice.box", "box")];
  assert.deepEqual(groupWorkspaces(agents).map((g) => [g.host, g.nodes.map((n) => [n.node, n.agents.map((x) => x.id)])]), [
    ["box", [["alice.box", ["b1@alice.box", "b2@alice.box"]], ["bob.box", ["c1@bob.box"]]]],
    ["ws", [["alice.ws", ["w1@alice.ws"]]]],
  ]);
  const store = { executors: new Map([["alice.box", { sessions: [
    { session_id: "s", generation: 2, address: "b2@alice.box" },
    { session_id: "s", generation: 1, address: "b1@alice.box" },
  ] }]]) };
  assert.equal(workspaceAgent(store, agents, { kind: "agent", node: "alice.box", id: "b1@alice.box" }, false), agents[2]);
  assert.equal(workspaceAgent(store, agents, { kind: "agent", node: "alice.ws", id: "b1@alice.box" }, false), undefined);
  assert.equal(workspaceAgent(store, agents, { kind: "session", node: "alice.box", session: "s", generation: 2 }, false), agents[3]);
  assert.equal(workspaceAgent(store, agents, { kind: "session", node: "alice.box", session: "s", generation: 3 }, false), undefined);
  assert.equal(workspaceAgent(store, agents, { kind: "session", node: "alice.box", session: "s", generation: 2 }, true), undefined);
  assert.equal(workspaceAgent(store, agents, { kind: "thread", thread: "t:x" }, false), undefined);
  assert.equal(workspaceAgent(store, agents, null, false), undefined);
});

test("interrupt: the enable rule, readiness labels from the executor's own lists, and strict row decode", async () => {
  const { interruptReason, reviewMatches, workReadiness } = await import("../web/mc-roster/src/commands.ts");
  const status = (name) => JSON.parse(fs.readFileSync(
    path.join(repoRoot, "tests/vectors/executor-lifecycle/v1", name), "utf8")).list.sessions[0].status;
  const row = (s) => ({
    session_id: s.session_id, generation: s.generation, team_id: "team", harness: "claude", repo_identity: "repo",
    base_revision: "b".repeat(40), state: s.state,
    attention: { state: s.attention.state, stop_reason: null, not_supported: [], refused_permissions: 0 },
    ready: s.ready, address: s.address, observed_at: 1,
    ...(s.turn_id ? { turn_id: s.turn_id } : {}),
    ...(s.interrupt ? { interrupt: s.interrupt } : {}),
    ...(s.ready_for_work ? { ready_for_work: true } : {}),
  });
  const active = row(status("list_reply_active_turn.json"));
  const interrupted = row(status("list_reply_interrupted.json"));
  const idle = row(status("list_reply_idle.json"));
  // Bus-ready while its turn runs: never "Ready for work".
  assert.equal(active.ready, true);
  assert.equal(workReadiness(active), "Not ready for work");
  assert.equal(workReadiness(interrupted), "Turn cancelled, not ready: restart to continue");
  assert.equal(workReadiness(idle), "Ready for work");
  assert.equal(workReadiness({ ...active, interrupt: { turn_id: "turn-2", state: "requested" } }), "Cancel requested");
  for (const state of ["stop_unqualified", "prompt_failed", "transport_lost"]) {
    assert.equal(workReadiness({ ...active, interrupt: { turn_id: "turn-2", state } }), "Unknown: restart to continue");
  }
  assert.equal(workReadiness({ ...idle, interrupt: { turn_id: "turn-2", state: "turn_finished" } }),
    "Turn finished first; ready for work");
  assert.equal(workReadiness({ ...active, ready_for_work: undefined }), "Not ready for work");

  assert.equal(interruptReason(active, true, false), null);
  assert.equal(interruptReason(undefined, true, false), "Not executor-managed: Mission Control cannot interrupt this session.");
  assert.equal(interruptReason({ ...active, state: "stopped" }, true, false), "This execution has already ended.");
  assert.equal(interruptReason({ ...active, backend: "tmux" }, true, false), "Terminal-backed session: interrupt is not supported.");
  assert.equal(interruptReason({ ...active, turn_id: undefined }, true, false), "No active turn.");
  assert.equal(interruptReason({ ...active, interrupt: { turn_id: "turn-2", state: "requested" } }, true, false),
    "An interrupt is already open.");
  assert.equal(interruptReason({ ...active, interrupt: { turn_id: "turn-1", state: "turn_finished" } }, true, false), null);
  assert.equal(interruptReason(active, false, false), "Interrupt is not enabled for this node.");
  assert.equal(interruptReason(active, true, true), "Another command is in progress.");

  const request = { verb: "interrupt", target: { node: "local", selector: {
    kind: "turn", session_id: "session-1", generation: 1, turn_id: "turn-2" } }, params: {} };
  const prepared = (selector) => ({ presentation: { verb: "interrupt", node: "local", selector, params: [] } });
  assert.equal(reviewMatches(request, prepared(request.target.selector)), true);
  assert.equal(reviewMatches(request, prepared({ ...request.target.selector, turn_id: "turn-3" })), false);

  const decode = (fields) => decodeServerMessage(JSON.stringify({
    v: 1, type: "snapshot", sub: "exec", part: 0, final: true, stream_epoch: "test",
    cursor: "cursor", server_at: 1, truncated: false, nodes: [],
    executor: { node: "local", delivery: "live", observed_at: 1, available: { state: "ok" },
      truncated: false, sessions: [{ ...active, ...fields }], templates: [] },
  })).executor.sessions[0];
  const decoded = decode({ interrupt: { turn_id: "turn-2", state: "protocol_cancelled" }, ready_for_work: false });
  assert.deepEqual([decoded.turn_id, decoded.interrupt, decoded.ready_for_work],
    ["turn-2", { turn_id: "turn-2", state: "protocol_cancelled" }, false]);
  assert.throws(() => decode({ ready_for_work_next: true }), DecodeError);
  assert.throws(() => decode({ interrupt: { turn_id: "turn-2", state: "cancelled" } }), DecodeError);
  assert.throws(() => decode({ interrupt: { turn_id: "turn-2", state: "requested", at: 1 } }), DecodeError);
});

test("restart: the enable rule and review matching for replace{interrupted}", async () => {
  const { restartReason, reviewMatches } = await import("../web/mc-roster/src/commands.ts");
  const { decodeServerMessage } = await import("../web/mc-roster/src/protocol.ts");
  const healthy = {
    session_id: "session-1", generation: 1, team_id: "team-a", harness: "codex",
    repo_identity: "r", base_revision: "a".repeat(40), state: "working",
    attention: { state: "working", not_supported: [], refused_permissions: 0 },
    ready: true, address: "worker@local", observed_at: 1,
  };
  assert.equal(restartReason(healthy, true, false), "Restart is offered only after an interrupt.");
  assert.equal(restartReason({ ...healthy, interrupt: { turn_id: "t", state: "turn_finished" } }, true, false),
    "Restart is offered only after an interrupt.");
  assert.equal(restartReason({ ...healthy, interrupt: { turn_id: "t", state: "replaced" } }, true, false),
    "Restart is offered only after an interrupt.");
  assert.equal(restartReason({ ...healthy, interrupt: { turn_id: "t", state: "future_state" } }, true, false),
    "Restart is offered only after an interrupt.");
  for (const state of ["requested", "protocol_cancelled", "stop_unqualified", "prompt_failed", "transport_lost"]) {
    assert.equal(restartReason({ ...healthy, interrupt: { turn_id: "t", state } }, true, false), null, state);
  }
  assert.equal(restartReason(undefined, true, false), "Not executor-managed: Mission Control cannot restart this session.");
  assert.equal(restartReason({ ...healthy, state: "stopped", interrupt: { turn_id: "t", state: "protocol_cancelled" } }, true, false),
    "This execution has already ended.");
  assert.equal(restartReason({ ...healthy, backend: "tmux", interrupt: { turn_id: "t", state: "protocol_cancelled" } }, true, false),
    "Terminal-backed session: restart is not supported.");
  assert.equal(restartReason({ ...healthy, interrupt: { turn_id: "t", state: "protocol_cancelled" } }, false, false),
    "Restart is not enabled for this node.");
  assert.equal(restartReason({ ...healthy, interrupt: { turn_id: "t", state: "protocol_cancelled" } }, true, true),
    "Another command is in progress.");

  const request = {
    verb: "replace",
    target: { node: "local", selector: { kind: "execution", session_id: "session-1", generation: 1 } },
    params: { reason: "interrupted" },
  };
  const prepared = (params) => ({
    presentation: { verb: "replace", node: "local", selector: request.target.selector, params },
  });
  assert.equal(reviewMatches(request, prepared([{ name: "reason", value: "interrupted" }])), true);
  assert.equal(reviewMatches(request, prepared([{ name: "reason", value: "operator" }])), false);
  const decoded = decodeServerMessage(JSON.stringify({
    v: 1, type: "prepared", re: 1, request_id: "0".repeat(32), intent: "i", expires_at: 9999999999999, digest: "d",
    presentation: { verb: "replace", node: "local", selector: request.target.selector, params: [{ name: "reason", value: "interrupted" }] },
  }), undefined, true);
  assert.equal(decoded.presentation.verb, "replace");
});

test("choose: submit readiness, answer order, outcome and delivery labels, and strict decode", async () => {
  const { choiceAnswers, choiceReceiptLabel, choiceSubmitReady } = await import("../web/mc-roster/src/commands.ts");
  const form = {
    choice_id: "c", expires_at: 2, message: "Pick",
    selects: [
      { name: "a", title: "A", multi: false, required: true, options: [{ value: "x", title: "X" }, { value: "y", title: "Y" }] },
      { name: "b", title: null, multi: true, required: false, options: [{ value: "p", title: "P" }, { value: "q", title: "Q" }] },
    ],
  };
  assert.equal(choiceSubmitReady(form, {}), false);
  assert.equal(choiceSubmitReady(form, { b: ["p"] }), false, "a required select is unanswered");
  assert.equal(choiceSubmitReady(form, { a: ["x"] }), true);
  assert.equal(choiceSubmitReady(form, { a: ["x", "y"] }), false, "two values for a single select");
  assert.deepEqual(choiceAnswers(form, { a: ["x"], b: ["q", "p"], c: ["z"] }), { a: ["x"], b: ["p", "q"] });

  // K10: admission records the answer; only the executor's `last_choice` says it was delivered.
  const receipt = (outcome, extra = {}) => ({ v: 1, type: "receipt", request_id: "r", receipt_id: "rc", outcome, at: 1, ...extra });
  const last = (state, choice_id = "c") => ({ choice_id, state });
  const admitted = receipt("admitted");
  assert.equal(choiceReceiptLabel(admitted, "c", undefined), "Answer recorded, not yet delivered");
  assert.equal(choiceReceiptLabel(admitted, "c", last("decision_recorded")), "Answer recorded, not yet delivered");
  assert.equal(choiceReceiptLabel(admitted, "c", last("response_submitting")), "Answer recorded, not yet delivered");
  assert.equal(choiceReceiptLabel(admitted, "c", last("response_submitted")), "Answered");
  assert.equal(choiceReceiptLabel(admitted, "c", last("unknown")), "Delivery unknown");
  assert.equal(choiceReceiptLabel(admitted, "c", last("cancelled")), "Not delivered: cancelled");
  assert.equal(choiceReceiptLabel(admitted, "c", last("response_submitted", "d")), "Answer recorded; delivery no longer tracked");
  const refused = (code, executor) => receipt("refused", { code, ...(executor ? { executor: { request_id: "x", code: executor } } : {}) });
  assert.equal(choiceReceiptLabel(refused("target_changed", "choice_withdrawn"), "c"), "Withdrawn by the agent");
  assert.equal(choiceReceiptLabel(refused("target_changed", "already_consumed"), "c"), "Already answered or closed");
  assert.equal(choiceReceiptLabel(refused("target_changed"), "c"), "No longer pending");
  assert.equal(choiceReceiptLabel(refused("expired"), "c"), "Expired");
  assert.equal(choiceReceiptLabel(refused("executor_refused", "deadline_expired"), "c"), "Expired");
  assert.equal(choiceReceiptLabel(refused("executor_refused", "not_supported"), "c"), "Typed choices are off for this session");
  assert.equal(choiceReceiptLabel(refused("executor_refused", "grant_denied"), "c"), "Executor refused: grant_denied");
  assert.equal(choiceReceiptLabel(receipt("effect_unknown"), "c", undefined), "Outcome unknown");
  assert.equal(choiceReceiptLabel(receipt("effect_unknown"), "c", last("response_submitted")), "Outcome unknown · Answered");

  const row = {
    session_id: "s", generation: 1, team_id: "t", harness: "claude", repo_identity: "r", base_revision: "b".repeat(40),
    state: "working", attention: { state: "working", stop_reason: null, not_supported: [], refused_permissions: 0 },
    ready: true, address: null, observed_at: 1, turn_id: "turn-2",
  };
  const decode = (fields) => decodeServerMessage(JSON.stringify({
    v: 1, type: "snapshot", sub: "exec", part: 0, final: true, stream_epoch: "test",
    cursor: "cursor", server_at: 1, truncated: false, nodes: [],
    executor: { node: "local", delivery: "live", observed_at: 1, available: { state: "ok" },
      truncated: false, sessions: [{ ...row, ...fields }], templates: [], commands: ["choose"] },
  })).executor.sessions[0];
  const decoded = decode({ pending_choice: { choice_id: "c", expires_at: 9, selects: 2 }, last_choice: last("unknown") });
  assert.deepEqual([decoded.pending_choice, decoded.last_choice], [{ choice_id: "c", expires_at: 9, selects: 2 }, last("unknown")]);
  assert.throws(() => decode({ pending_choice: { choice_id: "c", expires_at: 9, selects: 2, request_digest: "d" } }), DecodeError);
  const view = (fields) => decodeServerMessage(JSON.stringify({
    v: 1, type: "choice_view", re: 3, node: "local", session_id: "s", generation: 1, turn_id: "turn-2", choice_id: "c", ...fields,
  }), 262144, true);
  assert.deepEqual(view({ outcome: "pending", choice: form }).choice, form);
  assert.equal(view({ outcome: "unavailable" }).choice, undefined);
  assert.throws(() => view({ outcome: "unavailable", choice: form }), DecodeError);
  assert.throws(() => view({ outcome: "pending", choice: { ...form, selects: [...form.selects, ...form.selects, form.selects[0]] } }), DecodeError);
  const textField = { ...form, selects: [{ ...form.selects[0], options: [{ value: "x", title: "X", text: "free" }] }] };
  assert.throws(() => view({ outcome: "pending", choice: textField }), DecodeError);
  assert.throws(() => decodeServerMessage(JSON.stringify({
    v: 1, type: "choice_view", re: 3, node: "local", session_id: "s", generation: 1, turn_id: "t", choice_id: "c", outcome: "unavailable",
  }), 262144, false), DecodeError);
});

test("text_batch: text_item decodes strictly and applies per row; a reply key stays loading while seqs are pending", () => {
  const max = 1 << 20;
  const item = (o) => JSON.stringify({ v: 1, type: "text_item", re: 7, node: "n1", message_id: "m1", ...o });
  const body = { created_at: 1, text: "body text", truncated: false };
  const reply = (seq) => ({ seq, message_id: "m1", created_at: 2, replier_session_id: "s", text: `reply ${seq}`, truncated: false });
  assert.equal(decodeServerMessage(item({ body }), max).body.text, "body text");
  assert.equal(decodeServerMessage(item({ body: null }), max).body, null);
  assert.equal(decodeServerMessage(item({ seq: 2, reply: reply(2) }), max).reply.seq, 2);
  assert.equal(decodeServerMessage(item({ seq: 2, code: "unavailable" }), max).code, "unavailable");
  for (const bad of [
    {},                                  // no answer
    { body, code: "unavailable" },       // two answers
    { seq: 2, body },                    // a reply row answering a body
    { reply: reply(2) },                 // a body row answering a reply
    { seq: 2, reply: reply(3) },         // another seq's reply
    { code: "made_up" },                 // an unknown code
    { body, extra: 1 },                  // an unknown key
  ]) {
    assert.throws(() => decodeServerMessage(item(bad), max), DecodeError, JSON.stringify(bad));
  }
  assert.equal(decodeServerMessage(JSON.stringify({ v: 1, type: "text_batch_done", re: 7 }), max).type, "text_batch_done");

  const store = new RosterStore();
  const key = transcriptKey("n1", "m1");
  store.exactReplies.set(exactReplyKey("n1", "m1", 1), { loading: true });
  store.applyTextItem(decodeServerMessage(item({ seq: 2, reply: reply(2) }), max));
  assert.equal(store.exactReplies.get(exactReplyKey("n1", "m1", 1)).loading, true);
  store.applyTextItem(decodeServerMessage(item({ seq: 1, code: "unavailable" }), max));
  assert.equal(store.exactReplies.get(exactReplyKey("n1", "m1", 2)).replies[0].seq, 2);
  assert.equal(store.exactReplies.get(exactReplyKey("n1", "m1", 1)).error, "unavailable");
  assert.equal(store.exactReplies.has(exactReplyKey("n1", "m1", 3)), false);
  store.applyTextItem(decodeServerMessage(item({ seq: 3, reply: null }), max));
  assert.deepEqual(store.exactReplies.get(exactReplyKey("n1", "m1", 3)).replies, []);
  assert.equal(store.transcripts.has(key), false);
  store.applyTextItem(decodeServerMessage(item({ body }), max));
  assert.equal(store.messageBodies.get(key).body.text, "body text");
  store.applyTextItem(decodeServerMessage(item({ code: "forbidden" }), max));
  assert.equal(store.messageBodies.get(key).error, "forbidden");
});


test("disabled capture is distinct from a denied message read", () => {
  assert.deepEqual(textFailure("capture_disabled"), {
    why: "the sender’s node does not keep message text",
    transient: false,
  });
  assert.equal(textFailure("not_found_or_denied").why, "not permitted");
});

test("recipient copies merge with the verified sender and stop at a new incarnation", () => {
  const store = new RosterStore();
  store.capabilities = ["recipient_body"];
  const epoch = "a".repeat(32);
  const receipt = { sender: "writer@gateway", recipient: "worker@receiver", state_epoch: epoch, incarnation: 1 };
  const activity = { state: "idle", state_epoch: epoch, incarnation: 1, revision: 1, changed_at: 1, fresh_at: 1 };
  store.nodes.set("receiver", {
    status: "healthy",
    endpoints: [{ descriptor: { id: receipt.recipient, state: "registered" }, activity, activity_stale: false }],
  });
  const item = (node, sequence, fields) => ({
    kind: "exchange", node,
    event: { sequence, observed_at: 1, persisted_at: 1, kind: "arrival",
      from: receipt.sender, to: receipt.recipient, message_id: "one", available: "not_recorded", ...fields },
  });
  const page = (items) => {
    store.beginHistory(5);
    const raw = JSON.stringify({ v: 1, type: "history_page", re: 5, truncated: false, items });
    store.applyMessage(decodeServerMessage(raw), Buffer.byteLength(raw), 1000);
  };
  page([item("receiver", 1, { from: "writer@transport-alias" }),
    item("receiver", 2, { recipient_receipt: receipt }), item("gateway", 3, {})]);
  assert.equal(store.channelRows.length, 1);
  assert.equal(store.channelRows[0].from, receipt.sender);
  const row = store.channelRows[0];
  const access = { viewer: false, body: true, transcript: true };
  const receive = store.nodes.get("receiver");
  const wire = (node, text, extra = {}) => store.applyTextItem({
    node, message_id: "one", ...(text ? { body: { text, truncated: false } } : {}), ...extra,
  });
  const preview = () => rowText(store, row, access, receipt.recipient);
  const roster = () => {
    const children = [];
    const li = { dataset: {}, appendChild: (child) => children.push(child.textContent) };
    new ConversationsView().renderSendText(store, row, li, "gateway", { onLoadMessageBody() {} });
    return { text: children.join(" "), request: li.dataset.textNode };
  };
  const saved = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", {
    configurable: true,
    value: { createElement: () => ({ dataset: {}, append() {}, addEventListener() {} }) },
  });
  try {
    store.capabilities.push("message_body", "text_batch");
    assert.deepEqual(selectReceiptBody(store, row, receipt.recipient), { kind: "recipient", node: "receiver", receipt });
    assert.equal(selectReceiptBody(store, row, "other@receiver"), undefined);
    wire("receiver", "old recipient text", { receipt });
    assert.equal(preview().text, "old recipient text");
    assert.match(roster().text, /Recipient copy old recipient text/);
    assert.equal(store.nodes.has("gateway"), false, "receipt-first needs no sender route");

    store.nodes.set("gateway", { status: "healthy", endpoints: [] });
    wire("receiver", undefined, { receipt, code: "unavailable" });
    assert.equal(preview().kind, "none");
    assert.equal(roster().request, undefined, "an ambiguous receipt refusal must not probe the sender");
    wire("receiver", "old recipient text", { receipt });
    store.nodes.delete("gateway");

    receive.status = "unreachable";
    assert.match(preview().why, /copy is unavailable/);
    assert.equal(roster().request, undefined);
    assert.equal(store.messageBodies.has(bodyTextKey("receiver", "one", receipt)), false);
    wire("receiver", "late old recipient text", { receipt });
    assert.equal(store.messageBodies.has(bodyTextKey("receiver", "one", receipt)), false);

    store.nodes.set("gateway", { status: "healthy", endpoints: [] });
    assert.equal(preview().job.node, "gateway");
    assert.equal(preview().job.receipt, undefined);
    assert.equal(roster().request, "gateway");
    wire("gateway", "independent sender text");
    for (const state of ["unreachable", "stale", "healthy"]) {
      receive.status = state;
      activity.incarnation = state === "healthy" ? 2 : 1;
      assert.equal(preview().text, "independent sender text");
      assert.equal(roster().text, "independent sender text");
    }
    activity.incarnation = 1;
    receive.endpoints[0].descriptor.state = "released";
    assert.equal(preview().text, "independent sender text");
    assert.equal(roster().text, "independent sender text");
    wire("receiver", "released recipient text", { receipt });
    assert.equal(store.messageBodies.has(bodyTextKey("receiver", "one", receipt)), false);
    receive.endpoints[0].descriptor.state = "registered";
    activity.incarnation = 2;
    wire("gateway", undefined, { code: "not_found_or_denied" });
    assert.equal(preview().kind, "none");
    assert.doesNotMatch(roster().text, /sender text|recipient text/);
    assert.equal(roster().request, undefined);
    store.nodes.delete("gateway");
    assert.match(preview().why, /session changed/);
    assert.equal(roster().request, undefined);
    store.capabilities = [];
    access.body = false;
    assert.equal(preview().kind, "none");
    assert.doesNotMatch(roster().text, /sender text|recipient text/);
    assert.equal(roster().request, undefined);
  } finally {
    if (saved) Object.defineProperty(globalThis, "document", saved);
    else delete globalThis.document;
  }
});

test("text reads back off once per key and cancel old watchdogs", async (t) => {
  const { TextReadRetry } = await import("../web/mc-roster/src/text-read.ts");
  const reads = new TextReadRetry();
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const expired = [];
  reads.watch(1, () => expired.push(1));
  reads.finish(1);
  reads.watch(2, () => expired.push(2));
  t.mock.timers.tick(14_999);
  assert.deepEqual(expired, []);
  t.mock.timers.tick(1);
  assert.deepEqual(expired, [2]);
  assert.equal(reads.retry("old-receipt", "deferred"), true);
  assert.ok(reads.backoffUntil > Date.now());
  assert.equal(reads.retry("old-receipt", "rate_limited"), false);
  assert.equal(reads.retry("new-receipt", "not_found_or_denied"), false);
  assert.equal(reads.retry("new-receipt", "deferred"), true);
  reads.watch(3, () => expired.push(3));
  reads.clear();
  t.mock.timers.tick(15_000);
  assert.deepEqual(expired, [2]);
  assert.equal(reads.backoffUntil, 0);
});

test("documented text payloads keep identifiers and frames bounded", () => {
  const limit = 16 * 1024;
  const base = { v: 1, re: 1, node: "n", message_id: "m" };
  const body = (text) => ({ ...base, type: "text_item", body: { created_at: 1, text, truncated: false } });
  const reply = (text) => ({ ...base, type: "text_item", seq: 1,
    reply: { seq: 1, message_id: "m", created_at: 1, replier_session_id: "s", text, truncated: false } });
  for (const text of ["a".repeat(4097), "é".repeat(limit / 2)]) {
    assert.equal(decodeServerMessage(JSON.stringify(body(text))).body.text, text);
    assert.equal(decodeServerMessage(JSON.stringify(reply(text))).reply.text, text);
  }
  for (const [frame, field] of [[body, "body"], [reply, "reply"]]) {
    const text = "a".repeat(limit - 1) + "é";
    const decoded = decodeServerMessage(JSON.stringify(frame(text)));
    assert.equal(decoded[field].text, "a".repeat(limit - 1));
    assert.equal(decoded[field].truncated, true);
  }
  const pane = { v: 1, type: "pane_view", re: 2, node: "n", session_id: "s", generation: 1, text: "", truncated: false };
  const room = 32 * 1024 - Buffer.byteLength(JSON.stringify(pane));
  pane.text = "é".repeat(Math.floor(room / 2)) + "a".repeat(room % 2);
  assert.equal(decodeServerMessage(JSON.stringify(pane)).text, pane.text);
  assert.equal(decodeServerMessage(JSON.stringify({ ...pane, text: pane.text + "x" })).code, "pane_too_large");
  assert.throws(() => decodeServerMessage(JSON.stringify(body("a")).replace('"m"', JSON.stringify("é".repeat(2049)))), DecodeError);
  assert.throws(() => decodeServerMessage(JSON.stringify({ v: 1, type: "tick", server_at: 1, text: "a".repeat(4097) })), DecodeError);
});

test("F6: older pages at the channel cap keep a contiguous window through the start", () => {
  const store = new RosterStore();
  store.allocSub("fleet");
  const exchange = (n) => ({ kind: "exchange", node: "n1", event: {
    sequence: n, persisted_at: n, observed_at: n,
    kind: "message_recorded", message_id: String(n), available: "not_recorded",
  } });
  const page = (first, last, before) => {
    store.beginHistory(1, store.historyCursor);
    store.applyMessage({
      v: 1, type: "history_page", re: 1, before, truncated: false,
      items: Array.from({ length: last - first + 1 }, (_, i) => exchange(first + i)),
    }, 0, 0);
  };
  const live = (n) => store.applyMessage({
    v: 1, type: "event", sub: "fleet", seq: n, cursor: String(n), at: n, delta: exchange(n),
  }, 0, n);
  const ids = () => store.channelRows.map((row) => Number(row.message_id));
  for (let last = 2600; last > 600; last -= 200) page(last - 199, last, String(last - 199));
  assert.equal(store.channelRows.length, 2000);
  store.channelReadingEarlier = true;
  assert.equal(live(2601), true);
  assert.equal(store.channelNewerGap, true);
  assert.deepEqual(ids(), Array.from({ length: 2000 }, (_, i) => i + 601));
  for (let last = 600; last > 0; last -= 200) {
    page(last - 199, last, last === 200 ? undefined : String(last - 199));
    live(3301 - last);
    assert.deepEqual(ids(), Array.from({ length: 2000 }, (_, i) => last - 199 + i));
    assert.equal(store.channelNewerGap, true);
  }
  assert.equal(store.historyCursor, undefined);
});

test("F6: a latest-page replacement commits only for the matching request and current scope", () => {
  const store = new RosterStore();
  store.allocSub("fleet");
  const page = (id, mid) => store.applyMessage({
    v: 1, type: "history_page", re: id, truncated: false,
    items: [{ kind: "exchange", node: "n1", event: {
      sequence: id, persisted_at: id, observed_at: id, kind: "message_recorded",
      message_id: mid, available: "not_recorded",
    } }],
  }, 0, 0);
  store.beginHistory(1);
  assert.equal(page(1, "old"), true);
  store.channelNewerGap = true;
  store.beginHistory(2, undefined, true);
  assert.equal(page(10, "unmatched"), false);
  assert.deepEqual(store.channelRows.map((row) => row.message_id), ["old"]);
  assert.equal(store.failHistory(2), "jump");
  assert.equal(store.historyJumpFailed, true);
  assert.equal(store.historyWindow, 0);
  store.beginHistory(3, undefined, true);
  assert.equal(page(2, "late"), false);
  assert.equal(page(3, "latest"), true);
  assert.deepEqual(store.channelRows.map((row) => row.message_id), ["latest"]);
  assert.equal(store.historyWindow, 1);
  store.beginHistory(4, undefined, true);
  store.applyMessage({ v: 1, type: "gap", sub: "fleet",
    reason: "scope_changed", reset: true, unknown_loss: true }, 0, 0);
  assert.equal(page(4, "previous-scope"), false);
  assert.deepEqual(store.channelRows, []);
  assert.equal(store.historyWindow, 1);
});

test("Current and Next group live sessions by registration independently of activity", () => {
  const store = new RosterStore();
  const now = Date.now() / 1000;
  const endpoint = (id, state, activity, activity_stale = false) => ({
    descriptor: { id, state, kind: "instance", harness: "claude" },
    activity,
    activity_stale,
  });
  const activity = (state, extra = {}) => ({
    state, state_epoch: "e1", incarnation: 1, revision: 1, changed_at: now, fresh_at: now, ...extra,
  });
  store.nodes.set("local", { node: "local", status: "healthy", endpoints: [
    endpoint("idle", "registered", activity("idle")),
    endpoint("background", "registered", activity("working", { reason: "background" })),
    endpoint("unknown", "registered", undefined),
    endpoint("stale-activity", "registered", activity("blocked", { block: "permission" }), true),
    endpoint("expired-registration", "seen", activity("working"), true),
    endpoint("historical-running", "seen", activity("working")),
    endpoint("closed", "released", activity("idle")),
  ] });
  store.nodes.set("remote", { node: "remote", status: "stale", endpoints: [
    endpoint("disconnected", "registered", activity("idle")),
  ] });

  const agents = listAgents(store);
  const current = splitUnavailable(store, agents);
  const next = pickerGroups(store, listConversations(store), new Set(), now);
  const ids = (sessions) => sessions.map((session) => session.id).sort();
  const live = ["background", "idle", "stale-activity", "unknown"];
  const inactive = ["closed", "disconnected", "expired-registration", "historical-running"];
  assert.deepEqual(ids(current.shown), live);
  assert.deepEqual(ids(next.active), live);
  assert.deepEqual(ids(current.hidden), inactive);
  assert.deepEqual(ids(next.inactive), inactive);
  const status = Object.fromEntries(agents.map((agent) => [agent.id, agent.status]));
  assert.equal(status.background.status, "background");
  assert.equal(status["stale-activity"].status, "unknown");
  assert.equal(status.unknown.status, "unknown");
  assert.equal(status.closed.label, "ended");
  assert.notEqual(status.disconnected.label, "ended");
  assert.equal(status["expired-registration"].label, "registration unconfirmed");
  const local = store.nodes.get("local");
  local.endpoints = local.endpoints.map((entry) => entry.descriptor.id === "idle"
    ? endpoint("idle", "registered", activity("idle", { incarnation: 2 }))
    : entry);
  const replaced = pickerGroups(store, listConversations(store), new Set(), now);
  assert.deepEqual(replaced.active.filter((session) => session.id === "idle").map((session) => session.generation), [2]);
});

test("temporary executor subscription refusals back off and stop at four retries", async () => {
  const { ExecutorRetry } = await import("../web/mc-roster/src/executor-retry.ts");
  const saved = globalThis.window;
  let next = 0;
  const callbacks = new Map();
  globalThis.window = {
    setTimeout(callback, delay) { callbacks.set(++next, { callback, delay }); return next; },
    clearTimeout(id) { callbacks.delete(id); },
  };
  try {
    const rejections = new Map();
    const retry = new ExecutorRetry();
    let attempts = 0;
    const refuse = (node, code) => retry.refuse(rejections, node, code, () => attempts++);
    for (const delay of [1000, 2000, 4000, 8000]) {
      refuse("busy", "rate_limited");
      const [[id, pending]] = callbacks;
      assert.equal(pending.delay, delay);
      assert.equal(rejections.get("busy"), "rate_limited");
      callbacks.delete(id);
      pending.callback();
      assert.equal(rejections.has("busy"), false);
    }
    refuse("busy", "unavailable");
    refuse("denied", "not_found_or_denied");
    refuse("forbidden", "forbidden");
    assert.equal(callbacks.size, 0);
    assert.equal(attempts, 4);
    retry.reset("busy");
    refuse("busy", "unavailable");
    const [[id, pending]] = callbacks;
    assert.equal(pending.delay, 1000);
    rejections.delete("busy");
    callbacks.delete(id);
    pending.callback();
    assert.equal(attempts, 4);
    refuse("busy", "unavailable");
    retry.clear();
    assert.equal(callbacks.size, 0);
  } finally {
    globalThis.window = saved;
  }
});

test("destination commit and delivery arrive together or both remain absent", () => {
  const decode = (fields) => decodeServerMessage(JSON.stringify({
    v: 1, type: "receipt", request_id: "r", receipt_id: "local", outcome: "admitted", at: 1,
    message: { id: "intent", address: "a@n1", ...fields },
  }), undefined, true);
  assert.deepEqual(decode({}).message, { id: "intent", address: "a@n1" });
  for (const delivery of ["pending", "queued", "failed", "delivered", "unknown", "gap"]) {
    const { message } = decode({ commit_id: "destination", delivery });
    assert.equal(message.commit_id, "destination");
    assert.equal(message.delivery, delivery);
  }
  for (const fields of [{ delivery: "queued" }, { commit_id: "destination" },
    { commit_id: "", delivery: "pending" }, { commit_id: "destination", delivery: "made-up" }]) {
    assert.throws(() => decode(fields), DecodeError);
  }
});

test("a delayed watch cannot overwrite a replacement checkpoint or the older page cursor", () => {
  const store = new RosterStore();
  store.capabilities = ["history_watch"];
  const apply = (re, watch, update = false) => store.applyMessage(decodeServerMessage(JSON.stringify({
    v: 1, type: "history_page", re, items: [], watch, update, truncated: false,
    ...(update ? {} : { before: "older" }),
  })), 100, 1);
  store.beginHistory(1);
  assert.equal(apply(1, "a"), true);
  store.beginHistory(2);
  assert.equal(apply(2, "b"), true);
  assert.equal(apply(1, "old", true), false);
  assert.equal(store.watchToken, "b");
  assert.equal(apply(2, "c", true), true);
  assert.equal(store.historyCursor, "older");
  assert.equal(store.watchToken, "c");
  store.clearChannel();
  assert.equal(apply(2, "late", true), false);
  assert.equal(store.watchToken, undefined);
});

test("endpointStatus uses descriptor.activity fallback, labels stale working activity stale, and fallback note tracks short-id only", () => {
  const node = {
    node: "n1", status: "healthy", delivery: "live", history_hidden: false,
    endpoints: [], exchanges: [], source_gaps: [],
  };
  const baseDesc = {
    id: "00000000-0000-4000-8000-000000000099@n1", node: "n1", kind: "instance",
    harness: "claude", state: "registered",
    activity: { state: "working", state_epoch: "e".repeat(32), incarnation: 1, revision: 1, changed_at: 1000, fresh_at: 1000 },
  };
  assert.equal(endpointStatus({ descriptor: baseDesc }, node, false, 1005).label, "running");
  assert.equal(endpointStatus({ descriptor: baseDesc }, node, false, 1000 + STALE_WORKING_SECS).label, "activity stale");
  assert.equal(endpointHasFallbackShortId(baseDesc), true);
  assert.equal(endpointHasFallbackShortId({ ...baseDesc, summary_title: "Summary" }), false);
  assert.equal(endpointHasFallbackShortId({ ...baseDesc, context: { repo: "id:xmsg", updated_at: 1000, generation: 1, stale: false } }), false);
});

test("attention decodes no_listener snapshot+delta and tolerates unknown kinds/details as unsupported", () => {
  const store = new RosterStore();
  const attSub = store.allocSub("attention").sub;
  const noListenerSnap = {
    id: "att_nolistener_1",
    kind: "no_listener",
    node: "n1",
    since: 1_700_000_000_000,
    detail: {
      delivery: "live",
      label: "worker",
      message_id: "m-snap-1",
      sender: "alice",
    },
  };
  const futureUnknownKind = {
    id: "att_future_1",
    kind: "future_attention_kind",
    node: "n1",
    since: 1_700_000_001_000,
    detail: { delivery: "live", future_field: 42 },
  };
  const futureDetailOnKnown = {
    id: "att_future_2",
    kind: "blocked_input",
    node: "n1",
    endpoint: "s1",
    since: 1_700_000_002_000,
    detail: { delivery: "delayed", reason: "need_input", extra_flag: true },
  };
  const snapMsg = decodeServerMessage(JSON.stringify({
    v: 1,
    type: "snapshot",
    sub: attSub,
    part: 0,
    final: true,
    stream_epoch: "ep1",
    cursor: "c1",
    server_at: 1_700_000_005_000,
    truncated: false,
    nodes: [],
    attention: [noListenerSnap, futureUnknownKind, futureDetailOnKnown],
  }));
  assert.equal(snapMsg.type, "snapshot");
  assert.equal(snapMsg.attention.length, 3);
  assert.equal(snapMsg.attention[0].kind, "no_listener");
  assert.deepEqual(snapMsg.attention[0].detail, {
    delivery: "live",
    label: "worker",
    message_id: "m-snap-1",
    sender: "alice",
  });
  assert.equal(snapMsg.attention[1].kind, "unsupported");
  assert.equal(snapMsg.attention[1].raw_kind, "future_attention_kind");
  assert.equal(snapMsg.attention[2].kind, "unsupported");
  assert.equal(snapMsg.attention[2].raw_kind, "blocked_input");
  store.applyMessage(snapMsg, 512, 1_700_000_005_000);
  assert.equal(store.attention.get("att_nolistener_1").kind, "no_listener");
  assert.equal(store.attention.get("att_future_1").kind, "unsupported");

  const deltaUpsert = decodeServerMessage(JSON.stringify({
    v: 1,
    type: "event",
    sub: attSub,
    seq: 1,
    cursor: "c2",
    at: 1_700_000_006_000,
    delta: {
      kind: "attention_upserted",
      item: {
        id: "att_nolistener_2",
        kind: "no_listener",
        node: "n1",
        since: 1_700_000_006_000,
        detail: {
          delivery: "delayed",
          label: "reviewer",
          message_id: "m-delta-2",
          sender: "bob",
        },
      },
    },
  }));
  store.applyMessage(deltaUpsert, 256, 1_700_000_006_000);
  assert.equal(store.attention.get("att_nolistener_2").detail.label, "reviewer");
  assert.equal(store.attention.get("att_nolistener_2").detail.message_id, "m-delta-2");
  assert.equal(store.attention.get("att_nolistener_2").detail.sender, "bob");

  const deltaClear = decodeServerMessage(JSON.stringify({
    v: 1,
    type: "event",
    sub: attSub,
    seq: 2,
    cursor: "c3",
    at: 1_700_000_007_000,
    delta: { kind: "attention_cleared", id: "att_nolistener_1", cleared_at: 1_700_000_007_000 },
  }));
  store.applyMessage(deltaClear, 128, 1_700_000_007_000);
  assert.equal(store.attention.has("att_nolistener_1"), false);
  assert.equal(store.attention.has("att_nolistener_2"), true);

  // Malformed base envelope still throws DecodeError.
  assert.throws(() => decodeServerMessage(JSON.stringify({
    v: 1,
    type: "event",
    sub: attSub,
    seq: 3,
    cursor: "c4",
    at: 1_700_000_008_000,
    delta: {
      kind: "attention_upserted",
      item: { id: "bad", kind: "no_listener", node: "n1", since: -1, detail: {} },
    },
  })), DecodeError);
});

test("transient error and live gap classifiers keep refusals and policy/generation gaps final", () => {
  for (const code of ["unavailable", "rate_limited", "deferred"]) {
    assert.equal(isTransientClientError(code), true, code);
  }
  for (const code of ["not_found_or_denied", "forbidden", "capability_unavailable", "invalid_request", "revoked"]) {
    assert.equal(isTransientClientError(code), false, code);
  }
  for (const reason of ["cursor_invalid", "cursor_expired", "epoch_changed", "slow_consumer", "coalesced"]) {
    assert.equal(isTransientLiveGap(reason), true, reason);
  }
  for (const reason of ["generation_changed", "scope_changed", "revoked", "policy_changed", "unclassified_reason"]) {
    assert.equal(isTransientLiveGap(reason), false, reason);
  }
});

test("executor last_decision decodes r19 base shape, operator decision, and role decision", () => {
  const row = (ld) => ({
    session_id: "s1",
    generation: 1,
    team_id: "t1",
    harness: "claude",
    repo_identity: "r1",
    base_revision: "b1",
    state: "working",
    ready: true,
    address: null,
    observed_at: 1,
    attention: {
      state: "working",
      stop_reason: null,
      not_supported: [],
      refused_permissions: 0,
      ...(ld ? { last_decision: ld } : {}),
    },
  });
  const decode = (ld) => decodeServerMessage(JSON.stringify({
    v: 1,
    type: "event",
    sub: "roster",
    seq: 1,
    cursor: "c",
    at: 1,
    delta: {
      kind: "executor_changed",
      node: "n1",
      delivery: "live",
      observed_at: 1,
      available: { state: "ok" },
      truncated: false,
      sessions: [row(ld)],
      templates: [],
      commands: [],
    },
  })).delta.sessions[0].attention.last_decision;

  assert.deepEqual(decode({ approval_id: "a", delivery: "submitted" }), {
    approval_id: "a",
    delivery: "submitted",
  });
  assert.deepEqual(decode({ approval_id: "a", delivery: "submitted", decider: { kind: "approval_channel" } }), {
    approval_id: "a",
    delivery: "submitted",
    decider: { kind: "approval_channel" },
  });
  assert.deepEqual(
    decode({ approval_id: "a", delivery: "submitted", decider: { kind: "role", role: "orchestrator", session: "x@n" } }),
    {
      approval_id: "a",
      delivery: "submitted",
      decider: { kind: "role", role: "orchestrator", session: "x@n" },
    },
  );
});

test("existing pane refusal and unavailable messages use plain words for each failure cause", async () => {
  const {
    existingPaneUnavailableReason,
    mergeExistingPanePolicy,
    paneErrorReason,
    recordExistingPolicyError,
  } = await import("../web/mc-roster/src/session-panel.ts");
  assert.equal(
    existingPaneUnavailableReason({ executorLive: false, hasPaneNode: false, policyEnabled: true, hasToggle: true }),
    "This host has no executor configured.",
  );
  assert.equal(
    existingPaneUnavailableReason({ executorLive: false, hasPaneNode: true, policyEnabled: true, hasToggle: true }),
    "Executor on this host is unavailable or unreachable.",
  );
  assert.equal(
    existingPaneUnavailableReason({ executorLive: true, hasPaneNode: false, policyEnabled: true, hasToggle: true }),
    "This host has no executor configured.",
  );
  assert.equal(
    existingPaneUnavailableReason({ executorLive: true, hasPaneNode: true, policyEnabled: false, hasToggle: true }),
    "Pane view is switched off for this session.",
  );
  assert.equal(
    existingPaneUnavailableReason({ executorLive: true, hasPaneNode: true, policyEnabled: true, hasToggle: false }),
    "Pane access is not advertised for this node.",
  );
  assert.equal(
    existingPaneUnavailableReason({ executorLive: true, hasPaneNode: true, policyEnabled: true, hasToggle: true }),
    undefined,
  );
  assert.equal(paneErrorReason("unavailable", false, "list_socket_unconfigured"), "This host has no daemon list_socket configured.");
  assert.equal(paneErrorReason("not_found_or_denied", true, "switched_off"), "Pane view is switched off for this session.");
  assert.equal(paneErrorReason("not_found_or_denied", true, "no_live_process"), "Session has no live process recorded.");
  assert.equal(paneErrorReason("not_found_or_denied", true, "shared_process"), "Refused: this process is shared across multiple sessions.");
  assert.equal(paneErrorReason("not_found_or_denied", true, "not_found"), "Session is not running in any herdr pane on this host.");
  assert.equal(paneErrorReason("unavailable", false, "search_incomplete"), "Could not search every pane.");
  assert.equal(paneErrorReason("unavailable", false, "timed_out"), "Pane search timed out (unavailable).");
  assert.equal(paneErrorReason("unavailable", false, "daemon_unavailable"), "Daemon session list is unavailable.");
  assert.equal(paneErrorReason("rate_limited", false, "rate_limited"), "Pane refresh rate limit reached; try again shortly.");
  assert.equal(paneErrorReason("not_found_or_denied", true, "unsupported"), "Pane view is not supported for this session.");
  assert.equal(paneErrorReason("unavailable", false), "Pane search timed out (unavailable).");
  assert.equal(
    paneErrorReason("not_found_or_denied", true),
    "Not available for this session (switched off or shared process).",
  );
  assert.equal(
    paneErrorReason("not_found_or_denied", true, undefined, "existing"),
    "Not available for this session (switched off or shared process).",
  );
  assert.equal(paneErrorReason("not_found_or_denied", true, undefined, "managed"), "Pane unavailable.");
  assert.equal(paneErrorReason("unavailable", false, undefined, "managed"), "Pane unavailable.");
  assert.equal(paneErrorReason("rate_limited", false), "Pane unavailable.");

  const errMsg = decodeServerMessage(JSON.stringify({
    v: 1, type: "error", re: 7, code: "not_found_or_denied", reason: "shared_process", fatal: false,
  }));
  assert.equal(errMsg.reason, "shared_process");
  assert.throws(
    () => decodeServerMessage(JSON.stringify({ v: 1, type: "error", re: 7, code: "unavailable", reason: "bogus", fatal: false })),
    DecodeError,
  );

  // All-sessions reply (session_id: null) clears stale session policy and triggers re-fetch,
  // so if re-fetching fails, refreshPane will still retry after retryAt.
  const target = { key: "k1", node: "n1", session_id: "s1" };
  const initial = {
    key: "k1", node: "n1", session_id: "s1",
    enabled: false, all_enabled: false, session_override: "off", unlocked_by: null,
  };
  const afterAll = mergeExistingPanePolicy(initial, target, {
    node: "n1", session_id: null, enabled: true, all_enabled: true, session_override: null, unlocked_by: "all_sessions",
  });
  assert.equal(afterAll.refetchSession, true);
  assert.equal(afterAll.policy, null);

  const failedRefetch = recordExistingPolicyError({ id: 11, key: "k1", kind: "get" }, "k1", "unavailable", 20_000);
  assert.equal(failedRefetch.requestKey, null);
  assert.equal(failedRefetch.retryAt, 22_000);
  assert.ok(afterAll.policy?.key !== target.key && failedRefetch.requestKey !== target.key);

  const afterRefetch = mergeExistingPanePolicy(afterAll.policy, target, {
    node: "n1", session_id: "s1", enabled: false, all_enabled: true, session_override: "off", unlocked_by: null,
  });
  assert.equal(afterRefetch.refetchSession, false);
  assert.equal(afterRefetch.policy?.enabled, false);
  assert.equal(afterRefetch.policy?.all_enabled, true);
  assert.equal(afterRefetch.policy?.session_override, "off");

  // Failed policy get clears requestKey and schedules retry; failed set shows reason.
  const failedGet = recordExistingPolicyError({ id: 9, key: "k1", kind: "get" }, "k1", "unavailable", 10_000);
  assert.equal(failedGet.requestKey, null);
  assert.equal(failedGet.retryAt, 12_000);
  assert.equal(failedGet.error, "Could not load pane setting; retrying.");
  const failedSet = recordExistingPolicyError({ id: 10, key: "k1", kind: "set" }, "k1", "rate_limited", 10_000);
  assert.equal(failedSet.requestKey, "k1");
  assert.equal(failedSet.retryAt, null);
  assert.equal(failedSet.error, "Could not update pane setting (rate limited or override limit reached).");
});

test("existing_pane_stop_result decodes confirm_required and stopped cleanly", () => {
  const challenge = decodeServerMessage(JSON.stringify({
    v: 1,
    type: "existing_pane_stop_result",
    re: 12,
    node: "cortex",
    status: "confirm_required",
    request_id: "req-1",
    session_id: "s1",
    reason: "pane_will_close",
    pane_closed: null,
    confirm: {
      session_id: "s1",
      pid: 4242,
      start_time: "100",
      expires_at: 999999,
      token: "tok-1",
      reason: "pane_will_close",
      pane_will_close: true,
    },
  }));
  assert.equal(challenge.type, "existing_pane_stop_result");
  assert.equal(challenge.status, "confirm_required");
  assert.equal(challenge.confirm?.pane_will_close, true);

  const stopped = decodeServerMessage(JSON.stringify({
    v: 1,
    type: "existing_pane_stop_result",
    re: 13,
    node: "cortex",
    status: "stopped",
    request_id: "req-2",
    session_id: "s1",
    reason: null,
    pane_closed: false,
    confirm: null,
  }));
  assert.equal(stopped.status, "stopped");
  assert.equal(stopped.pane_closed, false);

  const base = { key: "existing:n1:s1", node: "n1", sessionId: "s1", requestId: "req-1", stage: "pending", message: "Stopping agent…" };
  assert.equal(applyExistingStopResult(base, { status: "stopped", reason: null, pane_closed: null, confirm: null }).message, "Stopped.");
  assert.equal(applyExistingStopResult(base, { status: "stopped", reason: null, pane_closed: false, confirm: null }).message, "Stopped. The pane remains open.");
  assert.equal(applyExistingStopResult(base, { status: "stopped", reason: null, pane_closed: true, confirm: null }).message, "Stopped. The pane closed.");
  assert.equal(applyExistingStopResult(base, { status: "pending", reason: "still_stopping", pane_closed: null, confirm: null }).stage, "pending");
  const notRec = applyExistingStopResult(base, { status: "not_recorded", reason: "not_recorded", pane_closed: null, confirm: null });
  assert.equal(notRec.stage, "refused");
  assert.equal(notRec.message, "No stop was recorded; nothing was signalled.");
  assert.equal(applyExistingStopError(base, "stop", "unavailable").stage, "pending");
  assert.equal(applyExistingStopError(base, "lookup", "unavailable").stage, "pending");
  const missingLookup = applyExistingStopError(base, "lookup", "not_found_or_denied");
  assert.equal(missingLookup.stage, "pending");
  assert.equal(missingLookup.message, "Could not read stop result; access denied or unavailable.");
  assert.equal(applyExistingStopError(base, "lookup", "rate_limited").stage, "pending");
  assert.equal(applyExistingStopError(base, "stop", "not_found_or_denied").stage, "pending");
  const rateLimitedStop = applyExistingStopError(base, "stop", "rate_limited");
  assert.equal(rateLimitedStop.stage, "refused");
  assert.equal(rateLimitedStop.message, "Rate limited: nothing was signalled.");
});

test("existing_pane_stop client flow: confirm token, check result, auto-lookup backoff, reconnect, and error handling", async () => {
  const prevWindow = globalThis.window;
  const prevDoc = globalThis.document;
  const prevLocation = globalThis.location;
  const prevHistory = globalThis.history;
  const prevWs = globalThis.WebSocket;
  const prevHtmlEl = globalThis.HTMLElement;
  const prevEl = globalThis.Element;
  const timers = new Map();
  let nextTimerId = 1;
  const sent = [];
  const stopFrames = () =>
    sent.filter((m) => m.type === "existing_pane_stop" || m.type === "existing_pane_stop_lookup");

  class FakeSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.listeners = new Map();
      FakeSocket.last = this;
    }
    addEventListener(type, fn) {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    send(raw) {
      sent.push(JSON.parse(raw));
    }
    close() {
      this.readyState = 3;
    }
    emit(type, ev = {}) {
      for (const fn of this.listeners.get(type) ?? []) fn(ev);
    }
  }
  FakeSocket.OPEN = 1;
  FakeSocket.CLOSED = 3;

  const stubEl = () => {
    const node = {
      dataset: { viewer: "false" },
      hidden: false,
      className: "",
      textContent: "",
      style: {},
      attributes: new Map(),
      listeners: new Map(),
      children: [],
      get childNodes() { return node.children; },
      remove() {},
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute(k, v) { node.attributes.set(k, v); },
      removeAttribute(k) { node.attributes.delete(k); },
      addEventListener(type, fn) {
        const list = node.listeners.get(type) ?? [];
        list.push(fn);
        node.listeners.set(type, list);
      },
      click() {
        for (const fn of node.listeners.get("click") ?? []) fn({});
      },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      contains() { return false; },
      focus() {},
      replaceChildren(...items) { node.children = items; },
      append(...items) { node.children.push(...items); },
      appendChild(item) { node.children.push(item); return item; },
      insertBefore(item) { node.children.push(item); return item; },
    };
    return node;
  };
  const findByAttr = (root, attr) => {
    if (!root || typeof root !== "object") return null;
    if (root.attributes?.has(attr)) return root;
    for (const child of root.children ?? []) {
      const hit = findByAttr(child, attr);
      if (hit) return hit;
    }
    return null;
  };

  try {
    globalThis.window = {
      setTimeout(fn, delay) {
        const id = nextTimerId++;
        timers.set(id, { fn, delay });
        return id;
      },
      clearTimeout(id) {
        timers.delete(id);
      },
      setInterval() { return 9999; },
      clearInterval() {},
      addEventListener() {},
      matchMedia() { return { matches: false, addEventListener() {}, removeEventListener() {} }; },
    };
    globalThis.document = {
      hidden: false,
      visibilityState: "visible",
      createElement() { return stubEl(); },
      createTextNode() { return stubEl(); },
      createDocumentFragment() { return stubEl(); },
      getSelection() { return null; },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      getElementById() { return null; },
      addEventListener() {},
    };
    globalThis.location = { protocol: "https:", host: "mc.example", hash: "", pathname: "/" };
    globalThis.history = { replaceState() {} };
    globalThis.window.location = globalThis.location;
    globalThis.window.history = globalThis.history;
    globalThis.WebSocket = FakeSocket;
    globalThis.HTMLElement = class {};
    globalThis.Element = globalThis.HTMLElement;

    const client = new MissionControlClient(stubEl(), null);
    let lastRenderProps = null;
    client.renderer = {
      render(_store, _now, callbacks) {
        lastRenderProps = callbacks;
      },
      clearDrafts() {},
    };
    const targetObj = {
      kind: "existing",
      key: "existing:n1:s1",
      node: "n1",
      session_id: "s1",
    };
    let currentTarget = targetObj;
    client.paneTarget = () => currentTarget;
    client.connect();
    const sock = FakeSocket.last;
    sock.emit("open");
    const deliver = (msg) => {
      sock.emit("message", { data: JSON.stringify({ ...msg, v: 1 }) });
    };
    const helloMsg = {
      type: "hello",
      re: 1,
      protocol: 1,
      capabilities: ["observe", "commands", "pane_view"],
      connection: "c1",
      actor: { principal: "owner", display: "owner", class: "browser" },
      lease_expires_at: 1795000010000,
      server_at: 1795000000000,
      limits: {
        max_client_message_bytes: 16384,
        max_server_message_bytes: 262144,
        max_json_depth: 16,
        subscriptions_per_connection: 16,
        tick_interval_ms: 15000,
      },
    };
    deliver(helloMsg);
    client.renderNow();

    // 1. Stop -> confirm_required -> Confirm (must send token) -> pending (must auto-poll lookup)
    lastRenderProps.onExistingStop.request();
    const stop1 = stopFrames().at(-1);
    assert.equal(stop1.type, "existing_pane_stop");
    assert.equal(stop1.confirmation, undefined);

    deliver({
      type: "existing_pane_stop_result",
      re: stop1.id,
      node: "n1",
      request_id: stop1.request_id,
      session_id: "s1",
      status: "confirm_required",
      reason: "work_in_progress",
      pane_closed: null,
      confirm: {
        session_id: "s1",
        pid: 42,
        start_time: "100",
        expires_at: 999999,
        token: "tok-confirm-1",
        reason: "work_in_progress",
        pane_will_close: false,
      },
    });
    assert.equal(lastRenderProps.existingStop.stage, "confirm");

    lastRenderProps.onExistingStop.confirm();
    const stop2 = stopFrames().at(-1);
    assert.equal(stop2.type, "existing_pane_stop");
    assert.equal(stop2.confirmation?.token, "tok-confirm-1");
    assert.equal(stop2.confirmation?.pid, 42);

    // 2. Pending ("still_stopping") schedules capped backoff lookup even while connected;
    //    if target disappears on timer firing, reschedule without sending, then send when target returns.
    deliver({
      type: "existing_pane_stop_result",
      re: stop2.id,
      node: "n1",
      request_id: stop2.request_id,
      session_id: "s1",
      status: "pending",
      reason: "still_stopping",
      pane_closed: null,
      confirm: null,
    });
    assert.equal(lastRenderProps.existingStop.stage, "pending");
    const pollTimerId = client.existingStopTimers.get("existing:n1:s1");
    assert.ok(pollTimerId !== undefined);
    const pollTimer = timers.get(pollTimerId);
    assert.ok(pollTimer.delay >= 500);
    const beforeMissingCount = stopFrames().length;
    currentTarget = null;
    timers.delete(pollTimerId);
    pollTimer.fn();
    assert.equal(stopFrames().length, beforeMissingCount);
    const reschedTimerId = client.existingStopTimers.get("existing:n1:s1");
    assert.ok(reschedTimerId !== undefined);
    const reschedTimer = timers.get(reschedTimerId);
    currentTarget = targetObj;
    timers.delete(reschedTimerId);
    reschedTimer.fn();
    const autoLookup = stopFrames().at(-1);
    assert.equal(stopFrames().length, beforeMissingCount + 1);
    assert.equal(autoLookup.type, "existing_pane_stop_lookup");
    assert.equal(autoLookup.request_id, stop2.request_id);

    // 2b. Switching pane policy off during a pending stop must not stop lookups.
    deliver({
      type: "existing_pane_stop_result",
      re: autoLookup.id,
      node: "n1",
      request_id: stop2.request_id,
      session_id: "s1",
      status: "pending",
      reason: "still_stopping",
      pane_closed: null,
      confirm: null,
    });
    assert.ok(client.existingStopTimers.has("existing:n1:s1"));
    deliver({
      type: "existing_pane_policy",
      re: 1,
      node: "n1",
      session_id: "s1",
      enabled: false,
      all_enabled: false,
      session_override: "off",
      unlocked_by: null,
    });
    assert.ok(client.existingStopTimers.has("existing:n1:s1"));

    // 3. Check result button sends lookup (not stop)
    lastRenderProps.onExistingStop.check();
    const checkLookup = stopFrames().at(-1);
    assert.equal(checkLookup.type, "existing_pane_stop_lookup");
    assert.equal(checkLookup.request_id, stop2.request_id);

    // 4. Reconnect while pending sends a NEW lookup on hello
    const beforeReconnCount = stopFrames().length;
    deliver(helloMsg);
    assert.equal(stopFrames().length, beforeReconnCount + 1);
    const reconnLookup = stopFrames().at(-1);
    assert.equal(reconnLookup.type, "existing_pane_stop_lookup");
    assert.equal(reconnLookup.request_id, stop2.request_id);

    // 5. Final result stops repeating and settles UI
    deliver({
      type: "existing_pane_stop_result",
      re: reconnLookup.id,
      node: "n1",
      request_id: stop2.request_id,
      session_id: "s1",
      status: "stopped",
      reason: null,
      pane_closed: false,
      confirm: null,
    });
    assert.equal(lastRenderProps.existingStop.stage, "stopped");
    assert.equal(lastRenderProps.existingStop.message, "Stopped. The pane remains open.");
    assert.equal(client.existingStopTimers.size, 0);

    // 6. Stop errors: rate_limited -> refused (no lookup); unavailable/not_found_or_denied -> pending + auto-lookup;
    //    lookup error not_found_or_denied -> stays pending and stops repeating; lookup rate_limited -> stays pending and retries.
    lastRenderProps.onExistingStop.request();
    const stopRate = stopFrames().at(-1);
    deliver({ type: "error", re: stopRate.id, code: "rate_limited", fatal: false });
    assert.equal(lastRenderProps.existingStop.stage, "refused");
    assert.equal(lastRenderProps.existingStop.message, "Rate limited: nothing was signalled.");
    assert.equal(client.existingStopTimers.size, 0);

    lastRenderProps.onExistingStop.request();
    const stopUnavail = stopFrames().at(-1);
    deliver({ type: "error", re: stopUnavail.id, code: "unavailable", fatal: false });
    assert.equal(lastRenderProps.existingStop.stage, "pending");
    const tId2 = client.existingStopTimers.get("existing:n1:s1");
    assert.ok(tId2 !== undefined);
    const t2 = timers.get(tId2);
    timers.delete(tId2);
    t2.fn();
    const retryLookup = stopFrames().at(-1);
    assert.equal(retryLookup.type, "existing_pane_stop_lookup");
    assert.equal(retryLookup.request_id, stopUnavail.request_id);

    deliver({ type: "error", re: retryLookup.id, code: "rate_limited", fatal: false });
    assert.equal(lastRenderProps.existingStop.stage, "pending");
    const tId3 = client.existingStopTimers.get("existing:n1:s1");
    assert.ok(tId3 !== undefined);
    const t3 = timers.get(tId3);
    timers.delete(tId3);
    t3.fn();
    const retryLookup2 = stopFrames().at(-1);
    assert.equal(retryLookup2.type, "existing_pane_stop_lookup");

    deliver({ type: "error", re: retryLookup2.id, code: "not_found_or_denied", fatal: false });
    assert.equal(lastRenderProps.existingStop.stage, "pending");
    assert.equal(lastRenderProps.existingStop.message, "Could not read stop result; access denied or unavailable.");
    assert.equal(client.existingStopTimers.size, 0);

    // 7. Stop states are dropped when another person signs in.
    assert.equal(client.existingStops.size, 1);
    deliver({
      ...helloMsg,
      actor: { principal: "other-owner", display: "other", class: "browser" },
    });
    assert.equal(client.existingStops.size, 0);
    assert.equal(lastRenderProps.existingStop, null);

    // 8. Rendered Confirm button is connected to onExistingStop.confirm.
    const { RosterRenderer } = await import("../web/mc-roster/src/render.ts");
    const domRoot = stubEl();
    const realRenderer = new RosterRenderer(domRoot, null);
    realRenderer.view = "roster";
    let confirmedFromBtn = 0;
    client.store.wsOpen = true;
    client.store.selectedNode = "n1";
    client.store.nodes.set("n1", { node: "n1", host: "h1", status: "healthy", executor_live: true, capabilities: ["pane_view"] });
    client.store.subs.set("fleet", { synced: true, active: true });
    const renderStore = new RosterStore();
    renderStore.wsOpen = true;
    renderStore.read_scope = { kind: "owner" };
    renderStore.capabilities = ["observe", "commands", "pane_view", "executor"];
    renderStore.selectedNode = "n1";
    renderStore.subs.set("fleet", { synced: true, active: true });
    renderStore.subs.set("executor:n1", { synced: true, active: true });
    renderStore.selectedExecutorSub = "executor:n1";
    renderStore.executors.set("n1", { available: { state: "ok" }, sessions: [] });
    renderStore.nodes.set("n1", {
      node: "n1",
      host: "h1",
      status: "healthy",
      executor_live: true,
      capabilities: ["pane_view"],
      exchanges: [],
      endpoints: [{
        descriptor: {
          id: "s1@n1",
          node: "n1",
          address: "s1@n1",
          kind: "instance",
          status: "registered",
          harness: "claude",
          activity: { kind: "working", observed_at: 1000 },
          process_liveness: { state: "live", pid: 42, start_time: "100", shared_pid_count: 1, activity_state: "working" },
        },
      }],
    });
    realRenderer.render(renderStore, 1000, {
      ...lastRenderProps,
      view: "roster",
      onTogglePane: () => {},
      treeSelection: endpointSelection("n1", "s1@n1"),
      paneNodes: new Set(["n1"]),
      pane: { snapshot: undefined, unavailable: false },
      existingPanePolicy: {
        key: "existing:n1:s1",
        node: "n1",
        session_id: "s1",
        enabled: true,
        all_enabled: true,
        session_override: null,
        unlocked_by: null,
      },
      existingStop: {
        stage: "confirm",
        message: "Confirm stopping agent?",
        confirm: {
          session_id: "s1",
          pid: 42,
          start_time: "100",
          expires_at: 999999,
          token: "tok-btn",
          reason: "work_in_progress",
          pane_will_close: false,
        },
      },
      onExistingStop: {
        ...lastRenderProps.onExistingStop,
        confirm: () => { confirmedFromBtn++; },
      },
    });
  const confirmBtn = findByAttr(domRoot, "data-existing-stop-confirm");
  assert.ok(confirmBtn !== null);
  confirmBtn.click();
  assert.equal(confirmedFromBtn, 1);
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDoc;
    globalThis.location = prevLocation;
    globalThis.history = prevHistory;
    globalThis.WebSocket = prevWs;
    globalThis.HTMLElement = prevHtmlEl;
    globalThis.Element = prevEl;
  }
});

test("protocol.ts without existing-pane-protocol rejects existing_pane_* frames as unknown types (mc-next isolation)", () => {
  const out = execFileSync(
    process.execPath,
    [
      "--experimental-strip-types",
      "--input-type=module",
      "-e",
      `import assert from "node:assert/strict";
       import { DecodeError, decodeServerMessage } from "./web/mc-roster/src/protocol.ts";
       for (const msg of [
         { v: 1, type: "existing_pane_view", re: 1, node: "n1", session_id: "s1", text: "", truncated: false, unlocked_by: "this_session" },
         { v: 1, type: "existing_pane_policy", re: 2, node: "n1", session_id: null, enabled: false, all_enabled: false, session_override: null, unlocked_by: null },
         { v: 1, type: "existing_pane_stop_result", re: 3, node: "n1", status: "stopped", request_id: "r1", session_id: "s1", reason: null, pane_closed: false, confirm: null },
       ]) {
         assert.throws(() => decodeServerMessage(JSON.stringify(msg)), DecodeError);
       }
       console.log("ok");`,
    ],
    { cwd: repoRoot, encoding: "utf8" },
  );
  assert.equal(out.trim(), "ok");
});
