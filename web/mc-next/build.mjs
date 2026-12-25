#!/usr/bin/env node
// Builds the Mission Control preview client (served at /next/) into checked-in, content-hashed assets.
//   node web/mc-next/build.mjs            write assets/mc-next/* and src/mission_control/next_assets.rs
//   node web/mc-next/build.mjs --check    fail if the checked-in output is stale, or two builds differ
//   node web/mc-next/build.mjs --out-dir D  write only the bundle to D (the mutant runs use this)
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const srcDir = path.join(__dirname, "src");
const vendorDir = path.join(__dirname, "vendor/preact");
const assetsDir = path.join(repoRoot, "assets/mc-next");
const rustAssetsPath = path.join(repoRoot, "src/mission_control/next_assets.rs");

// Preact 10.29.8 (MIT), unmodified from the npm tarball; see vendor/preact/README.md.
const VENDOR_SHA256 = {
  "preact.module.js": "c30e721ebfdc6e2ad4c18c14d2dfb82667829c8aec27de1207774e3fc16858a8",
  "hooks.module.js": "a6ee626f2d01570592dd569a792e3f050154aa02890eead8c223fa3ed5aa3d5a",
  "preact-LICENSE": "1fe6958409c8c257a70c587a18b6f7f412b179b456630790d30b2ec9a8e4b7d4",
};

const BANNED_SINK_PATTERNS = [
  /\binnerHTML\b/,
  /\bouterHTML\b/,
  /\binsertAdjacentHTML\b/,
  /\bdangerouslySetInnerHTML\b/,
  /\bdocument\.write\b/,
  /\beval\s*\(/,
  /\bnew\s+Function\b/,
  /javascript:/i,
  /\bcreateContextualFragment\b/,
  /\bsetHTMLUnsafe\b/,
  /\bparseHTMLUnsafe\b/,
  /\bDOMParser\b/,
  /\bsetAttribute\s*\(\s*["'](?:href|src)["']\s*,\s*(?=\S)(?!["'])/,
];

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function checkInputs() {
  for (const [name, want] of Object.entries(VENDOR_SHA256)) {
    const got = sha256(fs.readFileSync(path.join(vendorDir, name)));
    if (got !== want) throw new Error(`vendored ${name} changed: sha256 ${got}, expected ${want}`);
  }
  for (const name of fs.readdirSync(srcDir)) {
    if (!/\.tsx?$/.test(name)) continue;
    const content = fs.readFileSync(path.join(srcDir, name), "utf8");
    for (const pat of BANNED_SINK_PATTERNS) {
      if (pat.test(content)) throw new Error(`Banned DOM/script sink ${pat} found in ${name}`);
    }
  }
}

function esbuild(args) {
  return execFileSync("esbuild", args, { encoding: null, cwd: __dirname });
}

function buildArtifacts() {
  checkInputs();
  const graphOut = esbuild([
    path.join(srcDir, "routes.tsx"), "--jsx-fragment=Fragment", "--bundle", "--format=esm", "--target=es2022", "--minify",
    "--jsx-factory=h", "--legal-comments=none",
  ]);
  const graphName = `mc-next-graph.${sha256(graphOut).slice(0, 12)}.js`;
  const jsOut = esbuild([
    path.join(srcDir, "main.tsx"), "--bundle", "--format=esm", "--target=es2022", "--minify",
    "--jsx-factory=h", "--jsx-fragment=Fragment", "--charset=utf8",
    // Only private client fields and methods, never wire or cross-module names.
    "--mangle-props=^(harnessLive|closeHarnessLive|historyRequest|channelReadingEarlier|requestHistory|cancelHistory|historyLoading|executorRejections|lastServerMessageAtMs|exactReplies|pendingParts|pendingEpoch|authorityLost|liveBefore|historyJumpFailed|retryHistory|pendingBytes|historyRetainedFrom|streamEpoch|selectedNode|selectedDetailSub|requestSessionHistory|maxServerMessageBytes|clientAtServerMs|paneNodes|bindings|watchRequest|historyError|clearChannel|serverAtMs|firstDialAtMs|watchToken|watchHarnessLive|backoffUntil|restrictRetainedReads|readHarness|pageUnknown|projectedReply|pendingAnnouncements|sendDraftUnsettled|applyMessage|lastRealEventAtMs|clearAllForReauth|pendingSendPin|previousTop|resizeObserver|restoringAnchor|underfillFrame|underfillPages|onReaderInput|scrollToAnchor|repinAnchor|fillViewport|recordAnchor|recordSelection|observePending|pendingHistoryRecovery|decisionReviews|removeDecisionReview|commitDecision|probingAdmission|admitted|readmitting|executorRetry|attRejections|subscribeAttention|awaitingAck|useful|executorSubs|pendingSubs|subscriptionLimit|choiceLookupOnReconnect|decideByRequest|unsettledDrafts|confirmedReadScope|helloReadScope|maxClientMessageBytes|harnessLiveTimer|harnessLiveSocket|harnessLiveAttempt|harnessLivePrincipal|settleBatch|settleBatchJob|settleFetch|loseAuthority|suspendReads|hideUnprovenReads|pruneForReadmission|pauseHarnessLive|reconnectSoon|dropProtected|forgetExecutors|closeExecutors|syncExecutors|sessionTarget|receiveSessionAction|choiceCurrent|receiveChoice|stillCurrent|receiveExecutor|sendTargetCurrent|stopSendPolls|reconcileSends|receiveSend|settleHarness|settleHarnessLive|settleSessionHistory|reissueInterruptedOlderReads|resumeAfterOlder|pumpQueued|textReads|decideById|lookupById|reconciled|sendScope|sendById|sendPolls|dataTimer|pumpBatch|watchText|applyItem|confirmUpgradeFailure|reconcile|setSend|clearSends|lookUpSend|pollSend|closeSends|readmit|requestScopedHistory|nextSubSeq|channelByKey|nextGapSeq|initialFleetApplied|announcedBlocked|rememberEndpoints|discardUnavailableRecipientBodies|trimChannel|addChannelRow|recordChannelExchange|recordChannelGap|maybeQueueAnnouncement|controlSession|clearTimer|sendSubscribe|sendUnsubscribe|sendPrepare|sendCommit|sendLookup|scheduleReconnect|dial|allowCommands|maxBytes|tickIntervalMs|onOpen|onMessage|onBinaryFrame|onDecodeError|onClose|nextId|attempt|timer|halted|listeners|queue|inFlight|batch|pump|emit|connect|resetScope|ws|followKey|pinnedRows|restoring|pinAnchor|adjusting|adjustingTop|adjustingFrame|unmounted|onSelection|onScroll|rowForKey|followTop|anchorNow|syncPinnedRows)$",
    `--define:GRAPH_MODULE=${JSON.stringify(`/assets/${graphName}`)}`,
    `--alias:preact=${path.join(vendorDir, "preact.module.js")}`,
    `--alias:preact/hooks=${path.join(vendorDir, "hooks.module.js")}`,
    "--legal-comments=none",
    "--banner:js=/*! Preact 10.29.8 | (c) 2015-present Jason Miller | MIT License */",
  ]);
  const cssOut = esbuild([path.join(srcDir, "mc-next.css"), "--bundle", "--minify"]);
  const jsName = `mc-next.${sha256(jsOut).slice(0, 12)}.js`;
  const cssName = `mc-next.${sha256(cssOut).slice(0, 12)}.css`;
  const rustSrc = `// Generated by web/mc-next/build.mjs. Do not edit by hand.

pub const JS_PATH: &str = "/assets/${jsName}";
pub const GRAPH_PATH: &str = "/assets/${graphName}";
pub const GRAPH_BYTES: &[u8] = include_bytes!("../../assets/mc-next/${graphName}");
pub const CSS_PATH: &str = "/assets/${cssName}";
pub const JS_BYTES: &[u8] = include_bytes!("../../assets/mc-next/${jsName}");
pub const CSS_BYTES: &[u8] = include_bytes!("../../assets/mc-next/${cssName}");
`;
  return { jsOut, cssOut, graphOut, jsName, cssName, graphName, rustSrc };
}

const argv = process.argv.slice(2);
const outDirAt = argv.indexOf("--out-dir");
const built = buildArtifacts();
const { jsOut, cssOut, graphOut, jsName, cssName, graphName, rustSrc } = built;
const files = [[jsName, jsOut], [cssName, cssOut], [graphName, graphOut]];

if (outDirAt >= 0) {
  const dir = path.resolve(argv[outDirAt + 1]);
  fs.mkdirSync(dir, { recursive: true });
  for (const [name, bytes] of files) fs.writeFileSync(path.join(dir, name), bytes);
  console.log(`Built ${jsName}, ${cssName} into ${dir}`);
} else if (argv.includes("--check")) {
  const again = buildArtifacts();
  if (!again.jsOut.equals(jsOut) || !again.cssOut.equals(cssOut) || !again.graphOut.equals(graphOut)) {
    console.error("Not reproducible: two builds of the same source differ");
    process.exit(1);
  }
  const existingFiles = fs.existsSync(assetsDir) ? fs.readdirSync(assetsDir).sort() : [];
  const expectedFiles = files.map(([name]) => name).sort();
  if (JSON.stringify(existingFiles) !== JSON.stringify(expectedFiles)) {
    console.error(`Asset mismatch: expected ${expectedFiles.join(", ")}, got ${existingFiles.join(", ")}`);
    process.exit(1);
  }
  for (const [name, bytes] of files) {
    if (!fs.readFileSync(path.join(assetsDir, name)).equals(bytes)) {
      console.error(`Stale asset: ${name}`);
      process.exit(1);
    }
  }
  if (fs.readFileSync(rustAssetsPath, "utf8") !== rustSrc) {
    console.error(`Stale ${rustAssetsPath}`);
    process.exit(1);
  }
  console.log(`mc-next assets fresh and reproducible (two builds identical): ${jsName}, ${cssName}`);
} else {
  fs.mkdirSync(assetsDir, { recursive: true });
  for (const old of fs.readdirSync(assetsDir)) fs.unlinkSync(path.join(assetsDir, old));
  for (const [name, bytes] of files) fs.writeFileSync(path.join(assetsDir, name), bytes);
  fs.writeFileSync(rustAssetsPath, rustSrc);
  console.log(`Built ${jsName} (${jsOut.length} B), ${cssName} (${cssOut.length} B), ${graphName} (${graphOut.length} B, lazy)`);
}
