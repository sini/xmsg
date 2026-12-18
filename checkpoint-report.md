# Hot recovery / changed physical ceiling: precise UNVERIFIED probe recipe

This is a source-derived construction hypothesis for the scoped reviewer, **not an executed recovery result and not a production repair**. Current pushed source remains 4b4a32dc12ece60b06ff207ae7191785d460a43b. The completed child fixture has synced_hot_header=false and does not prove this scenario.

Pinned source: libsqlite3-sys-0.38.2/sqlite3/sqlite3.c, SQLite 3.53.2, SHA-256 0a409f1633283fa31a9126b11fbfd64a1991c5d30defad07e5745d4667f5e23d.

- :61213–61228 readJournalHdr checks8-byte magic and reads original database page count from header offset16.
- :62461 pager_playback calls readJournalHdr with mxPg output.
- :62502–62511 pager_playback calls pager_truncate(mxPg) on the first header, assigns dbSize=mxPg and raises mxPgno if lower.
- :62260–62290 pager_truncate computes newSize=page_size*nPage; when disk file is smaller by at least a page, it writes a zero page at newSize-page_size, extending the main file. This is not only a shrink operation.
- :61892 onward pager_playback_one_page reads page records/checksums from jfd and restores valid pages to the main fd; DELETE-mode pager_end_transaction at:61646 onward closes/deletes the journal. This supports J not growing during playback but does not cap restored mxPg against a new configuration.
- Store source:386–397 checks current DB/journal lengths; :398 opens SQLite, :403 executes initial pragmas, :404 sets max_page_count and :412 participates in effective-value checking. SQLite can recover before that new ceiling is imposed.

Minimal bounded valid-state reduction to execute next, if commissioned:

1. Use the existing test-only lower-limit constructor with two configured nodes, max_pages128. This models production N=2,D=128MiB scaled by1/256: test D_old=524288. Seed approximately300 valid bounded events for one node in two pages (first200, then100), plus snapshot. Check main file has **more than96 and at most128 pages**. The exact observed count must come from the engine; if this seed misses the interval, adjust only the finite event count within the cap and report it.
2. Call Store::deny on that node to purge its rows/control normally, leaving the physical file and free-list pages intact. Valid configured inventory still contains two nodes; the on-disk source state is produced by ordinary Store writes. Record original file length/page count and original cursor/cache state.
3. On the one owned connection, BEGIN IMMEDIATE; PRAGMA incremental_vacuum(64). Before COMMIT, read the generated fresh rollback journal with the existing J_old bound. Capture its complete bounded bytes and its actual original-page-count, sector-size and page-size header fields. SpillOFF/no attach means one header, whole4096+8-byte records; assert (len-sector)%4104==0 and derive nRec from that actual length. Record original_pages>96. Then COMMIT and close the connection. Assert the compacted main file is at most96pages; no more than64 pages were removed in this transaction.
4. Construct an explicitly labeled **synthetic valid synced-hot-journal crash state**, rather than claiming an observed process crash at that sync point: restore the captured engine-generated journal with private0600 ownership, changing ONLY bytes0..8 to SQLite journal magic and bytes8..12 to actual big-endian nRec. Keep its actual checksum seed, original-page-count, page-size/sector fields, original page records and checksums unchanged. These first12 bytes are what syncJournal writes before main-file modification; the compacted main file already has its post-transaction state, representing a crash after main-file commit writes/truncate and before journal deletion. No VFS or production fault switch is needed. State synthesis must be recorded honestly and must assert header/record consistency; do not use arbitrary corrupt page bytes as the experiment.
5. A same-ceiling positive arm uses a separately regenerated/copy-equivalent state under128pages. Open one pinned SQLite connection on that private fixture and query page_count plus original cursor/cache state before running any maintenance, proving original mxPg and state were actually restored. Close it before the next arm. This is an engine positive control, not a Store readiness claim: Store::open_limits itself runs incremental_vacuum(64) before returning and could recompact the recovered file, hiding the restoration from a final file-length sample. Do not use a post-Store-open compacted length as the positive control. Only one connection may be open at a time; no production extra connection or VFS is needed. Merely placing magic bytes without accepted original-state recovery is not a positive control.
6. In the reduced-ceiling arm configure one node and max_pages96. This matches production N=1,D=96MiB at the same1/256 scale. Before open, assert both **current DB length<=96*4096=393216** and **journal length<=96*4104+131072=525056**, with owner/mode/type checks passing. Thus current admission guards genuinely pass. Invoke Store::open_limits, then inspect the actual main-file length even if it returns Storage when the later max_page_count equality check fails.
7. Finding exists only if the engine physically restores original_pages>96 and main-file length becomes>393216 after those prechecks passed. Quote exact before/after counts, result class, header fields, journal bytes/bound and positive-arm restored state. If not reproduced, record the actual rejection/no-growth and revisit the premise. Do not weaken D or add a speculative guard.

No step above has been executed in this supplement. Parent/finish controller was notified before any repair. The bounded precommit child fixture, before-error/rollback samples, normal same-ceiling reopen state and J derivation remain valid independent evidence; they do not resolve this new-D main-file extension hypothesis.

---

# Supplement completion / scoped-review handoff

Final pushed source checkpoint remains **4b4a32dc12ece60b06ff207ae7191785d460a43b**. API/policy/schema unchanged. No tracked changes during selected proof; only this report is untracked.

Selected instrument-debug producer finished **exit0**, producer marker0, tool session80344 exit0. `supplement-selected/results.json` has exactly **5 executed results**: fresh baseline plus2 RED101/restored GREEN0 pairs. Fresh/cached artifact refusal/positive controls and forced-concurrency isolation passed. Exact final line `enrollment-source-partial:2`. Evidence `.artifacts/dtxj-collector-store/supplement-selected/` includes results.json, cached-artifact-control.json, forced-concurrency-isolation.json and all per-arm compiler/nonce/runtime logs; summary `supplement-selected.log`, marker `supplement-selected.exit`. Full77-cell source execution remains controller-owned.

| Case | Actual intended runtime RED | RED source SHA-256 | Restored |
|---|---|---|---|
| journal-admission | `oversized journal accepted` | `23c34a514fb0710f1907789326586989a08e11c46bda7d57ed2748ecf347c0df` | GREEN0 |
| journal-error-abort | `error resumed live transaction` | `343c66c04e3e16df9816fa2af382191230a5fa3be0cfdea30d9ee3b0bc893661` | GREEN0 |

Both are production-source faults: omit preopen journal admission, and skip rollback after a failed statement. Neither a test-body mutation, timeout nor compiler error is counted as a kill. The remaining new C09 cells have exact source edits, live ordinary positive/negative controls and passing preflight; no local runtime kill is claimed for unexecuted cells. Inherited agent.rs was not edited in this worktree.

## Additional source-derived concern for scoped review (UNVERIFIED runtime)

The new error/restart observations establish bounded journal lengths before failures, no repeated-transaction journal accumulation, connection refusal after rollback denial, and original-state recovery with the same physical ceiling. The qualified child fixture is precommit crash/reopen with unsynced header; it does not establish a synced hot-journal cross-ceiling recovery result.

Pinned `pager_playback` reads original mxPg from the journal header, invokes pager_truncate(mxPg), sets dbSize=mxPg and can raise mxPgno. `pager_playback_one_page` writes restored pages to the main database fd; DELETE-mode pager_end_transaction closes/deletes the journal. Thus journal playback itself does not append journal history. However, original mxPg can potentially exceed a newly smaller D after inventory shrink, even if the current database and journal file lengths individually pass their preopen caps. A legal candidate is a crash after a bounded64-page incremental-vacuum commit has shrunk a database across the new cap threshold but before journal deletion; the old header still describes the larger original size. The new connection's max_page_count guard runs after SQLite can perform recovery. This candidate is **source-derived, not executed as a Rust/SQLite reduction**. No new production change or assumption was silently made. Controller/reviewer was notified to assess whether the old/new-ceiling invariant discharges it or whether a bounded synced-journal fixture and original-page-count admission guard are required. Strict main-file D on reconfiguration/recovery is not claimed proven by the precommit sample.

This is separate from measured journal J, effective pragma equality checks and the completed filesystem-predicate supplement. The scoped reviewer decides final proof closure; no custom VFS, RLIMIT, privileged/live fixture or epoch tombstones were added.

Current source SHA-256:

```text
91b0f2cc4359f561a8e3c1b020449f0a15bba9838c06b82615b3edf785a47be4 src/observe_collector_store.rs
c8e9ab959d026bc2bccac4356f14c1eae9b0a0a7c73012c4af5971fa892ac0bc src/observe_collector_store_tests.rs
6e7336a9a4969485c0dfacc6e2127fddda13f063e815c1d40b4ffc7d89c75b8f tests/dtxj_collector_store_mutants.json
f244df0a2ce79a1df943ba02e08c456980b0ee43a566430895f1734197b0d497 src/agent.rs
```

---

# Final-proof supplement checkpoint

Pushed HEAD **4b4a32dc12ece60b06ff207ae7191785d460a43b**, branch `dtxj-collector-store`, original base **bb604d30a1b1cb3020bba1d93d53b1acb5ccea6b**. This supersedes the earlier C09/journal gap inventory below. Same Store API, policy and schema. Only production change is extracting `private_file_metadata(&Metadata, expected_uid, cap)`; production private_file calls it with actual geteuid. No runtime UID override, privileged fixture, production flag, VFS, RLIMIT, protocol or dependency was added. `src/agent.rs` remains byte-identical; its source faults exist only in disposable variant copies through the manifest.

## Executed supplement checks

All Nix commands below use `systemd-run --user --scope -q -p MemoryMax=12G nix develop --command`. Owned `CARGO_TARGET_DIR=.artifacts/dtxj-collector-store/target` is passed with env.

- `cargo test --locked --lib observe_collector_store -- --nocapture` — **0**, exact **30 passed; 0 failed; 263 filtered out**. Six new tests include the child fixture routing entry; the child intentionally exits73 and is verified by its parent rather than counted as a separate passing test. Log `supplement-focused.log`.
- `cargo test --locked --test agent_sock test_ensure_secure_socket_dir_permissions_and_ownership -- --exact --nocapture` — **0**, exact **1 passed; 0 failed; 10 filtered out**. Log `supplement-inherited.log`.
- `cargo clippy --locked --all-targets -- -D warnings` — **0**. Log `supplement-clippy.log`.
- `cargo fmt -- --check` — **0**. Log `supplement-fmt.log`.
- `python3 tests/enroll_mutants.py --cases tests/dtxj_collector_store_mutants.json --evidence .artifacts/dtxj-collector-store/supplement-preflight --preflight` — **0**, exact `enrollment-source-preflight:77`. Log `supplement-preflight.log`.
- Scoped diff to src/agent.rs is empty; existing treefmt hook passed; commit pushed. These checks do not claim Darwin, actual Rust1.88, full CI or final combined source-cell execution.

All log names above are under `.artifacts/dtxj-collector-store/`.

## C09 independent/structural inventory

New focused tests use real filesystem Metadata. Actual expected UID is a positive control; alternate expected UID is an unprivileged negative control. Production caller always uses actual geteuid. A regular file mode0700 isolates inherited directory-type validation from its UID/mode checks; a directory mode0600 with a nonbinding test-only metadata length cap isolates private-file type validation. File0600/exact-length100 acceptance, UID mismatch, 0644 mode and too-small length-cap negatives are independent assertions. The real Store accepts0700 then rejects01700 while the inherited helper's ordinary0777-mode check accepts that sticky-directory control.

| Source cell | Production predicate / focused assertion |
|---|---|
| directory-special-mode | Store exact directory07777 mode; `state directory special mode accepted` |
| inherited-directory-mode | Existing secure-directory ordinary mode; `inherited directory mode accepted` |
| inherited-directory-owner | Existing secure-directory UID comparison; `inherited directory owner mismatch accepted` |
| inherited-directory-type | Existing secure-directory !is_dir; `inherited directory type accepted` |
| private-file-owner | Metadata UID comparison; `private file owner mismatch accepted` |
| private-file-type | Metadata !is_file; `private file type accepted` |
| journal-admission | Independent preopen private_file(journal,J,false) call; `oversized journal accepted` |
| journal-error-abort | Stop/rollback after error; `error resumed live transaction` |

Existing database-mode and database-length cells retain identical production predicates but now execute the focused real-Metadata test, avoiding incidental rejection by later filesystem/SQLite layers. Store's ordinary directory-mode bits overlap the inherited helper; the special bits are independent. Existing final symlink flags remain explicit structural redundancies with !is_dir/!is_file on the same symlink_metadata; no nonexistent isolated symlink kill is claimed. The eight new cells increase Store manifest69→77. This table records implemented assertions/source faults, not completed runtime source kills; final union executes all77 once.

## Journal observations and limits

Pinned engine is SQLite3.53.2. Test ceiling max_pages128 gives D=524288 and J=128*4104+131072=656384. The original successful end-of-write sample remains304208, db_before311296. The supplement adds observations before failure/rollback and after a bounded child crash:

```text
journal-error engine=3.53.2 deny_rollback=false before_failure_lengths=[12824, 12824, 12824, 12824, 12824, 12824] bound=656384 observation=authorizer_barrier
```

```text
journal-crash engine=3.53.2 child_pid=1489605 exit=73 journal_length=308312 bound=656384 synced_hot_header=false observation=post_child_exit_preopen
```

```text
journal-error engine=3.53.2 deny_rollback=true before_failure_lengths=[12824, 12824] bound=656384 observation=authorizer_barrier
```

Authorizer barrier denies cursor UPDATE after event insertion and samples the rollback journal immediately before denial, then again before ROLLBACK. Three independent aborted transactions yield six equal12824-byte samples, proving no cumulative journal growth across retries. The rollback-denied arm yields two equal12824-byte samples, closes/refuses the connection, then reopens with original cursor,200 original events and startup history hidden. The callback context outlives the connection even on test failure, and no panic crosses FFI.

A current_exe test-only child opens the same private fixture after the parent closes its connection, starts BEGIN IMMEDIATE, deletes original events and changes cursor/snapshot without COMMIT, writes a length marker and calls _exit(73). The parent captures its child PID, polls only that child under a20-second deadline, and has bounded kill/reap cleanup. It observes the left-behind journal before reopening, checks exact producer length and J bound, reads only8 header bytes, then reopens Store and verifies original cursor,200 events,one snapshot and history_hidden=true. The reported `synced_hot_header=false` is explicit: this is an **uncommitted precommit crash/reopen fixture**, not a synced hot-journal or mid-commit crash test.

What remains source-derived: pinned pager original-page dedupe and spillOFF prevent normal journal recycling/new headers; error-abort closes any failed write path before another statement can repeat an unmarked page; page records are4096+8 bytes, bounded sector/header/rounding reserve131072; commit newHdr=0; temp_storeMEMORY keeps statement subjournals off disk; recovery does not append new history journal records. These targeted samples and source derivation are not an all-write VFS trace, forced IO/power-loss simulation, or Darwin measurement. The scoped reviewer/controller decides final contract closure using final-union and platform evidence. No custom VFS or production fault framework is claimed.

## Selected instrument debug (pending)

Only two selected cases run to debug the new independent journal admission and FFI error-abort instruments: `journal-admission`, `journal-error-abort`. No whole77-cell campaign was launched. Outer timeout1800, producer PID **1493112**, tool session80344. Progress `supplement-selected.log`, evidence `supplement-selected/`, producer conclusion `supplement-selected.exit`, all under `.artifacts/dtxj-collector-store/`. Status at this checkpoint: running, no source kills claimed yet.

## Supplement frozen source SHA-256

```text
91b0f2cc4359f561a8e3c1b020449f0a15bba9838c06b82615b3edf785a47be4 src/observe_collector_store.rs
c8e9ab959d026bc2bccac4356f14c1eae9b0a0a7c73012c4af5971fa892ac0bc src/observe_collector_store_tests.rs
6e7336a9a4969485c0dfacc6e2127fddda13f063e815c1d40b4ffc7d89c75b8f tests/dtxj_collector_store_mutants.json
f244df0a2ce79a1df943ba02e08c456980b0ee43a566430895f1734197b0d497 src/agent.rs
```

---

# Completed local Store handoff

Repository **xmsg**, branch **dtxj-collector-store**, base **bb604d30a1b1cb3020bba1d93d53b1acb5ccea6b**, pushed head **ff80dad9d5730cea317eefc38b217946a7d146cc**. Only the three assigned tracked files changed; API unchanged. Working tree has only this untracked report. No extra epoch tombstones, live service, credentials, deployment or tracker changes.

The last five affected pairs completed with producer marker **0** and actual tool-session exit **0**. `mutants-final-five/results.json` records 11 executed results: one fresh baseline plus five RED101/restored GREEN0 pairs, including artifact hashes, production hashes and executed nonces. Cached-artifact refusal/positive control and forced-concurrency isolation passed. Final progress line: `enrollment-source-partial:5`. This is deliberately a selected local proof, not the controller's full final union gate.

Final five evidence: `.artifacts/dtxj-collector-store/mutants-final-five/` (`results.json`, cached-artifact-control.json, forced-concurrency-isolation.json, per-arm build/nonce/runtime logs). Summary `.artifacts/dtxj-collector-store/mutants-final-five.log`, producer marker `.artifacts/dtxj-collector-store/mutants-final-five.exit` (**0**). Captured producer PID was 1240845, now completed. No further production edits are authorized before scoped review.

Local ordinary checks remain **24 focused passed / 0 failed / 263 filtered**, strict `cargo clippy --locked --all-targets -- -D warnings` exit **0**, `cargo fmt -- --check` exit **0**, final 69-cell source preflight exit **0**. Exact capped commands and the immutable source hashes appear below. No full CI, Darwin, actual Rust 1.88, site/link, or combined landing-head gate is claimed by this lane.

## Actual affected-pair observations

Seven earlier pairs completed before a deliberately refused wrong-assertion attempt; they are preserved in `mutants-fixed/` and `wrong-assertion-nonkill.json`. The last five now have a successful complete producer and `results.json`. Production/test sources are identical across both phases; the only manifest correction replaced the bad byte-eviction fingerprint NULL with zeroblob(32). The wrong assertion is **NONKILL**, excluded from successful totals. The older 13-pair campaign was explicitly interrupted on superseded production, exit143, and is also excluded from this affected-source tally.

| Case | Actual runtime RED line | Restored |
|---|---|---|
| byte-retention | `logical eviction refused safe ingest` | GREEN0 |
| removed-inventory-events | `assertion `left == right` failed: removed inventory events persisted keep_old=false` | GREEN0 |
| removed-inventory-snapshot | `assertion `left == right` failed: removed inventory snapshot persisted keep_old=false` | GREEN0 |
| snapshot-byte-accounting | `snapshot bytes omitted from budget` | GREEN0 |
| snapshot-receipt-replay | `assertion `left == right` failed: snapshot replay refreshed receipt` | GREEN0 |
| snapshot-watermark-ttl | `expired future snapshot replay resurrected cache` | GREEN0 |
| stored-inventory-cap | `oversized stored inventory accepted` | GREEN0 |
| snapshot-watermark-byte-eviction | `assertion `left == right` failed: byte eviction forgot snapshot first receipt` | GREEN0 |
| snapshot-watermark-denial | `assertion `left == right` failed: denial retained snapshot watermark` | GREEN0 |
| snapshot-control-accounting | `snapshot control bytes omitted from budget` | GREEN0 |
| snapshot-control-ceiling | `snapshot control bytes omitted from budget` | GREEN0 |
| snapshot-fingerprint-capture | `new observation reused expired watermark` | GREEN0 |

Exact production source faults are the selected cases' `edits` in `tests/dtxj_collector_store_mutants.json`; no test body, bypass flag, compiler error or timeout is counted as a source kill. The successful final-five RED production hashes are:

```text
63be62cb8d399cc7ddaefda9584f94f3590825a0d2df7fa07e15d4f560a7efbf snapshot-watermark-byte-eviction
b657433e75886ac85731d75a620798e21e5517f46f1c04230df7beb687ccf6ce snapshot-watermark-denial
275613f6ad6cab6a5ee7c6a8923d6ddd825d12b5995f587daf4b6ffe94623918 snapshot-control-accounting
452f42b8250315c1e83369f4b17bdc76c12158b8a9530efeae7762c10e093b5b snapshot-control-ceiling
11de34616fea37e84192109ac1194689a1b388c3772398c8aec8fbdc2fcd1a8d snapshot-fingerprint-capture
```

## Explicit C09 proof inventory and gaps

This table does not promote inherited test names or source reading into new runtime mutant measurements.

| Predicate | Existing evidence / structural relationship | Remaining proof |
|---|---|---|
| Final state-directory 0700 ordinary permission bits | Store ordinary 0755 negative passed; inherited secure-directory helper also checks 0777 mode. Store independently checks 07777 mode, so helper's ordinary-mode check is redundant at this call site. | No directory-mode source cell in the 69 manifest. The Store check's sticky/setgid/special-bit rejection is independent and lacks a targeted negative/cell. |
| Directory UID | Delegated to `agent::ensure_secure_socket_dir`; existing `tests/agent_sock.rs::test_ensure_secure_socket_dir_permissions_and_ownership` checks wrong expected UID on a real owned fixture. This inherited test was found by source search, not run by this lane. | No fresh inherited-helper source fault/runtime pair in these 69 cells. |
| Directory final symlink | Secure-directory helper uses symlink_metadata and rejects symlink and !is_dir; existing agent_sock test includes final symlink. | Explicit symlink predicate is structurally redundant with !is_dir on the same nofollow metadata; no isolated symlink kill is invented. |
| Directory substitution | Helper requires !is_dir false; child-file open additionally rejects a non-directory parent. | No new Store substitution source cell; ordinary inherited helper coverage must be assessed independently. |
| Private file regular type | private_file checks !is_file; Store ordinary database-directory substitution and symlink negatives pass. OpenOptions/SQLite also reject ordinary non-file substitutions. | No isolated regular-file-check source cell; explicit is_symlink is structurally redundant with !is_file on nofollow metadata. Do not infer an isolated type kill from the ordinary rejection. |
| Private file UID | New private_file compares metadata UID to geteuid independently of mode/type. | Not independently measured by this lane. No foreign-owned 0600 fixture was manufactured. A narrow expected-UID helper seam or a privileged fixture would be needed for a discriminating comparison test; no bypass should be added. |
| Private file exact0600 | `database-mode` cell exists; ordinary 0644 negative passes. Shared helper applies to database and journal. | No separate journal-mode cell is required for the identical shared predicate unless its call-site admission is changed. |
| Database length | `database-length` cell exists, oversized valid database negative passes; physical cap cell also exists. | Full final-union execution still pending controller. |
| Journal admission/length | Same private_file length predicate receives separately computed journal J; ordinary oversized journal negative passes. | Journal's preopen admission call is independent of database call and lacks its own source cell in the current69. |
| O_NOFOLLOW/file open | Pre/post symlink_metadata and regular-file checks already refuse stable final-path symlinks; O_NOFOLLOW adds an open-time guard. | No forced pathname replacement race was claimed. Stable-path redundancy must not be called a race proof. |
| Secure delete/compaction | Actual source cells and positive-canary deletion/strict file shrink tests exist. | Final-union and Darwin measurements remain controller-owned. |

## Journal bound: existing evidence and small remaining probe

Pinned engine source derivation and effective guard assertions are documented below. The normal end-of-write journal sample is **304208** under the **656384** test bound, with max_pages128 and db_before311296. SpillOFF, per-original-page journaling, fixed sector rounding and commit with newHdr=0 support monotonic normal-journal length until commit; no custom VFS/all-write trace is claimed or required by the clarified ruling.

Actual current error/restart tests:

- `transaction_failure_and_replay_never_refresh_or_split`: a SQLite trigger aborts cursor update after event insertion; checks cursor unchanged, page rolled back and autocommit restored. It does not sample the journal before abort.
- `engine_settings_journal_peak_full_abort_and_compaction`: actual SQLITE_FULL under the lowered physical cap; checks no cursor advance, file ceiling and subsequent bounded delete/commit/compaction. Its journal sample is from the later controlled successful delete transaction, not the failed FULL transaction.
- `rollback_failure_closes_connection_and_restart_revalidates`: SQLite authorizer denies ROLLBACK after a forced statement error; connection is dropped, reopen restores old cursor and keeps history hidden. No before-failure journal sample is recorded.
- Scope/denial purge-failure tests check masking and restart hiding. They do not measure journal peak or force hot-journal recovery.

Remaining small ordinary probe: on the same owned connection, use a test-only SQLite authorizer barrier at the cursor UPDATE or outer ROLLBACK (as the existing rollback-failure test already does). After a bounded dirty page batch, record journal length immediately before returning DENY/trigger failure, assert 0<length<=J, then prove the transaction aborts, cannot continue writing after rollback failure, and a normal retry/reopen has original cursor/page state without cumulative journal growth. This requires no production VFS or RLIMIT feature. If the reviewer specifically needs hot-journal replay, current restart tests are normal error-close recovery, not a forced process crash; that path remains unmeasured here and must be covered by an additional bounded fixture/source derivation rather than asserted from these tests.

Controller owns scoped fix review, any concrete missing proof requests, all69 source cells on the final union, both-platform evidence and durable private archival. These ignored receipts/report are not yet committed durable evidence; run the required planted-control secret scan before archival.

---

# Manifest isolation update

Current pushed HEAD is `ff80dad9d5730cea317eefc38b217946a7d146cc`. Production and ordinary tests are unchanged from 54487f6; only the byte-eviction mutant now overwrites the snapshot fingerprint with `zeroblob(32)` instead of NULL, preserving its 32 accounted bytes while losing replay identity.

The initial affected campaign exited **1** after seven complete RED101/restored GREEN0 pairs. Its NULL fingerprint fault hit `snapshot control bytes omitted from budget` rather than the intended `byte eviction forgot snapshot first receipt`; the runner correctly refused that attempt as a kill. `.artifacts/dtxj-collector-store/wrong-assertion-nonkill.json` records the failure and seven completed pairs; raw logs remain under `mutants-fixed/`.

The remaining five cases now run on ff80dad with fresh baseline, cached-artifact refusal/positive and forced-concurrency controls. Captured timeout PID **1240845**, outer timeout 3600, tool session 66684, progress `.artifacts/dtxj-collector-store/mutants-final-five.log`, evidence `mutants-final-five/`, producer status marker `mutants-final-five.exit`. Status: pending. Cases: snapshot-watermark-byte-eviction, snapshot-watermark-denial, snapshot-control-accounting, snapshot-control-ceiling, snapshot-fingerprint-capture. No tracked edits during this run. Corrected 69-cell preflight exited 0.

Corrected manifest SHA-256: `a6825c48d04a5285aa2ffbefb5164acd78de3676bb175877faebeab36d6bd0fa`. Source/test hashes remain the fixed checkpoint values below. All 69 cells on the final combined tree remain controller-owned.

---

# Fixed checkpoint update (supersedes implementation details below)

Pushed fixed HEAD: `54487f656e00921ec1f64976604f29cad62d85cb`; same base and branch. API unchanged. Local current-source checks: 24 focused tests passed (0 failed, 263 filtered out), strict Clippy all targets exit 0, fmt exit 0, source preflight 69 cells exit 0. Current logs are `.artifacts/dtxj-collector-store/focused-fixed.log`, `clippy-fixed.log`, `fmt-fixed.log`, `preflight-fixed.log`.

The old 60-cell campaign was explicitly cancelled by the controller after the two new defects were measured. Captured PID 805107 was verified as the launched timeout with matching process group, then TERM was delivered only to that PID. Tool session 23866 actually exited **143**; frozen source hashes were checked before any edits. `.artifacts/dtxj-collector-store/interrupted-old-campaign.json` records 13 completed RED101/restored GREEN0 pairs and the old hashes. Those are developmental receipts on superseded source, not final closure. Both generic artifact controls passed on that old campaign.

Before the fixes, actual Store tests produced **101**, 19 passed/2 failed, exact runtime lines `expired future snapshot replay resurrected cache` and `removed inventory events persisted keep_old=false`. This upgrades the review's SQL-selection reduction to a Rust/Store restart reproduction. Log `.artifacts/dtxj-collector-store/new-oracles-red.log`.

The fixed snapshot stores one 32-byte SHA-256 fingerprint of the complete bounded typed snapshot JSON plus its first receipt/base. Blob TTL/byte eviction clears only the snapshot blob. Identical snapshots reuse the saved receipt/base after eviction/restart and cannot renew TTL; changed JSON, including changed observed_at, establishes a new capture and receipt/base. Scope change and denial purge the fingerprint/receipt/base together with cached history. Controls remain non-rendered, masked with all history, and included in accounted bytes; a strict final byte guard rolls back if controls cannot fit a lowered test budget. No archive or per-epoch tombstone was added.

Startup reads at most 65 persisted node names before inserting the current inventory, refuses a 65th row as unsupported prototype/corrupt state, and deletes each omitted node's events and node/snapshot/control row in its own guarded transaction. It then inserts current configured nodes. Positive all-64-nodes replacement, removed-node expiry/restart, snapshot watermark expiry/restart, scope/denial reset, blob byte eviction and control-byte accounting all pass. No physical keyset repair/migration framework was added. The new first-release schema requires snapshot_fingerprint; unreleased earlier schemas fail closed rather than being migrated.

Only the 12 affected local source pairs now run, with fresh artifact controls, under the same 12 GiB Nix scope, outer timeout 3600 seconds, captured timeout PID **1165932**, tool session **72572**. Logs `.artifacts/dtxj-collector-store/mutants-fixed.log`, evidence directory `mutants-fixed/`, captured PID marker `mutants-fixed.pid`, producer conclusion marker `mutants-fixed.exit`. Status at this update: running; no completed total is claimed. Controller owns all 69 store cells on the final combined immutable union tree.

Current SHA-256 receipts:

```text
b43bd4137c1c0224848a4ef709e6907da2c4b7fd8e226f765d08deec63ba831b src/observe_collector_store.rs
bf9226de10497de82247c334a2a9c74ff25ec8be6b793e679c9eed87647a1b14 src/observe_collector_store_tests.rs
7177a0507e70e71d8c843e96e90788ec2f226c70b631723c4d18b0f23e26292a tests/dtxj_collector_store_mutants.json
```

---

# Collector storage checkpoint

Status: implementation/checkpoint ready for independent review; mutation campaign RUNNING, not a completed gate. This untracked report is for the controller and is not a public repository deliverable.

Repository: xmsg. Branch: `dtxj-collector-store`. Base: `bb604d30a1b1cb3020bba1d93d53b1acb5ccea6b`. Pushed checkpoint HEAD: `b8afa6392ad4b05eb45e4acd1da9f8ced126a87b`. Earlier API checkpoint: `1975e121f4715e314a389c0314b65a335086a185`.

Owned tracked files are only `src/observe_collector_store.rs`, `src/observe_collector_store_tests.rs`, `tests/dtxj_collector_store_mutants.json`. No tracked edits are being made while the campaign runs.

## Frozen API

`EpochClock = Arc<dyn Fn() -> i64 + Send + Sync>`.

- `NodePolicy { node: String, labels: bool, supported: bool }`
- `Cursor { epoch: Option<String>, scope: Option<String>, next: i64 }`, default explicit zero.
- `Store::open(&Path, Vec<NodePolicy>, EpochClock) -> Result<Store, StoreError>`
- `Store::cursor(&str) -> Result<Cursor, StoreError>`
- `Store::ingest_page(&str, &Cursor, ExportPage) -> Result<CommitOutcome, StoreError>`
- `Store::ingest_snapshot(&str, ExportSnapshot) -> Result<CommitOutcome, StoreError>`
- `Store::deny(&str)`, `unavailable(&str, UnavailableKind)`, `maintain()` each return `Result<(), StoreError>`.
- `Store::view(Option<&str>, usize) -> Result<Vec<NodeView>, StoreError>` is read-only and filters TTL independently; invoke `maintain` on the idle timer. Open and successful ingest maintain logically as well.
- `CommitOutcome { cursor: Cursor, inserted: usize, scope_changed: bool, epoch_changed: bool }`
- `NodeView { history_hidden: bool, node: String, status: NodeStatus, events: Vec<CachedEvent>, latest_snapshot: Option<CachedSnapshot>, cursor: Option<Cursor>, gaps: Vec<ExportGap>, truncated: bool, backfill: bool }`
- `CachedEvent { epoch: String, event: ExportEvent, received_at: i64, source_age_seconds: i64, receipt_age_seconds: i64 }`
- `CachedSnapshot { snapshot: ExportSnapshot, received_at: i64, source_age_seconds: i64, receipt_age_seconds: i64 }`
- Source ages use source observation time; source_at itself remains in the DTO independently.
- `NodeStatus`: `HiddenPendingRevalidation`, `Healthy`, `Stale`, `Denied`, `Unsupported`, `StorageFull`.
- `UnavailableKind`: `Unreachable`, `Timeout`, `Malformed`, `RateLimited`, `StorageFull`.
- `StoreError`: `Invalid`, `Node`, `UnsafePath`, `Storage`, `Full`, `Cursor`; messages are fixed classes.

Every hidden view has empty events/gaps, no snapshot/cursor, false truncation/backfill. The history mask is orthogonal to availability. Startup masks all nodes; valid current-scope page/snapshot commit unmasks. Transient unavailability retains stale visible data only after validation in this process. Denial and scope change mask before SQL; failed purges keep the mask.

## Executed local checks

Working directory: this worktree. Normal target is owned `.artifacts/dtxj-collector-store/target`.

1. `systemd-run --user --scope -q -p MemoryMax=12G nix develop --command env CARGO_TARGET_DIR=.artifacts/dtxj-collector-store/target cargo test --locked --lib observe_collector_store -- --nocapture` — exit **0**, **19 passed; 0 failed; 263 filtered out**. Log `.artifacts/dtxj-collector-store/focused.log`. Final source tests include the authenticated cursor-ahead reset, conflicting replay rejection, and a SQL-row assertion proving idle eviction independently of view TTL filtering.
2. `systemd-run --user --scope -q -p MemoryMax=12G nix develop --command env CARGO_TARGET_DIR=.artifacts/dtxj-collector-store/target cargo clippy --locked --all-targets -- -D warnings` — exit **0**. Log `.artifacts/dtxj-collector-store/clippy.log`.
3. `cargo fmt -- --check` — exit **0**. Log `.artifacts/dtxj-collector-store/fmt.log`.
4. `python3 tests/enroll_mutants.py --cases tests/dtxj_collector_store_mutants.json --evidence .artifacts/dtxj-collector-store/preflight --preflight` — exit **0**, exact output `enrollment-source-preflight:60`. Log `.artifacts/dtxj-collector-store/preflight.log`.
5. Commits' existing ci hook skipped unrelated paths, treefmt passed; both branches pushed successfully. No full suite, Darwin, actual Rust 1.88, site, cloud CI, or landing-head combined mutation union is claimed by these local checks.

## Mutation campaign in flight

Command is a foreground tool session whose shell captured the launched timeout PID and waits for that PID:

```zsh
timeout 10800 zsh -c 'systemd-run --user --scope -q -p MemoryMax=12G nix develop --command python3 tests/enroll_mutants.py --cases tests/dtxj_collector_store_mutants.json --evidence .artifacts/dtxj-collector-store/mutants > .artifacts/dtxj-collector-store/mutants.log 2>&1; result=$?; print -r -- "$result" > .artifacts/dtxj-collector-store/mutants.exit; exit "$result"' &
run_pid=$!
print -r -- "$run_pid" > .artifacts/dtxj-collector-store/mutants.pid
wait "$run_pid"
```

Captured outer timeout PID **805107**, outer timeout **10800 seconds**, tool session **23866**. Marker `.artifacts/dtxj-collector-store/mutants.exit` is producer-written on conclusion; it does not yet exist at report time. Progress `.artifacts/dtxj-collector-store/mutants.log`; sourcepreflight 60 has passed. Variant proofs and exact RED/restored logs will be under `.artifacts/dtxj-collector-store/mutants/`. No completed mutant totals, isolation pass, artifact-refusal pass, or RED assertions are claimed yet. Do not kill by pattern or start a duplicate waiter. These local ignored receipts need controller archival to durable private evidence before closure.

## Storage construction and engine measurement

SQLite source is bundled `libsqlite3-sys 0.38.2`, runtime checked exactly **3.53.2**. Open queries each effective value and refuses a mismatch: `page_size=4096`, `journal_mode=delete`, `synchronous=2` (FULL), `cache_spill=0`, `auto_vacuum=2` (INCREMENTAL), `secure_delete=1`, `temp_store=2` (MEMORY), `max_page_count=<checked configured ceiling>`. Successful focused fixtures passed these runtime equality guards; no separate PRAGMA dump was emitted.

Production physical ceiling is `D = 32 MiB*N + 64 MiB`, page ceiling `D/4096`, journal bound `J <= max_pages*4104 + 131072`. Logical per-node limits remain seven days, 10,000 event rows and 16 MiB accounted metadata, including snapshot and bounded current cursor/gap metadata. Each event accounting includes JSON plus node/epoch/receipt overhead. Test-only private constructor lowers rows, bytes, pages; no CLI/runtime bypass exists.

Exact engine receipt from the final focused run:

```text
sqlite-engine=3.53.2 max_pages=128 db_before=311296 journal_peak=304208 journal_bound=656384
```

The journal measurement is the observed end-of-write journal length during the forced delete transaction, before commit; the test asserts a nonzero positive control, the construction bound, storage-full without cursor movement, database length <= 128*4096, and a strict file-length decrease after bounded incremental compaction. Do not overstate it as an instrumented VFS trace of every write or a Darwin measurement. The effective-guard source audit supplies the commit/rounding assumptions below.

Pinned engine source audit: `pagerAddPageToRollbackJournal` adds exactly 4-byte pgno + page_size bytes + 4-byte checksum (`journalOff += 8 + pageSize`), then marks the page in `pInJournal`. `pager_write` avoids already-journaled original pages. `pagerStress` returns when `SPILLFLAG_OFF` is set, preventing dirty-cache recycling/new journal headers mid-transaction. `MAX_SECTOR_SIZE` is 0x10000; header and rounding reserve is covered by 131072. `syncJournal(...,0)` at commit does not request another header. A failed journal/statement can interrupt marking, so any statement/commit error abandons the transaction immediately; rollback failure drops/refuses the connection. No continuation on an errored transaction, attach, extra connection, nested/savepoint transaction, full VACUUM or extension is used. SQLite's own statement subjournals are forced into memory: `sqlite3BtreeBeginTrans` passes `sqlite3TempInMemory(db)` to `sqlite3PagerBegin`; `openSubJournal` uses an in-memory journal when `subjInMemory` is set. Maintenance uses a transaction per node and bounded `incremental_vacuum(64)` in its own guarded transaction. These are managed file-length bounds, not disk-block or forensic-erasure guarantees. FULL can refuse a batch below logical capacity and visibly sets StorageFull.

## Trusted producer limit and remaining review items

Per controller ruling, authenticated A1 epoch uniqueness is trusted. Do not add unbounded tombstones or reject epoch reuse as a new policy. Dedupe/first-receipt preservation applies to retained keys; conflicting payloads for an existing key refuse. Expired observations cannot resurrect due to `min(observed_at, receipt)` TTL. Unexpired records removed by row/byte eviction may reappear during authorized backfill with their original observation age. Deliberate forgotten-epoch reuse/rewound producer truth is outside the B0 producer-truth guarantee. The controller will document this limit.

Known proof limits: enum/unknown-field closures come from reused strict export DTOs; the individual event 4 KiB guard is additionally constrained by tighter typed string bounds, so no invented independently reachable oversize-event kill is claimed. State-directory owner/symlink/type checks reuse the existing secure-directory helper; private database checks remain independent in this module. Local path tests cover unsafe modes, symlink, type substitution and oversized valid database/journal; a foreign-owned 0600 path is not manufactured by the unprivileged worker. Full closure still needs controller review, surviving actual runtime mutation pairs, combined landing-head checks and Darwin evidence. Feature docs and public PR are controller-owned; this module has not edited docs or CLI.

## Frozen SHA-256 receipts

```text
03366dae738bfed6dda33236244626f7816c5222fb37908c501cce880e6ac3b0 src/observe_collector_store.rs
f84291aea90e75497a2ad73645b1b0d59fa20517cfb0c914caf2023f5c7f352b src/observe_collector_store_tests.rs
07e81e14da71e5bb042cee1d26e78474efb28e8626e3104e0072e61b75071c04 tests/dtxj_collector_store_mutants.json
547af49d9e13af93644ba3bfc05664892a470628ff88e4007d24755d568f9314 tests/enroll_mutants.py
fd6a88728d20411ece715fb48ae529fb5ec73270bc9647b7d96d1672578797ef src/lib.rs
0656099eea6838c9afcf29f42d0254cc2c6a18261b80b2b7c8565fbf5a6bff12 Cargo.toml
43979aa77d2321d5cb7282b77dd06d23de098b845e24e1b8451d167163ae3ae6 Cargo.lock
0a409f1633283fa31a9126b11fbfd64a1991c5d30defad07e5745d4667f5e23d bundled sqlite3.c
```

## Additional independent review probe (not part of frozen 60-cell campaign)

A disposable copy under `.artifacts/dtxj-collector-store/future-snapshot-probe/` adds one test to the copied test source; tracked files remain byte-identical. Command used the owned normal target and the capped nix shell:

`systemd-run --user --scope -q -p MemoryMax=12G nix develop --command env CARGO_TARGET_DIR=/home/sini/Documents/repos/sini/xmsg/.worktrees/dtxj-collector-store/.artifacts/dtxj-collector-store/target cargo test --manifest-path .artifacts/dtxj-collector-store/future-snapshot-probe/Cargo.toml --locked --lib future_snapshot_replay_after_idle_expiry_probe -- --nocapture`

Result **101** (runtime assertion, successful compilation): `expired future snapshot replay resurrected cache`. Source snapshot has observed_at NOW+100 days; first receipt NOW; idle maintenance at NOW+TTL+1 removes it (positive expiry control), then an identical newly accepted response becomes visible with receipt NOW+TTL+1. Exact probe receipt: `probe old_receipt=1800000000 new_receipt=Some(1800604801)`. Log `.artifacts/dtxj-collector-store/future-snapshot-probe.log`. This is reported for a ruling: it may be a fresh authorized snapshot re-observation rather than prohibited unique-record replay, but the future-clock retention requirement needs an explicit interpretation. No fix, tombstone policy or tracked edit has been made. A bounded latest-snapshot fingerprint/first-receipt watermark could preserve replay age past blob expiry if required; future-source-time rejection would change the current acceptance policy. This copy probe does not replace immutable focused/mutation evidence.
