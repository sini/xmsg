# Engineering Guide & Internal Architecture Invariants (`AGENTS.md`)

This document records internal engineering invariants, security boundaries, and architecture decision references for agents working on `xmsg`. Public user-facing documentation lives in [README.md](./README.md) and must not reference internal tracker IDs.

## 1. Security & Trust Invariants

- **Same-UID Attribution Boundary (`GT3`, `A15`):**
  All local Unix sockets (`http.sock`, `agent.sock`, `register.sock`) live in `$XDG_RUNTIME_DIR/xmsg/` (mode `0700`, socket mode `0600`) and verify `SO_PEERCRED` (Linux) / `getpeereid` + `LOCAL_PEEREPID` (macOS). Within one UID, process-ancestry caller attribution prevents accidental cross-session or cross-harness misattribution; it does not isolate against deliberate same-UID impersonation.
  - Under the `GT3` same-UID precedent (owner-accepted for `HA9-A.codex` on 2026-11-04), multiple Codex roots sharing a single per-home app-server daemon share that daemon's process ancestry and writer-lock file descriptors. A shell tool inside one root can forge `agent.sock` frames claiming another root or child owned by that same daemon. `--no-daemon` roots have separate owner processes, and all Codex delivery carriers prepend the fixed untrusted-peer-data preamble (`CODEX_UNTRUSTED_PREAMBLE`).
- **No-Symlink & Bounded File Ingestion (`XB1`, `XB2`):**
  Every file-ingestion path that reads harness-controlled or user-writable state (`src/claim.rs`, `src/agy.rs`, `src/codex.rs`) must:
  - Validate UUIDs / subagent IDs (`claim::is_uuid_shaped`, `claim::validate_subagent_id`) before path construction.
  - Walk directory hierarchies via `openat` with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, rejecting symlinks, FIFOs, sockets, and device nodes (`S_ISREG` / `S_ISDIR`), verifying `st_uid == geteuid()`, and bounding line/record reads (`<= 1 MiB` for Codex rollout `session_meta` first line).
- **Root Stamp Hardening (`XH1`) & Codex Runtime Metadata (`HA9-A.codex`):**
  - For Claude and Antigravity, `PreToolUse` hooks never stamp `as_agent` when `agent_id` is absent or equals the parent session ID.
  - For Codex (`src/mcp.rs`, `src/agent.rs`), there is no `PreToolUse` identity hook or stamp flag. `xmsg mcp` extracts `codex_session` (`params._meta.sessionId`), `codex_thread` (`params._meta.threadId`), and `codex_turn` (`params._meta["x-codex-turn-metadata"].turn_id`) exclusively from the top-level JSON-RPC `params._meta` object — never from `params.arguments` — strips any model-supplied `as_agent` when `_meta` is present, and forwards those fields on `agent.sock` for `list`, `send`, `reply`, `replies`, and `inbox`.
  - On the server (`src/agent.rs`), when the caller's ancestry reaches a trusted `--codex-exe` owner first, caller attribution requires valid `codex_session` and `codex_thread` matching an admitted root whose writer lock and continuous `inotify` lease watch are held by that owner. Missing or mismatched metadata fails closed (`NotRecipient`), including for legacy pre-`HA9-A.codex` MCP sidecars (`XC1`).
- **Restricted Codex Delivery Relay (`src/codex_relay.rs`):**
  - Live push into daemon-backed Codex roots connects only to `<H>/app-server-control/app-server-control.sock` under a canonical configured `--codex-home` `<H>` (verifying `0700` parent directory and `0600` socket owned by effective UID), pins the connected Unix socket peer `(pid, starttime)` to the admitted owner `O`, performs a static `initialize`/`initialized` + `thread/loaded/list` check (requiring `P` in `data`), and sends only a typed text-only `turn/start` request (`<= 1 MiB` frame bound, `2 s` handoff deadline), discarding notifications and never answering server callbacks/approvals.
  - Durable handoff tracking (`codex_handoff`: `pending → inflight → accepted | unknown`) ensures at-most-once automatic handoff across concurrent push and hook drains (`SessionStart`, `UserPromptSubmit`, `Stop`). Uncertain post-write timeouts/disconnects transition to `unknown` (`delivery_unknown`) and are never automatically replayed.
- **Systemd Socket Activation & Readiness Protocol (`XF4`, `src/systemd.rs`):**
  - `take_activated_sockets` (`src/systemd.rs`) honours `LISTEN_FDS` / `LISTEN_PID` / `LISTEN_FDNAMES` using one canonical name per slot (`fed`, `listen`, `agent`, `register`, `http`). Unknown, duplicate, extra, or unconfigured slots, non-stream/non-listening descriptors, or bound address/path mismatches against `ServeArgs` (`S-1`, `S-2`) fail closed at startup with a non-zero exit. Inherited descriptors are marked `FD_CLOEXEC`.
  - `sd_notify` (`src/systemd.rs`) emits `READY=1` only after all configured listeners are bound or adopted, brackets post-startup `CredentialReloader` reloads and `SIGHUP` reloads (`S-3`) with `RELOADING=1\nMONOTONIC_USEC=<usec>` and `READY=1` (or `READY=1\nSTATUS=reload failed: <reason>` with a content-free reason string on fallback per `S-4`, or `READY=1\nSTATUS=nothing to reload` when `SIGHUP` arrives without federation configured per `XF4-P7`), and emits `STOPPING=1` on `SIGTERM`/`SIGINT`. `CredentialReloader::new_full` derives `dynamic_tls` directly from `fed_state` so a mismatched `(dynamic_tls, fed_state)` pair is unrepresentable by construction (`XF4-P6`).
  - Inbound federated connections re-verify peer membership (`current_peers().get_peer_config`) and source-IP CIDR policy (`check_peer_source`) per request in `run_fed_listener_with_acceptor` (`src/fed.rs`) across all `/fed/v2/*` routes. In-flight long-polls (`GET /fed/v2/inbox?wait=`, `GET /fed/v2/messages/{id}/replies?wait=`, or outbound 30 s pulls) started before a reload complete on their pre-reload snapshot, and concurrent `SIGHUP` and poll reloads self-heal on the next poll interval.

## 2. Verification & CI Discipline

For new or changed public or cross-layer behavior, name the normative contract and clause, the layer
that owns the decision, and a boundary test with the observable failure if another layer takes it over.
Carry all three in the ready-for-review report and handoff. Internal fixes use normal review.

The executor consumes the public client only. Run `python3 scripts/executor-client-guard.py`
to check the direct Cargo declarations and feature forwarding, including target and test tables.
There are no exceptions. This offline check runs in the existing MSRV job when enabled. It does
not resolve third-party dependencies or check generated wire bindings.

- **Codex pin and writer-lock lifecycle (`XF6`):** The real harness check in `ci/flake.nix` / `ci/tests/harness-checks.nix` uses Codex 0.166.0. Its `WriterLockGuard` releases by closing the file and removing its path under the home coordination lock, without explicitly unlocking a reused inode. Darwin can emit a delayed `NOTE_FUNLOCK` when an old explicitly-unlocked open file description finally closes, revoking a new live identity on that same inode. Every Codex pin bump must review this upstream dependency and re-run `retained_previous_description_cannot_revoke_recreated_writer_lease` and the close-only handover probe on macOS. C17/C18 fixtures allocate a replacement while the old inode exists and rename it over the path, guaranteeing separate generations even on filesystems that immediately recycle freed inode numbers. Codex itself uses close/remove/create; same-inode revocation cells remain separate.

- Run all Rust checks (`cargo test --all-targets`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt -- --check`) and Nix checks (`nix develop ./ci --command ci`, `nix flake check ./ci`).

- **Docs feature status manifest (`docs/src/data/features.ts`):** Every feature PR that documents user-visible behaviour on converted docs pages registers its `{ path, anchor }` evidence in `docs/src/data/features.ts` and uses `<Status id="..." />` instead of free-text `(planned)` or `Planned, not yet released` markers. Run `pnpm run status:test && pnpm run build` in `docs/`.

- Never point Codex tests or probes at `~/.codex`; always use isolated temporary `CODEX_HOME` directories.

## XR8 admission amendment (owner steering 2026-11-07)

Authority: amendment XR8 to the HA9-A.codex spec, §6.2 (re-attestation protocol).

Rollout file identity is not an admission key. Under GT3, a same-UID writer can
also edit the SQLite database; another UID cannot bypass ownership and live
writer-lease attestation. Persisted device/inode observations are informational
only: mount IDs can change on reboot, and a valid restored rollout remains usable.
Admission validates UUID/session/parent metadata with bounded, no-symlink reads
and a trusted live writer lease. A parked root may re-attest under any configured,
euid-owned Codex home with those witnesses; its historical home is not a pin.
Within-operation open/fstat race checks remain.
Automatic metadata or lease failures park the root for re-attestation; only an
explicit operator revoke sets sticky `RevokedByOperator`.
