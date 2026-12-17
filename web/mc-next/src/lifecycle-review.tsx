import type { h as createElement } from "preact";
import type { useEffect as effectHook, useState as stateHook } from "preact/hooks";
import { reviewMatches, type ExecutorCommand } from "../../mc-roster/src/commands.ts";
import type { CommandReceipt, ExecutorSessionRow, PreparedCommand, ServerMessage } from "../../mc-roster/src/protocol.ts";
import type { Client } from "./client.ts";

type ReviewedCommand = Extract<ExecutorCommand, { verb: "dispatch" | "replace" }>;
type Operation = {
  actor: NonNullable<Client["launchActor"]>;
  epoch: number;
  request: ReviewedCommand;
  key: string;
  correlation: number;
  stage: "prepare" | "review" | "commit" | "pending" | "unknown" | "lookup" | "done" | "refused";
  prepared?: PreparedCommand;
  receipt?: CommandReceipt;
  code?: string;
  recover?: boolean;
};

const refusal: Record<string, string> = {
  not_found_or_denied: "Template unavailable or not permitted for this sign-in.",
  forbidden: "This sign-in does not have permission to launch this template.",
  launch_unsafe_required: "Full-access launch requires its own permission.",
  target_changed: "The reviewed template changed.",
};

const operations = new WeakMap<Client, Operation>();

function isCurrent(client: Client, op: Operation): boolean {
  return client.epoch === op.epoch && op.actor.principal === client.launchActor?.principal;
}

function receive(client: Client, op: Operation, msg: ServerMessage): boolean {
  if (!isCurrent(client, op) || ["done", "refused"].includes(op.stage)) return false;
  if (msg.type === "prepared" && op.stage === "prepare" && msg.re === op.correlation) {
    if (msg.request_id === op.key && reviewMatches(op.request, msg)) {
      op.stage = "review";
      op.prepared = msg;
    } else {
      op.stage = "refused";
      op.code = op.request.verb === "replace" ? "The prepared restart did not match the selected generation."
        : "The prepared launch did not match the selected template.";
    }
    return true;
  }
  if (msg.type === "error" && msg.re === op.correlation) {
    if (op.stage === "prepare") {
      op.stage = "refused";
      op.code = msg.code;
    } else {
      op.stage = "unknown";
    }
    return true;
  }
  if (msg.type !== "receipt" || msg.request_id !== op.key ||
      op.stage === "prepare" || op.stage === "review") return false;
  if (op.receipt && op.receipt.receipt_id !== msg.receipt_id) {
    op.stage = "unknown";
    return true;
  }
  op.receipt = msg;
  op.stage = msg.code === "pending" || msg.outcome === "held" ? "pending"
    : msg.outcome === "effect_unknown" ? "unknown" : "done";
  return true;
}

export function createLifecycleReview(h: typeof createElement, useState: typeof stateHook, useEffect: typeof effectHook) {
  return function LifecycleReview({ client, node, execution, back }: {
    client: Client; node: string; execution?: ExecutorSessionRow; back: () => void;
  }) {
    const [team, setTeam] = useState("");
    const [brief, setBrief] = useState("");
    const [base, setBase] = useState("");
    const [, redraw] = useState(0);
    const refresh = () => redraw(n => n + 1);
    const view = client.store.executors.get(node);
    const templates = view?.templates ?? [];
    const template = templates.find(t => t.team_id === team);
    const actor = client.launchActor;
    const saved = operations.get(client);
    const op = saved && isCurrent(client, saved) ? saved : undefined;
    const verb = op?.request.target.node === node ? op.request.verb : execution ? "replace" : "dispatch";
    const action = verb === "replace" ? "Restart" : "Launch";
    const name = action.toLowerCase();
    const online = client.store.wsOpen && client.has("commands");
    const stage = op?.stage;
    const lookup = () => {
      if (!op || !online || !isCurrent(client, op) || op.stage === "lookup") return;
      const id = client.launchFrame({ type: "lookup", request_id: op.key });
      if (id === undefined) return;
      op.correlation = id;
      op.stage = "lookup";
      op.recover = false;
      refresh();
    };
    useEffect(() => {
      if (!op) {
        if (saved) operations.delete(client);
        return;
      }
      if (!online) {
        if (op.stage === "prepare" || op.stage === "review") {
          operations.delete(client);
          client.receiveLaunch = undefined;
        } else if (op.stage !== "done" && op.stage !== "refused") {
          op.stage = "unknown";
          op.recover = true;
        }
        refresh();
      } else if (op.recover) lookup();
    }, [online, op, saved]);
    useEffect(() => {
      if (!op || (stage !== "prepare" && stage !== "commit" && stage !== "lookup")) return;
      const timer = setTimeout(() => {
        if (operations.get(client) !== op || op.stage !== stage) return;
        op.stage = stage === "prepare" ? "refused" : "unknown";
        op.code = "The server did not answer in time.";
        refresh();
      }, 15000);
      return () => clearTimeout(timer);
    }, [stage, op]);
    const prepare = (event: Event) => {
      event.preventDefault();
      const form = event.currentTarget as HTMLFormElement;
      if (op || !actor || !online || !form.reportValidity()) return;
      const request: ReviewedCommand | undefined = execution ? {
        verb: "replace", target: { node, selector: { kind: "execution",
          session_id: execution.session_id, generation: execution.generation } },
        params: { reason: "interrupted" },
      } : template && brief.trim() ? {
        verb: "dispatch", target: { node, selector: { kind: "team", team_id: template.team_id } },
        params: { harness: template.harness, brief, ...(base ? { base_revision: base } : {}) },
      } : undefined;
      if (!request) return;
      const key = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, "0")).join("");
      const correlation = client.launchFrame({ type: "prepare", request_id: key,
        requested_at: Math.floor(client.store.nowServerMs(Date.now())), ...request });
      if (correlation === undefined) return;
      const next: Operation = { actor, epoch: client.epoch, request, key, correlation, stage: "prepare" };
      operations.set(client, next);
      client.receiveLaunch = msg => receive(client, next, msg);
      refresh();
    };
    const confirm = () => {
      if (!op || !online || !isCurrent(client, op) || op.stage !== "review" || !op.prepared ||
          op.prepared.expires_at <= client.store.nowServerMs(Date.now())) return;
      const id = client.launchFrame({ type: "commit", request_id: op.key,
        intent: op.prepared.intent, digest: op.prepared.digest });
      if (id === undefined) return;
      op.correlation = id;
      op.stage = "commit";
      refresh();
    };
    const clear = () => {
      operations.delete(client);
      client.receiveLaunch = undefined;
      refresh();
    };
    const prepared = op?.prepared;
    const receipt = op?.receipt;
    const review = prepared?.presentation.template;
    const code = op?.code ?? receipt?.code ?? "denied";
    const expired = prepared && prepared.expires_at <= client.store.nowServerMs(Date.now());
    const restart = op?.request.verb === "replace" ? op.request.target.selector : undefined;
    const refused = verb === "replace" && ["not_found_or_denied", "forbidden", "target_changed"].includes(code)
      ? code === "target_changed" ? "The execution generation changed."
        : "Execution unavailable or not permitted for this sign-in."
      : refusal[code] ?? code;
    return <section class="mc-requests-inbox" data-next-launch={verb === "dispatch" ? "" : undefined}
      data-next-restart={verb === "replace" ? "" : undefined} aria-label={action}>
      <div class="mc-heading"><h2>{action} on {node}</h2><button class="mc-btn" type="button" onClick={back}>Back to node</button></div>
      {!online ? <p role="status">{action} commands are unavailable on this connection.</p> : null}
      {actor ? <p>Signed in as <strong>{op?.actor.display ?? actor.display}</strong><br />
        <small>Principal {(op?.actor.principal ?? actor.principal)}</small></p> : null}
      {op && op.request.target.node !== node
        ? <p role="status">A command is open on {op.request.target.node}.</p>
      : !op ? <form onSubmit={prepare}>
        {execution ? <div>
          <p>{execution.session_id} · Generation {execution.generation}</p>
          <p>Restart creates a new generation for this interrupted execution.</p>
        </div> : <div>
        <p><label>Template <select value={team} required onChange={e => setTeam(e.currentTarget.value)}>
          <option value="">Choose a declared template</option>
          {templates.map(t => <option key={t.team_id} value={t.team_id}>{t.team_id} · {t.harness} · {t.repo_identity}</option>)}
        </select></label></p>
        {template && template.profile_mode !== "safe" ? <p>This template may run without approval prompts.</p> : null}
        <p><label>Base revision (optional) <input value={base} pattern="[a-f0-9]{40}|[a-f0-9]{64}"
          maxLength={64} onInput={e => setBase(e.currentTarget.value)} /></label></p>
        <p><label>Brief <textarea required maxLength={4096} rows={4} value={brief}
          onInput={e => setBrief(e.currentTarget.value)} /></label></p>
        </div>}
        <button class="mc-btn" type="submit" disabled={!online || (!execution && !template)}>Review {name}</button>
      </form> : stage === "review" ? <section aria-label={`Review ${name}`}>
        <h3>Review {name}</h3>
        {restart ? <div>
          <p>{restart.session_id} · Generation {restart.generation}</p>
          <p>Replace the interrupted execution with a new generation.</p>
        </div> : review && op.request.verb === "dispatch" ? <div>
          <p>{review.team_id} · {review.harness} · {review.model.provider}/{review.model.name} · {review.repo_identity}</p>
          <p>{review.profile_mode === "safe" ? "Prompting" : "May run without approval prompts"}</p>
          <p>Base revision {prepared?.presentation.params.find(entry => entry.name === "base")?.value as string}</p>
          <p>{op.request.params.brief}</p>
        </div> : null}
        <button class="mc-btn" type="button" onClick={confirm} disabled={!online || expired}>Confirm {name}</button>{" "}
        <button class="mc-btn" type="button" onClick={clear}>Cancel review</button>
        {expired ? <p role="status">Review expired. Start a new review.</p> : null}
      </section> : <section aria-live="polite">
        <p role="status">{stage === "prepare" ? `Preparing ${name}…`
          : stage === "commit" || stage === "pending" ? `${action} pending.`
          : stage === "lookup" ? "Checking the original receipt…"
          : stage === "unknown" ? `${action} outcome unknown.`
          : stage === "done" && receipt?.outcome === "admitted" ? `${action} admitted.`
          : `${action} refused · ${refused}`}</p>
        {receipt ? <p>Receipt <code>{receipt.receipt_id}</code></p> : null}
        {stage === "pending" || stage === "unknown" ? <button class="mc-btn" type="button"
          disabled={!online} onClick={lookup}>Check status</button> : null}
        {stage === "done" || stage === "refused" ? <button class="mc-btn" type="button" onClick={clear}>Close receipt</button> : null}
      </section>}
    </section>;
  };
}
