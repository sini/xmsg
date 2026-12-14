interface Target {
  node: string;
  session_id: string;
  selection: string;
}

interface Status {
  key: { session_id: string; generation: string };
  verdict: { verdict: "public" | "private"; detail: string };
  source: keyof typeof SOURCES;
}

const SOURCES = {
  cli: "Node CLI",
  mc: "Mission Control",
  both: "Node CLI and Mission Control",
  node_policy: "Node policy",
} as const;

const ACTIONS = ["Share", "Unshare", "Backfill"] as const;
type Action = typeof ACTIONS[number];

function decodeStatus(value: unknown, session: string): Status | null {
  const status = value as Partial<Status> | null;
  if (status?.key?.session_id !== session || typeof status.key.generation !== "string" ||
      !status.key.generation || !Object.hasOwn(SOURCES, status.source ?? "") ||
      (status.verdict?.verdict !== "public" && status.verdict?.verdict !== "private") ||
      typeof status.verdict.detail !== "string") return null;
  return status as Status;
}

function shareReview(status: Status): string {
  const { verdict, source } = status;
  if (verdict.verdict === "private" && verdict.detail === "force_private") {
    if (source === "mc") return "This replaces Mission Control’s force-private override with forward sharing.";
    if (source === "both") {
      return "This replaces Mission Control’s override. The node CLI’s force-private override keeps this generation private.";
    }
    return `A force-private override from ${SOURCES[source]} keeps this generation private.`;
  }
  if (verdict.verdict === "public" && verdict.detail === "backfill") {
    if (source === "mc") return "This replaces Mission Control’s backfill with forward sharing.";
    if (source === "both") {
      return "This replaces Mission Control’s backfill with forward sharing. The node CLI’s backfill stays in effect.";
    }
    if (source === "cli") return "The node CLI’s backfill stays in effect.";
  }
  return "Share enables forward sharing for this generation. It does not grant access to earlier history.";
}

export class PublicOverridePanel {
  private target: Target | null = null;
  private lookup: AbortController | null = null;
  private status: Status | null = null;
  private review: { action: Action; second: boolean } | null = null;
  private committing = false;
  private receipt: string | null = null;

  private readonly csrf: string;
  private readonly redraw: () => void;

  constructor(csrf: string, redraw: () => void) {
    this.csrf = csrf;
    this.redraw = redraw;
  }

  select(target: Target | null): void {
    if (this.target?.node === target?.node && this.target?.session_id === target?.session_id &&
        this.target?.selection === target?.selection) return;
    this.lookup?.abort();
    this.lookup = null;
    this.target = target;
    this.status = null;
    this.review = null;
    this.receipt = null;
    if (target) void this.load(target);
  }

  private async load(target: Target): Promise<void> {
    const controller = new AbortController();
    this.lookup = controller;
    const { node, session_id } = target;
    try {
      const reply = await this.post("/public-override-status", { node, session_id }, controller.signal);
      const status = reply.ok ? decodeStatus(await reply.json(), session_id) : null;
      if (this.lookup === controller) this.status = status;
    } catch {
      if (this.lookup === controller) this.status = null;
    } finally {
      if (this.lookup === controller) {
        this.lookup = null;
        this.redraw();
      }
    }
  }

  private post(path: string, fields: object, signal?: AbortSignal): Promise<Response> {
    return fetch(path, {
      method: "POST",
      credentials: "same-origin",
      redirect: "error",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...fields, csrf: this.csrf }),
      signal,
    });
  }

  private async commit(target: Target, status: Status, action: Action): Promise<void> {
    if (this.committing || this.target !== target || this.status !== status ||
        this.review?.action !== action || (action === "Backfill" && !this.review.second)) return;
    this.review = null;
    this.receipt = null;
    this.committing = true;
    this.redraw();
    let message = `${action} may have run. Check the current verdict before trying again.`;
    try {
      const response = await this.post("/public-override", {
        node: target.node,
        ...status.key,
        action: action === "Unshare" ? "private" : "public",
        activation: action === "Backfill" ? "backfill" : "forward",
      });
      const reply = await response.json().catch(() => null);
      if (response.ok && reply?.status === "ok") message = `${action} recorded.`;
      else if (reply?.status === "refused" || [400, 401, 403, 404].includes(response.status)) {
        message = `${action} refused.`;
      } else if (reply?.status === "error" && reply.code === "unavailable") {
        message = "The node could not be reached.";
      }
    } catch {
      // A lost response cannot establish whether the request ran.
    } finally {
      this.committing = false;
      if (this.target === target) {
        this.receipt = message;
        void this.load(target);
      }
      this.redraw();
    }
  }

  render(): HTMLElement | undefined {
    const target = this.target;
    if (!target) return undefined;
    const section = document.createElement("section");
    section.dataset.publicOverride = "";
    const text = (tag: "h3" | "p", value: string) => {
      const element = document.createElement(tag);
      element.textContent = value;
      section.appendChild(element);
      return element;
    };
    const button = (label: string, action: () => void) => {
      const element = document.createElement("button");
      element.type = "button";
      element.className = "mc-btn";
      element.dataset.executorField = `public-override-${label}`;
      element.textContent = label;
      element.onclick = action;
      section.appendChild(element);
      return element;
    };
    text("h3", "Public sharing");
    if (this.receipt) text("p", this.receipt).setAttribute("role", "status");
    if (this.committing) text("p", "Waiting for the node…").setAttribute("role", "status");
    const status = this.status;
    if (this.lookup) {
      text("p", "Checking public verdict…");
      return section;
    }
    if (!status) {
      text("p", "Public verdict unavailable for this session.");
      button("Check again", () => { void this.load(target); this.redraw(); });
      return section;
    }
    const verdict = status.verdict.verdict === "public" ? "Public" : "Private";
    text("p", `${verdict} (${status.verdict.detail.replaceAll("_", " ")}) · ${SOURCES[status.source]}`);
    if (this.committing) return section;
    const review = this.review;
    if (!review) {
      for (const action of ACTIONS) button(action, () => {
        if (this.target !== target || this.status !== status || this.committing) return;
        this.review = { action, second: false };
        this.receipt = null;
        this.redraw();
      });
      return section;
    }
    const { action, second } = review;
    text("p", `Review ${action.toLowerCase()} for ${status.key.session_id} on ${target.node}, generation ${status.key.generation}.`)
      .className = "mc-command-review";
    if (action === "Backfill" && !second) {
      button("Continue to backfill confirmation", () => {
        if (this.review !== review) return;
        this.review = { action, second: true };
        this.redraw();
      });
    } else {
      if (action === "Backfill") {
        text("p", "Backfill makes eligible retained messages, replies and transcript history for this generation public, including history from before sharing.")
          .className = "mc-warn";
      } else if (action === "Share") {
        text("p", shareReview(status));
      } else {
        text("p", "Unshare stops public access to this generation. Copies already received may remain.");
      }
      button(`Confirm ${action.toLowerCase()}`, () => { void this.commit(target, status, action); });
    }
    button("Cancel review", () => { this.review = null; this.redraw(); });
    return section;
  }
}
