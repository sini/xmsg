import type { EndpointDescriptor } from "./protocol.ts";

const SESSION_UUID = /^[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}$/;

export function transcriptSessionId(id: string, node: string): string | undefined {
  const suffix = `@${node}`;
  if (!id.endsWith(suffix)) return;
  const session = id.slice(0, -suffix.length);
  return SESSION_UUID.test(session) ? session : undefined;
}

export function transcriptPageTarget(d: EndpointDescriptor, node: string, allowUnknown = false):
  { session: string } | "not_instance" | "session_not_registered" | "invalid_session_id" |
  "page_unavailable" | "page_unknown" {
  if (d.kind !== "instance") return "not_instance";
  if (d.state !== "registered") return "session_not_registered";
  const session = transcriptSessionId(d.id, node);
  if (!session) return "invalid_session_id";
  if (d.transcript_page === "unavailable") return "page_unavailable";
  if (!d.transcript_page && !allowUnknown) return "page_unknown";
  return { session };
}

import type { HarnessPage } from "./protocol.ts";

export function prependHarnessPage(previous: HarnessPage | undefined, page: HarnessPage): HarnessPage {
  if (!previous?.newest_first || !page.newest_first) return page;
  return {
    ...page,
    events: [...page.events, ...previous.events],
    ignored_records: page.ignored_records + previous.ignored_records,
    oversized_records: page.oversized_records + previous.oversized_records,
    malformed_records: page.malformed_records + previous.malformed_records,
    incomplete_tail: previous.incomplete_tail,
  };
}

export const legacyTranscriptNotice = "This node pages oldest-first. Older nodes update soon.";

export function harnessRowTop(box: HTMLElement, row: number): number | undefined {
  const element = box.querySelector<HTMLElement>(`[data-harness-row="${row}"]`);
  return element ? element.getBoundingClientRect().top - box.getBoundingClientRect().top : undefined;
}

export function retryableHarnessPageError(code: string): boolean {
  return code === "unavailable" || code === "rate_limited";
}
