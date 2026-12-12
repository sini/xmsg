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
