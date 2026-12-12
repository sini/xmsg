/**
 * The keyed patch behind the once-a-second render. The renderer builds a fresh tree on every tick;
 * this moves it into the live root but keeps each keyed element whose rendering did not change, so
 * an unchanged list keeps its nodes, and with them focus, hover, scroll and running animations.
 *
 * - `data-keep="<key>"` marks a row: kept while its rendering is unchanged, else replaced whole
 *   (its listeners close over the data it was built from, so a changed row is never edited).
 * - `data-keep="<key>"` with `data-keep-children` marks a container: always kept, its attributes
 *   copied from the fresh one and its children patched the same way. Unkeyed children are replaced.
 * - `data-live` marks text that changes without changing the row (a relative time); it and an
 *   `aria-label` are updated in place. A `<details>` element's `open` belongs to the reader.
 */
export function patchChildren(parent: Element, next: Element | DocumentFragment): void {
  const old = new Map<string, Element>();
  for (const c of Array.from(parent.children)) {
    const k = c.getAttribute("data-keep");
    if (k !== null) old.set(k, c);
  }
  const want = Array.from(next.childNodes, (n): Node => {
    const k = n instanceof Element ? n.getAttribute("data-keep") : null;
    const o = k === null ? undefined : old.get(k);
    if (!o || !(n instanceof Element) || o.tagName !== n.tagName) return n;
    old.delete(k!);
    if (n.hasAttribute("data-keep-children")) {
      copyAttributes(o, n);
      patchChildren(o, n);
      return o;
    }
    if (signature(o) !== signature(n)) return n;
    syncLive(o, n);
    return o;
  });
  // Remove what goes first, so a kept node already in order is never moved (a move drops focus).
  const keep = new Set(want);
  for (const c of Array.from(parent.childNodes)) if (!keep.has(c)) c.remove();
  want.forEach((n, i) => {
    const at = parent.childNodes[i] ?? null;
    if (at !== n) parent.insertBefore(n, at);
  });
}

function readerOwned(e: Element, name: string): boolean {
  return name === "aria-label" || (name === "open" && e.tagName === "DETAILS");
}

/** The rendering of a node, less its live text, its aria-label and a details element's open state. */
export function signature(n: Node): string {
  if (!(n instanceof Element)) return n.nodeType === Node.TEXT_NODE ? `#${n.textContent}` : "";
  const attrs = Array.from(n.attributes).filter((a) => !readerOwned(n, a.name)).map((a) => `${a.name}=${a.value}`).sort();
  return JSON.stringify([n.tagName, attrs, n.hasAttribute("data-live") ? "" : Array.from(n.childNodes, signature)]);
}

function copyAttributes(o: Element, n: Element): void {
  for (const a of Array.from(o.attributes)) if (!n.hasAttribute(a.name)) o.removeAttribute(a.name);
  for (const a of Array.from(n.attributes)) if (o.getAttribute(a.name) !== a.value) o.setAttribute(a.name, a.value);
}

/** Copies live text and aria-labels into a kept row whose signature matched. */
function syncLive(o: Node, n: Node): void {
  if (!(o instanceof Element) || !(n instanceof Element)) return;
  const label = n.getAttribute("aria-label");
  if (label === null) o.removeAttribute("aria-label");
  else if (o.getAttribute("aria-label") !== label) o.setAttribute("aria-label", label);
  if (n.hasAttribute("data-live")) {
    const text = n.textContent ?? "";
    if (o.textContent === text) return;
    if (o.childNodes.length === 1 && o.firstChild instanceof Text) o.firstChild.data = text;
    else o.textContent = text;
    return;
  }
  o.childNodes.forEach((c, i) => syncLive(c, n.childNodes[i]));
}
