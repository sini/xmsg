export function submitComposerOnEnter(event: KeyboardEvent, button: HTMLButtonElement | null): void {
  if (event.key !== "Enter" || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey ||
      event.isComposing || event.keyCode === 229 || event.defaultPrevented) return;
  event.preventDefault();
  if (!event.repeat) button?.click();
}

type MessagePart = { text: string; href?: string };

export function messageTextParts(text: string): MessagePart[] {
  const parts: MessagePart[] = [];
  let end = 0;
  for (const match of text.matchAll(/(^|\s)(["'([<{]*)(https?:\/\/[^\s<>"'`]+)/gi)) {
    const start = match.index + match[1].length + match[2].length;
    let label = match[3].replace(/[.,!?;:]+$/, "");
    const opener = match[2].at(-1);
    const closer = opener === "(" ? ")" : opener === "[" ? "]" : opener === "{" ? "}" : undefined;
    if (closer && label.endsWith(closer)) label = label.slice(0, -1);
    let url: URL;
    try {
      url = new URL(label);
    } catch {
      continue;
    }
    if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password) continue;
    if (end < start) parts.push({ text: text.slice(end, start) });
    parts.push({ text: label, href: url.href });
    end = start + label.length;
  }
  if (end < text.length) parts.push({ text: text.slice(end) });
  return parts;
}

export function appendMessageText(node: HTMLElement, text: string): void {
  const parts = messageTextParts(text);
  if (parts.every((part) => !part.href)) {
    node.textContent = text;
    return;
  }
  for (const part of parts) {
    if (part.href) {
      const link = document.createElement("a");
      link.href = part.href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = part.text;
      node.append(link);
    } else {
      node.append(part.text);
    }
  }
}
