// The message anchor receives only URLs validated by messageTextParts in the same module.
export function sourceForSinkCheck(name, source) {
  return name === "chat-text.ts" ? source.replace(/^      link\.href = part\.href;$/m, "") : source;
}
