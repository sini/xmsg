const RETURN = "mc.account.return";
const MAX_AGE = 10 * 60_000;

export function keepNextReturn(principal?: string): void {
  try {
    sessionStorage.setItem(RETURN, JSON.stringify({ hash: location.hash, principal, expires: Date.now() + MAX_AGE }));
  } catch {
    // This tab can still sign out when storage is unavailable.
  }
}

export function keepNextBookmark(): void {
  if (nextReturn()) return;
  try {
    sessionStorage.setItem(RETURN, JSON.stringify({ hash: location.hash, bookmark: true, expires: Date.now() + MAX_AGE }));
  } catch {
    // This tab can still sign in when storage is unavailable.
  }
}

export function isNextBookmark(): boolean {
  try { return JSON.parse(sessionStorage.getItem(RETURN) ?? "null")?.bookmark === true; }
  catch { return false; }
}

export function hasNextReturn(): boolean {
  try { return sessionStorage.getItem(RETURN) !== null; } catch { return false; }
}

export function nextReturn() {
  try {
    const stored = sessionStorage.getItem(RETURN);
    if (stored) {
      const { hash, principal, expires } = JSON.parse(stored);
      if (typeof hash === "string" && (hash === "" || /^#[^\x00-\x20]{1,2048}$/.test(hash)) &&
          typeof expires === "number" && expires >= Date.now() && expires <= Date.now() + MAX_AGE) {
        return { hash, principal: typeof principal === "string" ? principal : undefined };
      }
    }
  } catch {
    // Storage is optional.
  }
}

export function clearNextReturn(): void {
  try { sessionStorage.removeItem(RETURN); } catch { /* storage unavailable */ }
}

export function accountLifecycle(root: HTMLElement, clear: () => void, beforeSignOut?: () => void): void {
  const channel = typeof BroadcastChannel === "function" ? new BroadcastChannel("mc.account") : undefined;
  const hide = () => root.parentElement?.setAttribute("hidden", "");
  if (channel) channel.onmessage = event => {
    if (event.data === "signed-out") clear();
  };
  document.addEventListener("submit", event => {
    if ((event.target as HTMLFormElement | null)?.getAttribute("action") !== "/logout") return;
    beforeSignOut?.();
    channel?.postMessage("signed-out");
    hide();
    window.addEventListener("pagehide", clear, { once: true });
  });
  window.addEventListener("pagehide", event => {
    if (event.persisted) hide();
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted) location.reload();
  });
}
