export function renderPaneSnapshot(snapshot: { text: string; truncated: boolean }): DocumentFragment {
  const body = document.createDocumentFragment();
  if (snapshot.truncated) {
    const notice = document.createElement("p");
    notice.className = "mc-warn";
    notice.dataset.keep = "pane-trunc";
    notice.textContent = "Pane snapshot truncated.";
    body.appendChild(notice);
  }
  const pre = document.createElement("pre");
  pre.className = "mc-pane";
  pre.dataset.keep = "pane-pre";
  pre.textContent = snapshot.text;
  body.appendChild(pre);
  return body;
}
