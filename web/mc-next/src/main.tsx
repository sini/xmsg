import { h, render } from "preact";
import { App } from "./app.tsx";
import { Client } from "./client.ts";

const root = document.getElementById("mc-next");
if (root) {
  const client = new Client(root.dataset.viewer === "true");
  render(<App client={client} />, root);
  client.start();
}
