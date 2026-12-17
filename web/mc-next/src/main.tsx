import { accountLifecycle, hasNextReturn, keepNextReturn } from "../../mc-roster/src/account.ts";
import { h, render } from "preact";
import { App } from "./app.tsx";
import { Client } from "./client.ts";

import { loadRoutes } from "./load-routes.ts";

const root = document.getElementById("mc-next");
if (root) {
  const client = new Client(root.dataset.viewer === "true");
  render(<App client={client} />, root);
  accountLifecycle(root, () => client.signOut(), () => keepNextReturn(client.launchActor?.principal));
  if (hasNextReturn()) {
    loadRoutes().then(({ restoreNextLocation }) => restoreNextLocation(client), () => {});
  }
  client.start();
}
