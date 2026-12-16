// Piry popup. All vault work happens in the background worker; this page only shows it.
// Item values reach the page through textContent and value, never as markup.
import { boot, refreshStatus, send } from "./session.js";
import { welcome, locked, recoveryKey } from "./setup.js";
import { vault } from "./vault.js";

/** Show the screen that matches the worker's state. */
async function route() {
  const st = await refreshStatus();
  if (!st.setUp) return welcome();
  if (!st.unlocked) return locked();
  if (st.pendingRecovery) return recoveryKey(await send("pendingRecoveryKey"), { sync: st.pendingRecovery === "sync" });
  return vault();
}

await boot(route);
await route();
