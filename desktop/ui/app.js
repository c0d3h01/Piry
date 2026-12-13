// Piry desktop UI. All data goes through Tauri commands (src-tauri/src/lib.rs); keys,
// tokens and the network stay in Rust. Item values only ever reach the page through
// textContent and value, never as markup.
import { invoke, setRouter } from "./lib.js";
import { boot, track } from "./session.js";
import { welcome, locked, damaged } from "./setup.js";
import { vault } from "./vault.js";

/** Show the screen that matches the vault's state in Rust. */
async function route() {
  const st = await invoke("status");
  track(st);
  if (st.damaged) return damaged();
  if (!st.setUp) return welcome();
  if (!st.unlocked) return locked();
  return vault();
}

const version = (await window.__TAURI__.app?.getVersion?.().catch(() => "")) ?? "";
boot(await invoke("schema"), version);
setRouter(route);
await route();
