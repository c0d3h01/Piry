# Piry browser extension (Chrome, Edge, Firefox)

Manifest V3. The Rust core runs as WebAssembly in the background service worker; the popup is plain JS that renders with `textContent` only.

- Only the extension's own pages can message the worker (content scripts and other extensions are refused).
- Fill runs only on a click in the popup (or the `Ctrl+Shift+L` shortcut), only in the top frame, only when the saved URI matches the tab's registrable domain with no https→http downgrade, and the injected code re-checks the page origin before writing.
- No permanent access to websites: `activeTab` gives one-time access when you open the popup. The sync server's origin is requested only when you turn on sync, and given back when you turn it off (docs/decisions.md D44).
- Unlocked state: the account key sits in `chrome.storage.session` (memory only, cleared when the browser closes) so the worker can restart without locking.
- Auto-lock: after 1, 5, 15, 30 or 60 minutes without use (5 by default), enforced by the worker with `chrome.alarms`, and when the screen locks (`chrome.idle`). See D41.
- Clipboard: a copied secret is cleared 30 seconds later, and on lock, by the worker through an offscreen document, only if the clipboard still holds it. This works with the popup closed. It needs `clipboardRead` and `clipboardWrite` (D42).
- A new recovery key stays in session memory until you retype part of it (D43). Erasing the vault needs the master password (D45).

The popup is the tactical console design shared with desktop (D37). Its colours and sizes come from `src/tokens.css`, which `make tokens` generates from `design/tokens.json`; do not edit it by hand.

## Build and test
```sh
npm run build   # needs Rust (wasm32-unknown-unknown target) and wasm-bindgen-cli 0.2.130
npm test        # end-to-end: wasm core against the Worker under wrangler dev
```
Load `dist/` as an unpacked extension (chrome://extensions → Developer mode), or in Firefox via about:debugging.

`test/browser-flow.manual.cjs` drives the real extension in Chromium with Playwright (create a local vault, turn on sync, save, sync, fill on a matching page, refuse a look-alike domain, lock/unlock). It needs an HTTPS `wrangler dev` and a test manifest, so it is not part of `npm test`.

## Not done yet
- Saving logins from submitted forms, inline field icons, card/identity fill.
- Store listings (Chrome Web Store / AMO accounts, see docs/blockers.md).
