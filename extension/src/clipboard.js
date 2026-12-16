// Clipboard work for the background (docs/decisions.md D42). Chrome runs it in an
// offscreen document, Firefox in the background page itself: a service worker has no
// DOM. The background only ever holds a SHA-256 digest of what Piry copied, never the value.

/** Hex SHA-256 of `text`, to recognise Piry's value later without keeping it. */
export async function digest(text) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** The clipboard's text, or null when this page may not read it (no clipboardRead). */
function read() {
  const box = document.createElement("textarea");
  document.body.append(box);
  box.focus();
  const ok = document.execCommand("paste");
  const text = box.value;
  box.remove();
  return ok ? text : null;
}

/** Put an empty string on the clipboard. */
function wipe() {
  const put = (e) => {
    e.clipboardData.setData("text/plain", "");
    e.preventDefault();
  };
  document.addEventListener("copy", put);
  try {
    document.execCommand("copy");
  } finally {
    document.removeEventListener("copy", put);
  }
}

/**
 * Clear the clipboard if it still holds the value with this digest. A clipboard that
 * cannot be read is cleared too: an emptied clipboard is better than a secret left on it.
 */
export async function clearIfHolds(want) {
  const now = read();
  if (now === null || (await digest(now)) === want) wipe();
}
