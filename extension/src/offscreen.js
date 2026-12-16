// The offscreen document the background opens only to clear the clipboard (D42).
import { clearIfHolds } from "./clipboard.js";

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || msg?.target !== "offscreen" || msg.type !== "clearClipboard") return false;
  clearIfHolds(String(msg.digest)).then(() => reply(true), () => reply(false));
  return true;
});
