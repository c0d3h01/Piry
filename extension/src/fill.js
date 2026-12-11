// Injected into the page's top frame on a user gesture. Self-contained: no imports.
// Refuses to fill if the page navigated away from the origin that was matched.
export function fillForm(username, password, expectedOrigin) {
  if (location.origin !== expectedOrigin) return false;
  const visible = (el) => el && el.offsetParent !== null && !el.disabled && !el.readOnly;
  const pw = [...document.querySelectorAll('input[type="password"]')].find(visible);
  let user = null;
  if (pw) {
    const scope = pw.form || document;
    const inputs = [...scope.querySelectorAll("input")];
    user = inputs.slice(0, inputs.indexOf(pw)).reverse().find((i) => visible(i) && ["text", "email", "tel", ""].includes(i.type));
  } else {
    user = [...document.querySelectorAll('input[type="email"], input[autocomplete="username"], input[name*="user" i], input[name*="email" i]')].find(visible);
  }
  const set = (el, v) => {
    if (!el || v == null || v === "") return;
    el.focus();
    el.value = v;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  set(user, username);
  set(pw, password);
  return Boolean(user || pw);
}
