// The unlocked vault: type filters, the searchable list, the item detail with masked
// secrets and a live TOTP code, and the add/edit form built from the core's schema.
import { h, icon, svg, call, invoke, busy, field, secretInput, ask, onForget, toast, button, kbd, MOD, nextId } from "./lib.js";
import { strip, status, schema, kindOf, copy, sync, lockNow } from "./session.js";
import { openSettings } from "./settings.js";

const MASK = "•".repeat(12);

/** Everything the vault screen holds. Reset on lock. */
const V = {
  items: [],
  cat: "all",
  q: "",
  sel: null,
  /** The open item's plaintext, while it is shown or edited. */
  item: null,
  /** "view", or "edit" while the form is open (for a new or an existing item). */
  mode: "view",
  dirty: false,
  synced: false,
  totpTimer: null,
  /** Counts item loads, so a slow one cannot replace a newer selection. */
  seq: 0,
  els: null,
};

onForget(() => {
  clearInterval(V.totpTimer);
  Object.assign(V, { items: [], q: "", sel: null, item: null, mode: "view", dirty: false, synced: false, totpTimer: null, els: null });
});

const CATS = () => [
  { id: "all", label: "All items", icon: "all", test: () => true },
  { id: "fav", label: "Favorites", icon: "star", test: (i) => i.favorite },
  ...schema().kinds.map((k) => ({ id: k.kind, label: k.plural, icon: k.kind, test: (i) => i.kind === k.kind })),
];
const cat = () => CATS().find((c) => c.id === V.cat);

function visible() {
  const q = V.q.trim().toLowerCase();
  return V.items.filter(cat().test).filter((i) => !q || i.name.toLowerCase().includes(q) || i.subtitle.toLowerCase().includes(q));
}

const glyph = (name, cls = "glyph") => h("span", { class: cls, "aria-hidden": "true", text: (name.trim().slice(0, 2) || "?").toUpperCase() });
const cap = (s) => s[0].toUpperCase() + s.slice(1);

/** Mount the vault screen. Called by the router whenever the vault is unlocked. */
export async function vault() {
  const search = h("input", { id: "search", type: "search", placeholder: "Search vault", autocomplete: "off", spellcheck: "false", "aria-controls": "list", "aria-keyshortcuts": "/" });
  search.value = V.q;
  const list = h("ul", { id: "list", role: "listbox", "aria-label": "Items" });
  const count = h("span");
  const detail = h("section", { class: "detail", id: "detail", "aria-label": "Item details" });
  const rail = h("nav", { class: "rail", "aria-label": "Filters" });
  const main = h("div", { class: "main" });
  V.els = { search, list, count, detail, rail, main };

  search.addEventListener("input", () => {
    V.q = search.value;
    renderList();
    const vis = visible();
    if (vis.length && !vis.some((i) => i.id === V.sel)) select(vis[0].id);
  });
  search.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      move(e.key === "ArrowDown" ? 1 : -1, false);
    } else if (e.key === "Enter") {
      e.preventDefault();
      focusDetail();
    } else if (e.key === "Escape") {
      e.preventDefault();
      if (search.value) {
        search.value = V.q = "";
        renderList();
      } else focusRow();
    }
  });
  list.addEventListener("keydown", (e) => {
    const step = { ArrowDown: 1, ArrowUp: -1, Home: -Infinity, End: Infinity }[e.key];
    if (step) {
      e.preventDefault();
      move(step, true);
    } else if (e.key === "Enter") {
      e.preventDefault();
      focusDetail();
    }
  });

  const st = status();
  main.append(rail, h("div", { class: "listcol" },
    h("div", { class: "search" },
      h("label", {}, h("span", { class: "vh", text: "Search vault" }), icon("search"), search, h("kbd", { "aria-hidden": "true", text: "/" }))),
    h("div", { class: "listhead" }, count, h("span", { text: "Favorites first" })),
    list), detail);
  document.getElementById("app").replaceChildren(h("section", { class: "shell" },
    strip("vault"),
    main,
    h("footer", { class: "cmdbar", "aria-label": "Keyboard shortcuts" },
      h("span", {}, kbd("/"), "search"),
      h("span", {}, kbd("↑", "↓"), "move"),
      h("span", {}, kbd("Enter"), "open"),
      h("span", {}, kbd(`${MOD} C`), "copy password"),
      h("span", {}, kbd(`${MOD} T`), "copy code"),
      h("span", {}, kbd("Esc"), "back"),
      h("span", { class: "grow" }),
      h("span", { class: "cmd-note", text: st.syncOn ? "Synced vault, encrypted at rest" : "Local vault, encrypted at rest" }))));

  await refresh();
  if (V.mode === "edit" && V.item) editItem();
  else if (V.sel) showItem(V.sel);
  else showEmpty();
  if (!V.synced) {
    V.synced = true;
    sync().then(refresh);
  }
}

function renderRail() {
  const { rail } = V.els;
  const n = (c) => V.items.filter(c.test).length;
  const catBtn = (c) => h("button", { type: "button", class: "cat", "aria-pressed": String(c.id === V.cat), onclick: () => setCat(c.id) },
    icon(c.icon), h("span", { class: "cat-label", text: c.label }), h("span", { class: "count", text: String(n(c)), "aria-label": `${n(c)} items` }));
  const [all, fav, ...kinds] = CATS();
  rail.replaceChildren(
    h("h2", { text: "Vault" }), catBtn(all), catBtn(fav),
    h("h2", { text: "Types" }), ...kinds.map(catBtn),
    h("div", { class: "spacer" }),
    h("button", { type: "button", class: "btn primary new-btn", title: `New item (${MOD}+N)`, onclick: () => newItem() }, icon("plus"), "New item"),
    h("button", { type: "button", class: "cat", onclick: () => openSettings(V.els.main, { refresh }) }, icon("gear"), h("span", { class: "cat-label", text: "Settings" })));
}

async function setCat(id) {
  if (!(await leaveEdit())) return;
  V.cat = id;
  renderRail();
  renderList();
  const vis = visible();
  if (vis.length) select(vis[0].id);
  else {
    V.sel = null;
    showEmpty();
  }
}

/** Reload the list from the core and repaint the rail and list, keeping the selection if it still exists. */
export async function refresh() {
  if (!V.els) return;
  V.items = await call("list");
  if (!V.els) return;
  if (V.sel && !V.items.some((i) => i.id === V.sel)) V.sel = null;
  if (!V.sel && V.mode !== "edit") V.sel = visible()[0]?.id ?? null;
  renderRail();
  renderList();
}

function renderList() {
  const { list, count } = V.els;
  const vis = visible();
  count.textContent = `${vis.length} ${vis.length === 1 ? "item" : "items"}`;
  if (!vis.length) {
    list.removeAttribute("aria-activedescendant");
    const msg = !V.items.length ? "Nothing here yet."
      : V.q ? `No items match “${V.q}”. Esc clears the search.`
      : V.cat === "fav" ? "No favorites yet. Star an item to pin it here."
      : `No ${cat().label.toLowerCase()} yet.`;
    return list.replaceChildren(h("li", { class: "empty", role: "presentation", text: msg }));
  }
  list.replaceChildren(...vis.map((it) => h("li", {
    id: `opt-${it.id}`,
    role: "option",
    class: "row",
    "aria-selected": String(it.id === V.sel),
    tabindex: it.id === V.sel ? "0" : "-1",
    onclick: () => select(it.id, true),
  }, glyph(it.name),
  h("div", { class: "row-text" }, h("div", { class: "t", text: it.name }), h("div", { class: "s", text: it.subtitle || kindOf(it.kind)?.label || "" })),
  h("div", { class: "flags" },
    it.favorite ? h("span", { class: "star", text: "★", "aria-label": "Favorite" }) : null,
    it.has_totp ? h("span", { class: "tag totp", text: "2FA", "aria-label": "Has a one-time code" }) : null))));
  if (!vis.some((i) => i.id === V.sel)) list.firstChild.tabIndex = 0;
}

function focusRow() {
  const { list } = V.els;
  (list.querySelector("[aria-selected=true]") || list.querySelector("[role=option]"))?.focus();
}

function focusDetail() {
  V.els.detail.querySelector(".fields button, .notes button, .dhead button")?.focus();
}

function move(step, focus) {
  const vis = visible();
  if (!vis.length) return;
  const i = vis.findIndex((x) => x.id === V.sel);
  const next = vis[Math.min(vis.length - 1, Math.max(0, (i < 0 ? -1 : i) + step))];
  if (next) select(next.id, focus);
}

/** Select an item: move the list's selection and focus, then show it. */
async function select(id, focus = false) {
  if (!(await leaveEdit())) return;
  V.sel = id;
  for (const li of V.els.list.querySelectorAll("[role=option]")) {
    const on = li.id === `opt-${id}`;
    li.setAttribute("aria-selected", String(on));
    li.tabIndex = on ? 0 : -1;
    if (on) {
      li.scrollIntoView({ block: "nearest" });
      if (focus) li.focus();
    }
  }
  showItem(id);
}

/** Leave the form, asking first if it has unsaved changes. Resolves false to stay. */
async function leaveEdit() {
  if (V.mode !== "edit") return true;
  if (V.dirty) {
    const ok = await ask({ title: "Discard changes?", body: [h("p", { text: "Your edits to this item have not been saved." })], confirm: "Discard", danger: true, run: () => true });
    if (!ok) return false;
  }
  V.mode = "view";
  V.dirty = false;
  return true;
}

function stopTotp() {
  clearInterval(V.totpTimer);
  V.totpTimer = null;
}

function showEmpty() {
  stopTotp();
  V.item = null;
  const { detail } = V.els;
  if (!V.items.length) {
    return detail.replaceChildren(h("div", { class: "empty-state" },
      h("div", { class: "shield" }, icon("lock", "ic lg")),
      h("h1", { text: "Your vault is empty" }),
      h("p", { text: "Add a login, card, note or API key, or bring your items over from another password manager." }),
      h("div", { class: "actions" },
        h("button", { type: "button", class: "btn primary", onclick: () => newItem() }, icon("plus"), "New item"),
        button("Import from another manager", { onclick: () => openSettings(V.els.main, { refresh, section: "data" }) }, "download"))));
  }
  detail.replaceChildren(h("div", { class: "empty-state" },
    h("p", { class: "muted", text: "Select an item to see it here." })));
}

/** Load and show one item. Secrets start masked. */
async function showItem(id) {
  stopTotp();
  const mine = ++V.seq;
  let it;
  try {
    it = await call("get", { id });
  } catch {
    return;
  }
  if (mine !== V.seq || !V.els) return;
  V.item = it;
  V.mode = "view";
  renderItem(id, it);
}

/** A field row: label, value (masked if secret), and Reveal/Copy actions. */
function valueRow(label, value, secret) {
  const v = h("span", { class: `v${secret ? " secret" : ""}`, text: secret ? MASK : value });
  const name = cap(label);
  const actions = [];
  if (secret) {
    const reveal = h("button", { type: "button", class: "btn sm", "aria-pressed": "false", "aria-label": `Reveal ${label}` }, "Reveal");
    reveal.addEventListener("click", () => {
      const on = reveal.getAttribute("aria-pressed") !== "true";
      reveal.setAttribute("aria-pressed", String(on));
      reveal.setAttribute("aria-label", `${on ? "Hide" : "Reveal"} ${label}`);
      reveal.textContent = on ? "Hide" : "Reveal";
      v.textContent = on ? value : MASK;
      v.classList.toggle("revealed", on);
    });
    actions.push(reveal);
  }
  actions.push(h("button", { type: "button", class: "btn sm", "aria-label": `Copy ${label}`, onclick: () => copy(name, value) }, icon("copy"), "Copy"));
  return h("div", { class: "f" }, h("span", { class: "k", text: name }), v, h("div", { class: "acts" }, actions));
}

function totpRow(uri) {
  const secs = h("span", { class: "totp-secs", "aria-hidden": "true" });
  const code = h("span", { class: "totp-code mono" });
  const fg = svg("circle", { class: "ring-fg", cx: "22", cy: "22", r: "18", fill: "none", "stroke-width": "5", pathLength: "100", "stroke-dasharray": "100", "stroke-dashoffset": "0" });
  const ring = svg("svg", { viewBox: "0 0 44 44", "aria-hidden": "true" });
  ring.append(svg("circle", { class: "ring-bg", cx: "22", cy: "22", r: "18", fill: "none", "stroke-width": "5" }), fg,
    svg("circle", { class: "ring-gaps", cx: "22", cy: "22", r: "18", fill: "none", "stroke-width": "6", pathLength: "100", "stroke-dasharray": "0.7 2.6333" }));
  const box = h("div", { class: "totp", role: "group", "aria-label": "One-time code" }, h("div", { class: "ring" }, ring, secs), code);
  let current = "";
  const copyBtn = h("button", { type: "button", class: "btn sm", "aria-label": "Copy one-time code", onclick: () => current && copy("One-time code", current) }, icon("copy"), "Copy");
  const row = h("div", { class: "f totp-row" }, h("span", { class: "k", text: "One-time code" }), box, h("div", { class: "acts" }, copyBtn));
  const tick = async () => {
    let c;
    try {
      c = await call("totp", { uri });
    } catch (e) {
      if (e === "locked") return;
      stopTotp();
      code.textContent = "Invalid TOTP secret";
      code.classList.add("bad");
      copyBtn.disabled = true;
      return;
    }
    if (!row.isConnected) return;
    current = c.code;
    const half = Math.ceil(c.code.length / 2);
    code.textContent = `${c.code.slice(0, half)} ${c.code.slice(half)}`;
    secs.textContent = String(c.remaining);
    fg.setAttribute("stroke-dashoffset", String(100 - (c.remaining / c.period) * 100));
    box.dataset.low = String(c.remaining <= 7);
    box.setAttribute("aria-label", `One-time code, ${c.remaining} seconds left`);
  };
  tick();
  V.totpTimer = setInterval(tick, 1000);
  return row;
}

/** The value a shortcut copies: the item's first secret that is not a TOTP seed. */
function primarySecret(it) {
  const f = kindOf(it.type)?.fields.find((x) => x.secret && x.input !== "totp" && it[it.type]?.[x.key]);
  return f ? { label: cap(f.label), value: it[it.type][f.key] } : null;
}

function hostOf(it) {
  const uri = it.login?.uris?.[0];
  if (!uri) return "";
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:/i.test(uri) ? uri : `https://${uri}`).host;
  } catch {
    return uri;
  }
}

function renderItem(id, it) {
  const spec = kindOf(it.type);
  const sub = it[it.type] || {};
  const rows = [];
  for (const f of spec?.fields || []) {
    const v = sub[f.key];
    if (v == null || v === "" || (Array.isArray(v) && !v.length)) continue;
    if (f.input === "totp") rows.push(totpRow(v));
    else if (Array.isArray(v)) v.forEach((x) => rows.push(valueRow(f.label.replace(/s$/, ""), x, f.secret)));
    else rows.push(valueRow(f.label, String(v), f.secret));
  }
  for (const c of it.fields || []) rows.push(valueRow(c.name, c.value, c.hidden));

  let notes = null;
  if (it.notes) {
    const masked = it.type === "note";
    const p = h("p", { class: masked ? "secret" : "", text: masked ? MASK : it.notes });
    const acts = [];
    if (masked) {
      const reveal = h("button", { type: "button", class: "btn sm", "aria-pressed": "false", "aria-label": "Reveal note" }, "Reveal");
      reveal.addEventListener("click", () => {
        const on = reveal.getAttribute("aria-pressed") !== "true";
        reveal.setAttribute("aria-pressed", String(on));
        reveal.setAttribute("aria-label", on ? "Hide note" : "Reveal note");
        reveal.textContent = on ? "Hide" : "Reveal";
        p.textContent = on ? it.notes : MASK;
        p.classList.toggle("secret", !on);
      });
      acts.push(reveal);
    }
    acts.push(h("button", { type: "button", class: "btn sm", "aria-label": "Copy notes", onclick: () => copy("Notes", it.notes) }, icon("copy"), "Copy"));
    notes = h("div", { class: "notes" }, h("div", { class: "notes-head" }, h("span", { class: "k", text: it.type === "note" ? "Note" : "Notes" }), h("div", { class: "acts" }, acts)), p);
  }

  const fav = h("button", { type: "button", class: "btn", "aria-pressed": String(it.favorite) }, icon(it.favorite ? "star-on" : "star"), it.favorite ? "Favorite" : "Add to favorites");
  fav.addEventListener("click", () => toggleFavorite(id, fav));
  const st = status();
  const secret = primarySecret(it);
  const audit = h("div", { class: "audit" },
    secret && ["login", "password"].includes(it.type) ? h("div", {}, h("div", { class: "k", text: `${secret.label} strength` }), strengthCell(secret.value)) : null,
    h("div", {}, h("div", { class: "k", text: "Stored" }), h("div", { class: "v" }, h("span", { class: `dot ${st.syncOn ? "ok" : "off"}`, "aria-hidden": "true" }), st.syncOn ? "This computer and sync server" : "This computer")));

  V.els.detail.replaceChildren(h("div", { class: "item" },
    h("div", { class: "dhead" }, glyph(it.name, "glyph lg"),
      h("div", { class: "dtitle" }, h("h1", { text: it.name }),
        h("div", { class: "sub" }, h("span", { text: spec?.label || it.type }), hostOf(it) ? h("span", { class: "host", text: hostOf(it) }) : null)),
      h("div", { class: "actions" }, fav,
        h("button", { type: "button", class: "btn", onclick: () => editItem() }, "Edit"),
        h("button", { type: "button", class: "btn icon danger-ghost", "aria-label": `Delete ${it.name}`, title: "Delete", onclick: () => deleteItem(id, it.name) }, icon("trash")))),
    rows.length ? h("div", { class: "fields" }, rows) : null,
    notes,
    audit));
}

function strengthCell(value) {
  const v = h("div", { class: "v" }, h("span", { class: "dot off", "aria-hidden": "true" }), "Checking…");
  invoke("strength", { password: value }).then((s) => {
    const good = s.score >= 3;
    v.replaceChildren(h("span", { class: `dot ${good ? "ok" : "bad"}`, "aria-hidden": "true" }), ["Too guessable", "Very weak", "Weak", "Good", "Strong"][s.score]);
  }, () => v.replaceChildren("Unknown"));
  return v;
}

async function toggleFavorite(id, btn) {
  if (btn.disabled || !V.item) return;
  btn.disabled = true;
  try {
    const item = structuredClone(V.item);
    item.favorite = !item.favorite;
    await call("save", { id, item });
    await refresh();
    await showItem(id);
    sync().then(refresh);
  } catch (e) {
    if (e !== "locked") toast(String(e));
    btn.disabled = false;
  }
}

async function deleteItem(id, name) {
  const st = status();
  const ok = await ask({
    title: `Delete “${name}”?`,
    body: [h("p", { text: st.syncOn ? "It is removed from this computer now and from your other devices at the next sync." : "It is removed from this computer. This cannot be undone." })],
    confirm: "Delete",
    danger: true,
    run: () => call("delete", { id }),
  });
  if (!ok) return;
  toast(`Deleted ${name}.`);
  const vis = visible();
  const i = vis.findIndex((x) => x.id === id);
  V.sel = (vis[i + 1] || vis[i - 1])?.id ?? null;
  await refresh();
  if (V.sel) select(V.sel);
  else showEmpty();
  sync().then(refresh);
}

async function newItem() {
  if (!(await leaveEdit())) return;
  const kind = schema().kinds.some((k) => k.kind === V.cat) ? V.cat : "login";
  V.item = { type: kind, name: "", __new: true };
  editItem();
}

/** The add/edit form, built from the core's schema for the item's type. */
function editItem() {
  stopTotp();
  const original = V.item;
  const isNew = Boolean(original.__new);
  let type = original.type;
  V.mode = "edit";
  V.dirty = false;
  const { password_length: length, password_symbols: symbols } = schema().defaults;

  const name = h("input", { class: "input", required: true, autocomplete: "off", spellcheck: "false" });
  name.value = original.name || "";
  const notes = h("textarea", { class: "input", rows: "4" });
  notes.value = original.notes || "";
  const favorite = h("input", { type: "checkbox" });
  favorite.checked = Boolean(original.favorite);
  const kindFields = h("div", { class: "kind-fields" });
  let inputs = [];

  const buildFields = () => {
    const sub = original.type === type ? original[type] || {} : {};
    const spec = kindOf(type);
    inputs = spec.fields.map((f) => {
      if (f.input === "list") {
        const ta = h("textarea", { class: "input mono", rows: "2", spellcheck: "false" });
        ta.value = (sub[f.key] || []).join("\n");
        return { f, input: ta, el: field(cap(f.label), ta, { hint: "One per line." }) };
      }
      if (f.secret) {
        const s = secretInput({ autocomplete: "off" });
        s.input.classList.add("mono");
        s.input.value = sub[f.key] || "";
        if (f.input === "totp") return { f, input: s.input, el: field("One-time code", s.input, { extra: s.wrap, hint: "The otpauth:// link or the setup key the site shows." }) };
        if (f.input !== "generated") return { f, input: s.input, el: field(cap(f.label), s.input, { extra: s.wrap }) };
        const gen = generator(s.input, length, symbols);
        const genBtn = h("button", { type: "button", class: "btn", "aria-expanded": "false", "aria-controls": gen.id }, icon("dice"), "Generate");
        genBtn.addEventListener("click", () => {
          const open = genBtn.getAttribute("aria-expanded") !== "true";
          genBtn.setAttribute("aria-expanded", String(open));
          gen.hidden = !open;
          if (open) gen.start();
        });
        gen.onUse = () => {
          genBtn.setAttribute("aria-expanded", "false");
          V.dirty = true;
          s.input.focus();
        };
        return { f, input: s.input, el: field(cap(f.label), s.input, { extra: h("div", {}, h("div", { class: "gen-row" }, s.wrap, genBtn), gen) }) };
      }
      const input = h("input", { class: "input", autocomplete: "off", spellcheck: "false" });
      input.value = sub[f.key] || "";
      return { f, input, el: field(cap(f.label), input) };
    });
    kindFields.replaceChildren(...inputs.map((x) => x.el));
  };
  buildFields();

  const typePicker = isNew ? h("div", { class: "seg kinds", role: "radiogroup", "aria-label": "Type" },
    schema().kinds.map((k) => {
      const r = h("input", { type: "radio", name: "kind", value: k.kind });
      r.checked = k.kind === type;
      r.addEventListener("change", () => {
        type = k.kind;
        buildFields();
      });
      return h("label", {}, r, h("span", {}, icon(k.kind), k.label));
    })) : null;

  const custom = (original.fields || []).length;
  const form = h("form", { class: "edit", "aria-label": isNew ? "New item" : `Edit ${original.name}` },
    h("fieldset", {},
      h("div", { class: "dhead" },
        h("div", { class: "dtitle" }, h("h1", { text: isNew ? "New item" : `Edit ${original.name}` }),
          h("div", { class: "sub", text: isNew ? "Choose a type, then fill in what you need." : kindOf(type).label })),
        h("div", { class: "actions" },
          h("button", { type: "button", class: "btn", onclick: cancel }, "Cancel"),
          h("button", { type: "submit", class: "btn primary", "data-submit": "" }, "Save"))),
      typePicker,
      h("div", { class: "form-grid" },
        field("Name", name),
        kindFields,
        field(type === "note" ? "Note" : "Notes", notes),
        h("label", { class: "check" }, favorite, h("span", { text: "Favorite" })),
        custom ? h("p", { class: "fine", text: `${custom} custom field${custom === 1 ? "" : "s"} from another app ${custom === 1 ? "is" : "are"} kept as ${custom === 1 ? "it is" : "they are"}.` }) : null),
      h("p", { class: "error", "data-error": "", role: "alert" })));
  form.addEventListener("input", () => (V.dirty = true));
  form.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !e.defaultPrevented) {
      e.preventDefault();
      cancel();
    }
  });
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!name.value.trim()) {
      name.setAttribute("aria-invalid", "true");
      form.querySelector("[data-error]").textContent = "Give the item a name.";
      return name.focus();
    }
    busy(form, "Saving…", async () => {
      // Start from the original so fields this form does not show survive.
      const item = structuredClone(original);
      delete item.__new;
      if (item.type !== type) delete item[item.type];
      item.type = type;
      item.name = name.value.trim();
      item.notes = notes.value;
      item.favorite = favorite.checked;
      if (inputs.length) {
        const s = { ...(original.type === type ? original[type] || {} : {}) };
        for (const { f, input } of inputs) {
          s[f.key] = f.input === "list" ? input.value.split("\n").map((x) => x.trim()).filter(Boolean) : input.value;
        }
        item[type] = s;
      }
      const id = await call("save", { id: isNew ? null : V.sel, item });
      V.mode = "view";
      V.dirty = false;
      V.sel = id;
      if (!V.els) return;
      await refresh();
      await select(id, false);
      toast(isNew ? "Item added." : "Changes saved.");
      sync().then(refresh);
    });
  });

  async function cancel() {
    if (!(await leaveEdit())) return;
    if (V.sel) showItem(V.sel);
    else showEmpty();
  }

  V.els.detail.replaceChildren(form);
  (typePicker?.querySelector("input:checked") || name).focus();
}

/** The generator panel under a password field. Length and symbols start at the core's defaults. */
function generator(target, length, symbols) {
  const id = nextId("gen");
  const preview = h("output", { class: "gen-preview mono", "aria-live": "polite" });
  const len = h("input", { type: "range", min: "8", max: "64", value: String(length), id: `${id}-len` });
  const lenOut = h("output", { class: "mono", for: len.id, text: String(length) });
  const sym = h("input", { type: "checkbox", id: `${id}-sym` });
  sym.checked = symbols;
  let seq = 0;
  const regen = async () => {
    const mine = ++seq;
    lenOut.textContent = len.value;
    const pw = await call("generate", { length: Number(len.value), symbols: sym.checked });
    if (mine === seq) preview.textContent = pw;
  };
  len.addEventListener("input", regen);
  sym.addEventListener("change", regen);
  const use = h("button", { type: "button", class: "btn primary sm" }, "Use password");
  const panel = h("div", { class: "gen", id, role: "group", "aria-label": "Password generator", hidden: true },
    preview,
    h("div", { class: "gen-controls" },
      h("label", { class: "gen-len", for: len.id }, "Length", len, lenOut),
      h("label", { class: "check", for: sym.id }, sym, h("span", { text: "Symbols" })),
      h("span", { class: "grow" }),
      h("button", { type: "button", class: "btn sm", "aria-label": "Generate another", onclick: regen }, icon("dice"), "Again"),
      use));
  // Typing in the generator must not count as editing the item until the password is used.
  panel.addEventListener("input", (e) => e.stopPropagation());
  use.addEventListener("click", () => {
    if (!preview.textContent) return;
    target.value = preview.textContent;
    target.type = "text";
    panel.hidden = true;
    preview.textContent = "";
    panel.onUse?.();
  });
  panel.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      panel.hidden = true;
      preview.textContent = "";
      panel.previousElementSibling?.querySelector("[aria-expanded]")?.setAttribute("aria-expanded", "false");
    }
  });
  panel.start = regen;
  return panel;
}

// Vault shortcuts. Typing in a field keeps its own keys, except in the search box,
// where the list shortcuts also work.
window.addEventListener("keydown", (e) => {
  if (!V.els) return;
  const mod = (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey;
  const key = e.key.toLowerCase();
  if (mod && key === "l") {
    e.preventDefault();
    return lockNow();
  }
  if (document.getElementById("dialog").open || document.querySelector(".drawer")) return;
  const t = e.target;
  const inSearch = t === V.els.search;
  const typing = t.matches?.("input, textarea, select") && !inSearch;
  const selected = window.getSelection().toString() || (inSearch && t.selectionStart !== t.selectionEnd);
  if (typing) {
    return;
  } else if (e.key === "/" && !mod && !inSearch) {
    e.preventDefault();
    V.els.search.focus();
    V.els.search.select();
  } else if (mod && key === "n") {
    e.preventDefault();
    newItem();
  } else if (mod && key === "c" && !selected && V.mode === "view") {
    e.preventDefault();
    const s = V.item && primarySecret(V.item);
    if (s) copy(s.label, s.value);
    else toast("This item has no password to copy.");
  } else if (mod && key === "t" && V.mode === "view") {
    e.preventDefault();
    const uri = V.item?.login?.totp;
    if (!uri) return toast("This item has no one-time code.");
    call("totp", { uri }).then((c) => copy("One-time code", c.code), () => toast("Invalid TOTP secret."));
  } else if (e.key === "Escape" && V.els.detail.contains(t)) {
    e.preventDefault();
    focusRow();
  }
});
