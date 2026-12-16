// The unlocked vault in the popup. One screen at a time: the list (logins for this site
// first, then search and type filters), an item with masked secrets and a live TOTP
// code, the add/edit form built from the core's schema, and settings.
import { h, icon, svg, busy, field, secretInput, ask, toast, iconButton, kbd, nextId, screen, STRENGTH } from "./ui.js";
import { strip, status, schema, kindOf, send, copy, sync, onForget } from "./session.js";
import { settings } from "./settings.js";

const MASK = "•".repeat(12);

/** Everything the vault screens hold. Reset on lock. */
const V = {
  /** "list", "item", "edit" or "settings". */
  view: "list",
  items: [],
  /** Logins whose website matches the active tab. */
  matches: [],
  /** The active tab when it shows a web page: { id, url }. */
  tab: null,
  cat: "all",
  q: "",
  /** The open item's id and plaintext, while it is shown or edited. */
  id: null,
  item: null,
  dirty: false,
  synced: false,
  totpTimer: null,
  /** Counts item loads, so a slow one cannot replace a newer one. */
  seq: 0,
};

onForget(() => {
  clearInterval(V.totpTimer);
  Object.assign(V, { view: "list", items: [], matches: [], tab: null, cat: "all", q: "", id: null, item: null, dirty: false, synced: false, totpTimer: null });
});

const CATS = () => [
  { id: "all", label: "All items", icon: "all", test: () => true },
  { id: "fav", label: "Favorites", icon: "star", test: (i) => i.favorite },
  ...schema().kinds.map((k) => ({ id: k.kind, label: k.plural, icon: k.kind, test: (i) => i.kind === k.kind })),
];
const cat = () => CATS().find((c) => c.id === V.cat);
const cap = (s) => s[0].toUpperCase() + s.slice(1);
const glyph = (name, cls = "glyph") => h("span", { class: cls, "aria-hidden": "true", text: (name.trim().slice(0, 2) || "?").toUpperCase() });
const hostOfUrl = (url) => new URL(url).hostname.replace(/^www\./, "");

function visible() {
  const q = V.q.trim().toLowerCase();
  return V.items.filter(cat().test).filter((i) => !q || i.name.toLowerCase().includes(q) || i.subtitle.toLowerCase().includes(q));
}

async function activeTab() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return tab?.url && /^https?:/.test(tab.url) ? { id: tab.id, url: tab.url } : null;
  } catch {
    return null;
  }
}

/** Mount the vault. Called by the router whenever the vault is unlocked. */
export async function vault() {
  if (V.view === "edit" && V.item) return editItem();
  if (V.view === "item" && V.id) return showItem(V.id);
  if (V.view === "settings") return openSettings();
  await showList();
  if (!V.synced && status().syncOn) {
    V.synced = true;
    sync().then(() => V.view === "list" && refreshList());
  }
}

function stopTotp() {
  clearInterval(V.totpTimer);
  V.totpTimer = null;
}

function cmdbar(...hints) {
  return h("footer", { class: "cmdbar", "aria-label": "Keyboard shortcuts" }, hints.map(([keys, what]) => h("span", {}, kbd(...keys), what)));
}

// ---------------------------------------------------------------------------- list

let els = null;

async function showList() {
  stopTotp();
  V.view = "list";
  V.id = V.item = null;
  const search = h("input", { id: "search", type: "search", placeholder: "Search vault", autocomplete: "off", spellcheck: "false", "aria-controls": "list", "aria-keyshortcuts": "/" });
  search.value = V.q;
  const list = h("ul", { id: "list", class: "list", "aria-label": "Items" });
  const filters = h("div", { class: "filters", role: "toolbar", "aria-label": "Show" });
  els = { search, list, filters };

  search.addEventListener("input", () => {
    V.q = search.value;
    renderList();
  });
  search.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      rowButtons()[0]?.focus();
    } else if (e.key === "Enter") {
      e.preventDefault();
      rowButtons()[0]?.click();
    } else if (e.key === "Escape" && search.value) {
      e.preventDefault();
      search.value = V.q = "";
      renderList();
    }
  });
  list.addEventListener("keydown", (e) => {
    const rows = rowButtons();
    const i = rows.indexOf(document.activeElement);
    if (i < 0) return;
    const step = { ArrowDown: 1, ArrowUp: -1, Home: -Infinity, End: Infinity }[e.key];
    if (!step) return;
    e.preventDefault();
    const j = i + step;
    if (j < 0) return search.focus();
    rows[Math.min(rows.length - 1, Math.max(0, j))].focus();
  });

  screen("vault", strip("vault"),
    h("div", { class: "bar" },
      h("label", { class: "search" }, h("span", { class: "vh", text: "Search vault" }), icon("search"), search, h("kbd", { "aria-hidden": "true", text: "/" })),
      h("button", { type: "button", class: "btn icon primary", "aria-label": "New item", title: "New item", onclick: () => newItem() }, icon("plus")),
      iconButton("gear", "Settings", { onclick: openSettings })),
    filters,
    h("main", { class: "body" }, list),
    cmdbar([["/"], "search"], [["↑", "↓"], "move"], [["Enter"], "open"], [["Esc"], "clear"]));
  renderFilters();
  renderList();
  search.focus();
  await refreshList();
}

const rowButtons = () => [...els.list.querySelectorAll(".row-main")];

/** Reload the items, the active tab and its matches, then repaint. */
async function refreshList() {
  const [items, tab] = await Promise.all([send("list"), activeTab()]);
  V.items = items;
  V.tab = tab;
  V.matches = tab ? await send("matches", { url: tab.url }) : [];
  if (V.view !== "list" || !els?.list.isConnected) return;
  renderFilters();
  renderList();
}

function renderFilters() {
  const n = (c) => V.items.filter(c.test).length;
  els.filters.replaceChildren(...CATS().map((c) => h("button", {
    type: "button",
    class: "filter",
    "aria-pressed": String(c.id === V.cat),
    "aria-label": `${c.label}, ${n(c)}`,
    title: `${c.label} (${n(c)})`,
    onclick: () => {
      V.cat = c.id;
      renderFilters();
      renderList();
    },
  }, icon(c.icon), c.id === V.cat ? h("span", { class: "filter-label", text: c.label }) : null)));
}

function row(it, fill) {
  const open = h("button", { type: "button", class: "row-main", onclick: () => showItem(it.id) },
    glyph(it.name),
    h("span", { class: "row-text" }, h("span", { class: "t", text: it.name }), h("span", { class: "s", text: it.subtitle || kindOf(it.kind)?.label || "" })),
    h("span", { class: "flags" },
      it.favorite ? h("span", { class: "star", text: "★", "aria-label": "Favorite" }) : null,
      it.has_totp ? h("span", { class: "tag totp", text: "2FA", "aria-label": "Has a one-time code" }) : null));
  return h("li", { class: `row${fill ? " site" : ""}` }, open,
    fill ? h("button", { type: "button", class: "btn sm fill-btn", "aria-label": `Fill ${it.name}`, onclick: () => fillItem(it.id) }, icon("fill"), "Fill") : null);
}

function renderList() {
  const { list } = els;
  const vis = visible();
  const parts = [];
  const showSite = V.tab && V.cat === "all" && !V.q.trim();
  if (showSite) {
    parts.push(h("li", { class: "group-head" }, icon("globe"), h("span", { class: "ellip", text: `This site · ${hostOfUrl(V.tab.url)}` })));
    if (V.matches.length) parts.push(...V.matches.map((it) => row(it, true)));
    else parts.push(h("li", { class: "empty small", text: "No saved logins for this site." }));
  }
  const head = V.q.trim() ? "Results" : cat().label;
  parts.push(h("li", { class: "group-head" }, h("span", { text: head }), h("span", { class: "grow" }), h("span", { class: "count", text: String(vis.length) })));
  if (vis.length) parts.push(...vis.map((it) => row(it, false)));
  else {
    const msg = !V.items.length ? "Nothing here yet. Add your first item with +."
      : V.q ? `No items match “${V.q}”. Esc clears the search.`
      : V.cat === "fav" ? "No favorites yet. Star an item to pin it here."
      : `No ${cat().label.toLowerCase()} yet.`;
    parts.push(h("li", { class: "empty", text: msg }));
  }
  list.replaceChildren(...parts);
}

async function fillItem(id) {
  if (!V.tab) return;
  try {
    await send("fill", { id, tabId: V.tab.id });
    window.close();
  } catch (e) {
    if (e !== "locked") toast(cap(String(e)) + ".");
  }
}

// ---------------------------------------------------------------------------- item

/** Load and show one item. Secrets start masked. */
async function showItem(id) {
  stopTotp();
  const mine = ++V.seq;
  let it;
  try {
    it = await send("get", { id });
  } catch (e) {
    if (e !== "locked") toast(cap(String(e)) + ".");
    return;
  }
  if (mine !== V.seq) return;
  V.view = "item";
  V.id = id;
  V.item = it;
  renderItem(id, it);
}

/** Show/hide for a masked value. Keeps the button's accessible name in sync. */
function revealButton(label, el, value) {
  const btn = iconButton("eye", `Reveal ${label}`, { class: "btn icon sm", "aria-pressed": "false" });
  btn.addEventListener("click", () => {
    const on = btn.getAttribute("aria-pressed") !== "true";
    btn.setAttribute("aria-pressed", String(on));
    btn.setAttribute("aria-label", `${on ? "Hide" : "Reveal"} ${label}`);
    btn.title = `${on ? "Hide" : "Reveal"} ${label}`;
    btn.replaceChildren(icon(on ? "eye-off" : "eye"));
    el.textContent = on ? value : MASK;
    el.classList.toggle("revealed", on);
  });
  return btn;
}

/** A field: label, value (masked if secret), and Reveal/Copy. */
function valueRow(label, value, secret) {
  const v = h("span", { class: `v${secret ? " secret" : ""}`, text: secret ? MASK : value });
  const name = cap(label);
  return h("div", { class: "f" }, h("span", { class: "k", text: name }), v,
    h("div", { class: "acts" },
      secret ? revealButton(label, v, value) : null,
      iconButton("copy", `Copy ${label}`, { class: "btn icon sm", onclick: () => copy(name, value) })));
}

function totpRow(id) {
  const secs = h("span", { class: "totp-secs", "aria-hidden": "true" });
  const code = h("span", { class: "totp-code" });
  const fg = svg("circle", { class: "ring-fg", cx: "22", cy: "22", r: "18", fill: "none", "stroke-width": "5", pathLength: "100", "stroke-dasharray": "100", "stroke-dashoffset": "0" });
  const ring = svg("svg", { viewBox: "0 0 44 44", "aria-hidden": "true" });
  ring.append(svg("circle", { class: "ring-bg", cx: "22", cy: "22", r: "18", fill: "none", "stroke-width": "5" }), fg,
    svg("circle", { class: "ring-gaps", cx: "22", cy: "22", r: "18", fill: "none", "stroke-width": "6", pathLength: "100", "stroke-dasharray": "0.7 2.6333" }));
  const box = h("div", { class: "totp", role: "group", "aria-label": "One-time code" }, h("div", { class: "ring" }, ring, secs), code);
  let current = "";
  const copyBtn = iconButton("copy", "Copy one-time code", { class: "btn icon sm", onclick: () => current && copy("One-time code", current) });
  const el = h("div", { class: "f totp-row" }, h("span", { class: "k", text: "One-time code" }), box, h("div", { class: "acts" }, copyBtn));
  const tick = async () => {
    let c;
    try {
      c = await send("totp", { id });
    } catch (e) {
      if (e === "locked") return;
      stopTotp();
      code.textContent = "Invalid TOTP secret";
      code.classList.add("bad");
      copyBtn.disabled = true;
      return;
    }
    if (!el.isConnected) return;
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
  return el;
}

/** The value Ctrl+C copies: the item's first secret that is not a TOTP seed. */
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
    if (f.input === "totp") rows.push(totpRow(id));
    else if (Array.isArray(v)) v.forEach((x) => rows.push(valueRow(f.label.replace(/s$/, ""), x, f.secret)));
    else rows.push(valueRow(f.label, String(v), f.secret));
  }
  const custom = (it.fields || []).map((c) => valueRow(c.name || "Field", c.value ?? "", Boolean(c.hidden)));

  let notes = null;
  if (it.notes) {
    const masked = it.type === "note";
    const p = h("p", { class: masked ? "secret" : "", text: masked ? MASK : it.notes });
    const reveal = masked ? revealButton("note", p, it.notes) : null;
    reveal?.addEventListener("click", () => p.classList.toggle("secret", reveal.getAttribute("aria-pressed") !== "true"));
    notes = h("div", { class: "notes" },
      h("div", { class: "notes-head" }, h("span", { class: "k", text: masked ? "Note" : "Notes" }),
        h("div", { class: "acts" }, reveal, iconButton("copy", "Copy notes", { class: "btn icon sm", onclick: () => copy("Notes", it.notes) }))),
      p);
  }

  const st = status();
  const secret = primarySecret(it);
  const audit = h("div", { class: "audit" },
    secret && ["login", "password"].includes(it.type) ? h("div", {}, h("div", { class: "k", text: `${secret.label} strength` }), strengthCell(secret.value)) : null,
    h("div", {}, h("div", { class: "k", text: "Stored" }), h("div", { class: "v" }, h("span", { class: `dot ${st.syncOn ? "ok" : "off"}`, "aria-hidden": "true" }), st.syncOn ? "Browser and sync" : "This browser")));

  const fav = iconButton(it.favorite ? "star-on" : "star", it.favorite ? "Remove from favorites" : "Add to favorites", { "aria-pressed": String(it.favorite) });
  fav.addEventListener("click", () => toggleFavorite(id, fav));
  const canFill = it.type === "login" && V.tab && V.matches.some((m) => m.id === id);

  screen("item", strip("vault"),
    h("div", { class: "ihead" },
      iconButton("back", "Back to the list", { class: "btn icon ghost", onclick: () => showList() }),
      glyph(it.name, "glyph"),
      h("div", { class: "dtitle" }, h("h1", { text: it.name }),
        h("div", { class: "sub" }, h("span", { text: spec?.label || it.type }), hostOf(it) ? h("span", { class: "host", text: hostOf(it) }) : null)),
      h("div", { class: "actions" }, fav,
        iconButton("edit", "Edit", { onclick: () => editItem() }),
        iconButton("trash", `Delete ${it.name}`, { class: "btn icon danger-ghost", onclick: () => deleteItem(id, it.name) }))),
    h("main", { class: "body pad-sm" },
      rows.length ? h("div", { class: "fields" }, rows) : null,
      custom.length ? h("div", { class: "fields" }, h("div", { class: "fields-head", text: "Custom fields" }), custom) : null,
      notes,
      audit),
    canFill ? h("div", { class: "foot" }, h("button", { type: "button", class: "btn primary wide", onclick: () => fillItem(id) }, icon("fill"), `Fill on ${hostOfUrl(V.tab.url)}`)) : null,
    secret ? cmdbar([["Ctrl", "C"], `copy ${secret.label.toLowerCase()}`], [["Esc"], "back"]) : cmdbar([["Esc"], "back"]));
  document.querySelector(".ihead .btn")?.focus();
}

function strengthCell(value) {
  const v = h("div", { class: "v" }, h("span", { class: "dot off", "aria-hidden": "true" }), "Checking…");
  send("strength", { password: value }).then((s) => {
    v.replaceChildren(h("span", { class: `dot ${s.score >= 3 ? "ok" : "bad"}`, "aria-hidden": "true" }), STRENGTH[s.score]);
  }, () => v.replaceChildren("Unknown"));
  return v;
}

async function toggleFavorite(id, btn) {
  if (btn.disabled || !V.item) return;
  btn.disabled = true;
  try {
    const item = structuredClone(V.item);
    item.favorite = !item.favorite;
    await send("save", { id, item });
    await showItem(id);
    sync();
  } catch (e) {
    if (e !== "locked") toast(cap(String(e)) + ".");
    btn.disabled = false;
  }
}

async function deleteItem(id, name) {
  const ok = await ask({
    title: `Delete “${name}”?`,
    body: [h("p", { text: status().syncOn ? "It is removed from this browser now and from your other devices at the next sync." : "It is removed from this browser. This cannot be undone." })],
    confirm: "Delete",
    danger: true,
    run: () => send("delete", { id }),
  });
  if (!ok) return;
  toast(`Deleted ${name}.`);
  await showList();
  sync().then(() => V.view === "list" && refreshList());
}

// ---------------------------------------------------------------------------- edit

async function newItem() {
  const kind = schema().kinds.some((k) => k.kind === V.cat) ? V.cat : "login";
  const item = { type: kind, name: "", __new: true };
  if (kind === "login" && V.tab) {
    item.name = hostOfUrl(V.tab.url);
    item.login = { uris: [new URL(V.tab.url).origin] };
  }
  V.id = null;
  V.item = item;
  editItem();
}

/** Leave the form, asking first if it has unsaved changes. Resolves false to stay. */
async function leaveEdit() {
  if (V.view !== "edit" || !V.dirty) return true;
  return Boolean(await ask({ title: "Discard changes?", body: [h("p", { text: "Your edits to this item have not been saved." })], confirm: "Discard", danger: true, run: () => true }));
}

/** The add/edit form, built from the core's schema for the item's type. */
function editItem() {
  stopTotp();
  const original = V.item;
  const isNew = Boolean(original.__new);
  let type = original.type;
  V.view = "edit";
  V.dirty = false;
  const { password_length: length, password_symbols: symbols } = schema().defaults;

  const name = h("input", { class: "input", required: true, autocomplete: "off", spellcheck: "false" });
  name.value = original.name || "";
  const notes = h("textarea", { class: "input", rows: "3" });
  notes.value = original.notes || "";
  const favorite = h("input", { type: "checkbox" });
  favorite.checked = Boolean(original.favorite);
  const kindFields = h("div", { class: "kind-fields" });
  const notesField = h("div");
  let inputs = [];

  const buildFields = () => {
    const sub = original.type === type ? original[type] || {} : {};
    inputs = kindOf(type).fields.map((f) => {
      const label = cap(f.label);
      if (f.input === "list") {
        const ta = h("textarea", { class: "input mono", rows: "2", spellcheck: "false" });
        ta.value = (sub[f.key] || []).join("\n");
        return { f, input: ta, el: field(label, ta, { hint: "One per line." }) };
      }
      if (f.secret) {
        const s = secretInput({ autocomplete: "off" }, f.label);
        s.input.classList.add("mono");
        s.input.value = sub[f.key] || "";
        if (f.input === "totp") return { f, input: s.input, el: field("One-time code", s.input, { extra: s.wrap, hint: "The otpauth:// link or setup key the site shows." }) };
        if (f.input !== "generated") return { f, input: s.input, el: field(label, s.input, { extra: s.wrap }) };
        const gen = generator(s.input, length, symbols);
        const genBtn = iconButton("dice", "Generate a password", { "aria-expanded": "false", "aria-controls": gen.id });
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
        return { f, input: s.input, el: field(label, s.input, { extra: h("div", {}, h("div", { class: "gen-row" }, s.wrap, genBtn), gen) }) };
      }
      const input = h("input", { class: "input", autocomplete: "off", spellcheck: "false" });
      input.value = sub[f.key] || "";
      return { f, input, el: field(label, input) };
    });
    kindFields.replaceChildren(...inputs.map((x) => x.el));
    notesField.replaceChildren(field(type === "note" ? "Note" : "Notes", notes));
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
  const save = h("button", { type: "submit", class: "btn primary sm", "data-submit": "" }, "Save");
  const form = h("form", { class: "screen-form", "aria-label": isNew ? "New item" : `Edit ${original.name}` },
    h("div", { class: "ihead" },
      iconButton("back", "Cancel", { class: "btn icon ghost", onclick: cancel }),
      h("div", { class: "dtitle" }, h("h1", { text: isNew ? "New item" : `Edit ${original.name}` }),
        h("div", { class: "sub", text: isNew ? "Choose a type, then fill it in." : kindOf(type).label })),
      h("div", { class: "actions" }, save)),
    h("main", { class: "body pad-sm" },
      h("fieldset", { class: "form-grid" },
        typePicker,
        field("Name", name),
        kindFields,
        notesField,
        h("label", { class: "check" }, favorite, h("span", { text: "Favorite" })),
        custom ? h("p", { class: "fine", text: `${custom} custom field${custom === 1 ? "" : "s"} from another app ${custom === 1 ? "is" : "are"} kept as ${custom === 1 ? "it is" : "they are"}.` }) : null,
        h("p", { class: "error", "data-error": "", role: "alert" }))),
    cmdbar([["Enter"], "save"], [["Esc"], "cancel"]));
  // Picking a type for a new item is not an edit worth asking about.
  form.addEventListener("input", (e) => (V.dirty ||= e.target.name !== "kind"));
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
      const id = await send("save", { id: isNew ? null : V.id, item });
      V.dirty = false;
      await refreshMatches();
      await showItem(id);
      toast(isNew ? "Item added." : "Changes saved.");
      sync();
    });
  });

  async function cancel() {
    if (!(await leaveEdit())) return;
    V.dirty = false;
    if (isNew) showList();
    else showItem(V.id);
  }

  screen("edit", strip("vault"), form);
  (typePicker?.querySelector("input:checked") || name).focus();
}

/** After a save, a login may now match the page. */
async function refreshMatches() {
  if (V.tab) V.matches = await send("matches", { url: V.tab.url });
}

/** The generator panel under a password field. Length and symbols start at the core's defaults. */
function generator(target, length, symbols) {
  const id = nextId("gen");
  const preview = h("output", { class: "gen-preview", "aria-live": "polite" });
  const len = h("input", { type: "range", min: "8", max: "64", value: String(length), id: `${id}-len` });
  const lenOut = h("output", { class: "mono", for: len.id, text: String(length) });
  const sym = h("input", { type: "checkbox", id: `${id}-sym` });
  sym.checked = symbols;
  let seq = 0;
  const regen = async () => {
    const mine = ++seq;
    lenOut.textContent = len.value;
    const pw = await send("generate", { length: Number(len.value), symbols: sym.checked });
    if (mine === seq) preview.textContent = pw;
  };
  len.addEventListener("input", regen);
  sym.addEventListener("change", regen);
  const use = h("button", { type: "button", class: "btn primary sm" }, "Use");
  const panel = h("div", { class: "gen", id, role: "group", "aria-label": "Password generator", hidden: true },
    preview,
    h("div", { class: "gen-controls" },
      h("label", { class: "gen-len", for: len.id }, "Length", len, lenOut),
      h("label", { class: "check", for: sym.id }, sym, h("span", { text: "Symbols" })),
      h("span", { class: "grow" }),
      iconButton("dice", "Generate another", { class: "btn icon sm", onclick: regen }),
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
      e.stopPropagation();
      panel.hidden = true;
      preview.textContent = "";
      panel.previousElementSibling?.querySelector("[aria-expanded]")?.setAttribute("aria-expanded", "false");
    }
  });
  panel.start = regen;
  return panel;
}

// ---------------------------------------------------------------------------- settings

function openSettings() {
  stopTotp();
  V.view = "settings";
  settings({ back: () => showList() });
}

// Vault shortcuts. Fields keep their own keys, except Escape, which goes back a screen.
window.addEventListener("keydown", (e) => {
  if (!status()?.unlocked || document.getElementById("dialog").open || e.defaultPrevented) return;
  const t = e.target;
  const typing = t.matches?.("input, textarea, select") && t.id !== "search";
  const mod = (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey;
  if (e.key === "Escape") {
    // The popup would close on Escape; inside Piry it steps back instead.
    if (V.view === "list") return;
    e.preventDefault();
    if (V.view === "edit") form()?.querySelector(".ihead .btn")?.click();
    else showList();
  } else if (typing) {
    return;
  } else if (e.key === "/" && V.view === "list" && t.id !== "search") {
    e.preventDefault();
    els.search.focus();
    els.search.select();
  } else if (mod && e.key.toLowerCase() === "c" && V.view === "item" && !window.getSelection().toString()) {
    e.preventDefault();
    const s = V.item && primarySecret(V.item);
    if (s) copy(s.label, s.value);
    else toast("This item has no secret to copy.");
  }
});
const form = () => document.querySelector(".screen-form");
