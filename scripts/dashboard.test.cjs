const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const messages = [];
let permissionRequests = 0;
class Notification {
  static permission = "default";
  static requestPermission(done) { permissionRequests++; setImmediate(() => done(this.permission = "granted")); }
  constructor(title, options) { messages.push({title, ...options}); }
}
const icon = {};
const toggle = {addEventListener(_, cb) { this.click = cb; }};
const root = {getAttribute: key => key === "data-instance-filter" ? "one" : "60"};
const document = {
  title: "Dashboard", documentElement: {getAttribute: () => "light"},
  querySelector: () => icon,
  querySelectorAll: () => [],
  getElementById: id => ({"dashboard-root": root, notifications: toggle})[id]
};
let refresh, signals, saved;
const window = {
  Notification, document, URLSearchParams, isSecureContext: true,
  localStorage: {getItem: () => saved, setItem: (_, v) => saved = v},
  location: {search: "?status=down"}, addEventListener() {},
  setInterval(cb) { refresh = cb; },
  async fetch(url) {
    assert.equal(url, "/api/status?instance=one&status=down&signals=all");
    return {ok:true, json: () => ({signals, summary:{}})};
  }
};
window.window = window;
const tick = () => new Promise(resolve => setImmediate(resolve));
async function poll(status, n = 1) {
  signals = Array.from({length:n}, (_, i) => ({instance:"two", id:String(i), name:"Web <test>", status}));
  refresh();
  await tick();
}
(async () => {
  signals = [{instance:"two",id:"0",status:"up"}];
  vm.runInNewContext(fs.readFileSync("web/static/app.js","utf8"), window);
  await tick();
  assert.equal(permissionRequests, 0);
  assert.equal(toggle.checked, false);
  toggle.checked = true;
  await toggle.click();
  assert.equal(saved, "on");
  await poll("down");
  assert.equal(messages[0].body, "Web <test> is down");
  assert.equal(messages[0].tag, "upyard-two-0");
  assert.equal(document.title, "(1) Upyard");
  assert.match(icon.href,/^data:image/);
  await poll("down");
  await poll("up");
  assert.equal(messages.length, 2);
  assert.equal(document.title, "Dashboard");
  assert.equal(icon.href, "/favicon.svg");
  await poll("unknown");
  await poll("down");
  await poll("stale");
  await poll("up", 5);
  assert.equal(messages.length, 2);
  await poll("down", 5);
  assert.equal(messages[2].title, "5 monitors down");
  assert.equal(messages.length, 3);
  Object.defineProperty(Notification, "permission", {get() { throw Error("blocked"); }});
  await poll("up", 5);
  assert.equal(toggle.disabled, true);
  assert.equal(document.title, "Dashboard");
})();

// Restore preferences on load and reapply them to replaced rows after polling.
async function testDisplayOptions() {
  const values = new Map([["upyard-compact", "on"]]);
  const button = (id, group) => ({
    id, dataset: {group},
    setAttribute(key, value) { this[key] = value; },
    addEventListener(_, handler) { this.click = handler; }
  });
  const group = button("", "one"), compact = button("compact"), pause = button("pause");
  const options = {
    querySelectorAll(selector) {
      if (selector === "button") return [compact, group];
      return group["aria-expanded"] === "false" ? [group] : [];
    }
  };
  let rows = [{dataset:{instance:"one"}}, {dataset:{instance:"two"}}];
  const dashboard = {...root, classList:{toggle(_, value) { dashboard.dense = value; }}};
  const elements = {"dashboard-root":dashboard, "display-options":options, "pause-refresh":pause};
  let pollAgain;
  const context = {
    ...window,
    document: {...document, getElementById: id => elements[id], querySelectorAll: selector => selector === "[data-instance]" ? rows : []},
    localStorage: {getItem:key => values.get(key), setItem:(key,value) => values.set(key,value)},
    setInterval(cb) { pollAgain = cb; }
  };
  context.window = context;
  vm.runInNewContext(fs.readFileSync("web/static/app.js","utf8"), context);
  await tick();
  assert.equal(dashboard.dense, true);
  compact.click();
  assert.equal(compact["aria-pressed"], "false");
  group.click();
  assert.equal(group["aria-expanded"], "false");
  assert.deepEqual(rows.map(row => row.hidden), [true, false]);
  assert.equal(values.get("upyard-collapsed-one"), "on");
  rows = [{dataset:{instance:"one"}}];
  pause.click();
  pollAgain();
  await tick();
  assert.equal(rows[0].hidden, undefined);
  pause.click();
  await tick();
  assert.equal(rows[0].hidden, true);
}
testDisplayOptions();

// v0.2.0: shared mock element factory. Elements record textContent children
// and flag any innerHTML assignment so tests can prove data is rendered as
// text only.
function makeEl(tag) {
  const e = {
    tagName: tag, children: [], attrs: {}, dataset: {}, style: {},
    className: "", hidden: false, colSpan: 0, parentNode: null,
    _text: "", _ev: {},
  };
  Object.defineProperty(e, "textContent", {
    get() { return e._text; },
    set(v) { e._text = String(v); e.children = []; },
  });
  Object.defineProperty(e, "innerHTML", {
    get() { return ""; },
    set() { e._innerHTMLUsed = true; },
  });
  Object.defineProperty(e, "firstChild", { get() { return e.children[0] || null; } });
  e.appendChild = (c) => { e.children.push(c); c.parentNode = e; return c; };
  e.removeChild = (c) => {
    const i = e.children.indexOf(c);
    if (i >= 0) e.children.splice(i, 1);
    c.parentNode = null;
    return c;
  };
  e.setAttribute = (k, v) => { e.attrs[k] = String(v); };
  e.getAttribute = (k) => (k in e.attrs ? e.attrs[k] : null);
  e.addEventListener = (t, cb) => { e._ev[t] = cb; };
  e.dispatch = (t, arg) => e._ev[t] && e._ev[t](arg);
  e.querySelectorAll = () => [];
  return e;
}

function makeDashboardContext(search) {
  const byId = {};
  for (const id of ["instances-grid", "monitor-cards", "monitor-table-body", "expiry-list"]) {
    byId[id] = makeEl(id === "expiry-list" ? "ul" : "div");
  }
  byId["expiry-list"].parentElement = makeEl("section");
  byId["dashboard-root"] = { getAttribute: (k) => (k === "data-refresh-seconds" ? "60" : k === "data-instance-filter" ? (new URLSearchParams(search).get("instance") || "") : "") };
  byId["refresh-now"] = makeEl("button");
  byId["pause-refresh"] = makeEl("button");
  byId["refresh-status"] = makeEl("span");
  byId["monitor-filter-bar"] = makeEl("form");
  byId["monitor-search"] = makeEl("input");
  byId["monitor-tag-filter"] = makeEl("select");
  byId["clear-monitor-filters"] = makeEl("a");
  const ctx = { byId, fetched: [], replaced: [] };
  const document = {
    title: "Dashboard", documentElement: { getAttribute: () => "light" },
    querySelector: () => null,
    querySelectorAll: (sel) => {
      if (sel !== "[data-instance]") return [];
      return [...byId["monitor-cards"].children, ...byId["monitor-table-body"].children]
        .filter((el) => el.dataset && el.dataset.instance);
    },
    getElementById: (id) => byId[id] || null,
    createElement: makeEl,
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
  };
  const window = {
    document, URLSearchParams, isSecureContext: true,
    localStorage: { getItem: () => null, setItem() {} },
    location: { search, pathname: "/", hash: "" },
    history: { replaceState: (_a, _b, url) => ctx.replaced.push(String(url)) },
    addEventListener() {},
    setInterval() { return 0; },
    async fetch(url) {
      ctx.fetched.push(String(url));
      return { ok: true, json: () => ctx.payload };
    },
  };
  window.window = window;
  ctx.window = window;
  ctx.document = document;
  ctx.refresh = () => byId["refresh-now"].dispatch("click");
  return ctx;
}

function runDashboard(ctx) {
  vm.runInNewContext(fs.readFileSync("web/static/app.js", "utf8"), ctx.window);
}

function cardRows(ctx) {
  return ctx.byId["monitor-cards"].children.filter((c) => c.dataset && c.dataset.instance);
}

function tableRows(ctx) {
  return ctx.byId["monitor-table-body"].children.filter((c) => c.dataset && c.dataset.instance);
}

function dlValue(card, label) {
  const dl = card.children.find((c) => c.tagName === "dl");
  for (let i = 0; i < dl.children.length; i += 2) {
    if (dl.children[i]._text === label) return dl.children[i + 1];
  }
  throw new Error("missing dl row " + label);
}

function innerHTMLUsed(root, seen = new Set()) {
  if (!root || seen.has(root)) return false;
  seen.add(root);
  if (root._innerHTMLUsed) return true;
  return (root.children || []).some((c) => innerHTMLUsed(c, seen));
}

// Uptime percentages render verbatim from the server display fields on cards
// and in the table, show "unavailable" when absent, never round up to 100%,
// and mark stale-instance values as last known.
async function testUptimeRendering() {
  const ctx = makeDashboardContext("?instance=one");
  ctx.payload = {
    signals: [], summary: {}, instances: [], certificates: [],
    monitors: [
      { instance: "one", id: "1", name: "Alpha", type: "http", status: "up", status_label: "Up",
        uptime_24h_display: "99.95%", uptime_30d_display: "99.8%", uptime_365d_display: "100%" },
      { instance: "one", id: "2", name: "Beta <script>alert(1)</script>", type: "http", status: "up", status_label: "Up",
        uptime_24h_display: "99.99%" },
      { instance: "one", id: "3", name: "Gamma", type: "http", status: "up", status_label: "Up",
        uptime_24h_display: "unavailable" },
      { instance: "one", id: "4", name: "Delta", type: "http", status: "unknown", status_label: "Unknown",
        uptime_24h_display: "85%", uptime_365h_display: undefined, uptime_stale: true },
      { instance: "one", id: "5", name: "Epsilon", type: "http", status: "unknown", status_label: "Unknown",
        uptime_24h_display: "unavailable", uptime_stale: true },
    ],
  };
  runDashboard(ctx);
  await tick();
  assert.deepEqual(ctx.fetched, ["/api/status?instance=one&signals=all"]);
  const cards = cardRows(ctx);
  assert.equal(cards.length, 5);

  // Primary 24h figure plus 30d/365d details on cards.
  const h24 = dlValue(cards[0], "24h uptime");
  assert.equal(h24.children[0]._text, "99.95%");
  assert.equal(h24.children[0].className, "num");
  assert.equal(dlValue(cards[0], "30d uptime").children[0]._text, "99.8%");
  assert.equal(dlValue(cards[0], "365d uptime").children[0]._text, "100%");

  // Never rounded up to 100%: the server-truncated 99.99% renders as-is.
  const betaCell = tableRows(ctx)[1].children[5];
  assert.equal(betaCell._text, "99.99%");
  assert.notEqual(betaCell._text, "100%");
  assert.equal(dlValue(cards[1], "24h uptime").children[0]._text, "99.99%");

  // Missing data shows "unavailable", never 0% or 100%.
  assert.equal(dlValue(cards[2], "24h uptime").children[0]._text, "unavailable");
  assert.equal(tableRows(ctx)[2].children[5]._text, "unavailable");

  // Stale instance values stay visible but carry the last-known mark.
  const staleCard = dlValue(cards[3], "24h uptime").children[0];
  assert.equal(staleCard._text, "85%");
  assert.match(staleCard.className, /uptime-stale/);
  const note = staleCard.children.find((c) => c.className === "uptime-stale-note");
  assert.equal(note && note._text, "(last known)");
  const staleTd = tableRows(ctx)[3].children[5];
  assert.match(staleTd.className, /uptime-stale/);
  assert.equal(staleTd.children.some((c) => c._text === "(last known)"), true);
  assert.equal(cards[3].hidden, false);
  assert.match(staleCard.attrs.title, /last known value/);
  // The stale window with a value and the unavailable one differ exactly as
  // the server template renders them: unavailable is never "last known" and
  // keeps the plain title; the 30d window of Delta has no value either.
  const unavail = dlValue(cards[4], "24h uptime").children[0];
  assert.equal(unavail._text, "unavailable");
  assert.equal(unavail.className, "num");
  assert.equal(unavail.children.length, 0);
  assert.equal(unavail.attrs.title, "Uptime over the last 24 hours");
  const unavailTd = tableRows(ctx)[4].children[5];
  assert.equal(unavailTd.className, "num");
  assert.equal(unavailTd.children.length, 0);
  assert.equal(unavailTd.attrs.title, "Uptime over the last 24 hours");
  assert.equal(dlValue(cards[3], "30d uptime").children[0]._text, "unavailable");
  assert.equal(dlValue(cards[3], "30d uptime").children[0].children.length, 0);

  assert.equal(innerHTMLUsed(ctx.byId["monitor-cards"]), false);
  assert.equal(innerHTMLUsed(ctx.byId["monitor-table-body"]), false);
}
testUptimeRendering();

// Search and tag filters combine with the down-only view, live in the URL,
// survive refreshes without losing typed text, and show a clearable empty
// state. Hostile names/tags render as text only.
async function testMonitorFilters() {
  const ctx = makeDashboardContext("?status=down");
  ctx.payload = {
    signals: [], summary: {}, instances: [], certificates: [],
    monitors: [
      { instance: "one", id: "1", name: "Alpha Down", status: "down", status_label: "Down", tags: ["env=prod"] },
      { instance: "one", id: "2", name: "Beta Down", status: "down", status_label: "Down", tags: ["team"] },
      { instance: "two", id: "3", name: "Gamma <img src=x onerror=alert(1)>", status: "down", status_label: "Down", tags: ["env=prod"] },
    ],
  };
  ctx.byId["monitor-tag-filter"].options = [{ value: "" }, { value: "env=prod" }, { value: "team" }];
  runDashboard(ctx);
  await tick();
  const cards = () => cardRows(ctx);
  const visible = () => cards().map((c) => c._monitor.name).filter((_, i) => !cards()[i].hidden);
  assert.equal(cards().length, 3);
  assert.deepEqual(visible(), ["Alpha Down", "Beta Down", "Gamma <img src=x onerror=alert(1)>"]);

  // Text search: case-insensitive substring on the name.
  ctx.byId["monitor-search"].value = "ALPHA";
  ctx.byId["monitor-search"].dispatch("input");
  assert.deepEqual(visible(), ["Alpha Down"]);
  assert.match(ctx.replaced.at(-1), /^\/\?status=down&q=ALPHA$/);

  // Tag filter matches the displayed tag string; AND with the search.
  ctx.byId["monitor-tag-filter"].value = "env=prod";
  ctx.byId["monitor-tag-filter"].dispatch("change");
  assert.deepEqual(visible(), ["Alpha Down"]);
  ctx.byId["monitor-search"].value = "gamma";
  ctx.byId["monitor-search"].dispatch("input");
  assert.deepEqual(visible(), ["Gamma <img src=x onerror=alert(1)>"]);
  assert.match(ctx.replaced.at(-1), /q=gamma/);
  assert.match(ctx.replaced.at(-1), /tag=env%3Dprod/);
  assert.match(ctx.replaced.at(-1), /status=down/);
  assert.equal(ctx.byId["clear-monitor-filters"].hidden, false);
  assert.equal(innerHTMLUsed(ctx.byId["monitor-cards"]), false);

  // Auto-refresh re-renders from /api/status; filters still apply and the
  // typed text and selection are untouched.
  ctx.refresh();
  await tick();
  assert.equal(cards().length, 3);
  assert.deepEqual(visible(), ["Gamma <img src=x onerror=alert(1)>"]);
  assert.equal(ctx.byId["monitor-search"].value, "gamma");
  assert.equal(ctx.byId["monitor-tag-filter"].value, "env=prod");

  // Empty state appears when nothing matches and offers a way to clear.
  ctx.byId["monitor-search"].value = "zzz";
  ctx.byId["monitor-search"].dispatch("input");
  assert.deepEqual(visible(), []);
  const emptyPanel = ctx.byId["monitor-cards"].children.find((c) => c.id === "filter-empty");
  assert.ok(emptyPanel, "cards empty state missing");
  assert.match(emptyPanel._text, /No monitors match the current filters/);
  const clearBtn = emptyPanel.children.find((c) => c.tagName === "button");
  assert.equal(clearBtn && clearBtn._text, "Clear search and tag filters");
  const emptyRow = ctx.byId["monitor-table-body"].children.find((c) => c.id === "filter-empty-row");
  assert.ok(emptyRow, "table empty state missing");

  // Clearing from the empty state restores the full down-only list.
  clearBtn.dispatch("click");
  assert.deepEqual(visible(), ["Alpha Down", "Beta Down", "Gamma <img src=x onerror=alert(1)>"]);
  assert.equal(ctx.byId["monitor-search"].value, "");
  assert.equal(ctx.byId["monitor-tag-filter"].value, "");
  assert.match(ctx.replaced.at(-1), /^\/\?status=down$/);
  assert.equal(ctx.byId["clear-monitor-filters"].hidden, true);

  // The bar's clear link does the same.
  ctx.byId["monitor-search"].value = "alpha";
  ctx.byId["monitor-search"].dispatch("input");
  assert.deepEqual(visible(), ["Alpha Down"]);
  ctx.byId["clear-monitor-filters"].dispatch("click", { preventDefault() {} });
  assert.deepEqual(visible(), ["Alpha Down", "Beta Down", "Gamma <img src=x onerror=alert(1)>"]);
}
testMonitorFilters();

// The server-rendered control values are authoritative on load (not
// overwritten); an unknown tag stays selected with no matches, like the server.
async function testFilterURLParsing() {
  const ctx = makeDashboardContext("?q=beta&tag=nosuchtag");
  ctx.payload = {
    signals: [], summary: {}, instances: [], certificates: [],
    all_tags: ["env=prod", "team"],
    monitors: [
      { instance: "one", id: "1", name: "Alpha Down", status: "down", status_label: "Down", tags: ["env=prod"] },
      { instance: "one", id: "2", name: "Beta Down", status: "down", status_label: "Down", tags: ["team"] },
    ],
  };
  ctx.byId["monitor-search"].value = "beta";
  ctx.byId["monitor-tag-filter"].options = [{ value: "" }, { value: "env=prod" }, { value: "team" }, { value: "nosuchtag" }];
  ctx.byId["monitor-tag-filter"].value = "nosuchtag";
  runDashboard(ctx);
  await tick();
  assert.equal(ctx.byId["monitor-search"].value, "beta");
  assert.equal(ctx.byId["monitor-tag-filter"].value, "nosuchtag");
  assert.ok(cardRows(ctx).every((c) => c.hidden), "unknown tag must match nothing");
  // The refresh found the options unchanged (selection included) and left
  // the select untouched.
  assert.equal(ctx.byId["monitor-tag-filter"].children.length, 0);
  assert.equal(ctx.byId["monitor-tag-filter"].value, "nosuchtag");
  assert.ok(ctx.byId["monitor-cards"].children.find((c) => c.id === "filter-empty"));
  assert.equal(ctx.replaced.length, 0);

  // Over-long query: the server already clamped the input; JS keeps it.
  const ctx2 = makeDashboardContext("?q=" + "x".repeat(150));
  ctx2.payload = ctx.payload;
  ctx2.byId["monitor-search"].value = "x".repeat(100);
  runDashboard(ctx2);
  await tick();
  assert.equal(ctx2.byId["monitor-search"].value, "x".repeat(100));
  assert.equal(ctx2.replaced.length, 0);
}
testFilterURLParsing();

// Sanitising matches the server: Cc and Cf stripped, capped by code points.
async function testFilterSanitising() {
  const ctx = makeDashboardContext("");
  ctx.payload = { signals: [], summary: {}, instances: [], certificates: [], all_tags: [],
    monitors: [{ instance: "one", id: "1", name: "Alpha", status: "up", tags: [] }] };
  runDashboard(ctx);
  await tick();
  const search = ctx.byId["monitor-search"];
  search.value = "al\u200Bph\u202Ea\u0007";
  search.dispatch("input");
  assert.equal(cardRows(ctx)[0].hidden, false, "format/control characters must be stripped");
  assert.match(ctx.replaced.at(-1), /q=alpha$/);
  // 100 astral code points are 200 UTF-16 units but within the cap.
  search.value = "\u{1F600}".repeat(120);
  search.dispatch("input");
  assert.equal(ctx.replaced.at(-1), "/?q=" + encodeURIComponent("\u{1F600}".repeat(100)));
}
testFilterSanitising();

// Tag options follow refreshes, keep the selection, and render as text.
async function testTagOptionsRefresh() {
  const ctx = makeDashboardContext("");
  ctx.payload = { signals: [], summary: {}, instances: [], certificates: [],
    all_tags: ["env=prod"],
    monitors: [{ instance: "one", id: "1", name: "Alpha", status: "up", tags: ["env=prod"] }] };
  const field = makeEl("label");
  field.hidden = true;
  ctx.byId["monitor-tag-field"] = field;
  runDashboard(ctx);
  await tick();
  const select = ctx.byId["monitor-tag-filter"];
  assert.deepEqual(select.children.map((o) => o.value), ["", "env=prod"]);
  assert.equal(field.hidden, false);
  select.value = "env=prod";
  select.dispatch("change");
  ctx.payload = { ...ctx.payload, all_tags: ["<img src=x onerror=alert(1)>", "team"],
    monitors: [{ instance: "one", id: "1", name: "Alpha", status: "up", tags: ["team"] }] };
  ctx.refresh();
  await tick();
  assert.deepEqual(select.children.map((o) => o.value), ["", "<img src=x onerror=alert(1)>", "team", "env=prod"]);
  assert.equal(select.value, "env=prod");
  assert.equal(cardRows(ctx)[0].hidden, true);
  assert.equal(innerHTMLUsed(select), false);
  ctx.payload = { ...ctx.payload, all_tags: [] };
  select.value = "";
  select.dispatch("change");
  ctx.refresh();
  await tick();
  assert.equal(field.hidden, true);
}
testTagOptionsRefresh();

// The empty-state panel survives refreshes (same node, so focus is kept).
async function testEmptyStateInPlace() {
  const ctx = makeDashboardContext("?q=zzz");
  ctx.payload = { signals: [], summary: {}, instances: [], certificates: [], all_tags: [],
    monitors: [{ instance: "one", id: "1", name: "Alpha", status: "up", tags: [] }] };
  ctx.byId["monitor-search"].value = "zzz";
  runDashboard(ctx);
  await tick();
  const panel = ctx.byId["monitor-cards"].children.find((c) => c.id === "filter-empty");
  const row = ctx.byId["monitor-table-body"].children.find((c) => c.id === "filter-empty-row");
  assert.ok(panel && row);
  assert.equal(panel.getAttribute("role"), "status");
  const button = panel.children.find((c) => c.tagName === "button");
  assert.equal(button._text, "Clear search and tag filters");
  ctx.refresh();
  await tick();
  assert.equal(ctx.byId["monitor-cards"].children.find((c) => c.id === "filter-empty"), panel);
  assert.equal(ctx.byId["monitor-table-body"].children.find((c) => c.id === "filter-empty-row"), row);
  assert.equal(panel.children.find((c) => c.tagName === "button"), button);
  assert.equal(ctx.byId["monitor-cards"].children.filter((c) => c.id === "filter-empty").length, 1);
  button.dispatch("click");
  assert.equal(ctx.byId["monitor-cards"].children.find((c) => c.id === "filter-empty"), undefined);
}
testEmptyStateInPlace();

// Wall mode has no filter bar: q/tag are ignored and not sent on refresh.
async function testWallIgnoresFilters() {
  const ctx = makeDashboardContext("?view=wall&q=zzz&tag=team");
  delete ctx.byId["monitor-filter-bar"];
  ctx.payload = { signals: [], summary: {}, instances: [], certificates: [], all_tags: ["team"],
    monitors: [{ instance: "one", id: "1", name: "Alpha", status: "up", tags: [] }] };
  runDashboard(ctx);
  await tick();
  assert.deepEqual(ctx.fetched, ["/api/status?signals=all"]);
  assert.equal(cardRows(ctx)[0].hidden, false);
  assert.equal(ctx.byId["monitor-cards"].children.find((c) => c.id === "filter-empty"), undefined);
}
testWallIgnoresFilters();

// With filters active and no monitors at all, JS shows the same filtered
// empty-state wording as the server, not the generic or Down-only text.
async function testFilterEmptyWithNoMonitors() {
  const ctx = makeDashboardContext("?q=zzz");
  ctx.payload = { signals: [], summary: {}, instances: [], certificates: [], all_tags: [], monitors: [] };
  ctx.byId["monitor-search"].value = "zzz";
  runDashboard(ctx);
  await tick();
  const panel = ctx.byId["monitor-cards"].children.find((c) => c.id === "filter-empty");
  const row = ctx.byId["monitor-table-body"].children.find((c) => c.id === "filter-empty-row");
  assert.ok(panel && row);
  assert.equal(ctx.byId["monitor-cards"].children.length, 1);
  assert.equal(ctx.byId["monitor-table-body"].children.length, 1);
}
testFilterEmptyWithNoMonitors();

// The narrow-phone wrap rule must come after the nowrap rules it overrides.
function testNarrowStaleRuleOrder() {
  const css = fs.readFileSync(__dirname + "/../web/static/style.css", "utf8");
  const narrow = css.indexOf("@media (max-width: 30rem) {\n  .uptime-stale,");
  assert.ok(narrow > 0);
  assert.ok(narrow > css.indexOf("\n.num {"));
  assert.ok(narrow > css.indexOf("\n.uptime-stale-note {"));
}
testNarrowStaleRuleOrder();

// display rules on .btn/.filter-field must not defeat the hidden attribute.
function testHiddenRuleWins() {
  const css = fs.readFileSync(__dirname + "/../web/static/style.css", "utf8");
  assert.match(css, /\n\[hidden\]\s*\{\s*display:\s*none\s*!important;\s*\}/);
}
testHiddenRuleWins();
