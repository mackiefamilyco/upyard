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
