import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const modules = ["core.js", "peers.js", "junktune.js", "defaults.js", "newiface.js", "manage.js", "update.js"]
  .map(file => readFileSync(new URL("./" + file, import.meta.url), "utf8"));

function response(body, status = 200) {
  return {
    ok: status < 400,
    status,
    text: async () => typeof body === "string" ? body : JSON.stringify(body),
  };
}

function loadConsole(hash = "#a") {
  const handlers = new Map();
  const docHandlers = new Map();
  const elements = new Map();
  const requests = [];
  const timers = [];
  const ifaces = ["a", "b"].map(iface => ({
    dataset: { iface },
    classList: { toggle() {} },
    setAttribute() {},
  }));
  const forms = {
    defaultsform: ["endpoint", "allowed_ips", "dns", "keepalive", "jc", "jmin", "jmax", "extra"],
    editform: ["name", "address", "jc", "jmin", "jmax", "extra"],
  };
  const makeClassList = () => {
    const set = new Set();
    return {
      add: (...c) => c.forEach(x => set.add(x)),
      remove: (...c) => c.forEach(x => set.delete(x)),
      toggle: (x, force) => {
        if (force === undefined) set.has(x) ? set.delete(x) : set.add(x);
        else if (force) set.add(x);
        else set.delete(x);
      },
      contains: x => set.has(x),
    };
  };
  const document = {
    getElementById(id) {
      if (!elements.has(id)) {
        const element = {
          id, textContent: "", value: "", dataset: {}, style: {}, children: [], attributes: {},
          classList: makeClassList(),
          append(...nodes) { this.children.push(...nodes); },
          replaceChildren(...nodes) { this.children = nodes; },
          close() { this.open = false; },
          focus() {},
          select() {},
          showModal() { this.open = true; },
          setAttribute(k, v) { this.attributes[k] = String(v); },
          getAttribute(k) { return this.attributes[k] ?? null; },
          removeAttribute(k) { delete this.attributes[k]; },
          addEventListener(event, listener) { handlers.set(id + ":" + event, listener); },
        };
        for (const key of forms[id] || []) {
          let value = "";
          element[key] = {
            name: key,
            parentElement: { querySelector() { return null; } },
            get value() { return value; },
            set value(next) { value = String(next); },
          };
        }
        if (id === "editform") {
          element.querySelectorAll = () => [element.jc, element.jmin, element.jmax];
        }
        elements.set(id, element);
      }
      return elements.get(id);
    },
    addEventListener(event, listener) {
      if (!docHandlers.has(event)) docHandlers.set(event, []);
      docHandlers.get(event).push(listener);
    },
    createElement() {
      return {
        textContent: "", value: "", children: [],
        append(...nodes) { this.children.push(...nodes); },
        remove() {},
      };
    },
    documentElement: {
      attributes: {},
      setAttribute(k, v) { this.attributes[k] = String(v); },
      getAttribute(k) { return this.attributes[k] ?? null; },
    },
    querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; },
    querySelectorAll(selector) { return selector === ".iface" ? ifaces : []; },
  };
  const context = vm.createContext({
    document,
    URLSearchParams,
    location: { hash },
    window: { addEventListener(event, handler) { handlers.set(event, handler); } },
    setInterval() {},
    setTimeout(fn) { timers.push(fn); },
    fetch(url, options = {}) {
      return new Promise(resolve => requests.push({ url, options, resolve }));
    },
  });
  for (const mod of modules) vm.runInContext(mod, context);
  vm.runInContext("showToast = () => {}; showErr = () => {}; bootConsole();", context);
  function reply(url, body, status) {
    const i = requests.findIndex(req => req.url === url);
    assert.notEqual(i, -1, "нет ожидаемого запроса " + url);
    requests.splice(i, 1)[0].resolve(response(body, status));
  }
  return {
    context, document, handlers, docHandlers, requests, timers, reply,
    run: code => vm.runInContext(code, context),
  };
}

const defaultsA = { endpoint: "198.51.100.10:443", allowed_ips: "0.0.0.0/0", jc: 4, jmin: 80, jmax: 600 };
const defaultsB = { endpoint: "203.0.113.20:3478", allowed_ips: "0.0.0.0/0", jc: 5, jmin: 100, jmax: 700 };

test("late defaults from A cannot overwrite the B form or be saved to B", async () => {
  const app = loadConsole();
  app.run('state.tab = "defaults"');
  const a = app.run("loadDefaultsTab()");
  const form = app.document.getElementById("defaultsform");
  app.run('switchIface("b")');
  const submit = () => app.handlers.get("defaultsform:submit")({ target: form, preventDefault() {} });
  await submit();
  assert.equal(app.requests.some(req => req.options.method === "PUT"), false);
  app.reply("/api/ifaces/b/defaults", defaultsB);
  await new Promise(setImmediate);
  app.reply("/api/ifaces/a/defaults", defaultsA);
  await a;
  assert.equal(form.endpoint.value, defaultsB.endpoint);
  const save = submit();
  const write = app.requests.find(req => req.options.method === "PUT");
  assert.equal(write.url, "/api/ifaces/b/defaults");
  assert.equal(JSON.parse(write.options.body).endpoint, defaultsB.endpoint);
  write.resolve(response({}));
  await save;
});

test("late peer and summary responses from A do not replace B data", async () => {
  const app = loadConsole();
  app.run('switchIface("b")');
  app.reply("/api/ifaces/b/peers", [{ id: "b", name: "peer B", address: "203.0.113.1" }]);
  app.reply("/api/ifaces/b/summary", { interface: "b", listen_port: 3478 });
  await new Promise(setImmediate);
  app.reply("/api/ifaces/a/peers", [{ id: "a", name: "peer A", address: "198.51.100.1" }]);
  app.reply("/api/ifaces/a/summary", { interface: "a", listen_port: 443 });
  await new Promise(setImmediate);
  assert.equal(app.run("window.__peers[0].id"), "b");
  assert.match(app.document.getElementById("srvline").innerHTML, /3478/);
});

test("unknown fragments and Back to a bare URL select the first interface", () => {
  const app = loadConsole("#unknown");
  assert.equal(app.run("state.iface"), "a");
  app.context.location.hash = "#b";
  app.handlers.get("hashchange")();
  assert.equal(app.run("state.iface"), "b");
  app.context.location.hash = "";
  app.handlers.get("hashchange")();
  assert.equal(app.run("state.iface"), "a");
});

test("plaintext auth and proxy errors retain their status and readable cause", async () => {
  const app = loadConsole();
  for (const status of [401, 429, 502]) {
    const failure = app.run('api("GET", "/probe")');
    app.reply("/api/ifaces/a/probe", "Проверьте подключение", status);
    await assert.rejects(failure, error => error.message.includes(String(status)) &&
      error.message.includes("Проверьте подключение"));
  }
});

test("peer table refresh restores focus to the matching control", async () => {
  const app = loadConsole();
  const control = { dataset: { id: "peer", act: "menu" }, classList: { contains: () => false } };
  app.document.activeElement = control;
  let focused = false;
  app.document.getElementById("rows").querySelectorAll = () => [{
    ...control,
    focus() { focused = true; },
  }];
  app.reply("/api/ifaces/a/peers", [{ id: "peer", name: "peer A", address: "198.51.100.1" }]);
  await new Promise(setImmediate);
  assert.equal(focused, true);
});

test("connection status filtering composes with search and leaves direct settings in the row", async () => {
  const app = loadConsole();
  const now = Math.floor(Date.now() / 1000);
  app.reply("/api/ifaces/a/peers", [
    { id: "phone", name: "Phone", address: "198.51.100.10", last_handshake: now, enabled: true },
    { id: "laptop", name: "Laptop", address: "198.51.100.11", enabled: true, never_connected: true },
    { id: "tablet", name: "Tablet", address: "198.51.100.12", enabled: false },
  ]);
  await new Promise(setImmediate);

  const filter = app.document.getElementById("peerfilter");
  filter.value = "attention";
  app.handlers.get("peerfilter:change")?.();
  const rows = app.document.getElementById("rows");
  assert.match(rows.innerHTML, /Laptop/);
  assert.doesNotMatch(rows.innerHTML, /Phone|Tablet/);
  assert.match(rows.innerHTML, /data-act="edit">Настроить/);

  app.document.getElementById("search").value = "phone";
  app.handlers.get("search:input")();
  assert.doesNotMatch(rows.innerHTML, /Laptop|Phone/);
  filter.value = "all";
  app.handlers.get("peerfilter:change")();
  assert.match(rows.innerHTML, /Phone/);
});

test("a completed create request leaves a newer connection draft open", async () => {
  const app = loadConsole();
  app.reply("/api/ifaces/a/peers", []);
  await new Promise(setImmediate);
  const open = app.document.getElementById("addopen");
  const input = app.document.getElementById("newname");
  open.onclick();
  input.value = "First";
  const creating = app.run("addPeer()");
  app.document.getElementById("addclose").onclick();
  open.onclick();
  input.value = "Second";
  app.reply("/api/ifaces/a/peers", {id:"first",name:"First",qr_png_base64:"fixture"}, 201);
  await creating;
  assert.equal(app.document.getElementById("adddlg").open,true);
  assert.equal(input.value,"Second");
  assert.equal(app.document.getElementById("qrdlg").open,undefined);
});

test("peer counts distinguish peers which have never connected", async () => {
  const app = loadConsole();
  app.reply("/api/ifaces/a/summary", { interface: "a", peers_total: 2, peers_online: 0, peers_stale: 0, peers_never: 2 });
  await new Promise(setImmediate);
  assert.match(app.document.getElementById("kpis").innerHTML, /Без первого хендшейка: 2/);
  assert.doesNotMatch(app.document.getElementById("kpis").innerHTML, /все на связи/);
});

test("detach posts the preview token only after confirmation", async () => {
  const app = loadConsole();
  app.run('state.tab = "manage"; confirmByName = id => id === "b"');
  const action = app.run('window.manageAction("b", "detach")');
  const previewReq = app.requests.find(req => req.url === "/api/manage/preview");
  assert.equal(previewReq?.options.method, "POST");
  assert.deepEqual(JSON.parse(previewReq.options.body), { action: "detach", id: "b" });
  app.reply("/api/manage/preview", {
    id: "b", action: "detach", preview_token: "token-for-b",
  });
  await new Promise(setImmediate);
  const dialog = app.document.getElementById("manage-preview");
  assert.equal(dialog.open, true);
  assert.match(app.document.getElementById("adopt-preview").textContent, /"id": "b"/);
  assert.equal(app.requests.some(req => req.url === "/api/manage/requests" && req.options.method === "POST"), false);
  dialog.returnValue = "save";
  app.handlers.get("manage-preview:close")();
  await new Promise(setImmediate);
  const write = app.requests.find(req => req.url === "/api/manage/requests" && req.options.method === "POST");
  assert.equal(write.url, "/api/manage/requests");
  assert.deepEqual(JSON.parse(write.options.body), { preview_token: "token-for-b" });
  write.resolve(response({ name: "request.json" }));
  await action;
});

test("peer config saves only junk settings and refreshes its QR", async () => {
  const app = loadConsole();
  app.run('showPeerConfig("test", "new-peer", "a")');
  const button = app.document.getElementById("qrgeneratejitter");
  assert.equal(typeof button.onclick, "function");
  const firstQR = app.document.getElementById("qrimg").src;

  const generate = button.onclick();
  app.reply("/api/ifaces/a/generate/jitter", { jc: 5, jmin: 90, jmax: 420 });
  await generate;
  assert.match(app.document.getElementById("qrjittervalues").textContent, /Jc = 5/);
  assert.equal(app.requests.some(req => req.options.method === "PATCH"), false);

  const saving = app.document.getElementById("qrsavejitter").onclick();
  const write = app.requests.find(req => req.options.method === "PATCH");
  assert.equal(write.url, "/api/ifaces/a/peers/new-peer");
  assert.deepEqual(JSON.parse(write.options.body), { jitter: { jc: 5, jmin: 90, jmax: 420 } });
  app.reply(write.url, {});
  await saving;
  assert.equal(app.document.getElementById("qrdlg").open, true);
  assert.notEqual(app.document.getElementById("qrimg").src, firstQR);
  assert.equal(app.document.getElementById("qrdl").href, "/api/ifaces/a/peers/new-peer/config");

  app.document.getElementById("qrvpn").onclick();
  assert.match(app.document.getElementById("qrimg").src, /vpnqr\?v=/);
});

test("closing the peer config discards a late junk generation response", async () => {
  const app = loadConsole();
  app.run('showPeerConfig("test", "test", "a")');
  const button = app.document.getElementById("qrgeneratejitter");
  assert.equal(typeof button.onclick, "function");

  const generate = button.onclick();
  app.document.getElementById("qrdlg").close();
  app.reply("/api/ifaces/a/generate/jitter", { jc: 5, jmin: 90, jmax: 420 });
  await generate;
  assert.equal(app.document.getElementById("qrjitterpreview").hidden, true);
});

test("new interface regenerates only the client junk settings", async () => {
  const app = loadConsole();
  app.document.getElementById("genifaceprofile").value = "sip";
  app.document.getElementById("drafttiming").checked = true;
  app.document.getElementById("draftpaddingon").checked = true;
  app.document.getElementById("draftpadding").value = "10-100";
  const generate = app.document.getElementById("genifacebtn").onclick();
  const endpoint = "/api/ifaces/a/generate/obfuscation-draft";
  assert.match(app.requests.find(r => r.url === endpoint).options.body, /"timing_jitter":true/);
  app.reply(endpoint, {
    server_block: "S1 = 21", jitter: { jc: 4, jmin: 70, jmax: 400 },
    client_block: "S1 = 21\nJc = 4\nJmin = 70\nJmax = 400\nI1 = <r 3>",
    cps: ["<r 3>", "<r 2>"], profile: "sip", listen_port: 5060, keepalive: "25-35",
  });
  await generate;

  const button = app.document.getElementById("genifacejitter");
  assert.equal(typeof button.onclick, "function");
  const jitter = button.onclick();
  app.reply("/api/ifaces/a/generate/jitter", { jc: 6, jmin: 85, jmax: 500 });
  await jitter;
  assert.match(app.document.getElementById("ifacejitter").textContent, /Jc = 6/);
  assert.equal(app.document.getElementById("ifaceblock").textContent, "S1 = 21");
  assert.match(app.document.getElementById("ifacei1").textContent, /<r 3>/);
  assert.match(app.document.getElementById("ifacei1").textContent, /I2 = <r 2>/);
  assert.match(app.document.getElementById("ifaceclientblock").textContent, /Jc = 6/);
  assert.match(app.document.getElementById("ifacemimicry").textContent, /SIP.*UDP 5060/);
});

test("peer config displays its effective CPS metadata and offers control export", async () => {
  const app = loadConsole();
  app.run('showPeerConfig("test", "test", "a")');
  app.reply("/api/ifaces/a/peers/test/mimicry", {
    profile: "dns", source: "peer", endpoint_port: 5300, profile_port: 53,
    port_mismatch: true, has_cps: true,
  });
  await new Promise(setImmediate);
  assert.match(app.document.getElementById("qrmimicry").textContent, /DNS.*5300.*Порт профиля.*53/);
  assert.equal(app.document.getElementById("qrcompare").hidden, false);
  assert.equal(app.document.getElementById("qrbaseline").href, "/api/ifaces/a/peers/test/config");
  assert.equal(app.document.getElementById("qrvariant").href, "/api/ifaces/a/peers/test/config-compare");
  assert.match(app.document.getElementById("qrcomparehint").textContent, /без I1–I5/);

  app.run('showPeerConfig("unsigned", "unsigned", "a")');
  app.reply("/api/ifaces/a/peers/unsigned/mimicry", {has_cps:false});
  await new Promise(setImmediate);
  assert.equal(app.document.getElementById("qrvariant").href, "/api/ifaces/a/peers/unsigned/config-compare");
  assert.match(app.document.getElementById("qrcomparehint").textContent, /мусорные пакеты/);
});

test("autotune tab explains missing setup and does not contact a router", () => {
  const app = loadConsole();
  app.run('selectTab("junktune")');
  assert.match(app.document.getElementById("qrtunestatus").textContent, /подключите.*тестовый туннель/i);
  assert.equal(app.document.getElementById("qrtunestart").disabled, true);
  assert.equal(app.document.getElementById("tunesetup").hidden, false);
  assert.equal(app.requests.some(r => r.url.endsWith("/junktune")), false);
});

test("autotune shortcut only opens for the paired peer and results update that peer", async () => {
  const app = loadConsole();
  Object.assign(app.document.getElementById("qrtune").dataset, { iface: "b", peer: "lab" });
  app.run('showPeerConfig("working peer", "live", "a")');
  assert.equal(app.document.getElementById("qropentune").hidden, true);
  app.document.getElementById("qropentune").onclick();
  assert.equal(app.run("state.tab"), "peers");
  app.document.getElementById("qrdlg").close();
  app.run('switchIface("b"); showPeerConfig("Lab", "lab", "b")');
  assert.equal(app.document.getElementById("qropentune").hidden, false);
  app.document.getElementById("qropentune").onclick();
  assert.equal(app.run("state.tab"), "junktune");
  assert.equal(app.document.getElementById("qrdlg").open, false);
  assert.match(app.document.getElementById("tunetarget").textContent, /выделенный туннель интерфейса b/);
  const path = "/api/ifaces/b/peers/lab/junktune";
  app.reply(path, { options: {profile:"dns", max_attempts:7, threshold_pct:95, auto_apply:true} });
  await new Promise(setImmediate);
  assert.equal(app.document.getElementById("tuneadvanced").open, false);
  assert.match(app.document.getElementById("tuneoptionssummary").textContent, /DNS.*7/);

  const start = app.document.getElementById("qrtunestart");
  assert.equal(typeof start.onclick, "function");
  const beginning = start.onclick();
  const submitted = JSON.parse(app.requests.find(r => r.url === path).options.body);
  assert.equal(submitted.profile, "dns");
  assert.equal(submitted.max_attempts, 7);
  assert.equal(submitted.auto_apply, false);
  const result = {
    id: "run", running: false,
    options: {profile: "random"}, can_apply: true, result: { best: 1, attempts: [
      { jitter: { jc: 4, jmin: 72, jmax: 323 }, successes: 0, runs: 3, median_ms: 0 },
      { jitter: { jc: 6, jmin: 99, jmax: 432 }, profile: "dns", domain: "example.com", cps: ["<r 8>"], successes: 3, runs: 3, avg_ms: 44 },
    ] },
  };
  app.reply(path, { id: "run", running: true }, 202);
  await beginning;
  assert.equal(app.document.getElementById("qrtunecancel").hidden, false);
  app.timers.shift()();
  app.reply(path, result);
  await new Promise(setImmediate);
  const attempt = app.document.getElementById("qrtuneattempts").children[1];
  assert.match(attempt.children.map(el => el.textContent).join(" "), /3 из 3/);
  const select = app.document.getElementById("qrtuneselection");
  assert.deepEqual(select.children.map(option => option.value), ["1"]);
  assert.match(attempt.children.map(el => el.textContent).join(" "), /DNS.*example\.com/);
  assert.equal(app.document.getElementById("tunedpackets").textContent, "I1 = <r 8>");
  assert.equal(app.document.getElementById("tunedpreview").href, path + "/export?id=run&attempt=1");
  const applying = app.document.getElementById("qrtuneapply").onclick();
  const req = app.requests.find(r => r.url === path + "/apply");
  assert.deepEqual(JSON.parse(req.options.body), { id: "run", attempt: 1 });
  app.reply(req.url, {});
  await applying;

  assert.equal(app.document.getElementById("tunedconfig").href, "/api/ifaces/b/peers/lab/config");
  assert.equal(app.document.getElementById("tunedconfig").hidden, false);
  assert.equal(app.requests.some(r => r.url.includes("/live/junktune")), false);
});

test("connection card opens its editor and stages a measured recommendation without writing", async () => {
  const app = loadConsole();
  Object.assign(app.document.getElementById("qrtune").dataset, { iface: "a", peer: "lab" });
  app.run(`window.__peers = [{id:"client",name:"Laptop",enabled:true,never_connected:true,
    address:"198.51.100.4/32",overrides:{extra:{I1:"<r 2>",I2:"<r 3>",F:"on"}}}];
    state.defaults = {}; renderRows(); showPeerConfig("Laptop","client","a");`);
  assert.match(app.document.getElementById("rows").innerHTML, /data-act="connection" data-id="client">Laptop/);
  const config = app.document.getElementById("qrdlg");
  assert.match(app.document.getElementById("qrconnectionstatus").textContent, /первое подключение/i);
  assert.equal(app.document.getElementById("qropentune").hidden, true);
  await app.document.getElementById("qredit").onclick?.();
  assert.equal(config.open, false);
  assert.equal(app.document.getElementById("editdlg").open, true);

  const form = app.document.getElementById("editform");
  const pending = app.document.getElementById("edittunefill").onclick();
  const path = "/api/ifaces/a/peers/lab/junktune";
  app.reply(path, { id: "run", running: false, can_apply: true, options: {profile: "dns"},
    result: { best: 1, attempts: [
      { profile: "current", runs: 3, successes: 2 },
      { profile: "dns", runs: 3, successes: 3, jitter: {jc: 5, jmin: 25, jmax: 65}, cps: ["<r 7>", "", "<r 9>", "", ""] },
    ] },
  });
  await pending;
  assert.equal(form.extra.value, "F = on\nI1 = <r 7>\nI3 = <r 9>");
  assert.deepEqual([form.jc.value, form.jmin.value, form.jmax.value], ["5", "25", "65"]);
  assert.equal(app.document.getElementById("editexactcps").checked, true);
  assert.equal(app.requests.some(r => ["POST", "PATCH"].includes(r.options.method)), false);

  const saving = app.handlers.get("editform:submit")({target:form, preventDefault(){}});
  const write = app.requests.find(r => r.options.method === "PATCH");
  assert.equal(write.url, "/api/ifaces/a/peers/client");
  assert.deepEqual(JSON.parse(write.options.body).overrides, {
    jc: 5, jmin: 25, jmax: 65, cps: ["<r 7>", "", "<r 9>", "", ""], extra: { F: "on" },
  });
  app.reply(write.url, {});
  await saving;
  assert.equal(config.open, true);
  assert.equal(app.document.getElementById("qrdl").href, "/api/ifaces/a/peers/client/config");
});

test("recommendation without signature packets explicitly clears CPS in the editor", async () => {
  const app = loadConsole();
  Object.assign(app.document.getElementById("qrtune").dataset, { iface: "a", peer: "lab" });
  app.run(`window.__peers = [{id:"client",name:"Laptop",enabled:true,address:"198.51.100.4/32",
    overrides:{extra:{I1:"<r 8>",F:"on"}}}]; state.defaults = {};`);
  await app.run('openEdit("client")');
  const pending = app.document.getElementById("edittunefill").onclick();
  app.reply("/api/ifaces/a/peers/lab/junktune", { id: "run", can_apply: true, options: {profile: "none"},
    result: { best: 1, attempts: [
      { profile: "current", runs: 3, successes: 2 },
      { profile: "none", runs: 3, successes: 3, jitter: {jc: 5, jmin: 25, jmax: 65} },
    ] },
  });
  await pending;
  assert.equal(app.document.getElementById("editform").extra.value, "F = on");
  assert.equal(app.document.getElementById("editexactcps").checked, true);
  const overrides = JSON.parse(app.run("JSON.stringify(collectOverrides())"));
  assert.deepEqual(overrides, {jc:5,jmin:25,jmax:65,cps:["","","","",""],extra:{F:"on"}});
});

test("fmtAgo clamps negative clock skew deltas to zero", () => {
  const app = loadConsole();
  const futureTs = Math.floor(Date.now() / 1000) + 60;
  assert.equal(app.run(`fmtAgo(${futureTs})`), "0 с назад");
});

test("junktune 4xx error is not overwritten by scheduled GET poll", async () => {
  const app = loadConsole();
  Object.assign(app.document.getElementById("qrtune").dataset, { iface: "a", peer: "lab" });
  app.run('selectTab("junktune")');
  app.reply("/api/ifaces/a/peers/lab/junktune", {});
  await new Promise(setImmediate);
  const timersBefore = app.timers.length;
  const start = app.document.getElementById("qrtunestart").onclick();
  app.reply("/api/ifaces/a/peers/lab/junktune", { error: "некорректный домен" }, 400);
  await start;
  assert.match(app.document.getElementById("qrtunestatus").textContent, /некорректный домен/);
  assert.equal(app.timers.length, timersBefore);
});

test("editrotate confirms using original peer name and locks button", async () => {
  const app = loadConsole();
  let seenPrompt = "";
  app.run(`window.__peers = [{id:"a+b",name:"Original",enabled:true,address:"10.11.0.2/32",overrides:{}}]; state.defaults = {};`);
  app.run("confirmByName = (name) => { globalThis.__seenConfirm = name; return true; }");
  await app.run('openEdit("a+b")');
  const form = app.document.getElementById("editform");
  form.name.value = "Unsaved Rename";
  const btn = app.document.getElementById("editrotate");
  const rotating = btn.onclick();
  assert.equal(btn.disabled, true);
  seenPrompt = app.run("globalThis.__seenConfirm");
  assert.equal(seenPrompt, "Original");
  const write = app.requests.find(r => r.options.method === "POST");
  assert.equal(write.url, "/api/ifaces/a/peers/a%2Bb/rotate");
  app.reply(write.url, { id: "a+b", name: "Original", qr_png_base64: "ok" });
  await rotating;
  assert.equal(btn.disabled, false);
});

test("genifacejitter leaves user draft inputs intact", async () => {
  const app = loadConsole();
  app.document.getElementById("draftjc").value = "7";
  app.document.getElementById("draftjmin").value = "80";
  app.document.getElementById("draftjmax").value = "300";
  app.run('lastIfaceClientBlock = "S1 = 21\\nJc = 4\\nJmin = 70\\nJmax = 400\\nI1 = <r 3>"');
  const p = app.document.getElementById("genifacejitter").onclick();
  app.reply("/api/ifaces/a/generate/jitter", { jc: 6, jmin: 85, jmax: 500 });
  await p;
  assert.equal(app.document.getElementById("draftjc").value, "7");
  assert.doesNotMatch(app.document.getElementById("ifaceclientblock").textContent, /\n\n/);
});

test("qr dialog cleanup runs on close event", () => {
  const app = loadConsole();
  const removed = [];
  const qr = app.document.getElementById("qrdlg");
  app.document.getElementById("qrimg").removeAttribute = attr => removed.push("img:" + attr);
  app.run('showPeerConfig("test", "p1", "a")');
  app.handlers.get("qrdlg:close")?.();
  assert.equal(removed.includes("img:src"), true);
  assert.equal(qr.dataset.peer, "");
});

test("copyIfaceBlock reports friendly error when clipboard is unavailable", async () => {
  const app = loadConsole();
  let seen = null;
  app.context.showErr = err => { seen = err; };
  app.context.navigator = {};
  await app.run('copyIfaceBlock("S1 = 21")');
  assert.match(seen?.message || "", /HTTPS/);
});

test("theme toggle switches between light and dark and persists preference", () => {
  const app = loadConsole();
  const store = new Map();
  app.context.localStorage = {
    getItem: k => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, String(v)),
  };
  app.run("initTheme()");
  assert.equal(app.document.documentElement.getAttribute("data-theme"), "light");
  const toggle = app.document.getElementById("themetoggle");
  assert.equal(toggle.getAttribute("aria-pressed"), "false");
  toggle.onclick();
  assert.equal(app.document.documentElement.getAttribute("data-theme"), "dark");
  assert.equal(toggle.getAttribute("aria-pressed"), "true");
  assert.equal(store.get("awg3-theme"), "dark");
  toggle.onclick();
  assert.equal(app.document.documentElement.getAttribute("data-theme"), "light");
  assert.equal(store.get("awg3-theme"), "light");
});

test("KPI filter tiles toggle peerFilter, sync dropdown, and update peercount", async () => {
  const app = loadConsole();
  const now = Math.floor(Date.now() / 1000);
  app.reply("/api/ifaces/a/peers", [
    { id: "p1", name: "Phone", address: "10.0.0.2/32", last_handshake: now, enabled: true },
    { id: "p2", name: "Laptop", address: "10.0.0.3/32", enabled: true, never_connected: true },
    { id: "p3", name: "Tablet", address: "10.0.0.4/32", enabled: false },
  ]);
  await new Promise(setImmediate);
  assert.equal(app.document.getElementById("peercount").textContent, "3 подключения");

  const tileLive = { dataset: { kpiFilter: "live" } };
  app.handlers.get("kpis:click")({ target: { closest: sel => sel === ".kpi-filter" ? tileLive : null } });
  assert.equal(app.run("state.peerFilter"), "live");
  assert.equal(app.document.getElementById("peerfilter").value, "live");
  assert.equal(app.document.getElementById("peercount").textContent, "Показано 1 из 3");
  assert.match(app.document.getElementById("rows").innerHTML, /Phone/);
  assert.doesNotMatch(app.document.getElementById("rows").innerHTML, /Laptop|Tablet/);

  // Clicking the active KPI tile again resets to all.
  app.handlers.get("kpis:click")({ target: { closest: sel => sel === ".kpi-filter" ? tileLive : null } });
  assert.equal(app.run("state.peerFilter"), "all");
  assert.equal(app.document.getElementById("peerfilter").value, "all");
  assert.equal(app.document.getElementById("peercount").textContent, "3 подключения");
});

test("reset-filter action in empty state clears search and filter", async () => {
  const app = loadConsole();
  const now = Math.floor(Date.now() / 1000);
  app.reply("/api/ifaces/a/peers", [
    { id: "p1", name: "Phone", address: "10.0.0.2/32", last_handshake: now, enabled: true },
  ]);
  await new Promise(setImmediate);
  const search = app.document.getElementById("search");
  search.value = "missing";
  app.handlers.get("search:input")();
  assert.match(app.document.getElementById("rows").innerHTML, /data-reset-filter="1"/);

  await app.handlers.get("rows:click")({ target: { closest: sel => sel === "[data-reset-filter]" ? {} : null } });
  assert.equal(search.value, "");
  assert.equal(app.run("state.query"), "");
  assert.equal(app.run("state.peerFilter"), "all");
  assert.match(app.document.getElementById("rows").innerHTML, /Phone/);
});

test("slash shortcut focuses search only outside inputs on peers tab", () => {
  const app = loadConsole();
  const search = app.document.getElementById("search");
  let focused = 0;
  let prevented = 0;
  search.focus = () => { focused++; };
  for (const fn of app.docHandlers.get("keydown") || []) {
    fn({ key: "/", target: { tagName: "INPUT" }, preventDefault() { prevented++; } });
  }
  assert.equal(focused, 0);
  assert.equal(prevented, 0);

  for (const fn of app.docHandlers.get("keydown") || []) {
    fn({ key: "/", target: { tagName: "BODY" }, preventDefault() { prevented++; } });
  }
  assert.equal(focused, 1);
  assert.equal(prevented, 1);
});

test("clicking peer IP and copyifacei1 copy expected strings via clipboard", async () => {
  const app = loadConsole();
  const copied = [];
  app.context.navigator = { clipboard: { writeText: async t => { copied.push(t); } } };

  const ipEl = { dataset: { copyIp: "10.0.0.2/32" } };
  await app.handlers.get("rows:click")({ target: { closest: sel => sel === "[data-copy-ip]" ? ipEl : null } });
  assert.deepEqual(copied, ["10.0.0.2/32"]);

  app.document.getElementById("ifacei1").textContent = "I1 = <r 4>";
  await app.document.getElementById("copyifacei1").onclick();
  assert.deepEqual(copied, ["10.0.0.2/32", "I1 = <r 4>"]);
});

test("fillI1 multi-packet with ru_whitelist replaces I1-I5 and checks editexactcps", async () => {
  const app = loadConsole();
  const form = app.document.getElementById("editform");
  form.extra.value = "I1 = old1\nI2 = old2\nMTU = 1280";
  app.document.getElementById("editi1profile").value = "dtls";
  app.document.getElementById("editi1preset").value = "ru_whitelist";
  app.document.getElementById("editi1multi").checked = true;
  app.document.getElementById("editexactcps").checked = false;

  const generating = app.document.getElementById("editgeni1").onclick();
  const req = app.requests.find(r => r.url === "/api/ifaces/a/generate/signature");
  assert.deepEqual(JSON.parse(req.options.body), { profile: "dtls", host_preset: "ru_whitelist", multi: true });
  app.reply("/api/ifaces/a/generate/signature", {
    profile: "dtls", domain: "gosuslugi.ru", i1: "<r 2>", cps: ["<r 2>", "<t><c>", "", "", ""],
  });
  await generating;
  assert.equal(form.extra.value, "MTU = 1280\nI1 = <r 2>\nI2 = <t><c>");
  assert.equal(app.document.getElementById("editexactcps").checked, true);
});

test("dpi_warnings from summary render into #dpiwarn and clear on interface switch", async () => {
  const app = loadConsole();
  app.reply("/api/ifaces/a/summary", {
    interface: "a", listen_port: 51820, dpi_warnings: ["Порт 51820 часто фильтруется ТСПУ"],
  });
  await new Promise(setImmediate);
  assert.match(app.document.getElementById("dpiwarn").textContent, /Диагностика сети: Порт 51820/);
  app.run('switchIface("b")');
  assert.equal(app.document.getElementById("dpiwarn").textContent, "");
});

test("updater UI displays available release and disables apply when host updater missing", async () => {
  const app = loadConsole();
  app.reply("/api/update/status", {
    current_version: "v0.5.4",
    latest_tag: "v0.5.5",
    engine_version: "v3.1.20261116",
    update_available: true,
    updater_installed: false,
    state: "idle",
  });
  await new Promise(setImmediate);
  assert.equal(app.document.getElementById("updatebadge").textContent, "v0.5.5 ↑");
  assert.equal(app.document.getElementById("updatedot").hidden, false);
  assert.equal(app.document.getElementById("updatenotinstalled").hidden, false);
  assert.equal(app.document.getElementById("updateapplybtn").disabled, true);
  assert.equal(app.document.getElementById("updateengine").textContent, "v3.1.20261116");
});

test("updater UI refresh button queries ?refresh=1 and apply polls through restart blip", async () => {
  const app = loadConsole();
  app.reply("/api/update/status", {
    current_version: "v0.5.4",
    latest_tag: "v0.5.5",
    update_available: true,
    updater_installed: true,
    state: "idle",
  });
  await new Promise(setImmediate);
  assert.equal(app.document.getElementById("updateapplybtn").disabled, false);

  const checkPromise = app.document.getElementById("updatecheckbtn").onclick();
  app.reply("/api/update/status?refresh=1", {
    current_version: "v0.5.4",
    latest_tag: "v0.5.5",
    notes: "Фиксы и автоапдейт",
    update_available: true,
    updater_installed: true,
    state: "idle",
  });
  await checkPromise;
  assert.equal(app.document.getElementById("updatenotes").textContent, "Фиксы и автоапдейт");

  const applyPromise = app.document.getElementById("updateapplybtn").onclick();
  const post = app.requests.find(r => r.url === "/api/update/apply");
  assert.equal(post.options.method, "POST");
  assert.deepEqual(JSON.parse(post.options.body), { target_tag: "v0.5.5" });
  post.resolve(response({
    current_version: "v0.5.4",
    latest_tag: "v0.5.5",
    target_tag: "v0.5.5",
    update_available: true,
    updater_installed: true,
    state: "queued",
    step: "queued",
  }, 202));
  await applyPromise;
  assert.equal(app.document.getElementById("updatebadge").textContent, "Обновление…");
  assert.ok(app.timers.length > 0);

  // Simulate panel restart blip on poll (502 error while restarting).
  const poll1 = app.timers.pop()();
  app.reply("/api/update/status", "bad gateway", 502);
  await poll1;
  assert.match(app.document.getElementById("updatemsg").textContent, /перезапускается/);

  // Next poll succeeds with updated panel version.
  const poll2 = app.timers.pop()();
  app.reply("/api/update/status", {
    current_version: "v0.5.5",
    latest_tag: "v0.5.5",
    target_tag: "v0.5.5",
    update_available: false,
    updater_installed: true,
    state: "succeeded",
  });
  await poll2;
  assert.equal(app.document.getElementById("updatebadge").textContent, "v0.5.5");
  assert.equal(app.document.getElementById("updatereloadbtn").hidden, false);
});
