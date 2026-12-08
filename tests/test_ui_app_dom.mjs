#!/usr/bin/env node
// Pure-Node zero-dependency DOM/VM execution harness for SEP-1865 mcp/ui/app.html.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appHtmlPath = path.resolve(__dirname, "..", "src", "conv_mesh", "mcp", "ui", "app.html");
const html = fs.readFileSync(appHtmlPath, "utf8");

const scriptMatch = html.match(/<script[^>]*>([\s\S]*?)<\/script>/i);
assert.ok(scriptMatch && scriptMatch[1].length > 5000, "Failed to extract inline <script> from app.html");
const scriptCode = scriptMatch[1];

class FakeElement {
  constructor(tagName = "div", id = "") {
    this.tagName = String(tagName).toUpperCase();
    this.id = id;
    this.className = "";
    this._innerHTML = "";
    this.textContent = "";
    this.value = "";
    this.disabled = false;
    this.title = "";
    this.dataset = {};
    this.attributes = {};
    this.children = [];
    this.listeners = new Map();
    this.style = {
      _props: new Map(),
      setProperty(k, v) {
        this._props.set(String(k), String(v));
      },
      getPropertyValue(k) {
        return this._props.get(String(k)) || "";
      },
    };
    this.classList = {
      _set: new Set(),
      add(...cls) {
        cls.forEach((c) => this._set.add(c));
      },
      remove(...cls) {
        cls.forEach((c) => this._set.delete(c));
      },
      toggle(c, force) {
        if (force === undefined) {
          if (this._set.has(c)) this._set.delete(c);
          else this._set.add(c);
        } else if (force) this._set.add(c);
        else this._set.delete(c);
      },
      contains(c) {
        return this._set.has(c);
      },
    };
  }
  set innerHTML(val) {
    this._innerHTML = String(val ?? "");
  }
  get innerHTML() {
    return this._innerHTML;
  }
  setAttribute(k, v) {
    this.attributes[String(k)] = String(v);
  }
  getAttribute(k) {
    return this.attributes[String(k)] ?? null;
  }
  addEventListener(ev, fn) {
    if (!this.listeners.has(ev)) this.listeners.set(ev, []);
    this.listeners.get(ev).push(fn);
  }
  dispatchEvent(evObj) {
    const fns = this.listeners.get(evObj.type) || [];
    for (const fn of fns) fn(evObj);
  }
  closest(sel) {
    if (sel === "[data-action]" && this.dataset.action) return this;
    if (sel === "button[data-action]" && this.dataset.action) return this;
    return null;
  }
  querySelector() {
    return null;
  }
  querySelectorAll() {
    return [];
  }
}

function createHarness(hostCapabilities) {
  const byIdMap = new Map();
  const actionButtons = [
    new FakeElement("button", "btn-refresh"),
    new FakeElement("button", "btn-reap-expired"),
    new FakeElement("button", "btn-claim-slot"),
    new FakeElement("button", "btn-claim-manifest"),
    new FakeElement("button", "btn-create-worktree"),
    new FakeElement("button", "btn-merge-worktree"),
    new FakeElement("button", "btn-ask-peer"),
  ];
  for (const b of actionButtons) byIdMap.set(b.id, b);

  // Pre-seed every id referenced in app.html
  for (const m of html.matchAll(/\bid="([^"]+)"/g)) {
    if (!byIdMap.has(m[1])) byIdMap.set(m[1], new FakeElement("div", m[1]));
  }
  const metaVersion = new FakeElement("meta", "");
  metaVersion.setAttribute("content", "1.2.0");

  const docEl = new FakeElement("html", "");
  const bodyEl = new FakeElement("body", "");
  bodyEl.scrollWidth = 900;
  bodyEl.scrollHeight = 640;

  const postedMessages = [];
  const windowListeners = new Map();
  const docListeners = new Map();

  const fakeDocument = {
    readyState: "complete",
    documentElement: docEl,
    body: bodyEl,
    getElementById(id) {
      if (!byIdMap.has(id)) byIdMap.set(id, new FakeElement("div", id));
      return byIdMap.get(id);
    },
    querySelector(sel) {
      if (sel.includes('conv-mesh-version')) return metaVersion;
      return null;
    },
    querySelectorAll(sel) {
      if (sel.includes("data-action")) return actionButtons;
      return [];
    },
    addEventListener(ev, fn) {
      if (!docListeners.has(ev)) docListeners.set(ev, []);
      docListeners.get(ev).push(fn);
    },
    dispatchClick(target) {
      const fns = docListeners.get("click") || [];
      for (const fn of fns) fn({ target, preventDefault() {} });
    },
  };

  const fakeWindow = {
    document: fakeDocument,
    parent: {
      postMessage(msg) {
        postedMessages.push(msg);
      },
    },
    addEventListener(ev, fn) {
      if (!windowListeners.has(ev)) windowListeners.set(ev, []);
      windowListeners.get(ev).push(fn);
    },
    navigator: {
      clipboard: {
        writeText: async () => undefined,
      },
    },
    ResizeObserver: class {
      observe() {}
      disconnect() {}
    },
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    Map,
    Set,
    Promise,
    Date,
    Math,
    JSON,
    Number,
    String,
    Boolean,
    Array,
    Object,
    RegExp,
    Error,
    encodeURIComponent,
    console,
  };
  fakeWindow.window = fakeWindow;
  fakeWindow.self = fakeWindow;
  fakeWindow.globalThis = fakeWindow;

  const ctx = vm.createContext(fakeWindow);
  vm.runInContext(scriptCode, ctx, { filename: "app.html" });

  function deliverHostMessage(data) {
    const fns = windowListeners.get("message") || [];
    for (const fn of fns) fn({ source: fakeWindow.parent, data });
  }

  // Answer ui/initialize handshake
  const initReq = postedMessages.find((m) => m && m.method === "ui/initialize");
  assert.ok(initReq, "Expected app.html bootstrap to post ui/initialize");
  deliverHostMessage({
    jsonrpc: "2.0",
    id: initReq.id,
    result: {
      protocolVersion: "2026-01-26",
      hostInfo: { name: "test-host", version: "1.0.0" },
      hostCapabilities,
      hostContext: {
        theme: "dark",
        styles: {
          variables: {
            "--cm-accent": "#22c55e",
            "--evil-url": "url(" + "https" + "://evil.example/x)",
            "background": "red",
          },
        },
      },
    },
  });

  return { fakeWindow, fakeDocument, byIdMap, docEl, postedMessages, deliverHostMessage };
}

async function runTests() {
  // Test 1: SEP-1865 host WITH serverTools: {} enables buttons, sanitizes CSS vars, renders linked worktree release, and tears down cleanly
  const h1 = createHarness({ serverTools: {}, "com.google.antigravity/toggle-aux-pane": true });
  await new Promise((r) => setTimeout(r, 20));
  const app1 = h1.fakeWindow.__CONV_MESH_APP__;
  assert.equal(app1.state.initialized, true, "App must complete ui/initialize");
  assert.equal(app1.canCallServerTools(), true, "serverTools: {} must allow server tool calls");
  assert.equal(app1.supportsAuxPaneOpenFile(), true, "aux pane cap must be detected");
  assert.equal(h1.byIdMap.get("btn-refresh").disabled, false, "Refresh button must stay enabled");

  // CSS variable allowlist sanitization
  assert.equal(h1.docEl.style.getPropertyValue("--cm-accent"), "#22c55e");
  assert.equal(h1.docEl.style.getPropertyValue("--evil-url"), "", "url(...) CSS value must be blocked");
  assert.equal(h1.docEl.style.getPropertyValue("background"), "", "non-custom CSS key must be blocked");

  // buildFileUri traversal rejection and valid URI encoding
  assert.equal(app1.buildFileUri("../secrets.env", "C:/repo"), "", "Path traversal must be rejected");
  assert.equal(app1.buildFileUri("src/a b.py", "C:/repo"), "file:///C:/repo/src/a%20b.py");

  // renderSnapshot + linked-worktree data-worktree-id release dispatch
  app1.renderSnapshot({
    ok: true,
    server_version: "1.2.0",
    workspace_root: "C:/repo",
    slots: [
      { slot_key: "win0:gpu_train", mode: "EXCLUSIVE", health_state: "HELD", owner_cid: "cid-1", pid: 4242, pid_remote: true, fencing_token: 7 },
    ],
    manifests: [
      { canonical_rel_path: "Cargo.lock", worktree_id: "wt:deadbeef", owner_cid: "cid-wt", fencing_token: 9, file_sha256: "abc123" },
    ],
    advisory_files: [],
    worktrees: [],
    merge_queue: [],
    mailbox: [],
    nodes: [],
  });
  const leasesBody = h1.byIdMap.get("file-leases-tbody").innerHTML;
  assert.ok(leasesBody.includes('data-worktree-id="wt:deadbeef"'), "File-lease Release button must emit data-worktree-id");
  const slotsBody = h1.byIdMap.get("compute-slots-list").innerHTML;
  assert.ok(slotsBody.includes("REMOTE PID"), "Remote-node slot must render REMOTE PID badge");

  // Click 1 arms two-step release confirmation (zero tools/call yet); Click 2 confirms and forwards worktree_id + fencing_token
  const relBtn = new FakeElement("button", "");
  relBtn.textContent = "Release";
  relBtn.dataset = { action: "release-manifest", path: "Cargo.lock", cid: "cid-wt", worktreeId: "wt:deadbeef", fencingToken: "9" };
  h1.fakeDocument.dispatchClick(relBtn);
  const prematureMsg = h1.postedMessages.find(
    (m) => m && m.method === "tools/call" && m.params && m.params.arguments && m.params.arguments.action === "release_manifest"
  );
  assert.equal(prematureMsg, undefined, "First click must arm confirmation without firing tools/call");
  assert.equal(relBtn.textContent, "Confirm Release", "First click must arm label");
  h1.fakeDocument.dispatchClick(relBtn);
  const relMsg = h1.postedMessages.find(
    (m) => m && m.method === "tools/call" && m.params && m.params.arguments && m.params.arguments.action === "release_manifest"
  );
  assert.ok(relMsg, "Expected confirmed release-manifest click to dispatch tools/call");
  assert.equal(relMsg.params.arguments.params.worktree_id, "wt:deadbeef", "release_manifest must forward worktree_id");
  assert.equal(relMsg.params.arguments.params.fencing_token, 9, "release_manifest must forward fencing_token");

  // Teardown cleanup
  h1.deliverHostMessage({ jsonrpc: "2.0", method: "ui/resource-teardown", params: {} });
  assert.equal(app1.state.teardown, true, "ui/resource-teardown must mark state.teardown=true");

  // Test 2: SEP-1865 host WITHOUT serverTools capability disables tool buttons per spec
  const h2 = createHarness({});
  await new Promise((r) => setTimeout(r, 20));
  const app2 = h2.fakeWindow.__CONV_MESH_APP__;
  assert.equal(app2.canCallServerTools(), false, "Omitted serverTools must disable proxied tool calls per SEP-1865");
  assert.equal(h2.byIdMap.get("btn-refresh").disabled, true, "Refresh button must disable when serverTools omitted");
  assert.equal(app2.supportsAuxPaneOpenFile(), false, "Non-aux-pane host must disable aux pane RPC");

  console.log("UI_APP_DOM_TESTS_OK: 2 suites, all assertions passed");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
