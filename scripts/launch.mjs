#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const VERSION_RESOLVE = "import sys; sys.exit(1) if sys.version_info < (3, 11) else print(sys.executable)";
const HOOK_MODES = new Set(["pretool", "posttool", "preinvocation", "stop"]);
const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(process.env.PLUGIN_ROOT || path.dirname(SCRIPT_DIR));
const RUN_HOOK_PY = path.join(SCRIPT_DIR, "run_hook.py");
const RUN_SERVER_PY = path.join(SCRIPT_DIR, "run_server.py");
const PLATFORM = os.platform();

function isWindowsAppsStub(binPath) {
  if (PLATFORM !== "win32") {
    return false;
  }
  const lower = String(binPath || "").replace(/\//g, "\\").toLowerCase();
  return lower.includes("\\microsoft\\windowsapps\\");
}

function readStdinText() {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) {
      resolve("");
      return;
    }
    const chunks = [];
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => chunks.push(chunk));
    process.stdin.on("end", () => resolve(chunks.join("")));
    process.stdin.on("error", () => resolve(chunks.join("")));
  });
}

function parsePayloadQuiet(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) {
    return {};
  }
  try {
    const obj = JSON.parse(trimmed);
    return obj && typeof obj === "object" ? obj : {};
  } catch {
    return {};
  }
}

function canonicalPath(rawPath) {
  try {
    const resolved =
      typeof fs.realpathSync.native === "function"
        ? fs.realpathSync.native(rawPath)
        : fs.realpathSync(rawPath);
    return PLATFORM === "win32" ? resolved.replace(/^\\\\\?\\/, "") : resolved;
  } catch {
    return path.resolve(rawPath);
  }
}

function isSameOrInside(childPath, parentPath) {
  try {
    const c = canonicalPath(childPath);
    const p = canonicalPath(parentPath);
    const cNorm = PLATFORM === "win32" ? c.toLowerCase() : c;
    const pNorm = PLATFORM === "win32" ? p.toLowerCase() : p;
    const pPrefix = pNorm.endsWith(path.sep) ? pNorm : pNorm + path.sep;
    return cNorm === pNorm || cNorm.startsWith(pPrefix);
  } catch {
    return false;
  }
}

function normalizeLocalPath(raw) {
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  if (/^file:\/\//i.test(trimmed)) {
    try {
      return fileURLToPath(trimmed);
    } catch {
      return null;
    }
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function resolveGitDirs(startDir) {
  if (!startDir || typeof startDir !== "string") {
    return { worktreeRoot: null, commonDir: null };
  }
  let cur;
  try {
    cur = path.resolve(startDir);
  } catch {
    return { worktreeRoot: null, commonDir: null };
  }
  for (let depth = 0; depth < 64; depth += 1) {
    const dotGit = path.join(cur, ".git");
    try {
      const st = fs.lstatSync(dotGit);
      if (st.isSymbolicLink()) {
        return { worktreeRoot: null, commonDir: null };
      }
      if (st.isDirectory()) {
        return { worktreeRoot: cur, commonDir: dotGit };
      }
      if (st.isFile() && st.size <= 4096) {
        const txt = fs.readFileSync(dotGit, "utf8");
        const m = /^gitdir:\s*(.+)$/m.exec(txt);
        if (m && m[1]) {
          const gitDir = path.resolve(cur, m[1].trim());
          const commonFile = path.join(gitDir, "commondir");
          try {
            const cst = fs.lstatSync(commonFile);
            if (cst.isFile() && cst.size <= 4096) {
              const rel = fs.readFileSync(commonFile, "utf8").trim();
              if (rel) {
                return { worktreeRoot: cur, commonDir: path.resolve(gitDir, rel) };
              }
            }
          } catch {
            // Fall back to gitDir directly.
          }
          return { worktreeRoot: cur, commonDir: gitDir };
        }
      }
    } catch {
      // Keep walking upward.
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      break;
    }
    cur = parent;
  }
  return { worktreeRoot: null, commonDir: null };
}

function resolveGitCommonDir(startDir) {
  return resolveGitDirs(startDir).commonDir;
}

function collectCandidateDirs(payload) {
  const out = [];
  const seen = new Set();
  const push = (raw) => {
    const local = normalizeLocalPath(raw);
    if (!local) {
      return;
    }
    let resolved;
    try {
      resolved = path.resolve(local);
    } catch {
      return;
    }
    if (isSameOrInside(resolved, PLUGIN_ROOT)) {
      return;
    }
    const key = PLATFORM === "win32" ? resolved.toLowerCase() : resolved;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(resolved);
    }
  };
  const pushFileParent = (rawFp) => {
    const local = normalizeLocalPath(rawFp);
    if (local && path.isAbsolute(local)) {
      push(path.dirname(local));
    }
  };
  if (payload && typeof payload === "object") {
    push(payload.cwd);
    for (const arrKey of ["workspacePaths", "workspace_paths", "workspace_roots"]) {
      if (Array.isArray(payload[arrKey])) {
        for (const wp of payload[arrKey]) {
          push(wp);
        }
      }
    }
    if (Array.isArray(payload.workspaceFolders)) {
      for (const wf of payload.workspaceFolders) {
        if (typeof wf === "string") {
          push(wf);
        } else if (wf && typeof wf === "object") {
          push(wf.path || wf.fsPath || wf.uri);
        }
      }
    }
    const argBoxes = [
      payload.toolCall && typeof payload.toolCall === "object" ? payload.toolCall.args : null,
      payload.toolCall && typeof payload.toolCall === "object" ? payload.toolCall.arguments : null,
      payload.tool_input,
      payload.toolInput,
      payload,
    ];
    const singleFileKeys = [
      "Path",
      "TargetFile",
      "TargetPath",
      "targetPath",
      "file_path",
      "filePath",
      "target_file",
      "notebook_path",
      "filename",
      "path",
    ];
    const listFileKeys = ["paths", "files", "target_files", "TargetFiles", "file_paths"];
    for (const box of argBoxes) {
      if (!box || typeof box !== "object") {
        continue;
      }
      for (const fk of singleFileKeys) {
        pushFileParent(box[fk]);
      }
      for (const lk of listFileKeys) {
        if (Array.isArray(box[lk])) {
          for (const item of box[lk]) {
            pushFileParent(item);
          }
        }
      }
    }
  }
  push(process.env.CONV_MESH_PROJECT_ROOT);
  if (out.length === 0) {
    const cwdNow = process.cwd();
    if (!isSameOrInside(cwdNow, PLUGIN_ROOT)) {
      push(cwdNow);
    }
  }
  return out;
}

function findAncestorWithConfig(startDir) {
  let cur;
  try {
    cur = path.resolve(startDir);
  } catch {
    return null;
  }
  for (let depth = 0; depth < 64; depth += 1) {
    if (fs.existsSync(path.join(cur, ".conv_mesh.toml"))) {
      return cur;
    }
    if (fs.existsSync(path.join(cur, ".git"))) {
      return null;
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      break;
    }
    cur = parent;
  }
  return null;
}

function hasRepoConfig(payload) {
  const candidates = collectCandidateDirs(payload);
  for (const cand of candidates) {
    if (findAncestorWithConfig(cand)) {
      return true;
    }
    const { worktreeRoot, commonDir } = resolveGitDirs(cand);
    if (worktreeRoot && fs.existsSync(path.join(worktreeRoot, ".conv_mesh.toml"))) {
      return true;
    }
    if (commonDir && fs.existsSync(path.join(path.dirname(commonDir), ".conv_mesh.toml"))) {
      return true;
    }
  }
  return false;
}

function defaultPluginDataDir() {
  for (const k of ["PLUGIN_DATA", "CONV_MESH_DATA_DIR"]) {
    const raw = String(process.env[k] || "").trim();
    if (raw) {
      return path.resolve(raw);
    }
  }
  if (PLATFORM === "win32") {
    const localApp = String(process.env.LOCALAPPDATA || "").trim();
    return path.resolve(localApp ? path.join(localApp, "conv-mesh") : path.join(os.homedir(), "AppData", "Local", "conv-mesh"));
  }
  if (PLATFORM === "darwin") {
    return path.resolve(path.join(os.homedir(), "Library", "Application Support", "conv-mesh"));
  }
  const xdg = String(process.env.XDG_DATA_HOME || "").trim();
  return path.resolve(xdg ? path.join(xdg, "conv-mesh") : path.join(os.homedir(), ".local", "share", "conv-mesh"));
}

function fallbackWorkspaceDbPath(dirPath) {
  try {
    let resolved = canonicalPath(dirPath).replace(/\\/g, "/");
    if (PLATFORM === "win32") {
      resolved = resolved.toLowerCase();
    }
    const h16 = crypto.createHash("sha256").update(resolved, "utf8").digest("hex").slice(0, 16);
    return path.join(defaultPluginDataDir(), "workspaces", h16, "mesh.db");
  } catch {
    return null;
  }
}

function findMeshDbPaths(payload) {
  const out = [];
  const seen = new Set();
  const push = (p) => {
    if (!p) return;
    const key = PLATFORM === "win32" ? p.toLowerCase() : p;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(p);
    }
  };
  const envDb = String(process.env.CONV_MESH_DB_PATH || "").trim();
  if (envDb) {
    push(path.resolve(envDb));
    return out;
  }
  const candidates = collectCandidateDirs(payload);
  for (const cand of candidates) {
    const { worktreeRoot, commonDir } = resolveGitDirs(cand);
    if (commonDir) {
      push(path.join(commonDir, "conv-mesh", "mesh.db"));
      push(fallbackWorkspaceDbPath(commonDir));
      push(fallbackWorkspaceDbPath(path.dirname(commonDir)));
    }
    if (worktreeRoot) {
      push(fallbackWorkspaceDbPath(worktreeRoot));
    }
    const cfgAncestor = findAncestorWithConfig(cand);
    if (cfgAncestor) {
      push(fallbackWorkspaceDbPath(cfgAncestor));
    }
    push(fallbackWorkspaceDbPath(cand));
  }
  return out;
}

function cacheFilePath() {
  const dataDir = String(process.env.PLUGIN_DATA || "").trim();
  if (!dataDir) {
    return null;
  }
  return path.join(path.resolve(dataDir), "python_bin.json");
}

function readCachedPythonCmd() {
  const cpath = cacheFilePath();
  if (!cpath) {
    return null;
  }
  try {
    const raw = fs.readFileSync(cpath, "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed || parsed.platform !== PLATFORM || !Array.isArray(parsed.cmd)) {
      return null;
    }
    const cmd = parsed.cmd.map((x) => String(x || "").trim()).filter(Boolean);
    if (cmd.length < 1 || cmd.length > 2) {
      return null;
    }
    if (isWindowsAppsStub(cmd[0])) {
      return null;
    }
    if (path.isAbsolute(cmd[0]) && !fs.existsSync(cmd[0])) {
      return null;
    }
    return cmd;
  } catch {
    return null;
  }
}

function writeCachedPythonCmd(cmd) {
  const cpath = cacheFilePath();
  if (!cpath) {
    return;
  }
  let tmp = "";
  try {
    const dir = path.dirname(cpath);
    fs.mkdirSync(dir, { recursive: true });
    tmp = path.join(dir, `.python_bin.${process.pid}.tmp`);
    const body = JSON.stringify({ cmd, platform: PLATFORM }, null, 2) + "\n";
    fs.writeFileSync(tmp, body, { encoding: "utf8" });
    fs.renameSync(tmp, cpath);
  } catch {
    if (tmp) {
      try {
        if (fs.existsSync(tmp)) {
          fs.unlinkSync(tmp);
        }
      } catch {
        // Best-effort temp cleanup.
      }
    }
  }
}

function clearCachedPythonCmd() {
  const cpath = cacheFilePath();
  if (!cpath) {
    return;
  }
  try {
    if (fs.existsSync(cpath)) {
      fs.unlinkSync(cpath);
    }
  } catch {
    // Best-effort cleanup.
  }
}

function findPathExecutables(exeName) {
  const pathEnv = String(process.env.PATH || process.env.Path || "");
  const sep = PLATFORM === "win32" ? ";" : ":";
  const seen = new Set();
  const out = [];
  for (const rawEntry of pathEnv.split(sep)) {
    const dir = rawEntry.trim().replace(/^"+|"+$/g, "");
    if (!dir) {
      continue;
    }
    const full = path.join(dir, exeName);
    const key = PLATFORM === "win32" ? full.toLowerCase() : full;
    if (seen.has(key) || isWindowsAppsStub(full)) {
      continue;
    }
    seen.add(key);
    try {
      if (fs.statSync(full).isFile()) {
        out.push(full);
      }
    } catch {
      // Missing candidate.
    }
  }
  return out;
}

function resolvePython311(cmd) {
  if (!Array.isArray(cmd) || cmd.length === 0 || isWindowsAppsStub(cmd[0])) {
    return null;
  }
  try {
    const res = spawnSync(cmd[0], [...cmd.slice(1), "-I", "-S", "-X", "utf8", "-c", VERSION_RESOLVE], {
      stdio: ["ignore", "pipe", "ignore"],
      encoding: "utf8",
      env: { ...process.env, PYTHONUTF8: "1" },
      timeout: 5000,
      windowsHide: true,
    });
    if (res.error || res.status !== 0) {
      return null;
    }
    const lines = String(res.stdout || "")
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    const resolvedExe = lines.length > 0 ? lines[lines.length - 1] : "";
    if (resolvedExe && path.isAbsolute(resolvedExe) && fs.existsSync(resolvedExe) && !isWindowsAppsStub(resolvedExe)) {
      return [resolvedExe];
    }
    return cmd;
  } catch {
    return null;
  }
}

function discoverPythonCmd({ bypassCache = false } = {}) {
  const envPy = String(process.env.CONV_MESH_PYTHON || "").trim();
  if (envPy) {
    const overrideCmd = [envPy];
    if (resolvePython311(overrideCmd)) {
      return { cmd: overrideCmd, fromCache: false };
    }
  }

  if (!bypassCache) {
    const cached = readCachedPythonCmd();
    if (cached) {
      return { cmd: cached, fromCache: true };
    }
  }

  const candidates = [];
  if (PLATFORM === "win32") {
    candidates.push(["py", "-3"]);
    for (const exe of findPathExecutables("python.exe")) {
      candidates.push([exe]);
    }
    for (const exe of findPathExecutables("python3.exe")) {
      candidates.push([exe]);
    }
  } else {
    candidates.push(["python3"]);
    for (const extra of ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"]) {
      if (fs.existsSync(extra)) {
        candidates.push([extra]);
      }
    }
    candidates.push(["python"]);
  }

  for (const cand of candidates) {
    const resolved = resolvePython311(cand);
    if (resolved) {
      writeCachedPythonCmd(resolved);
      return { cmd: resolved, fromCache: false };
    }
  }
  return { cmd: null, fromCache: false };
}

function buildChildEnv() {
  const env = { ...process.env };
  if (!env.PLUGIN_ROOT) {
    env.PLUGIN_ROOT = PLUGIN_ROOT;
  }
  if (env.PLUGIN_DATA && !env.CONV_MESH_DATA_DIR) {
    env.CONV_MESH_DATA_DIR = env.PLUGIN_DATA;
  }
  return env;
}

const _NATIVE_HOST_KEYS = [
  "toolCall",
  "transcriptPath",
  "artifactDirectoryPath",
  "workspacePaths",
  "hookEventName",
  "conversationId",
];
const _BEFORE_AFTER_EVENTS = new Set(["BeforeTool", "AfterTool", "BeforeAgent", "AfterAgent"]);
const _CURSOR_EVENTS = new Set([
  "beforeShellExecution",
  "afterShellExecution",
  "beforeMCPExecution",
  "afterMCPExecution",
  "afterFileEdit",
  "beforeReadFile",
  "preToolUse",
  "postToolUse",
]);

function isPortable11Wire(payload) {
  const wireEnv = String(process.env.CONV_MESH_WIRE_SCHEMA || "").trim().toLowerCase();
  if (
    wireEnv === "agent_plugins_1_1" ||
    wireEnv === "agent-plugins-1.1" ||
    wireEnv === "portable_1_1"
  ) {
    return true;
  }
  if (!payload || typeof payload !== "object") {
    return false;
  }
  const hasOwn = (k) => Object.prototype.hasOwnProperty.call(payload, k);
  if (_NATIVE_HOST_KEYS.some(hasOwn)) {
    return false;
  }
  const ev = String(payload.hook_event_name || payload.event || "").trim();
  if (_BEFORE_AFTER_EVENTS.has(ev) || hasOwn("mcp_context")) {
    return false;
  }
  if (
    _CURSOR_EVENTS.has(ev) ||
    hasOwn("composer_id") ||
    hasOwn("generation_id") ||
    hasOwn("cursor_version") ||
    hasOwn("workspace_roots")
  ) {
    return false;
  }
  if (hasOwn("codex_session_id") || (hasOwn("turn_id") && hasOwn("thread_id"))) {
    return false;
  }
  if (hasOwn("goose_session_id") || hasOwn("extension_name")) {
    return false;
  }
  if (hasOwn("vscode_session_id") || hasOwn("workspaceFolders")) {
    return false;
  }
  return (
    hasOwn("tool_profile") ||
    (hasOwn("hook_event_name") && hasOwn("continuation_active")) ||
    (ev === "PostToolUse" && hasOwn("tool_result") && !hasOwn("tool_response"))
  );
}

function writeNoOpinion(mode, payload) {
  if (mode === "pretool") {
    process.stdout.write('{"decision":"allow"}\n');
    return;
  }
  if (isPortable11Wire(payload)) {
    return;
  }
  process.stdout.write("{}\n");
}

function failOpenHook(mode, reason, payload = null) {
  if (reason) {
    process.stderr.write(`[conv-mesh] ${reason}\n`);
  }
  writeNoOpinion(mode, payload);
  process.exit(0);
}

async function runHookMode(mode, extraArgs) {
  const stdinText = await readStdinText();
  const payload = parsePayloadQuiet(stdinText);
  const transport = String(process.env.CONV_MESH_TRANSPORT || "").trim().toLowerCase();

  if (mode === "preinvocation") {
    const wakeEnv = String(process.env.CONV_MESH_ENABLE_ACTIVE_WAKEUP || "").trim().toLowerCase();
    if (wakeEnv === "0" || wakeEnv === "false" || wakeEnv === "off") {
      writeNoOpinion(mode, payload);
      process.exit(0);
    }
    if (transport !== "nats") {
      const dbPaths = findMeshDbPaths(payload);
      if (!dbPaths.some((p) => fs.existsSync(`${p}.mailbox_open`))) {
        writeNoOpinion(mode, payload);
        process.exit(0);
      }
    }
  } else if (mode === "stop") {
    if (transport !== "nats") {
      const dbPaths = findMeshDbPaths(payload);
      if (!dbPaths.some((p) => fs.existsSync(p))) {
        writeNoOpinion(mode, payload);
        process.exit(0);
      }
    }
  } else if (mode === "posttool") {
    if (
      transport !== "nats" &&
      !findMeshDbPaths(payload).some((p) => fs.existsSync(p)) &&
      !hasRepoConfig(payload)
    ) {
      writeNoOpinion(mode, payload);
      process.exit(0);
    }
  }

  let { cmd, fromCache } = discoverPythonCmd();
  if (!cmd) {
    failOpenHook(
      mode,
      "Python 3.11+ not found (install Python 3.11+ or set CONV_MESH_PYTHON); skipping hook.",
      payload
    );
  }

  const env = buildChildEnv();
  const invoke = (pyCmd) =>
    spawnSync(
      pyCmd[0],
      [...pyCmd.slice(1), "-I", "-S", "-O", "-X", "utf8", RUN_HOOK_PY, mode, ...extraArgs],
      {
        input: stdinText,
        encoding: "utf8",
        env,
        timeout: 15000,
        windowsHide: true,
      }
    );

  let res = invoke(cmd);
  if (res.error && res.error.code === "ENOENT" && fromCache) {
    clearCachedPythonCmd();
    ({ cmd, fromCache } = discoverPythonCmd({ bypassCache: true }));
    if (!cmd) {
      failOpenHook(
        mode,
        "Cached Python executable removed and no Python 3.11+ found; skipping hook.",
        payload
      );
    }
    res = invoke(cmd);
  }

  if (res.error) {
    failOpenHook(mode, `Hook spawn error: ${res.error.message || res.error.code || "unknown"}`, payload);
  }
  if (res.stderr) {
    process.stderr.write(res.stderr);
  }
  const outText = String(res.stdout || "");
  if (outText.trim()) {
    process.stdout.write(outText.endsWith("\n") ? outText : `${outText}\n`);
  } else {
    writeNoOpinion(mode, payload);
  }
  process.exit(0);
}

function runMcpMode(extraArgs) {
  const { cmd, fromCache } = discoverPythonCmd();
  if (!cmd) {
    process.stderr.write(
      "[conv-mesh] Python 3.11+ is required to run the conv-mesh MCP server. " +
        "Install Python 3.11+ or set CONV_MESH_PYTHON to a Python 3.11+ executable.\n"
    );
    process.exit(1);
  }

  const env = buildChildEnv();
  env.PYTHONUNBUFFERED = "1";

  const launchChild = (pyCmd, allowRetry) => {
    const args = [...pyCmd.slice(1), "-I", "-S", "-O", "-X", "utf8", "-u", RUN_SERVER_PY, ...extraArgs];
    const child = spawn(pyCmd[0], args, {
      stdio: "inherit",
      env,
      windowsHide: true,
    });

    const onSigInt = () => {
      try {
        child.kill("SIGINT");
      } catch {
        // Ignore already-exited child.
      }
    };
    const onSigTerm = () => {
      try {
        child.kill("SIGTERM");
      } catch {
        // Ignore already-exited child.
      }
    };
    process.on("SIGINT", onSigInt);
    process.on("SIGTERM", onSigTerm);

    const cleanupSignals = () => {
      process.off("SIGINT", onSigInt);
      process.off("SIGTERM", onSigTerm);
    };

    child.on("error", (err) => {
      cleanupSignals();
      if (allowRetry && err && err.code === "ENOENT") {
        clearCachedPythonCmd();
        const retry = discoverPythonCmd({ bypassCache: true });
        if (retry.cmd) {
          launchChild(retry.cmd, false);
          return;
        }
      }
      process.stderr.write(
        `[conv-mesh] Failed to launch MCP server with Python (${err ? err.message : "unknown"}). ` +
          "Ensure Python 3.11+ is installed or set CONV_MESH_PYTHON.\n"
      );
      process.exit(1);
    });

    child.on("exit", (code, signal) => {
      cleanupSignals();
      if (typeof code === "number") {
        process.exit(code);
      }
      process.exit(signal ? 1 : 0);
    });
  };

  launchChild(cmd, fromCache);
}

async function main() {
  const mode = String(process.argv[2] || "").trim().toLowerCase();
  const extraArgs = process.argv.slice(3);
  if (mode === "mcp") {
    runMcpMode(extraArgs);
    return;
  }
  if (HOOK_MODES.has(mode)) {
    await runHookMode(mode, extraArgs);
    return;
  }
  process.stderr.write("Usage: node ./scripts/launch.mjs <pretool|posttool|preinvocation|stop|mcp>\n");
  process.exit(2);
}

main().catch((err) => {
  const mode = String(process.argv[2] || "").trim().toLowerCase();
  if (HOOK_MODES.has(mode)) {
    failOpenHook(mode, `Unexpected launcher error: ${err ? err.message : "unknown"}`);
  }
  process.stderr.write(`[conv-mesh] Unexpected launcher error: ${err ? err.message : "unknown"}\n`);
  process.exit(1);
});
