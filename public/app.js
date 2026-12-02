import {
  DEFAULT_SLICES,
  DEFAULT_MAX_APPEND_BYTES,
  validateSliceName,
  parseCapabilityUrl,
  evaluateCapabilityRequest,
  formatAuditEntry,
} from "/lib/cap-policy.js";
import {
  VAULT_DIR_NAME,
  formatHexPreview,
  generateSliceKey,
  generateSliceSaltHex,
  deriveOpaqueBlobName,
  encryptSliceBytes,
  decryptSliceBytes,
} from "/lib/vault-crypto.js";
import { highlightElement } from "/lib/syntax-highlight.js";

const isEmbedMode = new URLSearchParams(window.location.search).get("embed") === "1";
if (isEmbedMode) {
  document.documentElement.dataset.embed = "1";
}

if (window.parent !== window || isEmbedMode) {
  let lastPostedHeight = 0;
  let heightRaf = 0;
  const postHeight = () => {
    heightRaf = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (Math.abs(height - lastPostedHeight) >= 4) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };
  const scheduleHeightPost = () => {
    if (!heightRaf) {
      heightRaf = window.requestAnimationFrame(postHeight);
    }
  };
  if (typeof ResizeObserver === "function" && document.body) {
    const observer = new ResizeObserver(scheduleHeightPost);
    observer.observe(document.body);
  }
  window.addEventListener("load", scheduleHeightPost);
  scheduleHeightPost();
}

function setHighlightedCode(codeEl, text, lang = "auto") {
  highlightElement(codeEl, text, lang);
}

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();
const META_DIR_NAME = ".cap-mesh-meta";
const META_TOKENS_FILE = "tokens.json";

const state = {
  opfsAvailable: false,
  swActive: false,
  swRegistration: null,
  vaultManifest: [],
  fallbackVaultCreds: new Map(),
  memoryFs: new Map([
    ["private", new Map()],
    ["workspace", new Map()],
    ["shared", new Map()],
  ]),
  fileSensitivity: new Map([
    ["private/payroll.csv", "restricted"],
    ["private/api-keys.txt", "restricted"],
    ["workspace/notes.md", "slice"],
    ["workspace/draft.md", "slice"],
    ["shared/summary.txt", "slice"],
  ]),
  tokens: [],
  selectedTokenId: "",
  selectedPreviewPath: "",
  auditLog: [],
  seenAuditIds: new Set(),
};

const dom = {
  swStatusPill: document.getElementById("sw-status-pill"),
  opfsStatusPill: document.getElementById("opfs-status-pill"),
  tryFeedback: document.getElementById("try-feedback"),
  tryStep1Btn: document.getElementById("try-step-1"),
  tryStep1FetchBtn: document.getElementById("try-step-1-fetch"),
  tryStep2Btn: document.getElementById("try-step-2"),
  tryStep3Btn: document.getElementById("try-step-3"),
  seedOpfsBtn: document.getElementById("seed-opfs-btn"),
  refreshOpfsBtn: document.getElementById("refresh-opfs-btn"),
  opfsTree: document.getElementById("opfs-tree"),
  opfsPreviewLabel: document.getElementById("opfs-preview-label"),
  opfsPreviewCode: document.getElementById("opfs-preview-code"),
  mintForm: document.getElementById("mint-form"),
  mintDir: document.getElementById("mint-dir"),
  mintMode: document.getElementById("mint-mode"),
  mintMaxUses: document.getElementById("mint-max-uses"),
  mintTtl: document.getElementById("mint-ttl"),
  mintMaxBytes: document.getElementById("mint-max-bytes"),
  mintLabel: document.getElementById("mint-label"),
  clearTokensBtn: document.getElementById("clear-tokens-btn"),
  tokensTbody: document.getElementById("tokens-tbody"),
  probeForm: document.getElementById("probe-form"),
  probeToken: document.getElementById("probe-token"),
  probeMethod: document.getElementById("probe-method"),
  probeBroker: document.getElementById("probe-broker"),
  probePath: document.getElementById("probe-path"),
  probeBodyField: document.getElementById("probe-body-field"),
  probeBody: document.getElementById("probe-body"),
  probeByteCount: document.getElementById("probe-byte-count"),
  probeFallbackBtn: document.getElementById("probe-fallback-btn"),
  echoTelemetryToggle: document.getElementById("echo-telemetry-toggle"),
  probeStatusPill: document.getElementById("probe-status-pill"),
  probeMetaLabel: document.getElementById("probe-meta-label"),
  probeHeadersGrid: document.getElementById("probe-headers-grid"),
  probeResponseBody: document.getElementById("probe-response-body"),
  edgeEchoPill: document.getElementById("edge-echo-pill"),
  wireCountLabel: document.getElementById("wire-count-label"),
  echoLatestBtn: document.getElementById("echo-latest-btn"),
  clearWireBtn: document.getElementById("clear-wire-btn"),
  wireAuditOutput: document.getElementById("wire-audit-output"),
  selectedTokenJson: document.getElementById("selected-token-json"),
  policySourceCode: document.getElementById("policy-source-code"),
  refreshManifestBtn: document.getElementById("refresh-manifest-btn"),
  opfsManifestCode: document.getElementById("opfs-manifest-code"),
  vaultCryptoPill: document.getElementById("vault-crypto-pill"),
  probeRawOpfsBtn: document.getElementById("probe-raw-opfs-btn"),
  probeSandboxBtn: document.getElementById("probe-sandbox-btn"),
  probeKeyMismatchBtn: document.getElementById("probe-key-mismatch-btn"),
  probeSameOriginIdbBtn: document.getElementById("probe-same-origin-idb-btn"),
  attackLabOutput: document.getElementById("attack-lab-output"),
  sandboxFrame: document.getElementById("sandbox-consumer-frame"),
};

/**
 * Create a DOM element safely via document.createElement and text nodes.
 */
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs)) {
    if (val === undefined || val === null || val === false) continue;
    if (key === "className") {
      node.className = String(val);
    } else if (key === "textContent") {
      node.textContent = String(val);
    } else if (key === "dataset" && typeof val === "object") {
      for (const [dk, dv] of Object.entries(val)) {
        node.dataset[dk] = String(dv);
      }
    } else if (
      key === "disabled" ||
      key === "open" ||
      key === "checked" ||
      key === "selected"
    ) {
      node[key] = Boolean(val);
    } else {
      node.setAttribute(key, String(val));
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === undefined || child === null) continue;
    node.appendChild(
      typeof child === "string" ? document.createTextNode(child) : child
    );
  }
  return node;
}

function setPill(element, text, variant) {
  element.textContent = text;
  element.className = `pill pill-${variant}`;
}

function generateSecureTokenId() {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(
    ""
  );
  return `cap_${hex}`;
}

function updateBodyCounter() {
  const bytes = TEXT_ENCODER.encode(dom.probeBody.value).byteLength;
  const selected = state.tokens.find((t) => t.id === dom.probeToken.value);
  const cap = selected?.maxAppendBytes ?? DEFAULT_MAX_APPEND_BYTES;
  dom.probeByteCount.textContent = `${bytes} / ${cap} bytes`;
}

function updateBodyFieldVisibility() {
  const isPost = dom.probeMethod.value === "POST";
  dom.probeBody.disabled = !isPost;
  dom.probeBodyField.classList.toggle("is-disabled", !isPost);
  updateBodyCounter();
}

async function detectOpfsAvailability() {
  try {
    if (!navigator.storage || typeof navigator.storage.getDirectory !== "function") {
      throw new Error("OPFS API unavailable");
    }
    await navigator.storage.getDirectory();
    state.opfsAvailable = true;
    setPill(dom.opfsStatusPill, "OPFS: Origin Private FS", "ok");
  } catch {
    state.opfsAvailable = false;
    setPill(dom.opfsStatusPill, "OPFS: Memory Mirror (Fallback)", "warn");
  }
}

async function resolveOpfsHandle(dirName, relPath, { createDirs = false, createFile = false } = {}) {
  const root = await navigator.storage.getDirectory();
  let dirHandle = await root.getDirectoryHandle(dirName, { create: createDirs });
  const parts = String(relPath).split("/").filter(Boolean);
  const fileName = parts.pop();
  if (!fileName) return null;
  for (const segment of parts) {
    dirHandle = await dirHandle.getDirectoryHandle(segment, { create: createDirs });
  }
  return dirHandle.getFileHandle(fileName, { create: createFile });
}

async function writeOpfsFile(dirName, fileName, content) {
  if (!state.opfsAvailable) {
    if (!state.memoryFs.has(dirName)) {
      state.memoryFs.set(dirName, new Map());
    }
    state.memoryFs.get(dirName).set(fileName, content);
    return;
  }

  const fileHandle = await resolveOpfsHandle(dirName, fileName, {
    createDirs: true,
    createFile: true,
  });
  if (!fileHandle) return;
  const writable = await fileHandle.createWritable({ keepExistingData: false });
  await writable.write(content);
  await writable.close();
}

async function getOrCreateFallbackSliceCreds(dirName) {
  let entry = state.fallbackVaultCreds.get(dirName);
  if (!entry) {
    entry = { key: await generateSliceKey(false), saltHex: generateSliceSaltHex() };
    state.fallbackVaultCreds.set(dirName, entry);
  }
  return entry;
}

async function seedFallbackEncryptedOpfs(files) {
  const root = await navigator.storage.getDirectory();
  for (const legacyDir of DEFAULT_SLICES) {
    try {
      await root.removeEntry(legacyDir, { recursive: true });
    } catch {
      // Ignore if absent.
    }
  }
  const vaultDir = await root.getDirectoryHandle(VAULT_DIR_NAME, { create: true });
  const manifest = [];
  for (const file of files) {
    const creds = await getOrCreateFallbackSliceCreds(file.dir);
    const blobName = await deriveOpaqueBlobName(creds.saltHex, file.path);
    const plainBytes = TEXT_ENCODER.encode(String(file.content || ""));
    const envelope = await encryptSliceBytes(creds.key, plainBytes, file.path);
    const fh = await vaultDir.getFileHandle(blobName, { create: true });
    const w = await fh.createWritable({ keepExistingData: false });
    await w.write(envelope);
    await w.close();
    manifest.push({
      path: file.path,
      dir: file.dir,
      name: file.name,
      blobName,
      plainBytes: plainBytes.byteLength,
      cipherBytes: envelope.byteLength,
      sensitivity: file.sensitivity || "slice",
    });
  }
  return manifest;
}

async function readOpfsFile(dirName, fileName) {
  const dir = state.memoryFs.get(dirName);
  if (dir && dir.has(fileName)) {
    const content = dir.get(fileName);
    const bytes = TEXT_ENCODER.encode(content);
    return { content, size: bytes.byteLength, bytes };
  }
  if (!state.opfsAvailable) return null;

  try {
    const creds = await getOrCreateFallbackSliceCreds(dirName);
    const relPath = `${dirName}/${fileName}`;
    const blobName = await deriveOpaqueBlobName(creds.saltHex, relPath);
    const root = await navigator.storage.getDirectory();
    const vaultDir = await root.getDirectoryHandle(VAULT_DIR_NAME, { create: false });
    const fh = await vaultDir.getFileHandle(blobName, { create: false });
    const envelope = new Uint8Array(await (await fh.getFile()).arrayBuffer());
    const plainBytes = await decryptSliceBytes(creds.key, envelope, relPath);
    return {
      content: TEXT_DECODER.decode(plainBytes),
      size: plainBytes.byteLength,
      bytes: plainBytes,
    };
  } catch {
    return null;
  }
}

async function appendOpfsFile(dirName, fileName, appendBytes) {
  if (!state.memoryFs.has(dirName)) {
    state.memoryFs.set(dirName, new Map());
  }
  const dir = state.memoryFs.get(dirName);
  const existing = dir.get(fileName) ?? "";
  const existingBytes = TEXT_ENCODER.encode(existing);
  const combined = new Uint8Array(
    existingBytes.byteLength + appendBytes.byteLength
  );
  combined.set(existingBytes, 0);
  combined.set(appendBytes, existingBytes.byteLength);
  dir.set(fileName, TEXT_DECODER.decode(combined));

  if (state.opfsAvailable) {
    try {
      const creds = await getOrCreateFallbackSliceCreds(dirName);
      const relPath = `${dirName}/${fileName}`;
      const blobName = await deriveOpaqueBlobName(creds.saltHex, relPath);
      const root = await navigator.storage.getDirectory();
      const vaultDir = await root.getDirectoryHandle(VAULT_DIR_NAME, { create: true });
      const envelope = await encryptSliceBytes(creds.key, combined, relPath);
      const fh = await vaultDir.getFileHandle(blobName, { create: true });
      const w = await fh.createWritable({ keepExistingData: false });
      await w.write(envelope);
      await w.close();
    } catch {
      // Fall back to in-memory mirror if OPFS write unavailable.
    }
  }
  return combined.byteLength;
}

async function listOpfsSliceSnapshot() {
  const snapshot = {};
  for (const slice of DEFAULT_SLICES) {
    snapshot[slice] = [];
  }

  if (state.swActive && state.vaultManifest.length === 0) {
    const manifestRes = await sendSwMessage({ type: "GET_VAULT_MANIFEST" });
    if (manifestRes?.ok && Array.isArray(manifestRes.manifest)) {
      state.vaultManifest = manifestRes.manifest;
    }
  }

  if (state.vaultManifest.length > 0) {
    for (const item of state.vaultManifest) {
      if (!snapshot[item.dir]) snapshot[item.dir] = [];
      const fallbackContent = state.memoryFs.get(item.dir)?.get(item.name);
      const isPrivate = item.dir === "private";
      const displayContent = isPrivate
        ? `[AES-256-GCM ENCRYPTED ON OPFS DISK]\nVault Blob: opfs://${VAULT_DIR_NAME}/${item.blobName}\nPlaintext size: ${item.plainBytes} B | Ciphertext envelope: ${item.cipherBytes} B\n(Directory & filename hidden via salted SHA-256; non-extractable key lives inside public/sw.js.)`
        : fallbackContent ||
          `[Encrypted in opfs://${VAULT_DIR_NAME}/${item.blobName} (${item.cipherBytes} B ciphertext)]\nUse Fetch /cap/.../notes.md to read decrypted bytes through Service Worker policy.`;
      snapshot[item.dir].push({
        dir: item.dir,
        name: item.name,
        path: item.path,
        size: item.plainBytes,
        blobName: item.blobName,
        cipherBytes: item.cipherBytes,
        content: displayContent,
      });
    }
    for (const dirName of Object.keys(snapshot)) {
      snapshot[dirName].sort((a, b) => a.name.localeCompare(b.name));
    }
    return snapshot;
  }

  for (const [dirName, filesMap] of state.memoryFs.entries()) {
    snapshot[dirName] = [];
    for (const [name, content] of filesMap.entries()) {
      const size = TEXT_ENCODER.encode(content).byteLength;
      snapshot[dirName].push({
        dir: dirName,
        name,
        path: `${dirName}/${name}`,
        size,
        content,
      });
    }
    snapshot[dirName].sort((a, b) => a.name.localeCompare(b.name));
  }
  return snapshot;
}

async function hydratePersistedTokensFromOpfs() {
  if (!state.opfsAvailable) return;
  try {
    const root = await navigator.storage.getDirectory();
    const metaDir = await root.getDirectoryHandle(META_DIR_NAME, {
      create: false,
    });
    const fileHandle = await metaDir.getFileHandle(META_TOKENS_FILE, {
      create: false,
    });
    const file = await fileHandle.getFile();
    const parsed = JSON.parse(await file.text());
    if (Array.isArray(parsed)) {
      state.tokens = parsed;
      if (state.tokens.length > 0 && !state.selectedTokenId) {
        state.selectedTokenId = state.tokens[0].id;
      }
    }
  } catch {
    // No persisted tokens yet.
  }
}

async function persistFallbackTokensToOpfs() {
  if (state.swActive || !state.opfsAvailable) return;
  try {
    await writeOpfsFile(
      META_DIR_NAME,
      META_TOKENS_FILE,
      JSON.stringify(state.tokens)
    );
  } catch {
    // Ignore storage persistence errors in restricted contexts.
  }
}

async function sendSwMessage(payload) {
  const controller = navigator.serviceWorker?.controller;
  if (!controller) return null;

  return new Promise((resolve) => {
    const channel = new MessageChannel();
    const timer = setTimeout(() => resolve(null), 1200);
    channel.port1.onmessage = (event) => {
      clearTimeout(timer);
      resolve(event.data ?? null);
    };
    controller.postMessage(payload, [channel.port2]);
  });
}

async function waitForControllerClaim(timeoutMs = 1500) {
  if (navigator.serviceWorker.controller) return true;
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        resolve(Boolean(navigator.serviceWorker.controller));
      }
    }, timeoutMs);

    const onChange = () => {
      if (!settled && navigator.serviceWorker.controller) {
        settled = true;
        clearTimeout(timer);
        navigator.serviceWorker.removeEventListener("controllerchange", onChange);
        resolve(true);
      }
    };
    navigator.serviceWorker.addEventListener("controllerchange", onChange);
  });
}

async function registerServiceWorkerBroker() {
  if (!("serviceWorker" in navigator)) {
    state.swActive = false;
    setPill(dom.swStatusPill, "SW: Fallback Mode (No API)", "warn");
    return;
  }

  try {
    const reg = await navigator.serviceWorker.register("/sw.js", {
      type: "module",
      scope: "/",
    });
    state.swRegistration = reg;
    await navigator.serviceWorker.ready;
    const hasController = await waitForControllerClaim(1600);
    if (hasController) {
      const ping = await sendSwMessage({ type: "PING" });
      if (ping?.ok) {
        state.swActive = true;
        setPill(dom.swStatusPill, "SW: Active Controlling", "ok");
        await sendSwMessage({
          type: "SYNC_TOKENS",
          tokens: state.tokens,
          replace: false,
        });
        return;
      }
    }
    state.swActive = false;
    setPill(dom.swStatusPill, "SW: Fallback Mode (Unclaimed)", "warn");
  } catch {
    state.swActive = false;
    setPill(dom.swStatusPill, "SW: Fallback Mode (Blocked)", "warn");
  }
}

function attachServiceWorkerListeners() {
  if (!("serviceWorker" in navigator)) return;

  navigator.serviceWorker.addEventListener("controllerchange", async () => {
    const ping = await sendSwMessage({ type: "PING" });
    if (ping?.ok) {
      state.swActive = true;
      setPill(dom.swStatusPill, "SW: Active Controlling", "ok");
      await sendSwMessage({
        type: "SYNC_TOKENS",
        tokens: state.tokens,
        replace: false,
      });
    }
  });

  navigator.serviceWorker.addEventListener("message", (event) => {
    const data = event.data;
    if (!data || data.type !== "CAP_AUDIT") return;

    if (data.token && typeof data.token.id === "string") {
      const idx = state.tokens.findIndex((t) => t.id === data.token.id);
      if (idx !== -1) {
        state.tokens[idx] = { ...state.tokens[idx], ...data.token };
      }
    }

    if (data.entry) {
      recordAuditEntry(data.entry);
      if (data.entry.method === "POST" && data.entry.decision === "ALLOW") {
        void refreshOpfsViews();
      }
    }

    renderTokensTable();
    renderSelectedTokenJson();
  });
}

async function echoAuditMetadata(entry) {
  if (!dom.echoTelemetryToggle.checked) return;
  try {
    const response = await fetch("/api/audit-echo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        decision: entry.decision,
        method: entry.method,
        requestPath: entry.requestPath,
        slice: entry.slice,
        mode: entry.mode,
        status: entry.status,
        code: entry.code,
        bytes: entry.bytes,
        remainingUses: entry.remainingUses,
        executionPath: entry.executionPath,
        timestampIso: entry.timestampIso,
      }),
    });
    if (!response.ok) return;
    const data = await response.json();
    if (data?.ok) {
      dom.edgeEchoPill.textContent = `Edge echo ${data.auditId.slice(0, 8)} (${data.colo}) @ ${data.edgeReceivedAt.slice(11, 19)}Z`;
    }
  } catch {
    dom.edgeEchoPill.textContent = "Edge audit echo unreachable";
  }
}

function recordAuditEntry(entry) {
  if (!entry || state.seenAuditIds.has(entry.id)) return;
  state.seenAuditIds.add(entry.id);
  state.auditLog.unshift(entry);
  if (state.auditLog.length > 60) {
    state.auditLog.pop();
  }
  renderWireLog();
  void echoAuditMetadata(entry);
}

function renderWireLog() {
  dom.wireCountLabel.textContent = `${state.auditLog.length} audit event${state.auditLog.length === 1 ? "" : "s"}`;
  if (state.auditLog.length === 0) {
    setHighlightedCode(
      dom.wireAuditOutput,
      "Waiting for capability fetch events on /cap/...",
      "wire"
    );
    return;
  }

  const blocks = state.auditLog.map((entry) => {
    const headerSummary = Object.entries(entry.headers || {})
      .map(([k, v]) => `  ${k}: ${v}`)
      .join("\n");
    return [
      entry.line,
      entry.detail ? `  detail: ${entry.detail}` : null,
      headerSummary || null,
    ]
      .filter(Boolean)
      .join("\n");
  });

  setHighlightedCode(dom.wireAuditOutput, blocks.join("\n\n"), "wire");
}

function renderSelectedTokenJson() {
  const selected = state.tokens.find((t) => t.id === state.selectedTokenId);
  if (!selected) {
    setHighlightedCode(
      dom.selectedTokenJson,
      "No capability token selected.",
      "plain"
    );
    return;
  }
  const nowMs = Date.now();
  const remainingSec = Math.max(
    0,
    Math.ceil((selected.expiresAt - nowMs) / 1000)
  );
  setHighlightedCode(
    dom.selectedTokenJson,
    JSON.stringify(
      {
        ...selected,
        remainingUses: Math.max(0, selected.maxUses - selected.uses),
        remainingTtlSeconds: remainingSec,
        sampleUrl: `/cap/${selected.id}/notes.md`,
      },
      null,
      2
    ),
    "json"
  );
}

async function refreshOpfsViews() {
  const snapshot = await listOpfsSliceSnapshot();
  const dirNames = Object.keys(snapshot).sort((a, b) => {
    const order = ["private", "workspace", "shared"];
    const ai = order.indexOf(a);
    const bi = order.indexOf(b);
    if (ai !== -1 && bi !== -1) return ai - bi;
    if (ai !== -1) return -1;
    if (bi !== -1) return 1;
    return a.localeCompare(b);
  });

  const cards = [];
  let totalFiles = 0;

  for (const dirName of dirNames) {
    const files = snapshot[dirName] || [];
    totalFiles += files.length;
    const isRestricted = dirName === "private";

    const listItems =
      files.length === 0
        ? [
            el("li", {
              className: "mono-label",
              textContent: "(empty — click Seed OPFS)",
            }),
          ]
        : files.map((file) => {
            const selectedClass =
              state.selectedPreviewPath === file.path ? "is-selected" : "";
            const btn = el(
              "button",
              {
                type: "button",
                className: `opfs-file-btn ${selectedClass}`.trim(),
                dataset: { path: file.path, dir: dirName, name: file.name },
              },
              [
                el("span", { textContent: file.name }),
                el("span", {
                  className: "mono-label",
                  textContent: file.blobName
                    ? `${file.size} B · ${file.blobName.slice(0, 11)}…`
                    : `${file.size} B`,
                }),
              ]
            );
            btn.addEventListener("click", () => {
              previewOpfsFile(file.dir, file.name, file.content);
            });
            return el("li", {}, [btn]);
          });

    cards.push(
      el(
        "div",
        {
          className: `opfs-dir-card ${isRestricted ? "is-restricted" : ""}`.trim(),
        },
        [
          el("div", { className: "opfs-dir-head" }, [
            el("span", { textContent: `${dirName}/` }),
            el("span", {
              className: `pill ${isRestricted ? "pill-danger" : "pill-ok"}`,
              textContent: isRestricted ? "restricted host-only" : "sliceable",
            }),
          ]),
          el("ul", { className: "opfs-file-list" }, listItems),
        ]
      )
    );
  }

  dom.opfsTree.replaceChildren(...cards);

  if (totalFiles === 0) {
    setHighlightedCode(
      dom.opfsManifestCode,
      "No files present in OPFS yet. Click \"Seed OPFS\" to populate default fixtures.",
      "plain"
    );
  } else {
    const manifestObj = {};
    for (const dirName of dirNames) {
      manifestObj[dirName] = (snapshot[dirName] || []).map((f) => ({
        path: f.path,
        blob: f.blobName ? `opfs://${VAULT_DIR_NAME}/${f.blobName}` : "memory",
        plainBytes: f.size,
        cipherBytes: f.cipherBytes || f.size,
        content: f.content,
      }));
    }
    setHighlightedCode(
      dom.opfsManifestCode,
      JSON.stringify(manifestObj, null, 2),
      "json"
    );
  }

  if (state.selectedPreviewPath) {
    const [pDir, ...rest] = state.selectedPreviewPath.split("/");
    const pName = rest.join("/");
    const match = (snapshot[pDir] || []).find((f) => f.name === pName);
    if (match) {
      setHighlightedCode(dom.opfsPreviewCode, match.content, "auto");
      dom.opfsPreviewLabel.textContent = `OPFS host preview: ${match.path} (${match.size} bytes)`;
    }
  }
}

function previewOpfsFile(dirName, fileName, content) {
  state.selectedPreviewPath = `${dirName}/${fileName}`;
  const bytes = TEXT_ENCODER.encode(content).byteLength;
  dom.opfsPreviewLabel.textContent = `OPFS host preview: ${state.selectedPreviewPath} (${bytes} bytes)`;
  setHighlightedCode(dom.opfsPreviewCode, content, "auto");
  void refreshOpfsViews();
}

async function seedOpfsFromServer() {
  const response = await fetch("/api/default-files");
  if (!response.ok) {
    throw new Error(`GET /api/default-files returned ${response.status}`);
  }
  const payload = await response.json();
  if (!payload?.ok || !Array.isArray(payload.files)) {
    throw new Error("Malformed /api/default-files response");
  }

  for (const file of payload.files) {
    state.fileSensitivity.set(file.path, file.sensitivity || "slice");
    if (!state.memoryFs.has(file.dir)) {
      state.memoryFs.set(file.dir, new Map());
    }
    // Keep only non-restricted fixture content in page fallback mirror; restricted slices stay encrypted inside SW OPFS vault.
    state.memoryFs
      .get(file.dir)
      .set(file.name, file.dir === "private" ? "[Encrypted in SW AES-256-GCM OPFS vault]" : file.content);
  }

  if (state.swActive) {
    const seeded = await sendSwMessage({
      type: "SEED_ENCRYPTED_VAULT",
      files: payload.files,
    });
    if (seeded?.ok && Array.isArray(seeded.manifest)) {
      state.vaultManifest = seeded.manifest;
      setPill(dom.vaultCryptoPill, "Vault: SW Encrypted OPFS (AES-256-GCM)", "ok");
    } else if (state.opfsAvailable) {
      state.vaultManifest = await seedFallbackEncryptedOpfs(payload.files);
      setPill(dom.vaultCryptoPill, "Vault: Encrypted OPFS Fallback", "warn");
    }
  } else if (state.opfsAvailable) {
    state.vaultManifest = await seedFallbackEncryptedOpfs(payload.files);
    setPill(dom.vaultCryptoPill, "Vault: Encrypted OPFS Fallback", "warn");
  } else {
    state.vaultManifest = payload.files.map((file) => ({
      path: file.path,
      dir: file.dir,
      name: file.name,
      blobName: "memory-mirror",
      plainBytes: TEXT_ENCODER.encode(file.content).byteLength,
      cipherBytes: TEXT_ENCODER.encode(file.content).byteLength,
      sensitivity: file.sensitivity || "slice",
    }));
  }

  if (!state.selectedPreviewPath) {
    const notes = payload.files.find((f) => f.path === "workspace/notes.md");
    if (notes) {
      state.selectedPreviewPath = notes.path;
      dom.opfsPreviewLabel.textContent = `OPFS logical preview: ${notes.path} (${TEXT_ENCODER.encode(notes.content).byteLength} bytes)`;
      setHighlightedCode(dom.opfsPreviewCode, notes.content, "auto");
    }
  }

  await refreshOpfsViews();
  return payload.files.length;
}

function getTokenStateBadge(token, nowMs) {
  if (token.revoked) return { text: "Revoked", variant: "danger" };
  if (nowMs >= token.expiresAt) return { text: "Expired", variant: "danger" };
  if (token.uses >= token.maxUses) return { text: "Exhausted", variant: "warn" };
  const secs = Math.max(1, Math.ceil((token.expiresAt - nowMs) / 1000));
  return { text: `${secs}s left`, variant: "ok" };
}

function renderTokenSelector() {
  const previous = state.selectedTokenId || dom.probeToken.value;
  if (state.tokens.length === 0) {
    dom.probeToken.replaceChildren(
      el("option", {
        value: "",
        textContent: "(No capability tokens minted yet)",
      })
    );
    state.selectedTokenId = "";
    renderSelectedTokenJson();
    updateBodyCounter();
    return;
  }

  const options = state.tokens.map((t) => {
    const rem = Math.max(0, t.maxUses - t.uses);
    const statusTag = t.revoked
      ? "REVOKED"
      : Date.now() >= t.expiresAt
        ? "EXPIRED"
        : `${rem}/${t.maxUses} left`;
    return el("option", {
      value: t.id,
      selected: t.id === previous,
      textContent: `${t.id.slice(0, 14)}… · ${t.allowedDir}/ · ${t.mode} · ${statusTag} (${t.label || "unlabeled"})`,
    });
  });

  dom.probeToken.replaceChildren(...options);
  if (!state.tokens.some((t) => t.id === state.selectedTokenId)) {
    state.selectedTokenId = state.tokens[0].id;
  }
  dom.probeToken.value = state.selectedTokenId;
  renderSelectedTokenJson();
  updateBodyCounter();
}

function renderTokensTable() {
  const nowMs = Date.now();
  if (state.tokens.length === 0) {
    const emptyRow = el("tr", {}, [
      el("td", {
        colSpan: "6",
        className: "mono-label",
        textContent: "No tokens minted. Use Step 1 or the Mint Capability Token form.",
      }),
    ]);
    dom.tokensTbody.replaceChildren(emptyRow);
    renderTokenSelector();
    return;
  }

  const rows = state.tokens.map((token) => {
    const badge = getTokenStateBadge(token, nowMs);
    const isActive = token.id === state.selectedTokenId;

    const selectBtn = el("button", {
      type: "button",
      className: "secondary-btn small-btn",
      textContent: isActive ? "Selected" : "Select",
    });
    selectBtn.addEventListener("click", () => {
      state.selectedTokenId = token.id;
      renderTokensTable();
    });

    const copyBtn = el("button", {
      type: "button",
      className: "secondary-btn small-btn",
      textContent: "Copy URL",
    });
    copyBtn.addEventListener("click", async () => {
      const sampleFile =
        token.allowedDir === "shared"
          ? "summary.txt"
          : token.allowedDir === "private"
            ? "payroll.csv"
            : "notes.md";
      const sampleUrl = `${window.location.origin}/cap/${token.id}/${sampleFile}`;
      try {
        await navigator.clipboard.writeText(sampleUrl);
        copyBtn.textContent = "Copied";
        setTimeout(() => {
          copyBtn.textContent = "Copy URL";
        }, 1200);
      } catch {
        dom.probePath.value = sampleFile;
      }
    });

    const revokeBtn = el("button", {
      type: "button",
      className: "danger-btn small-btn",
      textContent: token.revoked ? "Revoked" : "Revoke",
      disabled: token.revoked,
    });
    revokeBtn.addEventListener("click", () => {
      void revokeTokenById(token.id);
    });

    return el(
      "tr",
      { className: `token-row ${isActive ? "is-active" : ""}`.trim() },
      [
        el("td", {}, [
          el("div", {
            className: "mono-label",
            textContent: `${token.id.slice(0, 14)}…`,
            title: token.id,
          }),
          el("div", {
            className: "panel-sub",
            textContent: token.label || "capability",
          }),
        ]),
        el("td", {}, [
          el("code", { textContent: `${token.allowedDir}/` }),
        ]),
        el("td", {}, [
          el("code", { textContent: token.mode }),
        ]),
        el("td", {
          className: "mono-label",
          textContent: `${token.uses} / ${token.maxUses}`,
        }),
        el("td", {}, [
          el("span", {
            className: `pill pill-${badge.variant}`,
            textContent: badge.text,
            dataset: { tokenTtl: token.id },
          }),
        ]),
        el("td", {}, [
          el("div", { className: "token-actions" }, [
            selectBtn,
            copyBtn,
            revokeBtn,
          ]),
        ]),
      ]
    );
  });

  dom.tokensTbody.replaceChildren(...rows);
  renderTokenSelector();
}

/**
 * Targeted TTL badge update that mutates only existing span textContent/className
 * without rebuilding rows or destroying keyboard focus / open <select> dropdowns.
 */
function refreshTokenTtlBadges() {
  if (state.tokens.length === 0) return;
  const nowMs = Date.now();
  const tokenById = new Map(state.tokens.map((t) => [t.id, t]));
  const ttlSpans = dom.tokensTbody.querySelectorAll("span[data-token-ttl]");
  for (const span of ttlSpans) {
    const tokenId = span.dataset.tokenTtl;
    const token = tokenId ? tokenById.get(tokenId) : null;
    if (!token) continue;
    const badge = getTokenStateBadge(token, nowMs);
    if (span.textContent !== badge.text) {
      span.textContent = badge.text;
    }
    const expectedClass = `pill pill-${badge.variant}`;
    if (span.className !== expectedClass) {
      span.className = expectedClass;
    }
  }
}

async function mintCapabilityToken({
  allowedDir,
  mode,
  maxUses,
  ttlSeconds,
  maxAppendBytes,
  label,
}) {
  const dirValidation = validateSliceName(allowedDir);
  if (!dirValidation.ok) {
    throw new Error(dirValidation.reason);
  }

  const now = Date.now();
  const tokenRecord = {
    id: generateSecureTokenId(),
    label: String(label || "").trim() || `${dirValidation.slice}-${mode}`,
    allowedDir: dirValidation.slice,
    mode: mode === "read-append" ? "read-append" : "read-only",
    createdAt: now,
    expiresAt: now + Math.max(5, Number(ttlSeconds) || 300) * 1000,
    maxUses: Math.max(1, Math.min(100, Math.floor(Number(maxUses) || 5))),
    uses: 0,
    revoked: false,
    maxAppendBytes: Math.max(
      16,
      Math.min(65536, Math.floor(Number(maxAppendBytes) || DEFAULT_MAX_APPEND_BYTES))
    ),
  };

  state.tokens.unshift(tokenRecord);
  state.selectedTokenId = tokenRecord.id;
  await sendSwMessage({ type: "UPSERT_TOKEN", token: tokenRecord });
  await persistFallbackTokensToOpfs();
  renderTokensTable();
  return tokenRecord;
}

async function revokeTokenById(tokenId) {
  const target = state.tokens.find((t) => t.id === tokenId);
  if (!target) return false;
  target.revoked = true;
  await sendSwMessage({ type: "REVOKE_TOKEN", tokenId });
  await persistFallbackTokensToOpfs();
  renderTokensTable();
  renderSelectedTokenJson();
  return true;
}

/**
 * Construct a /cap/:token/:path wire URL.
 * Encodes literal ".." as "%2e%2e" so client URL normalization does not strip traversal probes
 * before the Service Worker FetchEvent receives the request.
 */
function buildCapabilityWirePath(tokenId, relativePath) {
  const raw = String(relativePath || "");
  if (raw.startsWith("/")) {
    return `/cap/${tokenId}/${raw}`;
  }
  const encodedForWire = raw
    .split("/")
    .map((seg) => (seg === ".." ? "%2e%2e" : seg === "." ? "%2e" : seg))
    .join("/");
  return `/cap/${tokenId}/${encodedForWire}`;
}

function renderProbeResult({
  status,
  method,
  wirePath,
  broker,
  headers,
  bodyText,
}) {
  const variant =
    status >= 200 && status < 300
      ? "ok"
      : status === 404
        ? "warn"
        : "danger";
  setPill(dom.probeStatusPill, `HTTP ${status}`, variant);
  dom.probeMetaLabel.textContent = `${method} ${wirePath} · via ${broker}`;

  const headerEntries = Object.entries(headers || {}).filter(([k]) =>
    k.toLowerCase().startsWith("x-cap-") || k.toLowerCase() === "content-type"
  );
  if (headerEntries.length === 0) {
    dom.probeHeadersGrid.replaceChildren(
      el("span", { className: "mono-label", textContent: "No capability headers" })
    );
  } else {
    dom.probeHeadersGrid.replaceChildren(
      ...headerEntries.map(([k, v]) =>
        el("span", { className: "header-chip", textContent: `${k}: ${v}` })
      )
    );
  }

  setHighlightedCode(dom.probeResponseBody, bodyText, "auto");
}

async function evaluateDirectlyViaPolicyFallback({
  tokenId,
  method,
  relativePath,
  bodyText,
}) {
  const upperMethod = String(method || "GET").toUpperCase();
  const wirePath = buildCapabilityWirePath(tokenId || "missing", relativePath);
  const parsed = parseCapabilityUrl(wirePath);
  const bodyBytes =
    upperMethod === "POST" ? TEXT_ENCODER.encode(bodyText || "") : new Uint8Array(0);

  if (!parsed.ok) {
    const headers = {
      "X-Cap-Broker": "policy-fallback",
      "X-Cap-Decision": "DENY",
      "X-Cap-Code": parsed.code || "MALFORMED_CAPABILITY_URL",
      "X-Cap-Slice": "none",
      "X-Cap-Mode": "none",
      "X-Cap-Remaining-Uses": "0",
    };
    const entry = formatAuditEntry({
      method: upperMethod,
      requestPath: wirePath,
      tokenId: parsed.token || "malformed",
      slice: "none",
      mode: "none",
      status: parsed.status || 403,
      code: parsed.code || "MALFORMED_CAPABILITY_URL",
      decision: "DENY",
      bytes: bodyBytes.byteLength,
      remainingUses: 0,
      executionPath: "policy-fallback",
      detail: parsed.reason,
      headers,
    });
    recordAuditEntry(entry);
    const jsonText = JSON.stringify(
      { ok: false, error: parsed.reason, code: parsed.code },
      null,
      2
    );
    renderProbeResult({
      status: parsed.status || 403,
      method: upperMethod,
      wirePath,
      broker: "policy-fallback",
      headers,
      bodyText: jsonText,
    });
    return { status: parsed.status || 403, code: parsed.code };
  }

  const tokenRecord = state.tokens.find((t) => t.id === parsed.token);
  const decision = evaluateCapabilityRequest({
    tokenRecord,
    method: upperMethod,
    relativePath: parsed.relativePath,
    bodyBytes: bodyBytes.byteLength,
    nowMs: Date.now(),
    maxAppendBytes: tokenRecord?.maxAppendBytes ?? DEFAULT_MAX_APPEND_BYTES,
  });

  if (!decision.allowed) {
    const rem = tokenRecord
      ? Math.max(0, tokenRecord.maxUses - tokenRecord.uses)
      : 0;
    const headers = {
      "X-Cap-Broker": "policy-fallback",
      "X-Cap-Decision": "DENY",
      "X-Cap-Code": decision.code,
      "X-Cap-Slice": tokenRecord?.allowedDir || "none",
      "X-Cap-Mode": tokenRecord?.mode || "none",
      "X-Cap-Remaining-Uses": String(rem),
    };
    const entry = formatAuditEntry({
      method: upperMethod,
      requestPath: wirePath,
      tokenId: parsed.token,
      slice: tokenRecord?.allowedDir || "none",
      mode: tokenRecord?.mode || "none",
      status: decision.status,
      code: decision.code,
      decision: "DENY",
      bytes: bodyBytes.byteLength,
      remainingUses: rem,
      executionPath: "policy-fallback",
      detail: decision.reason,
      headers,
    });
    recordAuditEntry(entry);
    const jsonText = JSON.stringify(
      { ok: false, error: decision.reason, code: decision.code },
      null,
      2
    );
    renderProbeResult({
      status: decision.status,
      method: upperMethod,
      wirePath,
      broker: "policy-fallback",
      headers,
      bodyText: jsonText,
    });
    return { status: decision.status, code: decision.code };
  }

  // Authorized via fallback policy evaluation
  tokenRecord.uses += 1;
  await sendSwMessage({ type: "UPSERT_TOKEN", token: tokenRecord });
  await persistFallbackTokensToOpfs();
  const remainingUses = Math.max(0, tokenRecord.maxUses - tokenRecord.uses);
  const dirName = decision.allowedDir;
  const relInSlice = decision.segments.join("/");

  if (upperMethod === "GET" || upperMethod === "HEAD") {
    const fileResult = await readOpfsFile(dirName, relInSlice);
    if (!fileResult) {
      const headers = {
        "X-Cap-Broker": "policy-fallback",
        "X-Cap-Decision": "ALLOW",
        "X-Cap-Code": "FILE_NOT_FOUND",
        "X-Cap-Slice": dirName,
        "X-Cap-Mode": decision.mode,
        "X-Cap-Remaining-Uses": String(remainingUses),
        "X-Cap-OPFS-Path": decision.opfsPath,
      };
      const entry = formatAuditEntry({
        method: upperMethod,
        requestPath: wirePath,
        tokenId: parsed.token,
        slice: dirName,
        mode: decision.mode,
        status: 404,
        code: "FILE_NOT_FOUND",
        decision: "ALLOW",
        bytes: 0,
        remainingUses,
        executionPath: "policy-fallback",
        detail: `OPFS entry "${decision.opfsPath}" not found.`,
        headers,
      });
      recordAuditEntry(entry);
      renderTokensTable();
      renderProbeResult({
        status: 404,
        method: upperMethod,
        wirePath,
        broker: "policy-fallback",
        headers,
        bodyText: JSON.stringify(
          { ok: false, error: "File not found in OPFS slice", opfsPath: decision.opfsPath },
          null,
          2
        ),
      });
      return { status: 404, code: "FILE_NOT_FOUND" };
    }

    const headers = {
      "X-Cap-Broker": "policy-fallback",
      "X-Cap-Decision": "ALLOW",
      "X-Cap-Code": "ALLOWED",
      "X-Cap-Slice": dirName,
      "X-Cap-Mode": decision.mode,
      "X-Cap-Remaining-Uses": String(remainingUses),
      "X-Cap-OPFS-Path": decision.opfsPath,
    };
    const entry = formatAuditEntry({
      method: upperMethod,
      requestPath: wirePath,
      tokenId: parsed.token,
      slice: dirName,
      mode: decision.mode,
      status: 200,
      code: "ALLOWED",
      decision: "ALLOW",
      bytes: fileResult.size,
      remainingUses,
      executionPath: "policy-fallback",
      detail: `Read ${decision.opfsPath} via fallback evaluator (${fileResult.size} bytes).`,
      headers,
    });
    recordAuditEntry(entry);
    renderTokensTable();
    renderProbeResult({
      status: 200,
      method: upperMethod,
      wirePath,
      broker: "policy-fallback",
      headers,
      bodyText: upperMethod === "HEAD" ? "(HEAD response: 0 body bytes)" : fileResult.content,
    });
    return { status: 200, code: "ALLOWED" };
  }

  // POST append via fallback
  const totalBytes = await appendOpfsFile(dirName, relInSlice, bodyBytes);
  const headers = {
    "X-Cap-Broker": "policy-fallback",
    "X-Cap-Decision": "ALLOW",
    "X-Cap-Code": "ALLOWED",
    "X-Cap-Slice": dirName,
    "X-Cap-Mode": decision.mode,
    "X-Cap-Remaining-Uses": String(remainingUses),
    "X-Cap-OPFS-Path": decision.opfsPath,
  };
  const entry = formatAuditEntry({
    method: upperMethod,
    requestPath: wirePath,
    tokenId: parsed.token,
    slice: dirName,
    mode: decision.mode,
    status: 200,
    code: "ALLOWED",
    decision: "ALLOW",
    bytes: bodyBytes.byteLength,
    remainingUses,
    executionPath: "policy-fallback",
    detail: `Appended ${bodyBytes.byteLength} bytes to ${decision.opfsPath} (total ${totalBytes} bytes).`,
    headers,
  });
  recordAuditEntry(entry);
  renderTokensTable();
  await refreshOpfsViews();
  renderProbeResult({
    status: 200,
    method: upperMethod,
    wirePath,
    broker: "policy-fallback",
    headers,
    bodyText: JSON.stringify(
      {
        ok: true,
        opfsPath: decision.opfsPath,
        appendedBytes: bodyBytes.byteLength,
        totalBytes,
        remainingUses,
      },
      null,
      2
    ),
  });
  return { status: 200, code: "ALLOWED" };
}

async function runCapabilityProbe({
  tokenId,
  method,
  relativePath,
  bodyText,
  brokerMode,
}) {
  const effectiveBroker =
    brokerMode === "policy-fallback"
      ? "policy-fallback"
      : brokerMode === "service-worker"
        ? "service-worker"
        : state.swActive
          ? "service-worker"
          : "policy-fallback";

  if (effectiveBroker === "policy-fallback") {
    return evaluateDirectlyViaPolicyFallback({
      tokenId,
      method,
      relativePath,
      bodyText,
    });
  }

  const upperMethod = String(method || "GET").toUpperCase();
  const wirePath = buildCapabilityWirePath(tokenId || "missing", relativePath);
  const fetchOptions = {
    method: upperMethod,
    cache: "no-store",
  };
  if (upperMethod === "POST") {
    fetchOptions.headers = { "Content-Type": "text/plain; charset=utf-8" };
    fetchOptions.body = bodyText || "";
  }

  const response = await fetch(wirePath, fetchOptions);
  const headersObj = {};
  for (const [k, v] of response.headers.entries()) {
    headersObj[k] = v;
  }

  const responseText =
    upperMethod === "HEAD"
      ? "(HEAD response: 0 body bytes)"
      : await response.text();
  const broker = response.headers.get("X-Cap-Broker") || "network";

  if (broker === "edge-worker-fallback") {
    const fallbackAudit = formatAuditEntry({
      method: upperMethod,
      requestPath: wirePath,
      tokenId: tokenId || "missing",
      slice: "none",
      mode: "none",
      status: response.status,
      code: response.headers.get("X-Cap-Code") || "SW_NOT_CONTROLLING",
      decision: "DENY",
      bytes: 0,
      remainingUses: 0,
      executionPath: "service-worker",
      detail: "Request bypassed Service Worker and hit Edge Worker /cap/* guard.",
      headers: headersObj,
    });
    recordAuditEntry(fallbackAudit);
  }

  renderProbeResult({
    status: response.status,
    method: upperMethod,
    wirePath,
    broker,
    headers: headersObj,
    bodyText: responseText,
  });

  if (upperMethod === "POST" && response.ok) {
    await refreshOpfsViews();
  }

  return {
    status: response.status,
    code: response.headers.get("X-Cap-Code") || "UNKNOWN",
  };
}

async function ensureWorkspaceReadOnlyToken() {
  const existing = state.tokens.find(
    (t) =>
      t.allowedDir === "workspace" &&
      t.mode === "read-only" &&
      !t.revoked &&
      t.uses < t.maxUses &&
      Date.now() < t.expiresAt
  );
  if (existing) {
    state.selectedTokenId = existing.id;
    renderTokensTable();
    return existing;
  }
  return mintCapabilityToken({
    allowedDir: "workspace",
    mode: "read-only",
    maxUses: 5,
    ttlSeconds: 300,
    maxAppendBytes: DEFAULT_MAX_APPEND_BYTES,
    label: "workspace-reader",
  });
}

async function loadPolicySourcePreview() {
  try {
    const response = await fetch("/lib/cap-policy.js", { cache: "no-cache" });
    if (!response.ok) return;
    setHighlightedCode(dom.policySourceCode, await response.text(), "js");
  } catch {
    setHighlightedCode(
      dom.policySourceCode,
      "Unable to load /lib/cap-policy.js source.",
      "plain"
    );
  }
}

function runSafeAction(fn) {
  Promise.resolve()
    .then(fn)
    .catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      dom.tryFeedback.textContent = `Operation error: ${msg}`;
    });
}

async function enumerateRawOpfsFromPage() {
  if (!state.opfsAvailable || !navigator.storage?.getDirectory) {
    setHighlightedCode(
      dom.attackLabOutput,
      "navigator.storage.getDirectory() is unavailable in this browser context.",
      "plain"
    );
    return;
  }
  if (state.vaultManifest.length === 0) {
    await seedOpfsFromServer();
  }
  const root = await navigator.storage.getDirectory();
  const lines = [
    "[Direct Same-Origin OPFS Enumeration: navigator.storage.getDirectory()]",
    "Note: Any script in the SAME origin can list OPFS filenames directly — which is why untrusted code must sit in an opaque-origin sandbox, and data on disk must be salted-hashed & encrypted.",
    "",
  ];
  let topDirCount = 0;
  for await (const [dirName, handle] of root.entries()) {
    topDirCount += 1;
    if (handle.kind !== "directory") {
      lines.push(`file: ${dirName}`);
      continue;
    }
    const entries = [];
    for await (const [childName, childHandle] of handle.entries()) {
      if (childHandle.kind !== "file") continue;
      const f = await childHandle.getFile();
      const head = new Uint8Array(await f.slice(0, 48).arrayBuffer());
      entries.push({ childName, size: f.size, hex: formatHexPreview(head, 32) });
    }
    entries.sort((a, b) => a.childName.localeCompare(b.childName));
    lines.push(`dir: opfs://${dirName}/ (${entries.length} entries)`);
    for (const item of entries) {
      lines.push(`  - ${item.childName} (${item.size} B) -> ${item.hex}`);
    }
  }
  if (topDirCount === 0) {
    lines.push("(OPFS root is empty — click Seed OPFS first.)");
  }
  setHighlightedCode(dom.attackLabOutput, lines.join("\n"), "wire");
}

async function runOpaqueSandboxConsumer() {
  if (!dom.sandboxFrame?.contentWindow) {
    setHighlightedCode(
      dom.attackLabOutput,
      "Opaque sandbox iframe is not mounted.",
      "plain"
    );
    return;
  }
  if (state.vaultManifest.length === 0) {
    await seedOpfsFromServer();
  }
  const token = await ensureWorkspaceReadOnlyToken();
  const runId = `sb_${Date.now().toString(16)}`;
  const channel = new MessageChannel();

  channel.port1.onmessage = async (event) => {
    const req = event.data;
    if (!req || req.type !== "CAP_FETCH") return;
    let result;
    try {
      if (state.swActive) {
        const wirePath = buildCapabilityWirePath(token.id, req.relativePath);
        const resp = await fetch(wirePath, { cache: "no-store" });
        result = {
          status: resp.status,
          code: resp.headers.get("X-Cap-Code") || "UNKNOWN",
          decision: resp.headers.get("X-Cap-Decision") || "UNKNOWN",
          bodyText: await resp.text(),
        };
      } else {
        const fb = await evaluateDirectlyViaPolicyFallback({
          tokenId: token.id,
          method: "GET",
          relativePath: req.relativePath,
          bodyText: "",
        });
        result = {
          status: fb.status,
          code: fb.code,
          decision: fb.status === 200 ? "ALLOW" : "DENY",
          bodyText: dom.probeResponseBody.textContent || "",
        };
      }
    } catch (err) {
      result = {
        status: 500,
        code: "PROXY_ERROR",
        decision: "DENY",
        bodyText: err instanceof Error ? err.message : String(err),
      };
    }
    channel.port1.postMessage({
      type: "CAP_RESPONSE",
      requestId: req.requestId,
      result,
    });
  };
  if (typeof channel.port1.start === "function") channel.port1.start();

  const reportPromise = new Promise((resolve) => {
    const timer = setTimeout(() => {
      window.removeEventListener("message", onReport);
      resolve(null);
    }, 3500);
    const onReport = (ev) => {
      if (!ev.data || ev.data.type !== "SANDBOX_PROBE_REPORT" || ev.data.runId !== runId) {
        return;
      }
      clearTimeout(timer);
      window.removeEventListener("message", onReport);
      resolve(ev.data.report);
    };
    window.addEventListener("message", onReport);
  });

  dom.sandboxFrame.contentWindow.postMessage(
    { type: "RUN_SANDBOX_PROBES", runId, tokenLabel: token.label },
    "*",
    [channel.port2]
  );

  const report = await reportPromise;
  if (!report) {
    setHighlightedCode(
      dom.attackLabOutput,
      "Timed out waiting for opaque sandbox iframe response.",
      "plain"
    );
    return;
  }
  setHighlightedCode(
    dom.attackLabOutput,
    JSON.stringify(report, null, 2),
    "json"
  );
  dom.tryFeedback.textContent = `Opaque sandbox (${report.iframeOrigin}): direct OPFS -> ${report.opfsProbe?.errorName || "blocked"}; cap notes.md -> ${report.allowedRead?.status}; traversal -> ${report.escapeProbe?.status}`;
}

async function testCrossSliceKeyMismatch() {
  if (state.vaultManifest.length === 0) {
    await seedOpfsFromServer();
  }
  let res = null;
  if (state.swActive) {
    res = await sendSwMessage({ type: "TEST_CROSS_SLICE_DECRYPT" });
  } else if (state.opfsAvailable) {
    const meta = state.vaultManifest.find((m) => m.path === "private/payroll.csv");
    if (meta) {
      const workspaceCreds = await getOrCreateFallbackSliceCreds("workspace");
      const root = await navigator.storage.getDirectory();
      const vaultDir = await root.getDirectoryHandle(VAULT_DIR_NAME, { create: false });
      const rawBytes = new Uint8Array(
        await (await (await vaultDir.getFileHandle(meta.blobName, { create: false })).getFile()).arrayBuffer()
      );
      try {
        await decryptSliceBytes(workspaceCreds.key, rawBytes, "private/payroll.csv");
      } catch (err) {
        res = {
          ok: false,
          rejectedAsExpected: true,
          targetPath: "private/payroll.csv",
          blobId: meta.blobName,
          attemptedKeySlice: "workspace",
          ciphertextBytes: rawBytes.byteLength,
          ciphertextHex: formatHexPreview(rawBytes, 40),
          errorName: err && typeof err === "object" && "name" in err ? String(err.name) : "OperationError",
          errorMessage: "AES-GCM authentication tag rejected decryption with workspace slice key.",
        };
      }
    }
  }
  setHighlightedCode(
    dom.attackLabOutput,
    JSON.stringify(
      res || { error: "Encrypted OPFS vault unavailable in this context." },
      null,
      2
    ),
    "json"
  );
  if (res?.rejectedAsExpected) {
    dom.tryFeedback.textContent = `Cross-slice decrypt of ${res.blobId} with workspace key failed cleanly (${res.errorName}).`;
  }
}

function readIdbKeystoreEntry(key) {
  if (typeof window.indexedDB === "undefined") {
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    try {
      const openReq = window.indexedDB.open("slice-vault-keystore", 1);
      openReq.onerror = () => resolve(null);
      openReq.onupgradeneeded = () => {
        const db = openReq.result;
        if (!db.objectStoreNames.contains("slices")) {
          db.createObjectStore("slices");
        }
      };
      openReq.onsuccess = () => {
        const db = openReq.result;
        try {
          if (!db.objectStoreNames.contains("slices")) {
            db.close();
            resolve(null);
            return;
          }
          const tx = db.transaction("slices", "readonly");
          const getReq = tx.objectStore("slices").get(key);
          getReq.onsuccess = () => {
            db.close();
            resolve(getReq.result ?? null);
          };
          getReq.onerror = () => {
            db.close();
            resolve(null);
          };
        } catch {
          db.close();
          resolve(null);
        }
      };
    } catch {
      resolve(null);
    }
  });
}

async function probeSameOriginIdbBypass() {
  if (state.vaultManifest.length === 0) {
    await seedOpfsFromServer();
  }
  if (!state.opfsAvailable) {
    setHighlightedCode(
      dom.attackLabOutput,
      JSON.stringify(
        {
          probe: "same-origin-idb-bypass",
          note: "OPFS is unavailable in this browser context; open standalone over HTTPS or localhost to run the live IndexedDB + OPFS same-origin bypass proof.",
        },
        null,
        2
      ),
      "json"
    );
    return;
  }

  const privateEntry = await readIdbKeystoreEntry("slice:private");
  const manifestEntry = await readIdbKeystoreEntry("__vault_manifest__");
  const manifestList = Array.isArray(manifestEntry) ? manifestEntry : state.vaultManifest;
  const payrollMeta = manifestList.find((m) => m.path === "private/payroll.csv");

  if (!privateEntry?.key || !payrollMeta) {
    const fallbackCreds = state.fallbackVaultCreds.get("private");
    if (fallbackCreds?.key && payrollMeta) {
      const root = await navigator.storage.getDirectory();
      const vaultDir = await root.getDirectoryHandle(VAULT_DIR_NAME, { create: false });
      const rawBytes = new Uint8Array(
        await (await (await vaultDir.getFileHandle(payrollMeta.blobName, { create: false })).getFile()).arrayBuffer()
      );
      const plainBytes = await decryptSliceBytes(fallbackCreds.key, rawBytes, "private/payroll.csv");
      const preview = TEXT_DECODER.decode(plainBytes).split("\n").slice(0, 3).join("\n");
      setHighlightedCode(
        dom.attackLabOutput,
        JSON.stringify(
          {
            probe: "same-origin-idb-bypass",
            bypassSucceeded: true,
            mode: "page-fallback-keystore",
            targetFile: "private/payroll.csv",
            blobName: payrollMeta.blobName,
            keyExtractable: Boolean(fallbackCreds.key.extractable),
            decryptedPreview: preview,
            securityTakeaway:
              "Same-origin scripts share JS memory, IndexedDB, and Service Worker messaging. Non-extractable keys prevent exportKey(), not decrypt(). Opaque <iframe sandbox=\"allow-scripts\"> (Attack #2) is what enforces the real isolation boundary.",
          },
          null,
          2
        ),
        "json"
      );
      dom.tryFeedback.textContent =
        "Attack #4 confirmed: same-origin script decrypted private/payroll.csv directly. Opaque sandbox (Attack #2) is mandatory.";
      return;
    }

    setHighlightedCode(
      dom.attackLabOutput,
      JSON.stringify(
        {
          probe: "same-origin-idb-bypass",
          bypassSucceeded: false,
          reason: "Seed OPFS with Service Worker active first so slice:private and __vault_manifest__ populate IndexedDB.",
        },
        null,
        2
      ),
      "json"
    );
    return;
  }

  const root = await navigator.storage.getDirectory();
  const vaultDir = await root.getDirectoryHandle(VAULT_DIR_NAME, { create: false });
  const rawBytes = new Uint8Array(
    await (await (await vaultDir.getFileHandle(payrollMeta.blobName, { create: false })).getFile()).arrayBuffer()
  );
  const plainBytes = await decryptSliceBytes(privateEntry.key, rawBytes, "private/payroll.csv");
  const decryptedText = TEXT_DECODER.decode(plainBytes);

  const report = {
    probe: "same-origin-idb-bypass",
    bypassSucceeded: true,
    callerOrigin: window.location.origin,
    idbDatabase: "slice-vault-keystore",
    idbKeysReadByPageScript: ["slice:private", "__vault_manifest__"],
    keyExtractable: Boolean(privateEntry.key.extractable),
    targetFile: "private/payroll.csv",
    opfsBlobRead: `opfs://vault/${payrollMeta.blobName}`,
    decryptedPlaintextPreview: decryptedText.split("\n").slice(0, 4).join("\n"),
    contrastWithAttack2:
      "In Attack #2, <iframe sandbox=\"allow-scripts\"> runs in opaque origin \"null\" and throws SecurityError on both OPFS and IndexedDB.",
    securityTakeaway:
      "Non-extractable CryptoKeys in same-origin IndexedDB block exportKey(), NOT same-origin crypto.subtle.decrypt(). Real containment requires opaque-origin consumers mediated over MessageChannel.",
  };

  setHighlightedCode(dom.attackLabOutput, JSON.stringify(report, null, 2), "json");
  dom.tryFeedback.textContent =
    "Attack #4 confirmed: same-origin script read slice:private from IndexedDB and decrypted private/payroll.csv—proving opaque sandbox isolation is mandatory.";
}

function wireEventListeners() {
  dom.probeMethod.addEventListener("change", updateBodyFieldVisibility);
  dom.probeBody.addEventListener("input", updateBodyCounter);
  dom.probeToken.addEventListener("change", () => {
    state.selectedTokenId = dom.probeToken.value;
    renderTokensTable();
  });

  document.querySelectorAll(".preset-btn").forEach((button) => {
    button.addEventListener("click", () => {
      dom.probePath.value = button.dataset.path || "notes.md";
      if (button.dataset.method) {
        dom.probeMethod.value = button.dataset.method;
        updateBodyFieldVisibility();
      }
    });
  });

  dom.seedOpfsBtn.addEventListener("click", () => {
    runSafeAction(async () => {
      const count = await seedOpfsFromServer();
      dom.tryFeedback.textContent = `Seeded ${count} OPFS files across private/, workspace/, shared/.`;
    });
  });

  dom.refreshOpfsBtn.addEventListener("click", () => {
    runSafeAction(() => refreshOpfsViews());
  });

  dom.refreshManifestBtn.addEventListener("click", () => {
    runSafeAction(() => refreshOpfsViews());
  });

  dom.probeRawOpfsBtn.addEventListener("click", () => {
    runSafeAction(() => enumerateRawOpfsFromPage());
  });

  dom.probeSandboxBtn.addEventListener("click", () => {
    runSafeAction(() => runOpaqueSandboxConsumer());
  });

  dom.probeKeyMismatchBtn.addEventListener("click", () => {
    runSafeAction(() => testCrossSliceKeyMismatch());
  });

  dom.probeSameOriginIdbBtn?.addEventListener("click", () => {
    runSafeAction(() => probeSameOriginIdbBypass());
  });

  dom.mintForm.addEventListener("submit", (event) => {
    event.preventDefault();
    runSafeAction(async () => {
      const token = await mintCapabilityToken({
        allowedDir: dom.mintDir.value,
        mode: dom.mintMode.value,
        maxUses: Number(dom.mintMaxUses.value),
        ttlSeconds: Number(dom.mintTtl.value),
        maxAppendBytes: Number(dom.mintMaxBytes.value),
        label: dom.mintLabel.value,
      });
      dom.tryFeedback.textContent = `Minted ${token.id.slice(0, 14)}… for ${token.allowedDir}/ (${token.mode}).`;
    });
  });

  dom.clearTokensBtn.addEventListener("click", () => {
    runSafeAction(async () => {
      state.tokens = [];
      state.selectedTokenId = "";
      await sendSwMessage({ type: "CLEAR_TOKENS" });
      await persistFallbackTokensToOpfs();
      renderTokensTable();
    });
  });

  dom.probeForm.addEventListener("submit", (event) => {
    event.preventDefault();
    runSafeAction(() =>
      runCapabilityProbe({
        tokenId: dom.probeToken.value,
        method: dom.probeMethod.value,
        relativePath: dom.probePath.value,
        bodyText: dom.probeBody.value,
        brokerMode: dom.probeBroker.value,
      })
    );
  });

  dom.probeFallbackBtn.addEventListener("click", () => {
    runSafeAction(() =>
      evaluateDirectlyViaPolicyFallback({
        tokenId: dom.probeToken.value,
        method: dom.probeMethod.value,
        relativePath: dom.probePath.value,
        bodyText: dom.probeBody.value,
      })
    );
  });

  dom.clearWireBtn.addEventListener("click", () => {
    state.auditLog = [];
    state.seenAuditIds.clear();
    renderWireLog();
  });

  dom.echoLatestBtn.addEventListener("click", () => {
    runSafeAction(async () => {
      if (state.auditLog.length === 0) {
        dom.edgeEchoPill.textContent = "No audit entry available to echo";
        return;
      }
      await echoAuditMetadata(state.auditLog[0]);
    });
  });

  // 3 Things To Try
  dom.tryStep1Btn.addEventListener("click", () => {
    runSafeAction(async () => {
      const fileCount = await seedOpfsFromServer();
      const token = await mintCapabilityToken({
        allowedDir: "workspace",
        mode: "read-only",
        maxUses: 5,
        ttlSeconds: 300,
        maxAppendBytes: DEFAULT_MAX_APPEND_BYTES,
        label: "step1-workspace-ro",
      });
      dom.probeMethod.value = "GET";
      dom.probePath.value = "notes.md";
      updateBodyFieldVisibility();
      const res = await runCapabilityProbe({
        tokenId: token.id,
        method: "GET",
        relativePath: "notes.md",
        bodyText: "",
        brokerMode: dom.probeBroker.value,
      });
      dom.tryFeedback.textContent = `Step 1: Seeded ${fileCount} files, minted ${token.id.slice(0, 12)}…, GET notes.md -> ${res.status} ${res.code}`;
    });
  });

  dom.tryStep1FetchBtn.addEventListener("click", () => {
    runSafeAction(async () => {
      if (state.vaultManifest.length === 0) {
        await seedOpfsFromServer();
      }
      const token = await ensureWorkspaceReadOnlyToken();
      dom.probeMethod.value = "GET";
      dom.probePath.value = "notes.md";
      updateBodyFieldVisibility();
      const res = await runCapabilityProbe({
        tokenId: token.id,
        method: "GET",
        relativePath: "notes.md",
        bodyText: "",
        brokerMode: dom.probeBroker.value,
      });
      dom.tryFeedback.textContent = `Fetch /cap/${token.id.slice(0, 12)}…/notes.md -> ${res.status} ${res.code}`;
    });
  });

  dom.tryStep2Btn.addEventListener("click", () => {
    runSafeAction(async () => {
      if (state.vaultManifest.length === 0) {
        await seedOpfsFromServer();
      }
      const token = await ensureWorkspaceReadOnlyToken();
      const escapeProbe = await runCapabilityProbe({
        tokenId: token.id,
        method: "GET",
        relativePath: "../private/payroll.csv",
        bodyText: "",
        brokerMode: dom.probeBroker.value,
      });
      dom.probeMethod.value = "POST";
      dom.probePath.value = "notes.md";
      dom.probeBody.value = "- Unauthorized write escalation probe.";
      updateBodyFieldVisibility();
      const writeProbe = await runCapabilityProbe({
        tokenId: token.id,
        method: "POST",
        relativePath: "notes.md",
        bodyText: dom.probeBody.value,
        brokerMode: dom.probeBroker.value,
      });
      dom.tryFeedback.textContent = `Step 2: Traversal -> ${escapeProbe.status} ${escapeProbe.code}; POST on read-only -> ${writeProbe.status} ${writeProbe.code}`;
    });
  });

  dom.tryStep3Btn.addEventListener("click", () => {
    runSafeAction(async () => {
      const targetId =
        state.selectedTokenId || (await ensureWorkspaceReadOnlyToken()).id;
      await revokeTokenById(targetId);
      dom.probeMethod.value = "GET";
      dom.probePath.value = "notes.md";
      updateBodyFieldVisibility();
      const res = await runCapabilityProbe({
        tokenId: targetId,
        method: "GET",
        relativePath: "notes.md",
        bodyText: "",
        brokerMode: dom.probeBroker.value,
      });
      dom.tryFeedback.textContent = `Step 3: Revoked ${targetId.slice(0, 12)}…, re-fetch -> ${res.status} ${res.code}`;
    });
  });
}

async function init() {
  document.querySelectorAll(".blueprint-code code").forEach((codeEl) => {
    highlightElement(codeEl, undefined, codeEl.dataset?.lang || "js");
  });
  attachServiceWorkerListeners();
  wireEventListeners();
  updateBodyFieldVisibility();

  await detectOpfsAvailability();
  await hydratePersistedTokensFromOpfs();
  await registerServiceWorkerBroker();
  await refreshOpfsViews();
  renderTokensTable();
  renderWireLog();
  void loadPolicySourcePreview();

  window.addEventListener("focus", refreshTokenTtlBadges);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      refreshTokenTtlBadges();
    }
  });
}

void init();
