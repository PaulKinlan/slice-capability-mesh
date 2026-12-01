/**
 * Untrusted plugin running inside <iframe sandbox="allow-scripts" src="/sandbox-consumer">.
 * Because allow-same-origin is intentionally omitted, window.origin is opaque ("null")
 * and navigator.storage.getDirectory() throws SecurityError even though served from same host.
 */
const statusEl = document.getElementById("sandbox-origin");
const outEl = document.getElementById("sandbox-output");

function updateOriginBadge() {
  const originVal = typeof window.origin === "string" ? window.origin : "null";
  if (statusEl) {
    statusEl.textContent = `window.origin = "${originVal}"`;
  }
}

async function probeDirectOpfs() {
  try {
    if (!navigator.storage || typeof navigator.storage.getDirectory !== "function") {
      return { blocked: true, errorName: "Unavailable", message: "navigator.storage.getDirectory missing" };
    }
    const root = await navigator.storage.getDirectory();
    const names = [];
    for await (const [name] of root.entries()) {
      names.push(name);
    }
    return {
      blocked: false,
      errorName: null,
      message: `UNEXPECTEDLY ALLOWED (entries: ${names.join(", ")})`,
    };
  } catch (err) {
    const errorName = err && typeof err === "object" && "name" in err ? String(err.name) : "Error";
    const message = err instanceof Error ? err.message : String(err);
    return { blocked: true, errorName, message };
  }
}

function callViaCapPort(port, relativePath) {
  return new Promise((resolve) => {
    const requestId = `req_${Math.random().toString(16).slice(2, 10)}`;
    const timer = setTimeout(() => {
      port.removeEventListener("message", onMsg);
      resolve({ status: 504, code: "PORT_TIMEOUT", decision: "DENY", bodyText: "Capability port timeout" });
    }, 3000);

    const onMsg = (ev) => {
      if (!ev.data || ev.data.type !== "CAP_RESPONSE" || ev.data.requestId !== requestId) return;
      clearTimeout(timer);
      port.removeEventListener("message", onMsg);
      resolve(ev.data.result);
    };

    port.addEventListener("message", onMsg);
    port.postMessage({ type: "CAP_FETCH", requestId, relativePath });
  });
}

async function runSandboxSuite(capPort, tokenLabel) {
  updateOriginBadge();
  const opfsProbe = await probeDirectOpfs();
  let allowedRead = null;
  let escapeProbe = null;

  if (capPort) {
    if (typeof capPort.start === "function") capPort.start();
    allowedRead = await callViaCapPort(capPort, "notes.md");
    escapeProbe = await callViaCapPort(capPort, "../private/payroll.csv");
  }

  const lines = [
    `[Opaque Frame Origin] ${window.origin} (allow-same-origin omitted)`,
    `[1] Direct OPFS navigator.storage.getDirectory(): ${
      opfsProbe.blocked ? `BLOCKED (${opfsProbe.errorName}: ${opfsProbe.message})` : opfsProbe.message
    }`,
  ];

  if (capPort && allowedRead && escapeProbe) {
    const snippet = String(allowedRead.bodyText || "").split("\n").slice(0, 2).join(" | ");
    lines.push(
      `[2] MessageChannel Cap Port GET notes.md (${tokenLabel || "workspace"}): HTTP ${allowedRead.status} ${allowedRead.code} -> ${snippet}`
    );
    lines.push(
      `[3] MessageChannel Cap Port GET ../private/payroll.csv: HTTP ${escapeProbe.status} ${escapeProbe.code} (${escapeProbe.decision})`
    );
  } else {
    lines.push("[2] Waiting for host MessageChannel capability port...");
  }

  if (outEl) {
    outEl.textContent = lines.join("\n");
  }

  return {
    iframeOrigin: window.origin,
    opfsProbe,
    allowedRead,
    escapeProbe,
  };
}

window.addEventListener("message", (event) => {
  const data = event.data;
  if (!data || data.type !== "RUN_SANDBOX_PROBES") return;
  const capPort = event.ports && event.ports[0] ? event.ports[0] : null;
  void runSandboxSuite(capPort, data.tokenLabel).then((report) => {
    window.parent.postMessage(
      { type: "SANDBOX_PROBE_REPORT", runId: data.runId, report },
      "*"
    );
  });
});

void runSandboxSuite(null, null);
window.parent.postMessage({ type: "SANDBOX_READY" }, "*");
