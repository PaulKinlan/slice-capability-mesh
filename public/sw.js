import {
  parseCapabilityUrl,
  evaluateCapabilityRequest,
  formatAuditEntry,
  DEFAULT_MAX_APPEND_BYTES,
} from "./lib/cap-policy.js";

const META_DIR_NAME = ".cap-mesh-meta";
const META_TOKENS_FILE = "tokens.json";

/** @type {Map<string, any>} */
const registryMap = new Map();
let registryHydrated = false;
let serialQueue = Promise.resolve();

function runSerialized(task) {
  const next = serialQueue.then(task, task);
  serialQueue = next.catch(() => {});
  return next;
}

function getContentType(opfsPath) {
  const lower = opfsPath.toLowerCase();
  if (lower.endsWith(".md")) return "text/markdown; charset=utf-8";
  if (lower.endsWith(".csv")) return "text/csv; charset=utf-8";
  if (lower.endsWith(".json")) return "application/json; charset=utf-8";
  return "text/plain; charset=utf-8";
}

async function hydrateRegistryFromOpfs() {
  if (registryHydrated) return;
  try {
    if (!self.navigator?.storage?.getDirectory) {
      registryHydrated = true;
      return;
    }
    const root = await self.navigator.storage.getDirectory();
    const metaDir = await root.getDirectoryHandle(META_DIR_NAME, { create: false });
    const fileHandle = await metaDir.getFileHandle(META_TOKENS_FILE, {
      create: false,
    });
    const file = await fileHandle.getFile();
    const text = await file.text();
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        if (item && typeof item.id === "string" && !registryMap.has(item.id)) {
          registryMap.set(item.id, item);
        }
      }
    }
  } catch {
    // No persisted metadata yet or OPFS unavailable; in-memory registry remains valid.
  } finally {
    registryHydrated = true;
  }
}

async function persistRegistryToOpfs() {
  try {
    if (!self.navigator?.storage?.getDirectory) return;
    const root = await self.navigator.storage.getDirectory();
    const metaDir = await root.getDirectoryHandle(META_DIR_NAME, { create: true });
    const fileHandle = await metaDir.getFileHandle(META_TOKENS_FILE, {
      create: true,
    });
    if (typeof fileHandle.createWritable !== "function") return;
    const writable = await fileHandle.createWritable({ keepExistingData: false });
    await writable.write(JSON.stringify(Array.from(registryMap.values())));
    await writable.close();
  } catch {
    // Non-fatal if OPFS writable streams are unavailable in this context.
  }
}

function mergeTokenRecord(incoming) {
  if (!incoming || typeof incoming.id !== "string") return;
  const existing = registryMap.get(incoming.id);
  if (!existing) {
    registryMap.set(incoming.id, { ...incoming });
    return;
  }
  registryMap.set(incoming.id, {
    ...incoming,
    uses: Math.max(existing.uses || 0, incoming.uses || 0),
    revoked: Boolean(existing.revoked || incoming.revoked),
  });
}

async function broadcastAudit(auditEntry, tokenSnapshot) {
  const clientsList = await self.clients.matchAll({
    type: "window",
    includeUncontrolled: false,
  });
  for (const client of clientsList) {
    client.postMessage({
      type: "CAP_AUDIT",
      entry: auditEntry,
      token: tokenSnapshot,
    });
  }
}

function makeCapHeaders(fields) {
  return {
    "Cache-Control": "no-store",
    "X-Cap-Broker": "service-worker",
    "X-Cap-Decision": fields.decision,
    "X-Cap-Code": fields.code,
    "X-Cap-Slice": fields.slice,
    "X-Cap-Mode": fields.mode,
    "X-Cap-Remaining-Uses": String(fields.remainingUses),
    ...(fields.opfsPath ? { "X-Cap-OPFS-Path": fields.opfsPath } : {}),
  };
}

async function openOpfsDirectory(root, dirSegments) {
  let current = root;
  for (const segment of dirSegments) {
    current = await current.getDirectoryHandle(segment, { create: false });
  }
  return current;
}

async function handleCapabilityFetch(request) {
  const url = new URL(request.url);
  const parsed = parseCapabilityUrl(request.url);
  const method = request.method.toUpperCase();

  if (!parsed.ok) {
    const headers = makeCapHeaders({
      decision: "DENY",
      code: parsed.code || "MALFORMED_CAPABILITY_URL",
      slice: "none",
      mode: "none",
      remainingUses: 0,
    });
    const entry = formatAuditEntry({
      method,
      requestPath: url.pathname,
      tokenId: parsed.token || "malformed",
      slice: "none",
      mode: "none",
      status: parsed.status || 403,
      code: parsed.code || "MALFORMED_CAPABILITY_URL",
      decision: "DENY",
      bytes: 0,
      remainingUses: 0,
      executionPath: "service-worker",
      detail: parsed.reason,
      headers,
    });
    await broadcastAudit(entry, null);
    return new Response(
      method === "HEAD"
        ? null
        : JSON.stringify({
            ok: false,
            error: parsed.reason,
            code: parsed.code,
          }),
      {
        status: parsed.status || 403,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          ...headers,
        },
      }
    );
  }

  let bodyBytes = new Uint8Array(0);
  if (method === "POST" || method === "PUT" || method === "PATCH") {
    const buffer = await request.arrayBuffer();
    bodyBytes = new Uint8Array(buffer);
  }

  return runSerialized(async () => {
    await hydrateRegistryFromOpfs();
    const tokenRecord = registryMap.get(parsed.token);
    const decision = evaluateCapabilityRequest({
      tokenRecord,
      method,
      relativePath: parsed.relativePath,
      bodyBytes: bodyBytes.byteLength,
      nowMs: Date.now(),
      maxAppendBytes: tokenRecord?.maxAppendBytes ?? DEFAULT_MAX_APPEND_BYTES,
    });

    if (!decision.allowed) {
      const remaining = tokenRecord
        ? Math.max(0, tokenRecord.maxUses - tokenRecord.uses)
        : 0;
      const headers = makeCapHeaders({
        decision: "DENY",
        code: decision.code,
        slice: tokenRecord?.allowedDir || "none",
        mode: tokenRecord?.mode || "none",
        remainingUses: remaining,
      });
      const entry = formatAuditEntry({
        method,
        requestPath: url.pathname,
        tokenId: parsed.token,
        slice: tokenRecord?.allowedDir || "none",
        mode: tokenRecord?.mode || "none",
        status: decision.status,
        code: decision.code,
        decision: "DENY",
        bytes: bodyBytes.byteLength,
        remainingUses: remaining,
        executionPath: "service-worker",
        detail: decision.reason,
        headers,
      });
      await broadcastAudit(entry, tokenRecord ? { ...tokenRecord } : null);
      return new Response(
        method === "HEAD"
          ? null
          : JSON.stringify({
              ok: false,
              error: decision.reason,
              code: decision.code,
              slice: tokenRecord?.allowedDir || null,
            }),
        {
          status: decision.status,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            ...headers,
          },
        }
      );
    }

    // Consume 1 capability use upon passing policy evaluation to prevent unbudgeted probing.
    tokenRecord.uses += 1;
    await persistRegistryToOpfs();
    const remainingUses = Math.max(0, tokenRecord.maxUses - tokenRecord.uses);
    const tokenSnapshot = { ...tokenRecord };

    if (!self.navigator?.storage?.getDirectory) {
      const headers = makeCapHeaders({
        decision: "DENY",
        code: "OPFS_UNAVAILABLE",
        slice: decision.allowedDir,
        mode: decision.mode,
        remainingUses,
      });
      const entry = formatAuditEntry({
        method,
        requestPath: url.pathname,
        tokenId: parsed.token,
        slice: decision.allowedDir,
        mode: decision.mode,
        status: 503,
        code: "OPFS_UNAVAILABLE",
        decision: "DENY",
        bytes: 0,
        remainingUses,
        executionPath: "service-worker",
        detail: "navigator.storage.getDirectory() is unavailable in Service Worker.",
        headers,
      });
      await broadcastAudit(entry, tokenSnapshot);
      return new Response(
        JSON.stringify({ ok: false, error: "OPFS unavailable in Service Worker", code: "OPFS_UNAVAILABLE" }),
        {
          status: 503,
          headers: { "Content-Type": "application/json; charset=utf-8", ...headers },
        }
      );
    }

    try {
      const root = await self.navigator.storage.getDirectory();
      const sliceSegments = decision.allowedDir.split("/");
      const subDirSegments = decision.segments.slice(0, -1);
      const fileName = decision.segments[decision.segments.length - 1];
      const targetDir = await openOpfsDirectory(root, [
        ...sliceSegments,
        ...subDirSegments,
      ]);

      if (method === "GET" || method === "HEAD") {
        const fileHandle = await targetDir.getFileHandle(fileName, { create: false });
        const file = await fileHandle.getFile();
        const bytes = method === "HEAD" ? null : await file.arrayBuffer();
        const headers = makeCapHeaders({
          decision: "ALLOW",
          code: "ALLOWED",
          slice: decision.allowedDir,
          mode: decision.mode,
          remainingUses,
          opfsPath: decision.opfsPath,
        });
        const entry = formatAuditEntry({
          method,
          requestPath: url.pathname,
          tokenId: parsed.token,
          slice: decision.allowedDir,
          mode: decision.mode,
          status: 200,
          code: "ALLOWED",
          decision: "ALLOW",
          bytes: file.size,
          remainingUses,
          executionPath: "service-worker",
          detail: `Read ${decision.opfsPath} from OPFS (${file.size} bytes).`,
          headers,
        });
        await broadcastAudit(entry, tokenSnapshot);
        return new Response(bytes, {
          status: 200,
          headers: {
            "Content-Type": getContentType(decision.opfsPath),
            ...headers,
          },
        });
      }

      // POST append inside read-append slice
      const fileHandle = await targetDir.getFileHandle(fileName, { create: true });
      const existingFile = await fileHandle.getFile();
      const existingBytes = new Uint8Array(await existingFile.arrayBuffer());
      const combined = new Uint8Array(existingBytes.byteLength + bodyBytes.byteLength);
      combined.set(existingBytes, 0);
      combined.set(bodyBytes, existingBytes.byteLength);

      if (typeof fileHandle.createWritable !== "function") {
        const headers = makeCapHeaders({
          decision: "DENY",
          code: "OPFS_WRITABLE_UNSUPPORTED",
          slice: decision.allowedDir,
          mode: decision.mode,
          remainingUses,
          opfsPath: decision.opfsPath,
        });
        const entry = formatAuditEntry({
          method,
          requestPath: url.pathname,
          tokenId: parsed.token,
          slice: decision.allowedDir,
          mode: decision.mode,
          status: 501,
          code: "OPFS_WRITABLE_UNSUPPORTED",
          decision: "DENY",
          bytes: bodyBytes.byteLength,
          remainingUses,
          executionPath: "service-worker",
          detail: "FileSystemFileHandle.createWritable() is unavailable in this browser Service Worker.",
          headers,
        });
        await broadcastAudit(entry, tokenSnapshot);
        return new Response(
          JSON.stringify({
            ok: false,
            error: "FileSystemFileHandle.createWritable() unavailable in Service Worker; use Fallback Evaluator.",
            code: "OPFS_WRITABLE_UNSUPPORTED",
          }),
          {
            status: 501,
            headers: { "Content-Type": "application/json; charset=utf-8", ...headers },
          }
        );
      }

      const writable = await fileHandle.createWritable({ keepExistingData: false });
      await writable.write(combined);
      await writable.close();

      const headers = makeCapHeaders({
        decision: "ALLOW",
        code: "ALLOWED",
        slice: decision.allowedDir,
        mode: decision.mode,
        remainingUses,
        opfsPath: decision.opfsPath,
      });
      const entry = formatAuditEntry({
        method,
        requestPath: url.pathname,
        tokenId: parsed.token,
        slice: decision.allowedDir,
        mode: decision.mode,
        status: 200,
        code: "ALLOWED",
        decision: "ALLOW",
        bytes: bodyBytes.byteLength,
        remainingUses,
        executionPath: "service-worker",
        detail: `Appended ${bodyBytes.byteLength} bytes to ${decision.opfsPath} (total ${combined.byteLength} bytes).`,
        headers,
      });
      await broadcastAudit(entry, tokenSnapshot);
      return new Response(
        JSON.stringify({
          ok: true,
          opfsPath: decision.opfsPath,
          appendedBytes: bodyBytes.byteLength,
          totalBytes: combined.byteLength,
          remainingUses,
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            ...headers,
          },
        }
      );
    } catch (error) {
      const isNotFound =
        error &&
        typeof error === "object" &&
        "name" in error &&
        error.name === "NotFoundError";
      const status = isNotFound ? 404 : 500;
      const code = isNotFound ? "FILE_NOT_FOUND" : "OPFS_IO_ERROR";
      const message = isNotFound
        ? `OPFS entry "${decision.opfsPath}" not found inside slice "${decision.allowedDir}/".`
        : error instanceof Error
          ? error.message
          : String(error);

      const headers = makeCapHeaders({
        decision: isNotFound ? "ALLOW" : "DENY",
        code,
        slice: decision.allowedDir,
        mode: decision.mode,
        remainingUses,
        opfsPath: decision.opfsPath,
      });
      const entry = formatAuditEntry({
        method,
        requestPath: url.pathname,
        tokenId: parsed.token,
        slice: decision.allowedDir,
        mode: decision.mode,
        status,
        code,
        decision: isNotFound ? "ALLOW" : "DENY",
        bytes: 0,
        remainingUses,
        executionPath: "service-worker",
        detail: message,
        headers,
      });
      await broadcastAudit(entry, tokenSnapshot);
      return new Response(
        method === "HEAD"
          ? null
          : JSON.stringify({
              ok: false,
              error: message,
              code,
              opfsPath: decision.opfsPath,
            }),
        {
          status,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            ...headers,
          },
        }
      );
    }
  });
}

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    runSerialized(async () => {
      await hydrateRegistryFromOpfs();
      await self.clients.claim();
    })
  );
});

self.addEventListener("message", (event) => {
  const data = event.data;
  const replyPort = event.ports && event.ports[0];
  if (!data || typeof data.type !== "string") return;

  const work = runSerialized(async () => {
    await hydrateRegistryFromOpfs();

    if (data.type === "PING") {
      replyPort?.postMessage({ ok: true, tokenCount: registryMap.size });
      return;
    }

    if (data.type === "SYNC_TOKENS") {
      if (data.replace === true) {
        registryMap.clear();
      }
      if (Array.isArray(data.tokens)) {
        for (const item of data.tokens) {
          mergeTokenRecord(item);
        }
      }
      await persistRegistryToOpfs();
      replyPort?.postMessage({ ok: true, tokenCount: registryMap.size });
      return;
    }

    if (data.type === "UPSERT_TOKEN") {
      mergeTokenRecord(data.token);
      await persistRegistryToOpfs();
      replyPort?.postMessage({ ok: true, tokenCount: registryMap.size });
      return;
    }

    if (data.type === "REVOKE_TOKEN") {
      const existing = registryMap.get(data.tokenId);
      if (existing) {
        existing.revoked = true;
        await persistRegistryToOpfs();
      }
      replyPort?.postMessage({ ok: true, revoked: Boolean(existing) });
      return;
    }

    if (data.type === "CLEAR_TOKENS") {
      registryMap.clear();
      await persistRegistryToOpfs();
      replyPort?.postMessage({ ok: true, tokenCount: 0 });
    }
  });

  event.waitUntil(work);
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  if (!url.pathname.startsWith("/cap/")) return;

  event.respondWith(handleCapabilityFetch(event.request));
});
