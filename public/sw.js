import {
  parseCapabilityUrl,
  evaluateCapabilityRequest,
  formatAuditEntry,
  DEFAULT_MAX_APPEND_BYTES,
  DEFAULT_SLICES,
} from "./lib/cap-policy.js";
import {
  VAULT_DIR_NAME,
  generateSliceKey,
  generateSliceSaltHex,
  deriveOpaqueBlobName,
  encryptSliceBytes,
  decryptSliceBytes,
  formatHexPreview,
} from "./lib/vault-crypto.js";

const META_DIR_NAME = ".cap-mesh-meta";
const META_TOKENS_FILE = "tokens.json";
const KEYSTORE_DB_NAME = "slice-vault-keystore";
const KEYSTORE_STORE_NAME = "slices";
const MANIFEST_STORE_KEY = "__vault_manifest__";
const TEXT_ENCODER = new TextEncoder();

/** @type {Map<string, any>} */
const registryMap = new Map();
/** @type {Map<string, { key: CryptoKey, saltHex: string }>} */
const sliceKeyMap = new Map();
/** @type {Map<string, { path: string, dir: string, name: string, blobName: string, plainBytes: number, cipherBytes: number, sensitivity: string }>} */
const vaultManifestMap = new Map();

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

function openKeystoreDb() {
  if (typeof self.indexedDB === "undefined") {
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    try {
      const req = self.indexedDB.open(KEYSTORE_DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(KEYSTORE_STORE_NAME)) {
          db.createObjectStore(KEYSTORE_STORE_NAME);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function idbGet(key) {
  const db = await openKeystoreDb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(KEYSTORE_STORE_NAME, "readonly");
      const req = tx.objectStore(KEYSTORE_STORE_NAME).get(key);
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    } finally {
      db.close();
    }
  });
}

async function idbSet(key, val) {
  const db = await openKeystoreDb();
  if (!db) return false;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(KEYSTORE_STORE_NAME, "readwrite");
      const req = tx.objectStore(KEYSTORE_STORE_NAME).put(val, key);
      req.onsuccess = () => resolve(true);
      req.onerror = () => resolve(false);
    } catch {
      resolve(false);
    } finally {
      db.close();
    }
  });
}

async function getOrCreateSliceCreds(sliceName) {
  const cached = sliceKeyMap.get(sliceName);
  if (cached) return cached;

  const stored = await idbGet(`slice:${sliceName}`);
  if (stored && stored.key && typeof stored.saltHex === "string") {
    const entry = { key: stored.key, saltHex: stored.saltHex };
    sliceKeyMap.set(sliceName, entry);
    return entry;
  }

  // Non-extractable per-slice AES-256-GCM CryptoKey + salted hash key.
  const key = await generateSliceKey(false);
  const saltHex = generateSliceSaltHex();
  const entry = { key, saltHex };
  sliceKeyMap.set(sliceName, entry);
  await idbSet(`slice:${sliceName}`, entry);
  return entry;
}

async function persistManifestToIdb() {
  const list = Array.from(vaultManifestMap.values());
  await idbSet(MANIFEST_STORE_KEY, list);
}

async function hydrateVaultState() {
  if (registryHydrated) return;
  try {
    for (const s of DEFAULT_SLICES) {
      await getOrCreateSliceCreds(s);
    }
    const storedManifest = await idbGet(MANIFEST_STORE_KEY);
    if (Array.isArray(storedManifest)) {
      for (const entry of storedManifest) {
        if (entry && typeof entry.path === "string") {
          vaultManifestMap.set(entry.path, entry);
        }
      }
    }
    if (self.navigator?.storage?.getDirectory) {
      const root = await self.navigator.storage.getDirectory();
      const metaDir = await root.getDirectoryHandle(META_DIR_NAME, { create: false });
      const fileHandle = await metaDir.getFileHandle(META_TOKENS_FILE, { create: false });
      const file = await fileHandle.getFile();
      const parsed = JSON.parse(await file.text());
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (item && typeof item.id === "string" && !registryMap.has(item.id)) {
            registryMap.set(item.id, item);
          }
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
    const fileHandle = await metaDir.getFileHandle(META_TOKENS_FILE, { create: true });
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
    ...(fields.blobId ? { "X-Cap-Blob-Id": fields.blobId } : {}),
    ...(fields.storageMode ? { "X-Cap-Storage": fields.storageMode } : {}),
  };
}

async function seedEncryptedVaultInOpfs(files) {
  if (!self.navigator?.storage?.getDirectory) {
    throw new Error("navigator.storage.getDirectory() unavailable in Service Worker");
  }
  const root = await self.navigator.storage.getDirectory();

  // Remove any legacy plaintext slice directories so only opaque encrypted blobs remain in OPFS.
  for (const legacyDir of DEFAULT_SLICES) {
    try {
      await root.removeEntry(legacyDir, { recursive: true });
    } catch {
      // Directory did not exist.
    }
  }

  const vaultDir = await root.getDirectoryHandle(VAULT_DIR_NAME, { create: true });
  vaultManifestMap.clear();

  for (const file of files) {
    const sliceCreds = await getOrCreateSliceCreds(file.dir);
    const blobName = await deriveOpaqueBlobName(sliceCreds.saltHex, file.path);
    const plaintextBytes = TEXT_ENCODER.encode(String(file.content || ""));
    const envelopeBytes = await encryptSliceBytes(sliceCreds.key, plaintextBytes, file.path);

    const fileHandle = await vaultDir.getFileHandle(blobName, { create: true });
    if (typeof fileHandle.createWritable !== "function") {
      throw new Error("FileSystemFileHandle.createWritable() unavailable in Service Worker");
    }
    const writable = await fileHandle.createWritable({ keepExistingData: false });
    await writable.write(envelopeBytes);
    await writable.close();

    vaultManifestMap.set(file.path, {
      path: file.path,
      dir: file.dir,
      name: file.name,
      blobName,
      plainBytes: plaintextBytes.byteLength,
      cipherBytes: envelopeBytes.byteLength,
      sensitivity: file.sensitivity || "slice",
    });
  }

  await persistManifestToIdb();
  return Array.from(vaultManifestMap.values());
}

async function runCrossSliceMismatchTest() {
  const targetPath = "private/payroll.csv";
  const meta = vaultManifestMap.get(targetPath);
  if (!meta) {
    return {
      ok: false,
      seeded: false,
      errorName: "NOT_SEEDED",
      errorMessage: "Vault not seeded yet. Click Seed OPFS first.",
    };
  }
  const workspaceCreds = await getOrCreateSliceCreds("workspace");
  const root = await self.navigator.storage.getDirectory();
  const vaultDir = await root.getDirectoryHandle(VAULT_DIR_NAME, { create: false });
  const fh = await vaultDir.getFileHandle(meta.blobName, { create: false });
  const rawBytes = new Uint8Array(await (await fh.getFile()).arrayBuffer());

  try {
    await decryptSliceBytes(workspaceCreds.key, rawBytes, targetPath);
    return {
      ok: true,
      seeded: true,
      targetPath,
      blobId: meta.blobName,
      attemptedKeySlice: "workspace",
      errorName: null,
      errorMessage: "UNEXPECTED_DECRYPT_SUCCEEDED",
    };
  } catch (err) {
    const errorName = err && typeof err === "object" && "name" in err ? String(err.name) : "Error";
    const errorMessage = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      seeded: true,
      rejectedAsExpected: true,
      targetPath,
      blobId: meta.blobName,
      attemptedKeySlice: "workspace",
      ciphertextBytes: rawBytes.byteLength,
      ciphertextHex: formatHexPreview(rawBytes, 40),
      errorName,
      errorMessage: errorMessage || "AES-GCM authentication tag verification failed for cross-slice key.",
    };
  }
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
    await hydrateVaultState();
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

    const sliceCreds = await getOrCreateSliceCreds(decision.allowedDir);
    const blobName = await deriveOpaqueBlobName(sliceCreds.saltHex, decision.opfsPath);

    try {
      const root = await self.navigator.storage.getDirectory();
      const vaultDir = await root.getDirectoryHandle(VAULT_DIR_NAME, { create: method === "POST" });

      if (method === "GET" || method === "HEAD") {
        const fileHandle = await vaultDir.getFileHandle(blobName, { create: false });
        const file = await fileHandle.getFile();
        const envelopeBytes = new Uint8Array(await file.arrayBuffer());
        const plainBytes = await decryptSliceBytes(sliceCreds.key, envelopeBytes, decision.opfsPath);
        const headers = makeCapHeaders({
          decision: "ALLOW",
          code: "ALLOWED",
          slice: decision.allowedDir,
          mode: decision.mode,
          remainingUses,
          opfsPath: decision.opfsPath,
          blobId: blobName,
          storageMode: "encrypted-opfs-aes256gcm",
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
          bytes: plainBytes.byteLength,
          remainingUses,
          executionPath: "service-worker",
          detail: `Decrypted ${decision.opfsPath} from ${VAULT_DIR_NAME}/${blobName} (${plainBytes.byteLength} plaintext B / ${envelopeBytes.byteLength} cipher B).`,
          headers,
        });
        await broadcastAudit(entry, tokenSnapshot);
        return new Response(method === "HEAD" ? null : plainBytes, {
          status: 200,
          headers: {
            "Content-Type": getContentType(decision.opfsPath),
            ...headers,
          },
        });
      }

      // POST append inside encrypted slice: decrypt existing envelope -> append -> re-encrypt with fresh IV
      let existingPlain = new Uint8Array(0);
      try {
        const existingHandle = await vaultDir.getFileHandle(blobName, { create: false });
        const existingEnvelope = new Uint8Array(await (await existingHandle.getFile()).arrayBuffer());
        existingPlain = await decryptSliceBytes(sliceCreds.key, existingEnvelope, decision.opfsPath);
      } catch (err) {
        if (!err || typeof err !== "object" || err.name !== "NotFoundError") {
          throw err;
        }
      }

      const combined = new Uint8Array(existingPlain.byteLength + bodyBytes.byteLength);
      combined.set(existingPlain, 0);
      combined.set(bodyBytes, existingPlain.byteLength);

      const newEnvelope = await encryptSliceBytes(sliceCreds.key, combined, decision.opfsPath);
      const writeHandle = await vaultDir.getFileHandle(blobName, { create: true });
      if (typeof writeHandle.createWritable !== "function") {
        const headers = makeCapHeaders({
          decision: "DENY",
          code: "OPFS_WRITABLE_UNSUPPORTED",
          slice: decision.allowedDir,
          mode: decision.mode,
          remainingUses,
          opfsPath: decision.opfsPath,
          blobId: blobName,
          storageMode: "encrypted-opfs-aes256gcm",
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

      const writable = await writeHandle.createWritable({ keepExistingData: false });
      await writable.write(newEnvelope);
      await writable.close();

      const existingMeta = vaultManifestMap.get(decision.opfsPath);
      vaultManifestMap.set(decision.opfsPath, {
        path: decision.opfsPath,
        dir: decision.allowedDir,
        name: decision.segments.join("/"),
        blobName,
        plainBytes: combined.byteLength,
        cipherBytes: newEnvelope.byteLength,
        sensitivity: existingMeta?.sensitivity || "slice",
      });
      await persistManifestToIdb();

      const headers = makeCapHeaders({
        decision: "ALLOW",
        code: "ALLOWED",
        slice: decision.allowedDir,
        mode: decision.mode,
        remainingUses,
        opfsPath: decision.opfsPath,
        blobId: blobName,
        storageMode: "encrypted-opfs-aes256gcm",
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
        detail: `Appended ${bodyBytes.byteLength} bytes and re-encrypted ${decision.opfsPath} -> ${VAULT_DIR_NAME}/${blobName} (${combined.byteLength} plain B).`,
        headers,
      });
      await broadcastAudit(entry, tokenSnapshot);
      return new Response(
        JSON.stringify({
          ok: true,
          opfsPath: decision.opfsPath,
          blobId: blobName,
          storage: "encrypted-opfs-aes256gcm",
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
        ? `Encrypted OPFS entry "${decision.opfsPath}" (${blobName}) not found inside slice "${decision.allowedDir}/".`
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
        blobId: blobName,
        storageMode: "encrypted-opfs-aes256gcm",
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
              blobId: blobName,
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
      await hydrateVaultState();
      await self.clients.claim();
    })
  );
});

self.addEventListener("message", (event) => {
  const data = event.data;
  const replyPort = event.ports && event.ports[0];
  if (!data || typeof data.type !== "string") return;

  const work = runSerialized(async () => {
    await hydrateVaultState();

    if (data.type === "PING") {
      replyPort?.postMessage({
        ok: true,
        tokenCount: registryMap.size,
        vaultCount: vaultManifestMap.size,
      });
      return;
    }

    if (data.type === "SEED_ENCRYPTED_VAULT") {
      try {
        const manifest = await seedEncryptedVaultInOpfs(Array.isArray(data.files) ? data.files : []);
        replyPort?.postMessage({ ok: true, fileCount: manifest.length, manifest });
      } catch (err) {
        replyPort?.postMessage({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
      return;
    }

    if (data.type === "GET_VAULT_MANIFEST") {
      replyPort?.postMessage({
        ok: true,
        manifest: Array.from(vaultManifestMap.values()),
      });
      return;
    }

    if (data.type === "TEST_CROSS_SLICE_DECRYPT") {
      const result = await runCrossSliceMismatchTest();
      replyPort?.postMessage(result);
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
