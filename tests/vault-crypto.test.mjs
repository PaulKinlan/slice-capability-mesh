import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  generateSliceKey,
  generateSliceSaltHex,
  deriveOpaqueBlobName,
  encryptSliceBytes,
  decryptSliceBytes,
  formatHexPreview,
} from "../public/lib/vault-crypto.js";
import worker from "../src/worker.ts";

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

function createMockEnv() {
  return {
    ASSETS: {
      async fetch() {
        return new Response("Not Found", { status: 404 });
      },
    },
  };
}

describe("OPFS per-slice AES-256-GCM vault cryptography", () => {
  it("hides plaintext directory and filenames behind salted SHA-256 opaque blob IDs", async () => {
    const saltA = generateSliceSaltHex();
    const saltB = generateSliceSaltHex();
    assert.notEqual(saltA, saltB);

    const blobPrivate = await deriveOpaqueBlobName(saltA, "private/payroll.csv");
    const blobPrivateOtherSalt = await deriveOpaqueBlobName(saltB, "private/payroll.csv");
    assert.match(blobPrivate, /^blob-[0-9a-f]{32}\.enc$/);
    assert.equal(blobPrivate.includes("private"), false);
    assert.equal(blobPrivate.includes("payroll"), false);
    assert.notEqual(blobPrivate, blobPrivateOtherSalt);
  });

  it("encrypts and decrypts matching slice bytes with random IVs per write", async () => {
    const key = await generateSliceKey(false);
    const plain = ENCODER.encode("salary,98500");

    const env1 = await encryptSliceBytes(key, plain, "private/payroll.csv");
    const env2 = await encryptSliceBytes(key, plain, "private/payroll.csv");

    // Distinct 12-byte random IVs produce different envelopes for identical plaintext
    assert.notEqual(formatHexPreview(env1, 16), formatHexPreview(env2, 16));
    assert.ok(env1.byteLength >= plain.byteLength + 28);

    const decrypted = await decryptSliceBytes(key, env1, "private/payroll.csv");
    assert.equal(DECODER.decode(decrypted), "salary,98500");
  });

  it("rejects cross-slice decryption when workspace key attempts to decrypt private ciphertext", async () => {
    const privateKey = await generateSliceKey(false);
    const workspaceKey = await generateSliceKey(false);
    const secret = ENCODER.encode("API_KEY=demo_secret_001");

    const envelope = await encryptSliceBytes(privateKey, secret, "private/api-keys.txt");
    await assert.rejects(
      () => decryptSliceBytes(workspaceKey, envelope, "private/api-keys.txt"),
      (err) => err && err.name === "OperationError"
    );
  });

  it("rejects AAD path mismatch and single-byte ciphertext tampering", async () => {
    const key = await generateSliceKey(false);
    const envelope = await encryptSliceBytes(
      key,
      ENCODER.encode("notes content"),
      "workspace/notes.md"
    );

    await assert.rejects(
      () => decryptSliceBytes(key, envelope, "workspace/other.md"),
      (err) => err && err.name === "OperationError"
    );

    const tampered = new Uint8Array(envelope);
    tampered[tampered.byteLength - 1] ^= 0x01;
    await assert.rejects(
      () => decryptSliceBytes(key, tampered, "workspace/notes.md"),
      (err) => err && err.name === "OperationError"
    );
  });

  it("serves GET /sandbox-consumer with explicit origin CSP and no inline scripts", async () => {
    const env = createMockEnv();
    const res = await worker.fetch(
      new Request("https://slice-capability-mesh.kinlan-test.workers.dev/sandbox-consumer"),
      env
    );
    assert.equal(res.status, 200);
    const csp = res.headers.get("Content-Security-Policy") || "";
    assert.match(csp, /script-src https:\/\/slice-capability-mesh\.kinlan-test\.workers\.dev\b/);
    assert.doesNotMatch(csp, /unsafe-inline/);
    const html = await res.text();
    assert.match(html, /sandbox-consumer\.js/);
  });
});
