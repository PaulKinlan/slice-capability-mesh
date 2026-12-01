/**
 * Per-slice AES-256-GCM OPFS vault encryption & salted opaque path hashing.
 * Pure WebCrypto helpers shared across Service Worker, host UI, and Node tests.
 */

const TEXT_ENCODER = new TextEncoder();
const VAULT_DIR_NAME = "vault";
const GCM_IV_BYTES = 12;

export { VAULT_DIR_NAME, GCM_IV_BYTES };

/**
 * Generates a fresh 256-bit AES-GCM key scoped to one storage slice.
 * Service Worker callers keep extractable = false so raw key material cannot be read out.
 *
 * @param {boolean} [extractable=false]
 * @returns {Promise<CryptoKey>}
 */
export async function generateSliceKey(extractable = false) {
  return crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    Boolean(extractable),
    ["encrypt", "decrypt"]
  );
}

/**
 * Generates a random 16-byte lowercase hex salt for hiding virtual path names.
 *
 * @returns {string}
 */
export function generateSliceSaltHex() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Derives an opaque filename (`blob-<32hex>.enc`) from slice salt and virtual path
 * so plain directory and filenames (such as `private/payroll.csv`) never appear in OPFS.
 *
 * @param {string} saltHex
 * @param {string} virtualPath
 * @returns {Promise<string>}
 */
export async function deriveOpaqueBlobName(saltHex, virtualPath) {
  const input = `${String(saltHex || "")}:${String(virtualPath || "")}`;
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(input));
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  return `blob-${hex.slice(0, 32)}.enc`;
}

/**
 * Encrypts plaintext bytes with AES-256-GCM, binding slice/path AAD to prevent cross-blob swaps.
 * Output envelope layout: [12-byte random IV || AES-GCM ciphertext + 16-byte auth tag].
 *
 * @param {CryptoKey} key
 * @param {Uint8Array | ArrayBuffer} plaintextBytes
 * @param {string} aadText
 * @returns {Promise<Uint8Array>}
 */
export async function encryptSliceBytes(key, plaintextBytes, aadText) {
  const iv = new Uint8Array(GCM_IV_BYTES);
  crypto.getRandomValues(iv);
  const plainView =
    plaintextBytes instanceof Uint8Array
      ? plaintextBytes
      : new Uint8Array(plaintextBytes);
  const cipherBuffer = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: TEXT_ENCODER.encode(String(aadText || "")),
    },
    key,
    plainView
  );
  const cipherBytes = new Uint8Array(cipherBuffer);
  const envelope = new Uint8Array(GCM_IV_BYTES + cipherBytes.byteLength);
  envelope.set(iv, 0);
  envelope.set(cipherBytes, GCM_IV_BYTES);
  return envelope;
}

/**
 * Decrypts a `[12-byte IV || ciphertext+tag]` envelope using the slice key and AAD.
 * Throws DOMException (OperationError) when key, AAD, or bytes do not match.
 *
 * @param {CryptoKey} key
 * @param {Uint8Array | ArrayBuffer} envelopeBytes
 * @param {string} aadText
 * @returns {Promise<Uint8Array>}
 */
export async function decryptSliceBytes(key, envelopeBytes, aadText) {
  const view =
    envelopeBytes instanceof Uint8Array
      ? envelopeBytes
      : new Uint8Array(envelopeBytes);
  if (view.byteLength <= GCM_IV_BYTES) {
    throw new DOMException("Encrypted envelope shorter than GCM IV", "OperationError");
  }
  const iv = view.subarray(0, GCM_IV_BYTES);
  const ciphertext = view.subarray(GCM_IV_BYTES);
  const plainBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: TEXT_ENCODER.encode(String(aadText || "")),
    },
    key,
    ciphertext
  );
  return new Uint8Array(plainBuffer);
}

/**
 * Formats the leading bytes of a binary buffer as space-separated hex pairs for raw OPFS inspection.
 *
 * @param {Uint8Array | ArrayBuffer} bytes
 * @param {number} [maxBytes=48]
 * @returns {string}
 */
export function formatHexPreview(bytes, maxBytes = 48) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const limit = Math.max(0, Math.min(view.byteLength, maxBytes));
  const pairs = [];
  for (let i = 0; i < limit; i += 1) {
    pairs.push(view[i].toString(16).padStart(2, "0"));
  }
  const suffix = view.byteLength > limit ? ` ... (+${view.byteLength - limit} bytes)` : "";
  return `${pairs.join(" ")}${suffix}`;
}
