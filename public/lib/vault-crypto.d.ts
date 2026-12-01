export const VAULT_DIR_NAME: "vault";
export const GCM_IV_BYTES: 12;

export function generateSliceKey(extractable?: boolean): Promise<CryptoKey>;
export function generateSliceSaltHex(): string;
export function deriveOpaqueBlobName(saltHex: string, virtualPath: string): Promise<string>;
export function encryptSliceBytes(
  key: CryptoKey,
  plaintextBytes: Uint8Array | ArrayBuffer,
  aadText: string
): Promise<Uint8Array>;
export function decryptSliceBytes(
  key: CryptoKey,
  envelopeBytes: Uint8Array | ArrayBuffer,
  aadText: string
): Promise<Uint8Array>;
export function formatHexPreview(
  bytes: Uint8Array | ArrayBuffer,
  maxBytes?: number
): string;
