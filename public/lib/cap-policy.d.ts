export type CapabilityMode = "read-only" | "read-append";

export interface TokenRecord {
  id: string;
  label?: string;
  allowedDir: string;
  mode: CapabilityMode;
  createdAt: number;
  expiresAt: number;
  maxUses: number;
  uses: number;
  revoked: boolean;
  maxAppendBytes?: number;
}

export interface SliceValidationResult {
  ok: boolean;
  slice?: string;
  code?: string;
  reason?: string;
}

export interface AllowedDirResult {
  ok: boolean;
  allowedDir?: string;
  code?: string;
  reason?: string;
}

export interface RelativePathResult {
  ok: boolean;
  relativePath?: string;
  segments?: string[];
  status?: number;
  code?: string;
  reason?: string;
}

export interface ParsedCapabilityUrl {
  ok: boolean;
  token?: string;
  relativePath?: string;
  segments?: string[];
  status?: number;
  code?: string;
  reason?: string;
}

export interface EvaluateCapabilityParams {
  tokenRecord: TokenRecord | null | undefined;
  method: string;
  relativePath: string;
  bodyBytes?: number;
  nowMs?: number;
  maxAppendBytes?: number;
  targetOpfsPath?: string;
}

export interface CapabilityEvaluationResult {
  allowed: boolean;
  status: number;
  code: string;
  reason: string;
  method?: string;
  allowedDir?: string;
  relativePath?: string;
  opfsPath?: string;
  segments?: string[];
  mode?: CapabilityMode;
  maxAppendBytes?: number;
  remainingUsesAfter?: number;
}

export interface AuditEntryInput {
  id?: string;
  timestampMs?: number;
  method?: string;
  requestPath?: string;
  tokenId?: string;
  slice?: string;
  mode?: string;
  status?: number;
  code?: string;
  decision?: "ALLOW" | "DENY";
  bytes?: number;
  remainingUses?: number;
  executionPath?: "service-worker" | "policy-fallback";
  detail?: string;
  headers?: Record<string, string>;
}

export interface FormattedAuditEntry {
  id: string;
  timestampMs: number;
  timestampIso: string;
  method: string;
  requestPath: string;
  tokenId: string;
  slice: string;
  mode: string;
  status: number;
  code: string;
  decision: "ALLOW" | "DENY";
  bytes: number;
  remainingUses: number;
  executionPath: "service-worker" | "policy-fallback";
  detail: string;
  headers: Record<string, string>;
  line: string;
}

export const CAPABILITY_MODES: readonly CapabilityMode[];
export const DEFAULT_SLICES: readonly string[];
export const DEFAULT_MAX_APPEND_BYTES: number;

export function validateSliceName(name: string): SliceValidationResult;
export function normalizeAllowedDir(allowedDir: string): AllowedDirResult;
export function validateRelativePath(rawRelativePath: string): RelativePathResult;
export function isWithinAllowedDir(allowedDir: string, opfsPath: string): boolean;
export function parseCapabilityUrl(urlOrPathname: string): ParsedCapabilityUrl;
export function evaluateCapabilityRequest(
  params: EvaluateCapabilityParams
): CapabilityEvaluationResult;
export function formatAuditEntry(entry: AuditEntryInput): FormattedAuditEntry;
