/**
 * Pure capability-URL parsing and slice authorization policy module.
 * Shared across Node unit tests, the browser page fallback, and the Service Worker.
 */

export const CAPABILITY_MODES = Object.freeze(["read-only", "read-append"]);

export const DEFAULT_SLICES = Object.freeze(["workspace", "shared", "private"]);

export const DEFAULT_MAX_APPEND_BYTES = 4096;

const SLICE_SEGMENT_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{4,128}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

/**
 * Validate a single OPFS slice directory name.
 * Rejects dots, slashes, percent encodings, whitespace, and empty values.
 * @param {string} name
 */
export function validateSliceName(name) {
  if (typeof name !== "string" || name.length === 0) {
    return {
      ok: false,
      code: "INVALID_SLICE_NAME",
      reason: "Slice name must be a non-empty string.",
    };
  }
  if (!SLICE_SEGMENT_RE.test(name)) {
    return {
      ok: false,
      code: "INVALID_SLICE_NAME",
      reason:
        "Slice name must match /^[a-z0-9][a-z0-9_-]{0,63}$/ without dots or slashes.",
    };
  }
  return { ok: true, slice: name };
}

/**
 * Normalize an allowedDir capability target (e.g. "workspace" or "/workspace" -> "workspace").
 * Rejects traversal segments, backslashes, null bytes, and encodings.
 * @param {string} allowedDir
 */
export function normalizeAllowedDir(allowedDir) {
  if (typeof allowedDir !== "string" || allowedDir.length === 0) {
    return {
      ok: false,
      code: "INVALID_ALLOWED_DIR",
      reason: "allowedDir must be a non-empty string.",
    };
  }
  if (
    allowedDir.includes("\0") ||
    /%00/i.test(allowedDir) ||
    allowedDir.includes("\\") ||
    /%5c/i.test(allowedDir) ||
    /%2e/i.test(allowedDir) ||
    /%2f/i.test(allowedDir) ||
    /%25/i.test(allowedDir) ||
    CONTROL_CHAR_RE.test(allowedDir)
  ) {
    return {
      ok: false,
      code: "INVALID_ALLOWED_DIR",
      reason: "allowedDir contains forbidden encoding or control characters.",
    };
  }

  let trimmed = allowedDir;
  if (trimmed.startsWith("/")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("/")) trimmed = trimmed.slice(0, -1);

  if (trimmed.length === 0 || trimmed.startsWith("/") || trimmed.endsWith("/")) {
    return {
      ok: false,
      code: "INVALID_ALLOWED_DIR",
      reason: "allowedDir must resolve to at least one directory segment.",
    };
  }

  const segments = trimmed.split("/");
  for (const segment of segments) {
    const check = validateSliceName(segment);
    if (!check.ok) {
      return {
        ok: false,
        code: "INVALID_ALLOWED_DIR",
        reason: `Invalid directory segment "${segment}" in allowedDir.`,
      };
    }
  }

  return { ok: true, allowedDir: segments.join("/") };
}

/**
 * Validate a capability-relative path before resolving against a slice handle.
 * Rejects leading slashes, "..", ".", "%2e%2e", backslashes, null bytes, and dot-prefixed segments.
 * @param {string} rawRelativePath
 */
export function validateRelativePath(rawRelativePath) {
  if (typeof rawRelativePath !== "string" || rawRelativePath.length === 0) {
    return {
      ok: false,
      status: 400,
      code: "MISSING_RELATIVE_PATH",
      reason: "Relative path must be a non-empty string.",
    };
  }

  if (rawRelativePath.includes("\0") || /%00/i.test(rawRelativePath)) {
    return {
      ok: false,
      status: 403,
      code: "NULL_BYTE_FORBIDDEN",
      reason: "Null byte sequence is forbidden in capability paths.",
    };
  }

  if (rawRelativePath.includes("\\") || /%5c/i.test(rawRelativePath)) {
    return {
      ok: false,
      status: 403,
      code: "BACKSLASH_FORBIDDEN",
      reason: "Backslash path separators are forbidden in capability paths.",
    };
  }

  if (rawRelativePath.startsWith("/")) {
    return {
      ok: false,
      status: 403,
      code: "LEADING_SLASH_FORBIDDEN",
      reason: "Leading slash is forbidden inside slice-relative capability paths.",
    };
  }

  if (/%2e/i.test(rawRelativePath) || /%2f/i.test(rawRelativePath) || /%25/i.test(rawRelativePath)) {
    return {
      ok: false,
      status: 403,
      code: "ENCODED_TRAVERSAL_FORBIDDEN",
      reason: "Percent-encoded dot, slash, or double-encoded sequences are forbidden.",
    };
  }

  if (CONTROL_CHAR_RE.test(rawRelativePath)) {
    return {
      ok: false,
      status: 403,
      code: "CONTROL_CHAR_FORBIDDEN",
      reason: "Control characters are forbidden in capability paths.",
    };
  }

  let decoded;
  try {
    decoded = decodeURIComponent(rawRelativePath);
  } catch {
    return {
      ok: false,
      status: 400,
      code: "MALFORMED_PATH_ENCODING",
      reason: "Malformed percent-encoding in capability path.",
    };
  }

  if (
    decoded.includes("\0") ||
    decoded.includes("\\") ||
    decoded.startsWith("/") ||
    CONTROL_CHAR_RE.test(decoded)
  ) {
    return {
      ok: false,
      status: 403,
      code: "PATH_TRAVERSAL_BLOCKED",
      reason: "Decoded path contains forbidden separator or control sequence.",
    };
  }

  const segments = decoded.split("/");
  for (const segment of segments) {
    if (segment === "" || segment === "." || segment === "..") {
      return {
        ok: false,
        status: 403,
        code: "PATH_TRAVERSAL_BLOCKED",
        reason: `Forbidden path segment "${segment || "(empty)"}" in capability path.`,
      };
    }
    if (segment.startsWith(".")) {
      return {
        ok: false,
        status: 403,
        code: "HIDDEN_SEGMENT_FORBIDDEN",
        reason: `Dot-prefixed segment "${segment}" is inaccessible via capability URLs.`,
      };
    }
    if (segment.includes(":")) {
      return {
        ok: false,
        status: 403,
        code: "SCHEME_OR_DRIVE_FORBIDDEN",
        reason: "Colon characters are forbidden in capability path segments.",
      };
    }
  }

  return {
    ok: true,
    relativePath: segments.join("/"),
    segments,
  };
}

/**
 * Verify that a normalized OPFS target path is strictly within allowedDir on segment boundaries.
 * Prevents prefix confusion such as allowedDir="work" matching "workspace/notes.md".
 * @param {string} allowedDir
 * @param {string} opfsPath
 */
export function isWithinAllowedDir(allowedDir, opfsPath) {
  const dirCheck = normalizeAllowedDir(allowedDir);
  if (!dirCheck.ok) return false;
  const pathCheck = validateRelativePath(opfsPath);
  if (!pathCheck.ok) return false;

  const normalizedDir = dirCheck.allowedDir;
  const normalizedTarget = pathCheck.relativePath;
  return normalizedTarget.startsWith(`${normalizedDir}/`);
}

/**
 * Extract the raw pathname from a URL or pathname string without collapsing ".." segments.
 * @param {string} urlOrPathname
 */
function extractRawPathname(urlOrPathname) {
  if (typeof urlOrPathname !== "string" || urlOrPathname.length === 0) {
    return null;
  }
  let working = urlOrPathname;
  const schemeMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]*(.*)$/.exec(working);
  if (schemeMatch) {
    working = schemeMatch[1] || "/";
  }
  const qIndex = working.indexOf("?");
  if (qIndex !== -1) working = working.slice(0, qIndex);
  const hashIndex = working.indexOf("#");
  if (hashIndex !== -1) working = working.slice(0, hashIndex);
  return working;
}

/**
 * Parse a capability URL of the form /cap/:token/:path+
 * Rejects "..", backslashes, "%2e%2e", leading slashes in relative path, and null bytes.
 * @param {string} urlOrPathname
 */
export function parseCapabilityUrl(urlOrPathname) {
  const rawPathname = extractRawPathname(urlOrPathname);
  if (!rawPathname || !rawPathname.startsWith("/cap/")) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CAPABILITY_PREFIX",
      reason: "Capability URL pathname must start with /cap/.",
    };
  }

  const afterCap = rawPathname.slice("/cap/".length);
  const slashIndex = afterCap.indexOf("/");
  if (slashIndex === -1) {
    return {
      ok: false,
      status: 400,
      code: "MISSING_RELATIVE_PATH",
      reason: "Capability URL must include /cap/:token/:relativePath.",
    };
  }

  const token = afterCap.slice(0, slashIndex);
  const rawRelativePath = afterCap.slice(slashIndex + 1);

  if (!TOKEN_RE.test(token) || token.includes("..")) {
    return {
      ok: false,
      status: 403,
      code: "MALFORMED_TOKEN",
      reason: "Capability token segment has invalid syntax.",
    };
  }

  const pathCheck = validateRelativePath(rawRelativePath);
  if (!pathCheck.ok) {
    return {
      ok: false,
      status: pathCheck.status,
      code: pathCheck.code,
      reason: pathCheck.reason,
      token,
    };
  }

  return {
    ok: true,
    token,
    relativePath: pathCheck.relativePath,
    segments: pathCheck.segments,
  };
}

/**
 * Evaluate a capability request against token state, TTL, use budget, slice scope,
 * HTTP method mode, and per-append byte cap.
 * @param {object} params
 */
export function evaluateCapabilityRequest(params) {
  const {
    tokenRecord,
    method,
    relativePath,
    bodyBytes = 0,
    nowMs = Date.now(),
    maxAppendBytes,
    targetOpfsPath,
  } = params ?? {};

  if (!tokenRecord || typeof tokenRecord !== "object") {
    return {
      allowed: false,
      status: 403,
      code: "TOKEN_UNKNOWN",
      reason: "Capability token is missing or not registered.",
    };
  }

  if (tokenRecord.revoked === true) {
    return {
      allowed: false,
      status: 410,
      code: "TOKEN_REVOKED",
      reason: "Capability token has been revoked.",
    };
  }

  if (!Number.isFinite(nowMs) || !Number.isFinite(tokenRecord.expiresAt)) {
    return {
      allowed: false,
      status: 403,
      code: "INVALID_EXPIRATION",
      reason: "Capability token expiration metadata is invalid.",
    };
  }

  if (nowMs >= tokenRecord.expiresAt) {
    return {
      allowed: false,
      status: 410,
      code: "TOKEN_EXPIRED",
      reason: "Capability token TTL has expired.",
    };
  }

  if (
    !Number.isInteger(tokenRecord.maxUses) ||
    tokenRecord.maxUses < 1 ||
    !Number.isInteger(tokenRecord.uses) ||
    tokenRecord.uses < 0
  ) {
    return {
      allowed: false,
      status: 403,
      code: "INVALID_USE_COUNTER",
      reason: "Capability token use counter metadata is invalid.",
    };
  }

  if (tokenRecord.uses >= tokenRecord.maxUses) {
    return {
      allowed: false,
      status: 403,
      code: "USE_LIMIT_EXHAUSTED",
      reason: "Capability token has exhausted its maxUses budget.",
    };
  }

  const dirCheck = normalizeAllowedDir(tokenRecord.allowedDir);
  if (!dirCheck.ok) {
    return {
      allowed: false,
      status: 403,
      code: dirCheck.code,
      reason: dirCheck.reason,
    };
  }

  const pathCheck = validateRelativePath(relativePath);
  if (!pathCheck.ok) {
    return {
      allowed: false,
      status: pathCheck.status,
      code: pathCheck.code,
      reason: pathCheck.reason,
    };
  }

  const firstSegment = pathCheck.segments[0];
  if (
    DEFAULT_SLICES.includes(firstSegment) &&
    firstSegment !== dirCheck.allowedDir
  ) {
    return {
      allowed: false,
      status: 403,
      code: "SLICE_BOUNDARY_DENIED",
      reason: `Cross-slice access to "${firstSegment}/" is denied for "${dirCheck.allowedDir}" capability.`,
    };
  }

  const resolvedOpfsPath =
    typeof targetOpfsPath === "string" && targetOpfsPath.length > 0
      ? targetOpfsPath
      : `${dirCheck.allowedDir}/${pathCheck.relativePath}`;

  if (!isWithinAllowedDir(dirCheck.allowedDir, resolvedOpfsPath)) {
    return {
      allowed: false,
      status: 403,
      code: "SLICE_BOUNDARY_DENIED",
      reason: `Target path "${resolvedOpfsPath}" is outside allowed directory "${dirCheck.allowedDir}/".`,
    };
  }

  if (!CAPABILITY_MODES.includes(tokenRecord.mode)) {
    return {
      allowed: false,
      status: 403,
      code: "INVALID_MODE",
      reason: "Capability token mode is invalid.",
    };
  }

  const upperMethod = String(method || "").toUpperCase();
  if (upperMethod === "GET" || upperMethod === "HEAD") {
    // Allowed for both read-only and read-append.
  } else if (upperMethod === "POST") {
    if (tokenRecord.mode !== "read-append") {
      return {
        allowed: false,
        status: 403,
        code: "WRITE_ESCALATION_DENIED",
        reason: `POST append rejected on "${tokenRecord.mode}" capability slice.`,
      };
    }
  } else {
    return {
      allowed: false,
      status: 403,
      code: "METHOD_NOT_ALLOWED",
      reason: `HTTP method "${upperMethod || "(empty)"}" is not allowed by capability policy.`,
    };
  }

  const effectiveMaxAppendBytes = Number.isFinite(maxAppendBytes)
    ? maxAppendBytes
    : Number.isFinite(tokenRecord.maxAppendBytes)
      ? tokenRecord.maxAppendBytes
      : DEFAULT_MAX_APPEND_BYTES;

  if (!Number.isInteger(bodyBytes) || bodyBytes < 0) {
    return {
      allowed: false,
      status: 400,
      code: "INVALID_BODY_SIZE",
      reason: "Request body byte length must be a non-negative integer.",
    };
  }

  if (upperMethod === "POST" && bodyBytes > effectiveMaxAppendBytes) {
    return {
      allowed: false,
      status: 413,
      code: "APPEND_BYTE_CAP_EXCEEDED",
      reason: `Append payload (${bodyBytes} bytes) exceeds per-append limit (${effectiveMaxAppendBytes} bytes).`,
    };
  }

  const remainingUsesAfter = Math.max(0, tokenRecord.maxUses - (tokenRecord.uses + 1));

  return {
    allowed: true,
    status: 200,
    code: "ALLOWED",
    reason:
      upperMethod === "POST"
        ? "Capability append permitted inside allowed slice."
        : "Capability read permitted inside allowed slice.",
    method: upperMethod,
    allowedDir: dirCheck.allowedDir,
    relativePath: pathCheck.relativePath,
    opfsPath: resolvedOpfsPath,
    segments: pathCheck.segments,
    mode: tokenRecord.mode,
    maxAppendBytes: effectiveMaxAppendBytes,
    remainingUsesAfter,
  };
}

/**
 * Format a deterministic audit log object and single-line summary for Wire Inspector and telemetry.
 * @param {object} entry
 */
export function formatAuditEntry(entry) {
  const timestampMs = Number.isFinite(entry?.timestampMs)
    ? entry.timestampMs
    : Date.now();
  const timestampIso = new Date(timestampMs).toISOString();
  const method = String(entry?.method || "GET").toUpperCase();
  const requestPath = String(entry?.requestPath || "/cap/");
  const tokenId = String(entry?.tokenId || "unknown");
  const slice = String(entry?.slice || "none");
  const mode = String(entry?.mode || "none");
  const status = Number.isInteger(entry?.status) ? entry.status : 403;
  const code = String(entry?.code || "UNKNOWN");
  const decision = entry?.decision === "ALLOW" ? "ALLOW" : "DENY";
  const bytes = Number.isFinite(entry?.bytes) ? entry.bytes : 0;
  const remainingUses = Number.isFinite(entry?.remainingUses)
    ? entry.remainingUses
    : 0;
  const executionPath =
    entry?.executionPath === "policy-fallback"
      ? "policy-fallback"
      : "service-worker";
  const detail = String(entry?.detail || "");
  const headers =
    entry?.headers && typeof entry.headers === "object" ? entry.headers : {};

  const timeShort = timestampIso.slice(11);
  const line = `[${timeShort}] ${decision} ${method} ${requestPath} -> ${status} ${code} (slice=${slice} mode=${mode} bytes=${bytes} rem=${remainingUses} via=${executionPath})`;

  return {
    id: String(entry?.id || `${timestampMs}-${tokenId}-${status}`),
    timestampMs,
    timestampIso,
    method,
    requestPath,
    tokenId,
    slice,
    mode,
    status,
    code,
    decision,
    bytes,
    remainingUses,
    executionPath,
    detail,
    headers,
    line,
  };
}
