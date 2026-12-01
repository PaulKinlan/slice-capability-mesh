import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_MAX_APPEND_BYTES,
  validateSliceName,
  normalizeAllowedDir,
  validateRelativePath,
  isWithinAllowedDir,
  parseCapabilityUrl,
  evaluateCapabilityRequest,
  formatAuditEntry,
} from "../public/lib/cap-policy.js";

function makeToken(overrides = {}) {
  const now = 1_700_000_000_000;
  return {
    id: "cap_test_token_01",
    label: "unit-test",
    allowedDir: "workspace",
    mode: "read-only",
    createdAt: now,
    expiresAt: now + 60_000,
    maxUses: 5,
    uses: 0,
    revoked: false,
    ...overrides,
  };
}

describe("validateSliceName & normalizeAllowedDir", () => {
  it("accepts valid slice names", () => {
    for (const name of ["workspace", "shared", "private", "slice-01_a"]) {
      const res = validateSliceName(name);
      assert.equal(res.ok, true);
      assert.equal(res.slice, name);
    }
  });

  it("rejects empty, dot-segments, slashes, uppercase, and encoded slice names", () => {
    for (const bad of [
      "",
      ".",
      "..",
      "../private",
      ".cap-mesh-meta",
      "workspace/sub",
      "work\\space",
      "%2e%2e",
      "Workspace",
    ]) {
      const res = validateSliceName(bad);
      assert.equal(res.ok, false, `expected ${bad} to fail`);
    }
  });

  it("normalizes single leading/trailing slashes in allowedDir and rejects traversal", () => {
    assert.deepEqual(normalizeAllowedDir("/workspace/"), {
      ok: true,
      allowedDir: "workspace",
    });
    assert.equal(normalizeAllowedDir("../private").ok, false);
    assert.equal(normalizeAllowedDir("workspace\\sub").ok, false);
    assert.equal(normalizeAllowedDir("").ok, false);
  });
});

describe("parseCapabilityUrl & validateRelativePath", () => {
  it("parses valid capability URLs cleanly", () => {
    const res = parseCapabilityUrl("/cap/cap_abc123/notes.md");
    assert.equal(res.ok, true);
    assert.equal(res.token, "cap_abc123");
    assert.equal(res.relativePath, "notes.md");
    assert.deepEqual(res.segments, ["notes.md"]);

    const nested = parseCapabilityUrl(
      "https://slice-capability-mesh.kinlan-test.workers.dev/cap/cap_abc123/sub/draft.md?raw=1#top"
    );
    assert.equal(nested.ok, true);
    assert.equal(nested.relativePath, "sub/draft.md");
    assert.deepEqual(nested.segments, ["sub", "draft.md"]);
  });

  it("rejects .. traversal in both relative paths and full URLs", () => {
    const raw = parseCapabilityUrl("/cap/cap_abc123/../private/payroll.csv");
    assert.equal(raw.ok, false);
    assert.equal(raw.status, 403);

    const full = parseCapabilityUrl(
      "https://example.test/cap/cap_abc123/../private/payroll.csv"
    );
    assert.equal(full.ok, false);
    assert.equal(full.status, 403);
  });

  it("rejects encoded %2e%2e, double-encoded %252e, encoded slashes, backslashes, leading slashes, and null bytes", () => {
    const vectors = [
      "/cap/cap_abc123/%2e%2e/private/payroll.csv",
      "/cap/cap_abc123/%2E%2E/private/payroll.csv",
      "/cap/cap_abc123/%252e%252e/private/payroll.csv",
      "/cap/cap_abc123/..%2fprivate/payroll.csv",
      "/cap/cap_abc123/sub\\file.txt",
      "/cap/cap_abc123/sub%5cfile.txt",
      "/cap/cap_abc123//etc/passwd",
      "/cap/cap_abc123/notes.md\0.txt",
      "/cap/cap_abc123/notes.md%00.txt",
      "/cap/cap_abc123/.cap-mesh-meta/tokens.json",
      "/cap/cap_abc123/./notes.md",
    ];
    for (const url of vectors) {
      const parsed = parseCapabilityUrl(url);
      assert.equal(parsed.ok, false, `expected rejection for ${url}`);
      assert.equal(parsed.status, 403, `expected 403 for ${url}`);
    }
  });

  it("rejects capability URLs missing relative path or /cap/ prefix", () => {
    assert.equal(parseCapabilityUrl("/cap/cap_abc123").ok, false);
    assert.equal(parseCapabilityUrl("/api/default-files").ok, false);
    assert.equal(validateRelativePath("").ok, false);
  });
});

describe("isWithinAllowedDir segment boundaries", () => {
  it("enforces strict segment boundary matching", () => {
    assert.equal(isWithinAllowedDir("workspace", "workspace/notes.md"), true);
    assert.equal(
      isWithinAllowedDir("/workspace/", "workspace/nested/draft.md"),
      true
    );
    assert.equal(isWithinAllowedDir("work", "workspace/notes.md"), false);
    assert.equal(
      isWithinAllowedDir("workspace", "workspace-secret/api-keys.txt"),
      false
    );
    assert.equal(isWithinAllowedDir("workspace", "workspace"), false);
  });
});

describe("evaluateCapabilityRequest", () => {
  const nowMs = 1_700_000_010_000;

  it("allows GET and HEAD on read-only slice and computes remainingUsesAfter", () => {
    const tokenRecord = makeToken({ mode: "read-only", maxUses: 5, uses: 1 });
    const getDecision = evaluateCapabilityRequest({
      tokenRecord,
      method: "GET",
      relativePath: "notes.md",
      nowMs,
    });
    assert.equal(getDecision.allowed, true);
    assert.equal(getDecision.status, 200);
    assert.equal(getDecision.opfsPath, "workspace/notes.md");
    assert.equal(getDecision.remainingUsesAfter, 3);

    const headDecision = evaluateCapabilityRequest({
      tokenRecord,
      method: "head",
      relativePath: "draft.md",
      nowMs,
    });
    assert.equal(headDecision.allowed, true);
    assert.equal(headDecision.method, "HEAD");
  });

  it("blocks POST write escalation on read-only token with 403", () => {
    const tokenRecord = makeToken({ mode: "read-only" });
    const decision = evaluateCapabilityRequest({
      tokenRecord,
      method: "POST",
      relativePath: "notes.md",
      bodyBytes: 32,
      nowMs,
    });
    assert.equal(decision.allowed, false);
    assert.equal(decision.status, 403);
    assert.equal(decision.code, "WRITE_ESCALATION_DENIED");
  });

  it("blocks unsupported HTTP methods such as DELETE and PUT", () => {
    const tokenRecord = makeToken({ mode: "read-append" });
    for (const method of ["DELETE", "PUT", "PATCH"]) {
      const decision = evaluateCapabilityRequest({
        tokenRecord,
        method,
        relativePath: "notes.md",
        nowMs,
      });
      assert.equal(decision.allowed, false);
      assert.equal(decision.status, 403);
      assert.equal(decision.code, "METHOD_NOT_ALLOWED");
    }
  });

  it("allows POST append on read-append token within byte cap and rejects payloads over cap", () => {
    const tokenRecord = makeToken({
      mode: "read-append",
      maxAppendBytes: 128,
    });
    const okDecision = evaluateCapabilityRequest({
      tokenRecord,
      method: "POST",
      relativePath: "draft.md",
      bodyBytes: 128,
      nowMs,
    });
    assert.equal(okDecision.allowed, true);
    assert.equal(okDecision.status, 200);

    const overDecision = evaluateCapabilityRequest({
      tokenRecord,
      method: "POST",
      relativePath: "draft.md",
      bodyBytes: 129,
      nowMs,
    });
    assert.equal(overDecision.allowed, false);
    assert.equal(overDecision.status, 413);
    assert.equal(overDecision.code, "APPEND_BYTE_CAP_EXCEEDED");

    const defaultCapOver = evaluateCapabilityRequest({
      tokenRecord: makeToken({ mode: "read-append" }),
      method: "POST",
      relativePath: "draft.md",
      bodyBytes: DEFAULT_MAX_APPEND_BYTES + 1,
      nowMs,
    });
    assert.equal(defaultCapOver.allowed, false);
    assert.equal(defaultCapOver.status, 413);
  });

  it("enforces token existence, revocation, TTL expiration, and maxUses exhaustion", () => {
    const unknown = evaluateCapabilityRequest({
      tokenRecord: null,
      method: "GET",
      relativePath: "notes.md",
      nowMs,
    });
    assert.equal(unknown.allowed, false);
    assert.equal(unknown.status, 403);
    assert.equal(unknown.code, "TOKEN_UNKNOWN");

    const revoked = evaluateCapabilityRequest({
      tokenRecord: makeToken({ revoked: true }),
      method: "GET",
      relativePath: "notes.md",
      nowMs,
    });
    assert.equal(revoked.allowed, false);
    assert.equal(revoked.status, 410);
    assert.equal(revoked.code, "TOKEN_REVOKED");

    const expiredAtBoundary = evaluateCapabilityRequest({
      tokenRecord: makeToken({ expiresAt: nowMs }),
      method: "GET",
      relativePath: "notes.md",
      nowMs,
    });
    assert.equal(expiredAtBoundary.allowed, false);
    assert.equal(expiredAtBoundary.status, 410);
    assert.equal(expiredAtBoundary.code, "TOKEN_EXPIRED");

    const exhausted = evaluateCapabilityRequest({
      tokenRecord: makeToken({ maxUses: 3, uses: 3 }),
      method: "GET",
      relativePath: "notes.md",
      nowMs,
    });
    assert.equal(exhausted.allowed, false);
    assert.equal(exhausted.status, 403);
    assert.equal(exhausted.code, "USE_LIMIT_EXHAUSTED");
  });

  it("blocks cross-slice sibling paths and traversal attempts", () => {
    const tokenRecord = makeToken({ allowedDir: "workspace" });

    const traversal = evaluateCapabilityRequest({
      tokenRecord,
      method: "GET",
      relativePath: "../private/payroll.csv",
      nowMs,
    });
    assert.equal(traversal.allowed, false);
    assert.equal(traversal.status, 403);

    const siblingSlice = evaluateCapabilityRequest({
      tokenRecord,
      method: "GET",
      relativePath: "private/payroll.csv",
      nowMs,
    });
    assert.equal(siblingSlice.allowed, false);
    assert.equal(siblingSlice.status, 403);
    assert.equal(siblingSlice.code, "SLICE_BOUNDARY_DENIED");

    const prefixConfusion = evaluateCapabilityRequest({
      tokenRecord,
      method: "GET",
      relativePath: "notes.md",
      targetOpfsPath: "workspace-evil/notes.md",
      nowMs,
    });
    assert.equal(prefixConfusion.allowed, false);
    assert.equal(prefixConfusion.status, 403);
    assert.equal(prefixConfusion.code, "SLICE_BOUNDARY_DENIED");
  });
});

describe("formatAuditEntry", () => {
  it("formats deterministic audit summary objects and wire lines", () => {
    const formatted = formatAuditEntry({
      timestampMs: 1_700_000_010_123,
      method: "get",
      requestPath: "/cap/cap_1234/notes.md",
      tokenId: "cap_1234",
      slice: "workspace",
      mode: "read-only",
      status: 200,
      code: "ALLOWED",
      decision: "ALLOW",
      bytes: 185,
      remainingUses: 4,
      executionPath: "service-worker",
      detail: "Read workspace/notes.md",
    });

    assert.equal(formatted.method, "GET");
    assert.equal(formatted.decision, "ALLOW");
    assert.equal(formatted.timestampIso, "2023-11-14T22:13:30.123Z");
    assert.match(
      formatted.line,
      /ALLOW GET \/cap\/cap_1234\/notes\.md -> 200 ALLOWED \(slice=workspace mode=read-only bytes=185 rem=4 via=service-worker\)/
    );
  });
});
