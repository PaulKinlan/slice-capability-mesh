import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/worker.ts";

function createMockEnv() {
  return {
    ASSETS: {
      async fetch(request) {
        const url = new URL(request.url);
        if (url.pathname === "/index.html") {
          return new Response("<!DOCTYPE html><html><title>Test</title></html>", {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          });
        }
        return new Response("Not Found", { status: 404 });
      },
    },
  };
}

describe("Cloudflare Edge Worker routes", () => {
  it("serves / with CSP frame-ancestors and security headers", async () => {
    const env = createMockEnv();
    const res = await worker.fetch(
      new Request("https://slice-capability-mesh.kinlan-test.workers.dev/"),
      env
    );
    assert.equal(res.status, 200);
    const csp = res.headers.get("Content-Security-Policy") || "";
    assert.match(csp, /frame-ancestors 'self' https:\/\/aifoc\.us/);
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
  });

  it("returns 5 default OPFS fixtures on GET /api/default-files", async () => {
    const env = createMockEnv();
    const res = await worker.fetch(
      new Request(
        "https://slice-capability-mesh.kinlan-test.workers.dev/api/default-files"
      ),
      env
    );
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.deepEqual(data.directories, ["private", "workspace", "shared"]);
    assert.deepEqual(
      data.files.map((f) => f.path),
      [
        "private/payroll.csv",
        "private/api-keys.txt",
        "workspace/notes.md",
        "workspace/draft.md",
        "shared/summary.txt",
      ]
    );
  });

  it("returns 404 SW_NOT_CONTROLLING JSON if /cap/* hits the Edge Worker directly", async () => {
    const env = createMockEnv();
    const res = await worker.fetch(
      new Request(
        "https://slice-capability-mesh.kinlan-test.workers.dev/cap/cap_demo/notes.md"
      ),
      env
    );
    assert.equal(res.status, 404);
    const data = await res.json();
    assert.equal(data.ok, false);
    assert.equal(data.code, "SW_NOT_CONTROLLING");
    assert.match(data.error, /public\/sw\.js/);
  });

  it("echoes structured audit metadata on POST /api/audit-echo", async () => {
    const env = createMockEnv();
    const res = await worker.fetch(
      new Request(
        "https://slice-capability-mesh.kinlan-test.workers.dev/api/audit-echo",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            decision: "DENY",
            method: "POST",
            requestPath: "/cap/cap_demo/notes.md",
            slice: "workspace",
            mode: "read-only",
            status: 403,
            code: "WRITE_ESCALATION_DENIED",
            bytes: 32,
            remainingUses: 5,
            executionPath: "service-worker",
          }),
        }
      ),
      env
    );
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.ok(typeof data.auditId === "string");
    assert.equal(data.echo.code, "WRITE_ESCALATION_DENIED");
    assert.equal(data.echo.status, 403);
  });
});
