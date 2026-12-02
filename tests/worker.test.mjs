import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import worker from "../src/worker.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

function createMockEnv() {
  return {
    ASSETS: {
      async fetch(request) {
        const url = new URL(request.url);
        if (url.pathname === "/index.html") {
          return new Response("<!DOCTYPE html><html><title>Test</title></html>", {
            status: 200,
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "X-Frame-Options": "DENY",
            },
          });
        }
        if (
          url.pathname === "/styles.css" ||
          url.pathname === "/sandbox-consumer.css"
        ) {
          return new Response("body {}", {
            status: 200,
            headers: { "Content-Type": "text/css; charset=utf-8" },
          });
        }
        if (url.pathname.endsWith(".js")) {
          return new Response("export {};", {
            status: 200,
            headers: { "Content-Type": "application/javascript; charset=utf-8" },
          });
        }
        return new Response("Not Found", { status: 404 });
      },
    },
  };
}

describe("Cloudflare Edge Worker routes", () => {
  it("serves / with CSP frame-ancestors, no X-Frame-Options, no-cache, and security headers", async () => {
    const env = createMockEnv();
    const res = await worker.fetch(
      new Request("https://slice-capability-mesh.kinlan-test.workers.dev/"),
      env
    );
    assert.equal(res.status, 200);
    const csp = res.headers.get("Content-Security-Policy") || "";
    assert.match(
      csp,
      /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/
    );
    assert.equal(res.headers.get("X-Frame-Options"), null);
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
  });

  it("sets Cache-Control: no-cache on static CSS/JS assets and routes them via run_worker_first", async () => {
    const env = createMockEnv();
    for (const assetPath of [
      "/styles.css",
      "/app.js",
      "/sw.js",
      "/lib/syntax-highlight.js",
      "/lib/cap-policy.js",
      "/lib/vault-crypto.js",
      "/sandbox-consumer.js",
      "/sandbox-consumer.css",
    ]) {
      const res = await worker.fetch(
        new Request(`https://slice-capability-mesh.kinlan-test.workers.dev${assetPath}`),
        env
      );
      assert.equal(res.status, 200, `Expected 200 for ${assetPath}`);
      assert.equal(res.headers.get("Cache-Control"), "no-cache", `Expected no-cache for ${assetPath}`);
      assert.equal(res.headers.get("X-Frame-Options"), null);
      if (assetPath === "/sw.js") {
        assert.equal(res.headers.get("Service-Worker-Allowed"), "/");
      }
    }

    const wranglerCfg = JSON.parse(
      fs.readFileSync(path.join(root, "wrangler.jsonc"), "utf8")
    );
    const workerFirst = wranglerCfg.assets?.run_worker_first || [];
    for (const required of [
      "/",
      "/index.html",
      "/styles.css",
      "/app.js",
      "/sw.js",
      "/lib/*",
      "/sandbox-consumer",
      "/sandbox-consumer.js",
      "/sandbox-consumer.css",
    ]) {
      assert.ok(
        workerFirst.includes(required),
        `wrangler.jsonc run_worker_first must include ${required}`
      );
    }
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

  it("renders a responsive HTML/CSS architecture diagram without overflowing SVG text", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
    const match = html.match(/<figure class="diagram-card"[\s\S]*?<\/figure>/);
    assert.ok(match, "Expected <figure class=\"diagram-card\" in public/index.html");
    const figure = match[0];

    for (const expected of [
      "arch-origin-zone",
      "arch-flow",
      "arch-worker-bar",
      "public/sw.js",
      "opfs://vault/blob-&lt;hash&gt;.enc",
      "private/",
      "404 SW_NOT_CONTROLLING",
    ]) {
      assert.ok(figure.includes(expected), `Diagram missing ${expected}`);
    }

    assert.equal(/<text\b/i.test(figure), false, "Diagram must not use fixed-coordinate <text> inside <svg>");
    assert.equal(/\sstyle=/i.test(figure), false, "Diagram must not use inline style attributes");
    assert.match(figure, /MessageChannel/);
    assert.match(css, /container:\s*arch-diagram\s*\/\s*inline-size/);
    assert.match(css, /@container\s+arch-diagram\s*\(min-width:\s*880px\)/);
    assert.equal(/\.diagram-card\s+svg\s*\{/.test(css), false, "styles.css must not stretch .diagram-card svg to 100%");
  });

  it("includes Attack #4 same-origin IDB probe, removes focus-destroying setInterval, and omits dead public/_headers", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const appJs = fs.readFileSync(path.join(root, "public/app.js"), "utf8");
    assert.match(html, /id="probe-same-origin-idb-btn"/);
    assert.equal(/\bsetInterval\s*\(/.test(appJs), false, "app.js must not use focus-destroying setInterval polling");
    assert.equal(fs.existsSync(path.join(root, "public/_headers")), false, "dead public/_headers must be removed");
  });
});
