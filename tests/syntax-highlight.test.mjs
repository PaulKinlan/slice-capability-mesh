import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  detectLanguage,
  tokenizeCode,
} from "../public/lib/syntax-highlight.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

describe("CSP-safe syntax highlighter", () => {
  it("tokenizes JS + HTML setup snippets losslessly with expected token classes", () => {
    const sample = [
      "<!-- 1. Page HTML Setup (public/index.html) -->",
      '<form id="mint-form">',
      '  <select id="mint-dir" name="allowedDir"><option value="workspace">workspace/</option></select>',
      "</form>",
      "// Comparison must not misparse as an HTML tag",
      "const active = now < expiresAt && count >= 5;",
      'const res = await fetch(`/cap/${sliceToken}/notes.md`, { method: "GET" });',
    ].join("\n");

    assert.equal(detectLanguage(sample), "js");
    const tokens = tokenizeCode(sample, "js");
    assert.equal(
      tokens.map((t) => t.value).join(""),
      sample
    );

    const types = new Set(tokens.map((t) => t.type));
    assert.ok(types.has("cm"), "Expected comments highlighted");
    assert.ok(types.has("tag"), "Expected HTML tags highlighted");
    assert.ok(types.has("attr"), "Expected HTML attributes highlighted");
    assert.ok(types.has("str"), "Expected strings highlighted");
    assert.ok(types.has("kw"), "Expected JS keywords highlighted");
    assert.ok(types.has("num"), "Expected numbers highlighted");
    assert.ok(types.has("fn"), "Expected function calls highlighted");

    // Relational comparison `expiresAt` must stay plain, not become an HTML tag
    const expiresToken = tokens.find((t) => t.value.includes("expiresAt"));
    assert.equal(expiresToken?.type, "plain");
  });

  it("tokenizes JSON records losslessly with key, string, number, keyword, ok, and deny tokens", () => {
    const sample = JSON.stringify(
      {
        id: "cap_1234",
        decision: "ALLOW",
        error: "DENY",
        maxUses: 5,
        revoked: false,
      },
      null,
      2
    );

    assert.equal(detectLanguage(sample), "json");
    const tokens = tokenizeCode(sample, "json");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    assert.ok(tokens.some((t) => t.type === "key" && t.value === '"id"'));
    assert.ok(tokens.some((t) => t.type === "str" && t.value === '"cap_1234"'));
    assert.ok(tokens.some((t) => t.type === "ok" && t.value === '"ALLOW"'));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === '"DENY"'));
    assert.ok(tokens.some((t) => t.type === "num" && t.value === "5"));
    assert.ok(tokens.some((t) => t.type === "kw" && t.value === "false"));
  });

  it("tokenizes HTTP wire logs and OPFS audit output losslessly", () => {
    const sample = [
      "[Direct Same-Origin OPFS Enumeration: navigator.storage.getDirectory()]",
      "2026-12-01T22:00:00Z GET /cap/cap_abc/notes.md -> ALLOW 200 (180 B)",
      "  X-Cap-Decision: ALLOW",
      "  X-Cap-Slice: workspace",
      "POST /cap/cap_abc/../private/payroll.csv -> DENY 403 WRITE_ESCALATION_DENIED",
      "  - blob-9a4e1122.enc (208 B) -> 4a 19 c2 0f 8e 71",
    ].join("\n");

    assert.equal(detectLanguage(sample), "wire");
    const tokens = tokenizeCode(sample, "wire");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    assert.ok(tokens.some((t) => t.type === "cm" && t.value.startsWith("[Direct")));
    assert.ok(tokens.some((t) => t.type === "hdr" && t.value === "X-Cap-Decision:"));
    assert.ok(tokens.some((t) => t.type === "ok" && t.value === "ALLOW"));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === "DENY"));
    assert.ok(tokens.some((t) => t.type === "str" && t.value.startsWith("/cap/")));
    assert.ok(tokens.some((t) => t.type === "num" && t.value.startsWith("4a 19")));
  });

  it("keeps public client code and index.html free of unsafe HTML/script sinks and inline handlers", () => {
    const files = [
      "public/index.html",
      "public/app.js",
      "public/sw.js",
      "public/sandbox-consumer.js",
      "public/lib/syntax-highlight.js",
      "public/lib/cap-policy.js",
      "public/lib/vault-crypto.js",
    ];
    const sinkRe =
      /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|srcdoc|createContextualFragment|document\.write)\b|\beval\s*\(|\bnew\s+Function\b/;
    for (const rel of files) {
      const src = fs.readFileSync(path.join(root, rel), "utf8");
      assert.equal(sinkRe.test(src), false, `Unsafe sink found in ${rel}`);
    }

    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const scriptTags = html.match(/<script\b[^>]*>/gi) || [];
    assert.equal(scriptTags.length, 1);
    assert.match(scriptTags[0], /src="\/app\.js"/);
    assert.equal(/\s+on[a-z]+\s*=/i.test(html), false, "Found inline on*= handler in index.html");
  });
});
