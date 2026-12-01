interface DefaultFixtureFile {
  dir: "private" | "workspace" | "shared";
  name: string;
  path: string;
  sensitivity: "restricted" | "slice";
  content: string;
}

const DEFAULT_FIXTURE_FILES: readonly DefaultFixtureFile[] = [
  {
    dir: "private",
    name: "payroll.csv",
    path: "private/payroll.csv",
    sensitivity: "restricted",
    content: [
      "employee_id,name,department,annual_salary_gbp,status",
      "E-101,Alice Nguyen,Platform,92000,synthetic-fixture",
      "E-102,Bob Alvarez,Security,98500,synthetic-fixture",
      "E-103,Carol Okafor,Systems,104000,synthetic-fixture",
    ].join("\n"),
  },
  {
    dir: "private",
    name: "api-keys.txt",
    path: "private/api-keys.txt",
    sensitivity: "restricted",
    content: [
      "# Synthetic placeholder credentials for OPFS isolation testing only",
      "SYNTHETIC_DEMO_BILLING_TOKEN=demo_billing_0001_non_functional",
      "SYNTHETIC_DEMO_SIGNING_SEED=demo_signing_0002_non_functional",
      "SYNTHETIC_DEMO_WEBHOOK_SECRET=demo_webhook_0003_non_functional",
    ].join("\n"),
  },
  {
    dir: "workspace",
    name: "notes.md",
    path: "workspace/notes.md",
    sensitivity: "slice",
    content: [
      "# Workspace Task Notes",
      "",
      "- Boundary: Service Worker intercepts /cap/<token>/<path> locally.",
      "- Scope: This slice exposes only files under OPFS workspace/.",
      "- Isolation: Sibling private/ directory handles are never opened.",
    ].join("\n"),
  },
  {
    dir: "workspace",
    name: "draft.md",
    path: "workspace/draft.md",
    sensitivity: "slice",
    content: [
      "# Draft Specification",
      "",
      "Capability URLs replace ambient origin storage authority with explicit",
      "directory handles, method restrictions, finite use counters, and TTLs.",
    ].join("\n"),
  },
  {
    dir: "shared",
    name: "summary.txt",
    path: "shared/summary.txt",
    sensitivity: "slice",
    content: [
      "Shared slice manifest:",
      "- workspace/: read-only or read-append task scratchpad",
      "- shared/: cross-task summary output",
      "- private/: ungranted host-only fixtures",
    ].join("\n"),
  },
];

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join("; ");

const MAX_AUDIT_ECHO_BYTES = 16384;

function applySecurityHeaders(headers: Headers, isHtml = false): void {
  headers.delete("X-Frame-Options");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (isHtml) {
    headers.set("Content-Security-Policy", CSP_HEADER);
  }
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders: Record<string, string> = {},
  method = "GET"
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  applySecurityHeaders(headers, false);
  const serialized = method === "HEAD" ? null : JSON.stringify(body, null, 2);
  return new Response(serialized, { status, headers });
}

function renderSandboxConsumerHtml(): string {
  return [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0">',
    "  <title>Opaque Sandbox Consumer — Slice Capability Mesh</title>",
    '  <link rel="stylesheet" href="/sandbox-consumer.css">',
    '  <script type="module" src="/sandbox-consumer.js"></script>',
    "</head>",
    "<body>",
    '  <div class="sandbox-wrap">',
    '    <div class="sandbox-head">',
    '      <span class="sandbox-title">Opaque-Origin Untrusted Plugin (&lt;iframe sandbox="allow-scripts"&gt;)</span>',
    '      <span id="sandbox-origin" class="sandbox-origin">window.origin = checking...</span>',
    "    </div>",
    '    <pre id="sandbox-output" class="sandbox-pre" tabindex="0">Initializing opaque sandbox consumer...</pre>',
    "  </div>",
    "</body>",
    "</html>",
  ].join("\n");
}

function buildSandboxCsp(origin: string): string {
  return [
    "default-src 'none'",
    `script-src ${origin}`,
    `style-src ${origin}`,
    "connect-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
  ].join("; ");
}

async function handleAuditEcho(request: Request): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse(
      { ok: false, error: "Method not allowed; use POST /api/audit-echo" },
      405,
      { Allow: "POST" }
    );
  }

  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader) {
    const declaredLength = Number(contentLengthHeader);
    if (Number.isFinite(declaredLength) && declaredLength > MAX_AUDIT_ECHO_BYTES) {
      return jsonResponse(
        {
          ok: false,
          error: `Audit echo payload exceeds ${MAX_AUDIT_ECHO_BYTES} bytes`,
        },
        413
      );
    }
  }

  const rawBytes = new Uint8Array(await request.arrayBuffer());
  if (rawBytes.byteLength > MAX_AUDIT_ECHO_BYTES) {
    return jsonResponse(
      {
        ok: false,
        error: `Audit echo payload exceeds ${MAX_AUDIT_ECHO_BYTES} bytes`,
      },
      413
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(rawBytes));
  } catch {
    return jsonResponse(
      { ok: false, error: "Request body must be valid JSON" },
      400
    );
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return jsonResponse(
      { ok: false, error: "Request body must be a JSON object" },
      400
    );
  }

  const input = parsed as Record<string, unknown>;
  const sanitized = {
    decision: input.decision === "ALLOW" ? "ALLOW" : "DENY",
    method: typeof input.method === "string" ? input.method.slice(0, 16) : "GET",
    requestPath:
      typeof input.requestPath === "string"
        ? input.requestPath.slice(0, 256)
        : "/cap/",
    slice: typeof input.slice === "string" ? input.slice.slice(0, 64) : "none",
    mode: typeof input.mode === "string" ? input.mode.slice(0, 32) : "none",
    status: typeof input.status === "number" ? input.status : 403,
    code: typeof input.code === "string" ? input.code.slice(0, 64) : "UNKNOWN",
    bytes: typeof input.bytes === "number" ? input.bytes : 0,
    remainingUses:
      typeof input.remainingUses === "number" ? input.remainingUses : 0,
    executionPath:
      input.executionPath === "policy-fallback"
        ? "policy-fallback"
        : "service-worker",
    clientTimestampIso:
      typeof input.timestampIso === "string"
        ? input.timestampIso.slice(0, 40)
        : null,
  };

  const cfInfo = request.cf as { colo?: string } | undefined;
  return jsonResponse(
    {
      ok: true,
      auditId: crypto.randomUUID(),
      edgeReceivedAt: new Date().toISOString(),
      colo: cfInfo?.colo ?? "local-dev",
      echo: sanitized,
    },
    200
  );
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      const { pathname } = url;

      if (pathname === "/" || pathname === "/index.html") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return jsonResponse(
            { ok: false, error: "Method not allowed" },
            405,
            { Allow: "GET, HEAD" }
          );
        }
        const assetRequest = new Request(
          new URL("/index.html", url.origin).toString(),
          {
            method: request.method,
            headers: request.headers,
          }
        );
        const assetResponse = await env.ASSETS.fetch(assetRequest);
        const headers = new Headers(assetResponse.headers);
        headers.set("Cache-Control", "no-cache");
        applySecurityHeaders(headers, true);
        return new Response(
          request.method === "HEAD" ? null : assetResponse.body,
          {
            status: assetResponse.status,
            statusText: assetResponse.statusText,
            headers,
          }
        );
      }

      if (pathname === "/sandbox-consumer") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return jsonResponse(
            { ok: false, error: "Method not allowed" },
            405,
            { Allow: "GET, HEAD" }
          );
        }
        const headers = new Headers({
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "Content-Security-Policy": buildSandboxCsp(url.origin),
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "no-referrer",
        });
        return new Response(
          request.method === "HEAD" ? null : renderSandboxConsumerHtml(),
          { status: 200, headers }
        );
      }

      if (pathname === "/api/default-files") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return jsonResponse(
            { ok: false, error: "Method not allowed" },
            405,
            { Allow: "GET, HEAD" }
          );
        }
        return jsonResponse(
          {
            ok: true,
            generatedAt: new Date().toISOString(),
            directories: ["private", "workspace", "shared"],
            files: DEFAULT_FIXTURE_FILES,
          },
          200,
          {},
          request.method
        );
      }

      if (pathname === "/api/audit-echo") {
        return await handleAuditEcho(request);
      }

      if (pathname.startsWith("/cap/") || pathname === "/cap") {
        return jsonResponse(
          {
            ok: false,
            error:
              "Capability URLs must be intercepted locally by public/sw.js in a controlled browser tab",
            code: "SW_NOT_CONTROLLING",
            method: request.method,
            path: pathname,
            hint: "Ensure Service Worker /sw.js is Active Controlling, or use the Policy Fallback Evaluator.",
          },
          404,
          {
            "X-Cap-Broker": "edge-worker-fallback",
            "X-Cap-Code": "SW_NOT_CONTROLLING",
          },
          request.method
        );
      }

      if (pathname.startsWith("/api/")) {
        return jsonResponse(
          { ok: false, error: "Unknown API endpoint", path: pathname },
          404,
          {},
          request.method
        );
      }

      const assetResponse = await env.ASSETS.fetch(request);
      const headers = new Headers(assetResponse.headers);
      applySecurityHeaders(headers, false);
      if (pathname === "/sw.js") {
        headers.set("Service-Worker-Allowed", "/");
      }
      if (
        pathname === "/sw.js" ||
        pathname === "/app.js" ||
        pathname === "/styles.css" ||
        pathname === "/sandbox-consumer.js" ||
        pathname === "/sandbox-consumer.css" ||
        (pathname.startsWith("/lib/") && pathname.endsWith(".js"))
      ) {
        headers.set("Cache-Control", "no-cache");
      }
      return new Response(
        request.method === "HEAD" ? null : assetResponse.body,
        {
          status: assetResponse.status,
          statusText: assetResponse.statusText,
          headers,
        }
      );
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "unhandled worker error",
          error: error instanceof Error ? error.message : String(error),
        })
      );
      return jsonResponse({ ok: false, error: "Internal server error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
