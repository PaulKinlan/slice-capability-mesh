# Slice Capability Mesh

Interactive web prototype demonstrating capability-scoped URLs (`/cap/:token/:path`) backed by the Origin Private File System (OPFS) and intercepted locally in the browser by a module Service Worker (`public/sw.js`).

Motivating essays:
- [The Browser Is the Sandbox](https://aifoc.us/the-browser-is-the-sandbox/)
- [Shipping a Prompt](https://aifoc.us/shipping-a-prompt/)

Primary specifications:
- [Origin Private File System (MDN)](https://developer.mozilla.org/en-US/docs/Web/API/File_System_API/Origin_private_file_system)
- [Service Worker API (MDN)](https://developer.mozilla.org/en-US/docs/Web/API/Service_Worker_API)

## Architecture

- **`public/lib/cap-policy.js` (+ `.d.ts`)**: Pure capability URL parser and authorization evaluator (`parseCapabilityUrl`, `evaluateCapabilityRequest`, `isWithinAllowedDir`, `validateSliceName`, `formatAuditEntry`). Enforces token existence, `!revoked`, `nowMs < expiresAt`, `uses < maxUses`, segment-boundary `allowedDir` matching, method mode (`read-only` vs `read-append`), and per-append byte caps while rejecting `..`, `%2e%2e`, backslashes, leading slashes, and null bytes.
- **`public/sw.js`**: Module Service Worker that intercepts same-origin `/cap/...` `FetchEvent` calls, validates requests via `cap-policy.js`, reads or appends files inside the granted OPFS subdirectory (`navigator.storage.getDirectory()`), increments token usage counts, returns `X-Cap-*` headers, and broadcasts `CAP_AUDIT` messages to controlled clients.
- **`public/app.js`**: Seeds OPFS directories from `GET /api/default-files`, mints/revokes capability tokens using `crypto.getRandomValues()`, renders the OPFS tree and Wire Audit Inspector without `innerHTML`, and supports a direct `cap-policy.js` fallback evaluator when Service Worker control is blocked (e.g. restricted iframes).
- **`src/worker.ts`**: Cloudflare Worker serving static assets with explicit `Content-Security-Policy` headers, `GET /api/default-files`, `POST /api/audit-echo`, and a fail-closed `404` JSON guard on `/cap/*` when no Service Worker controls the request.

## Verification

```sh
npm install
npm run types
npm run check
```
