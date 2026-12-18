// Minimal static SPA server for the production web image. Caddy remains the
// public TLS/reverse-proxy entrypoint; this process only serves the Vite build
// with history-API fallback.
import { createReadStream, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, "dist");
const port = Number.parseInt(process.env.PORT ?? "3000", 10);
const host = process.env.HOST ?? "0.0.0.0";

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

function safeAssetPath(urlPath) {
  const decoded = decodeURIComponent(urlPath.split("?")[0] ?? "/");
  const normalized = path.posix.normalize(decoded);
  if (normalized.includes("..")) {
    return null;
  }
  return path.join(distDir, normalized);
}

const server = createServer((request, response) => {
  const requestUrl = request.url ?? "/";
  let candidate = safeAssetPath(requestUrl);
  if (!candidate) {
    response.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
    response.end("Bad request");
    return;
  }
  if (!existsSync(candidate) || !statSync(candidate).isFile()) {
    // All non-file routes fall back to the SPA entrypoint (API routes never
    // reach this service when behind Caddy).
    candidate = path.join(distDir, "index.html");
  }
  const stat = statSync(candidate);
  const extension = path.extname(candidate);
  const contentType = MIME_TYPES[extension] ?? "application/octet-stream";
  const isHashedAsset = candidate.includes(`${path.sep}assets${path.sep}`);
  response.writeHead(200, {
    "Content-Type": contentType,
    "Content-Length": stat.size,
    "Cache-Control": isHashedAsset
      ? "public, max-age=31536000, immutable"
      : "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
  });
  createReadStream(candidate).pipe(response);
});

server.listen(port, host, () => {
  console.log(`SEKIRA web static server listening on http://${host}:${port}`);
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
  });
}