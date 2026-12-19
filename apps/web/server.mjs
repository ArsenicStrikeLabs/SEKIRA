// Minimal static SPA server for the production web image. Caddy remains the
// public TLS/reverse-proxy entrypoint; this process only serves the Vite build
// with history-API fallback, route gating, and defensive limits.
import { createReadStream, realpathSync, statSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const defaultDistDir = path.resolve(__dirname, "dist");

export const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join("; ");

const SECURITY_HEADERS = {
  "Content-Security-Policy": CONTENT_SECURITY_POLICY,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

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

function isInside(root, target) {
  return target === root || target.startsWith(`${root}${path.sep}`);
}

export function safeAssetPath(urlPath, root) {
  let decoded;
  try {
    decoded = decodeURIComponent((urlPath.split("?")[0] ?? "/"));
  } catch {
    return { error: 400 };
  }
  if (decoded.includes("\0")) {
    return { error: 400 };
  }
  const normalized = path.posix.normalize(decoded);
  if (!normalized.startsWith("/") || normalized.includes("..")) {
    return { error: 400 };
  }
  const rootResolved = path.resolve(root);
  const candidate = path.join(rootResolved, normalized);
  if (!isInside(rootResolved, candidate)) {
    return { error: 400 };
  }
  return { candidate, root: rootResolved };
}

function resolveContainedFile(candidate, root) {
  try {
    const rootReal = realpathSync(root);
    const real = realpathSync(candidate);
    if (!isInside(rootReal, real)) {
      return { kind: "forbidden" };
    }
    const stat = statSync(real);
    if (!stat.isFile()) {
      return { kind: "missing" };
    }
    return { kind: "file", path: real, stat };
  } catch {
    return { kind: "missing" };
  }
}

function clientAddress(request) {
  const forwarded = request.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.trim()) {
    return forwarded.split(",")[0]?.trim() || "unknown";
  }
  return request.socket.remoteAddress ?? "unknown";
}

class RateLimiter {
  constructor({ limit, windowMs }) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.buckets = new Map();
  }

  check(key) {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    const hits = this.buckets.get(key) ?? [];
    while (hits.length > 0 && hits[0] <= cutoff) {
      hits.shift();
    }
    if (hits.length >= this.limit) {
      const retryAfter = Math.max(1, Math.ceil((this.windowMs - (now - hits[0])) / 1000));
      this.buckets.set(key, hits);
      return { allowed: false, retryAfter };
    }
    hits.push(now);
    this.buckets.set(key, hits);
    return { allowed: true, retryAfter: 0 };
  }
}

function sendText(response, status, body, extraHeaders = {}) {
  const payload = Buffer.from(body);
  response.writeHead(status, {
    "Content-Type": "text/plain; charset=utf-8",
    "Content-Length": payload.length,
    "Cache-Control": "no-store",
    ...SECURITY_HEADERS,
    ...extraHeaders,
  });
  response.end(payload);
}

export function createStaticServer(options = {}) {
  const distRoot = path.resolve(options.distDir ?? process.env.SEKIRA_WEB_DIST ?? defaultDistDir);
  const rateLimit = Number.parseInt(
    options.rateLimitRequests ?? process.env.SEKIRA_WEB_RATE_LIMIT_REQUESTS ?? "60",
    10,
  );
  const rateWindowMs =
    Number.parseInt(
      options.rateLimitWindowSeconds ?? process.env.SEKIRA_WEB_RATE_LIMIT_WINDOW_SECONDS ?? "60",
      10,
    ) * 1000;
  const limiter = new RateLimiter({
    limit: Number.isFinite(rateLimit) && rateLimit > 0 ? rateLimit : 60,
    windowMs: Number.isFinite(rateWindowMs) && rateWindowMs > 0 ? rateWindowMs : 60_000,
  });

  return createServer((request, response) => {
    const method = request.method ?? "GET";
    if (method !== "GET" && method !== "HEAD") {
      sendText(response, 405, "Method not allowed", { Allow: "GET, HEAD" });
      return;
    }

    const requestUrl = request.url ?? "/";
    const pathname = requestUrl.split("?")[0] ?? "/";
    if (pathname === "/healthz") {
      const body = JSON.stringify({ status: "ok", service: "sekira-web" });
      response.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": Buffer.byteLength(body),
        "Cache-Control": "no-store",
        ...SECURITY_HEADERS,
      });
      response.end(method === "HEAD" ? undefined : body);
      return;
    }

    const rate = limiter.check(clientAddress(request));
    if (!rate.allowed) {
      sendText(response, 429, "Too many requests", {
        "Retry-After": String(rate.retryAfter),
      });
      return;
    }

    const resolved = safeAssetPath(requestUrl, distRoot);
    if (resolved.error || !resolved.candidate) {
      sendText(response, 400, "Bad request");
      return;
    }

    const isAssetRoute =
      pathname.startsWith("/assets/") ||
      pathname === "/favicon.svg" ||
      path.posix.extname(pathname) !== "";
    const candidateFile = resolveContainedFile(resolved.candidate, resolved.root);
    if (candidateFile.kind === "forbidden") {
      sendText(response, 404, "Not found");
      return;
    }
    if (isAssetRoute) {
      if (candidateFile.kind === "missing") {
        sendText(response, 404, "Not found");
        return;
      }
      serveFile(response, request, candidateFile, isHashedAsset(candidateFile.path), distRoot);
      return;
    }
    if (candidateFile.kind === "file") {
      serveFile(response, request, candidateFile, isHashedAsset(candidateFile.path), distRoot);
      return;
    }

    // Server-side route gate for the SPA shell. Caddy is the authoritative
    // verifier: it calls /api/v1/me through forward_auth and forwards this
    // internal header only on success. Direct access with a forged cookie is
    // therefore redirected as well.
    const authenticated = request.headers["x-sekira-authenticated"] === "1";
    if (pathname !== "/login" && pathname !== "/login/" && !authenticated) {
      response.writeHead(302, {
        Location: "/login",
        "Cache-Control": "no-store",
        ...SECURITY_HEADERS,
      });
      response.end();
      return;
    }

    const indexCandidate = path.join(distRoot, "index.html");
    const indexFile = resolveContainedFile(indexCandidate, distRoot);
    if (indexFile.kind !== "file") {
      sendText(response, 404, "Not found");
      return;
    }
    serveFile(response, request, indexFile, false, distRoot);
  });
}

function isHashedAsset(filePath) {
  return filePath.includes(`${path.sep}assets${path.sep}`);
}

function serveFile(response, request, file, isHashedAssetFile, distRoot) {
  const extension = path.extname(file.path);
  const contentType = MIME_TYPES[extension] ?? "application/octet-stream";
  response.writeHead(200, {
    "Content-Type": contentType,
    "Content-Length": file.stat.size,
    "Cache-Control": isHashedAssetFile
      ? "public, max-age=31536000, immutable"
      : "no-cache",
    ...SECURITY_HEADERS,
  });
  if (request.method === "HEAD") {
    response.end();
    return;
  }
  createReadStream(file.path).on("error", () => {
    if (!response.headersSent) {
      sendText(response, 404, "Not found");
    } else {
      response.destroy();
    }
  }).pipe(response);
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const port = Number.parseInt(process.env.PORT ?? "3000", 10);
  const host = process.env.HOST ?? "0.0.0.0";
  const server = createStaticServer();
  server.listen(port, host, () => {
    console.log(`SEKIRA web static server listening on http://${host}:${port}`);
  });

  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.on(signal, () => {
      server.close(() => process.exit(0));
    });
  }
}
