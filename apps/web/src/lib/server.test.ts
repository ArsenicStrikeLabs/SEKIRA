// @vitest-environment node
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createStaticServer } from "../../server.mjs";

interface RawResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

function rawRequest(port: number, rawPath: string, headers: Record<string, string> = {}): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { host: "127.0.0.1", port, path: rawPath, method: "GET", headers },
      (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          body += chunk;
        });
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
      },
    );
    req.on("error", reject);
    req.end();
  });
}

describe("static SPA server", () => {
  let dir: string;
  const servers: Array<ReturnType<typeof createStaticServer>> = [];

  async function start(options: Parameters<typeof createStaticServer>[0] = {}): Promise<number> {
    const server = createStaticServer({ distDir: dir, ...options });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (address === null || typeof address === "string") {
      throw new Error("unexpected server address");
    }
    return address.port;
  }

  beforeAll(() => {
    dir = mkdtempSync(path.join(tmpdir(), "sekira-web-test-"));
    writeFileSync(path.join(dir, "index.html"), "<!doctype html><title>SEKIRA</title>");
    mkdirSync(path.join(dir, "assets"));
    writeFileSync(path.join(dir, "assets", "app.js"), "console.log('ok');");
    writeFileSync(path.join(dir, "favicon.svg"), "<svg></svg>");
    symlinkSync("/etc/hostname", path.join(dir, "leak"));
    symlinkSync("/etc/hostname", path.join(dir, "assets", "leak.js"));
  });

  afterAll(async () => {
    await Promise.all(
      servers.map(
        (server) =>
          new Promise<void>((resolve) => {
            server.close(() => resolve());
          }),
      ),
    );
    rmSync(dir, { recursive: true, force: true });
  });

  it("survives malformed URL encodings with 400", async () => {
    const port = await start();
    for (const badPath of ["/%", "/%ZZ", "/%E0%A4%A"]) {
      const response = await rawRequest(port, badPath);
      expect(response.status).toBe(400);
    }
    const health = await rawRequest(port, "/healthz");
    expect(health.status).toBe(200);
  });

  it("does not serve symlinks escaping dist", async () => {
    const port = await start();
    const asset = await rawRequest(port, "/assets/leak.js");
    expect(asset.status).toBe(404);
    expect(asset.body).not.toContain("localhost");

    const route = await rawRequest(port, "/leak", { "x-sekira-authenticated": "1" });
    expect(route.status).toBe(404);
    expect(route.body).not.toContain(path.basename("/etc/hostname"));
  });

  it("sends CSP and security headers on shell and assets", async () => {
    const port = await start();
    const login = await rawRequest(port, "/login");
    expect(login.status).toBe(200);
    expect(String(login.headers["content-security-policy"])).toContain("default-src 'self'");
    expect(login.headers["x-content-type-options"]).toBe("nosniff");

    const asset = await rawRequest(port, "/assets/app.js");
    expect(asset.status).toBe(200);
    expect(String(asset.headers["content-security-policy"])).toContain("script-src 'self'");
    expect(asset.body).toContain("console.log");
  });

  it("redirects anonymous shell routes to login", async () => {
    const port = await start();
    for (const route of ["/", "/dashboard", "/unknown"]) {
      const response = await rawRequest(port, route);
      expect(response.status).toBe(302);
      expect(response.headers.location).toBe("/login");
    }
    const forgedCookie = await rawRequest(port, "/", { cookie: "sekira_session=any" });
    expect(forgedCookie.status).toBe(302);
    const authenticated = await rawRequest(port, "/", { "x-sekira-authenticated": "1" });
    expect(authenticated.status).toBe(200);
    expect(authenticated.body).toContain("SEKIRA");
  });

  it("rate limits repeated requests", async () => {
    const port = await start({ rateLimitRequests: 3, rateLimitWindowSeconds: 60 });
    const statuses: number[] = [];
    for (let index = 0; index < 4; index += 1) {
      statuses.push((await rawRequest(port, "/login")).status);
    }
    expect(statuses).toEqual([200, 200, 200, 429]);
    const limited = await rawRequest(port, "/login");
    expect(limited.status).toBe(429);
    expect(limited.headers["retry-after"]).toBeDefined();
  });
});
