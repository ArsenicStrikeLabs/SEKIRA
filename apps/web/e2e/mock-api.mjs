// Local fallback control-plane stub for Playwright when no real API is running
// on :8000. CI runs the real FastAPI service; local `npm run test:e2e` reuses
// this deterministic S3-free auth/SSE stub so the suite is self-contained.
import { createHmac, randomBytes } from "node:crypto";
import { createServer } from "node:http";

const port = Number.parseInt(process.env.MOCK_API_PORT ?? "8000", 10);
const host = process.env.MOCK_API_HOST ?? "127.0.0.1";
const adminSecret = process.env.E2E_ADMIN_TOTP_SECRET ?? "JBSWY3DPEHPK3PXP";
const viewerSecret = process.env.E2E_VIEWER_TOTP_SECRET ?? "JBSWY3DPEHPK3PXP";
const password = "correct-horse-battery";

const accounts = {
  "admin@example.com": {
    id: "11111111-1111-4111-8111-111111111111",
    email: "admin@example.com",
    roles: ["admin"],
    secret: adminSecret,
  },
  "viewer@example.com": {
    id: "22222222-2222-4222-8222-222222222222",
    email: "viewer@example.com",
    roles: ["viewer"],
    secret: viewerSecret,
  },
};

const sessions = new Map();

// Minimal engagement state for local Playwright fallback runs.
const engagements = [];
const llmProfiles = [];
const reports = [];
let sequence = 1;
function nextId() {
  const id = String(sequence++).padStart(8, "0");
  return `33333333-3333-4333-8333-${id}`;
}
function nowIso() {
  return new Date().toISOString();
}

function decodeBase32(value) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let buffer = 0;
  const bytes = [];
  for (const char of value.replace(/=+$/, "").toUpperCase()) {
    const index = alphabet.indexOf(char);
    if (index < 0) continue;
    buffer = (buffer << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

function totpCode(secret, stepOffset = 0) {
  const step = Math.floor(Date.now() / 1000 / 30) + stepOffset;
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac("sha1", decodeBase32(secret)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

function verifyTotp(secret, code) {
  return [0, -1, 1].some((offset) => totpCode(secret, offset) === code);
}

function parseCookies(header = "") {
  return Object.fromEntries(
    header
      .split(";")
      .map((part) => part.trim().split("="))
      .filter(([name, value]) => name && value !== undefined)
      .map(([name, ...rest]) => [name, rest.join("=")]),
  );
}

function currentUser(request) {
  const token = parseCookies(request.headers.cookie ?? "").sekira_session;
  const email = token ? sessions.get(token) : undefined;
  return email ? accounts[email] : undefined;
}

function userOut(account) {
  return {
    id: account.id,
    email: account.email,
    roles: account.roles,
    is_active: true,
    created_at: "2026-12-18T10:00:00Z",
  };
}

function sendJson(response, status, body, headers = {}) {
  const payload = Buffer.from(JSON.stringify(body));
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": payload.length,
    "Cache-Control": "no-store",
    ...headers,
  });
  response.end(payload);
}

function error(response, status, code, message) {
  sendJson(response, status, { error: { code, message, details: null } });
}

async function readJson(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 1024 * 1024) {
      throw new Error("too_large");
    }
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url ?? "/", "http://localhost");
  if (request.method === "GET" && url.pathname === "/healthz") {
    sendJson(response, 200, { status: "ok", service: "sekira-e2e-mock" });
    return;
  }
  if (request.method === "POST" && url.pathname === "/api/v1/auth/login") {
    try {
      const body = await readJson(request);
      const account = accounts[String(body.email ?? "").trim().toLowerCase()];
      if (
        !account ||
        body.password !== password ||
        !verifyTotp(account.secret, String(body.totp_code ?? ""))
      ) {
        error(response, 401, "invalid_credentials", "invalid email, password, or TOTP code");
        return;
      }
      const token = randomBytes(24).toString("base64url");
      sessions.set(token, account.email);
      sendJson(
        response,
        200,
        { user: userOut(account) },
        {
          "Set-Cookie": `sekira_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=28800`,
        },
      );
    } catch {
      error(response, 400, "bad_request", "invalid request");
    }
    return;
  }
  if (request.method === "POST" && url.pathname === "/api/v1/auth/logout") {
    const token = parseCookies(request.headers.cookie ?? "").sekira_session;
    if (token) sessions.delete(token);
    response.writeHead(204, {
      "Set-Cookie": "sekira_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax",
      "Cache-Control": "no-store",
    });
    response.end();
    return;
  }
  if (request.method === "POST" && url.pathname === "/api/v1/auth/refresh") {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    sendJson(response, 200, { user: userOut(account) });
    return;
  }
  if (request.method === "GET" && url.pathname === "/api/v1/me") {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    sendJson(response, 200, userOut(account));
    return;
  }
  if (request.method === "GET" && url.pathname === "/api/v1/users") {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    if (!account.roles.includes("admin")) {
      error(response, 403, "forbidden", "insufficient role for this operation");
      return;
    }
    sendJson(response, 200, Object.values(accounts).map(userOut));
    return;
  }
  if (request.method === "GET" && url.pathname === "/api/v1/engagements") {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    sendJson(response, 200, account.roles.includes("admin") ? engagements : []);
    return;
  }
  if (request.method === "POST" && url.pathname === "/api/v1/engagements") {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    if (!account.roles.some((role) => role === "admin" || role === "operator")) {
      error(response, 403, "forbidden", "insufficient role for this operation");
      return;
    }
    try {
      const body = await readJson(request);
      const timestamp = nowIso();
      const engagement = {
        id: nextId(),
        name: String(body.name ?? ""),
        client_name: body.client_name ?? null,
        status: "active",
        starts_at: null,
        ends_at: null,
        roe_artifact_id: null,
        created_by: account.id,
        settings: {},
        created_at: timestamp,
        updated_at: timestamp,
        membership_role: "owner",
      };
      engagements.push(engagement);
      sendJson(response, 201, engagement);
    } catch {
      error(response, 400, "bad_request", "invalid request");
    }
    return;
  }
  const graphKillchainMatch = url.pathname.match(
    /^\/api\/v1\/engagements\/([^/]+)\/(objectives|graph|graph\/paths|graph\/snapshots|killchain|killchain\/events|attack-matrix|stream)$/,
  );
  if (graphKillchainMatch) {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    const resource = graphKillchainMatch[2];
    if (request.method === "GET" && resource === "objectives") {
      sendJson(response, 200, []);
      return;
    }
    if (request.method === "GET" && resource === "graph") {
      sendJson(response, 200, {
        nodes: [],
        edges: [],
        stats: { nodes: 0, edges: 0 },
        total_nodes: 0,
        truncated: false,
      });
      return;
    }
    if (request.method === "GET" && resource === "graph/paths") {
      sendJson(response, 200, {
        paths: [],
        max_depth: 10,
        start_node_id: null,
        objective_node_id: null,
        company_id: null,
      });
      return;
    }
    if (resource === "graph/snapshots") {
      sendJson(response, request.method === "POST" ? 201 : 200, []);
      return;
    }
    if (request.method === "GET" && resource === "killchain") {
      const stages = [
        ["reconnaissance", "TA0043", "Reconnaissance"],
        ["resource_development", "TA0042", "Resource Development"],
        ["initial_access", "TA0001", "Initial Access"],
        ["execution", "TA0002", "Execution"],
        ["persistence", "TA0003", "Persistence"],
        ["privilege_escalation", "TA0004", "Privilege Escalation"],
        ["defense_evasion", "TA0005", "Defense Evasion"],
        ["credential_access", "TA0006", "Credential Access"],
        ["discovery", "TA0007", "Discovery"],
        ["lateral_movement", "TA0008", "Lateral Movement"],
        ["collection", "TA0009", "Collection"],
        ["command_and_control", "TA0011", "Command and Control"],
        ["exfiltration", "TA0010", "Exfiltration"],
        ["impact", "TA0040", "Impact"],
      ].map(([stage, tactic, tactic_name], index) => ({
        order: index + 1,
        stage,
        tactic,
        tactic_name,
        requires_critical_approval: ["persistence", "exfiltration", "impact"].includes(stage),
        objective_count: 0,
        event_count: 0,
        succeeded: 0,
        failed: 0,
        planned: 0,
        running: 0,
        blocked: 0,
        skipped: 0,
        latest_event_at: null,
      }));
      sendJson(response, 200, { stages });
      return;
    }
    if (request.method === "GET" && resource === "killchain/events") {
      sendJson(response, 200, []);
      return;
    }
    if (request.method === "GET" && resource === "attack-matrix") {
      sendJson(response, 200, {
        tactics: [],
        totals: { techniques: 0, tested: 0, succeeded: 0, failed: 0 },
      });
      return;
    }
    if (request.method === "GET" && resource === "stream") {
      response.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no",
      });
      response.write("retry: 3000\n\n");
      response.write(": ping\n\n");
      const interval = setInterval(() => response.write(": ping\n\n"), 5000);
      request.on("close", () => clearInterval(interval));
      return;
    }
  }
  const reportsMatch = url.pathname.match(
    /^\/api\/v1\/engagements\/([^/]+)\/reports$/,
  );
  if (reportsMatch) {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    const engagementId = reportsMatch[1];
    if (request.method === "GET") {
      sendJson(
        response,
        200,
        reports.filter((report) => report.engagement_id === engagementId),
      );
      return;
    }
    if (request.method === "POST") {
      if (!account.roles.some((role) => role === "admin" || role === "operator")) {
        error(response, 403, "forbidden", "insufficient role for this operation");
        return;
      }
      try {
        const body = await readJson(request);
        const report = {
          id: nextId(),
          engagement_id: engagementId,
          objective_id: body.objective_id ?? null,
          title: String(body.title ?? "Engagement report"),
          format: String(body.format ?? "markdown"),
          status: "ready",
          artifact_id: nextId(),
          template_version: "1",
          generated_by: account.id,
          created_at: nowIso(),
        };
        reports.unshift(report);
        sendJson(response, 201, report);
      } catch {
        error(response, 400, "bad_request", "invalid request");
      }
      return;
    }
  }
  const reportDownloadMatch = url.pathname.match(/^\/api\/v1\/reports\/([^/]+)\/download$/);
  if (request.method === "GET" && reportDownloadMatch) {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    const report = reports.find((item) => item.id === reportDownloadMatch[1]);
    if (!report) {
      error(response, 404, "not_found", "report not found");
      return;
    }
    const body = Buffer.from(`# ${report.title}\n\nMock ${report.format} report.\n`);
    response.writeHead(200, {
      "Content-Type": "text/markdown; charset=utf-8",
      "Content-Length": body.length,
      "Content-Disposition": `attachment; filename="report.md"`,
      "Cache-Control": "no-store",
    });
    response.end(body);
    return;
  }
  const engagementMatch = url.pathname.match(/^\/api\/v1\/engagements\/([^/]+)$/);
  if (request.method === "GET" && engagementMatch) {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    const engagement = engagements.find((item) => item.id === engagementMatch[1]);
    if (!engagement) {
      error(response, 404, "not_found", "engagement not found");
      return;
    }
    sendJson(response, 200, engagement);
    return;
  }
  if (request.method === "GET" && url.pathname === "/api/v1/llm-profiles") {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    sendJson(response, 200, llmProfiles);
    return;
  }
  if (request.method === "POST" && url.pathname === "/api/v1/llm-profiles") {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    if (!account.roles.includes("admin")) {
      error(response, 403, "forbidden", "insufficient role for this operation");
      return;
    }
    try {
      const body = await readJson(request);
      const timestamp = nowIso();
      const provider = String(body.model ?? "").split("/")[0] || "unknown";
      const profile = {
        id: nextId(),
        engagement_id: body.engagement_id ?? null,
        name: String(body.name ?? ""),
        model: String(body.model ?? ""),
        provider,
        base_url: body.base_url ?? null,
        configured: Boolean(body.api_key || body.api_key_ref),
        params: body.params ?? {},
        fallback: body.fallback ?? [],
        roles: [...(body.roles ?? [])].sort(),
        is_default: Boolean(body.is_default),
        created_by: account.id,
        created_at: timestamp,
        updated_at: timestamp,
      };
      llmProfiles.push(profile);
      sendJson(response, 201, profile);
    } catch {
      error(response, 400, "bad_request", "invalid request");
    }
    return;
  }
  if (request.method === "POST" && url.pathname.match(/^\/api\/v1\/llm-profiles\/[^/]+\/test$/)) {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    if (!account.roles.includes("admin")) {
      error(response, 403, "forbidden", "insufficient role for this operation");
      return;
    }
    sendJson(response, 200, {
      ok: true,
      status: "success",
      model: "mock/model",
      provider: "mock",
      latency_ms: 1,
      first_token_ms: 1,
      call_id: 1,
      message: "connection successful",
      error: null,
    });
    return;
  }
  if (request.method === "GET" && url.pathname === "/api/v1/me/stream") {
    const account = currentUser(request);
    if (!account) {
      error(response, 401, "unauthenticated", "a valid session is required");
      return;
    }
    response.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    response.write("retry: 3000\n\n");
    response.write(": ping\n\n");
    const interval = setInterval(() => response.write(": ping\n\n"), 5000);
    request.on("close", () => clearInterval(interval));
    return;
  }
  error(response, 404, "not_found", "not found");
});

server.listen(port, host, () => {
  console.log(`SEKIRA e2e mock API listening on http://${host}:${port}`);
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
  });
}
