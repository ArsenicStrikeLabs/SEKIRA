import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, apiFetch, login } from "@/lib/api";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("apiFetch", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("sends same-origin credentials and JSON body", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse({
        user: {
          id: "3b1b0b0e-0000-0000-0000-000000000000",
          email: "operator@example.com",
          nickname: "operator",
          roles: ["operator"],
          is_active: true,
          created_at: "2026-12-18T10:00:00Z",
        },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const result = await login({
      email: "operator@example.com",
      password: "correct-horse-battery",
      totpCode: "123456",
    });

    expect(result.user.roles).toEqual(["operator"]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(path).toBe("/api/v1/auth/login");
    expect(init.credentials).toBe("include");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({
      email: "operator@example.com",
      password: "correct-horse-battery",
      totp_code: "123456",
    });
  });

  it("maps the API error envelope to ApiError", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse(
          {
            error: {
              code: "invalid_credentials",
              message: "invalid email, password, or TOTP code",
              details: null,
            },
          },
          401,
        ),
      ),
    );

    await expect(apiFetch("/api/v1/me")).rejects.toMatchObject({
      name: "ApiError",
      status: 401,
      code: "invalid_credentials",
    });
  });

  it("handles empty 204 responses", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 204 })));
    await expect(apiFetch<void>("/api/v1/auth/logout", { method: "POST" })).resolves.toBeUndefined();
  });

  it("falls back to http_error for non-JSON failures", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response("<html>bad gateway</html>", { status: 502, statusText: "Bad Gateway" }),
      ),
    );
    await expect(apiFetch("/api/v1/me")).rejects.toBeInstanceOf(ApiError);
  });
});