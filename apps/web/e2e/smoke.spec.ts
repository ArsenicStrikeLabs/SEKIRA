import { expect, test } from "@playwright/test";

import { totpCode } from "./totp";

const PASSWORD = "correct-horse-battery";
const ADMIN_EMAIL = "admin@example.com";
const VIEWER_EMAIL = "viewer@example.com";
const ADMIN_SECRET = process.env.E2E_ADMIN_TOTP_SECRET ?? "JBSWY3DPEHPK3PXP";
const VIEWER_SECRET = process.env.E2E_VIEWER_TOTP_SECRET ?? "JBSWY3DPEHPK3PXP";

async function login(page: import("@playwright/test").Page, email: string, secret: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByLabel("Authenticator code").fill(totpCode(secret));
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole("heading", { name: /Welcome,/ })).toBeVisible();
}

test("login page renders local auth form", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "Operator sign in" })).toBeVisible();
  await expect(page.getByLabel("Email")).toBeVisible();
  await expect(page.getByLabel("Password")).toBeVisible();
  await expect(page.getByLabel("Authenticator code")).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeEnabled();
});

test("protected dashboard redirects anonymous visitors to login", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole("heading", { name: "Operator sign in" })).toBeVisible();
});

test("real login, SSE status, logout, and admin RBAC", async ({ page }) => {
  await login(page, ADMIN_EMAIL, ADMIN_SECRET);
  await expect(page.getByText("admin", { exact: true })).toBeVisible();
  await expect(page.getByText("Live", { exact: true })).toBeVisible();
  const users = await page.request.get("/api/v1/users");
  expect(users.status()).toBe(200);

  await page.getByRole("button", { name: /sign out/i }).click();
  await expect(page).toHaveURL(/\/login$/);
  const me = await page.request.get("/api/v1/me");
  expect(me.status()).toBe(401);
});

test("viewer role is denied admin API access", async ({ page }) => {
  await login(page, VIEWER_EMAIL, VIEWER_SECRET);
  await expect(page.getByText("viewer", { exact: true })).toBeVisible();
  await expect(page.getByText("Live", { exact: true })).toBeVisible();
  const users = await page.request.get("/api/v1/users");
  expect(users.status()).toBe(403);
});

test("Phase 4 graph and kill-chain pages render for an engagement", async ({ page }) => {
  await login(page, ADMIN_EMAIL, ADMIN_SECRET);
  const engagementId = "33333333-3333-4333-8333-000000000404";

  await page.goto(`/engagements/${engagementId}/graph`);
  await expect(page.getByRole("heading", { name: "Attack Graph" })).toBeVisible();
  await expect(page.getByText(/No graph nodes yet/)).toBeVisible();

  await page.goto(`/engagements/${engagementId}/killchain`);
  await expect(
    page.getByRole("heading", { name: "Adaptive Kill Chain & ATT&CK Coverage" }),
  ).toBeVisible();
  await expect(page.getByText("Adaptive board")).toBeVisible();
  await expect(page.getByText(/No kill-chain events yet/)).toBeVisible();
});

test("Phase 5 reports page renders stored reports and generator", async ({ page }) => {
  await login(page, ADMIN_EMAIL, ADMIN_SECRET);
  const engagementId = "33333333-3333-4333-8333-000000000505";

  await page.goto(`/engagements/${engagementId}/reports`);
  await expect(page.getByRole("heading", { name: "Engagement Reports" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Generate report" })).toBeVisible();
  await expect(page.getByLabel("Format")).toBeVisible();
});
