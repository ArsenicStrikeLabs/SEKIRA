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
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Authenticator code").fill(totpCode(secret));
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/$/);
  const meResponse = await page.request.get("/api/v1/me");
  expect(meResponse.ok()).toBeTruthy();
  const me = (await meResponse.json()) as { nickname: string };

  const welcome = page.getByRole("dialog", { name: /Welcome back/ });
  await expect(welcome).toBeVisible();
  await welcome.getByRole("button", { name: "Enter workspace" }).click();

  await expect(page.getByRole("navigation", { name: "Primary navigation" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Dashboard", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Account menu" })).toContainText(me.nickname);
  await expect(page.getByText(email)).toHaveCount(0);
}

test("login page renders local auth form", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "Sign in to SEKIRA" })).toBeVisible();
  await expect(page.getByLabel("Email")).toBeVisible();
  await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Authenticator code")).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeEnabled();
});

test("anonymous visitors are redirected to the login page", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole("heading", { name: "Sign in to SEKIRA" })).toBeVisible();
});

test("real login creates an authenticated session", async ({ page }) => {
  await login(page, ADMIN_EMAIL, ADMIN_SECRET);
  await expect(page.getByText("Administration")).toBeVisible();
  await page.goto("/unknown-route");
  await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();
  const users = await page.request.get("/api/v1/users");
  expect(users.status()).toBe(200);
  const me = await page.request.get("/api/v1/me");
  expect(me.status()).toBe(200);
});

test("viewer role is denied admin API access and admin navigation", async ({ page }) => {
  await login(page, VIEWER_EMAIL, VIEWER_SECRET);
  await expect(page.getByText("Administration")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Kill switch" })).toHaveCount(0);
  const users = await page.request.get("/api/v1/users");
  expect(users.status()).toBe(403);
});
