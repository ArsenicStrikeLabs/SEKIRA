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
  await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();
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

test("unknown routes render the not found page after login", async ({ page }) => {
  await login(page, ADMIN_EMAIL, ADMIN_SECRET);
  await page.goto("/unknown-route");
  await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();
});

test("real login creates an authenticated session", async ({ page }) => {
  await login(page, ADMIN_EMAIL, ADMIN_SECRET);
  const users = await page.request.get("/api/v1/users");
  expect(users.status()).toBe(200);
  const me = await page.request.get("/api/v1/me");
  expect(me.status()).toBe(200);
});

test("viewer role is denied admin API access", async ({ page }) => {
  await login(page, VIEWER_EMAIL, VIEWER_SECRET);
  const users = await page.request.get("/api/v1/users");
  expect(users.status()).toBe(403);
});
