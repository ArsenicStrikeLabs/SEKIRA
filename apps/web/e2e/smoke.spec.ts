import { expect, test } from "@playwright/test";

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