import { existsSync } from "node:fs";

import { defineConfig, devices } from "@playwright/test";

const systemChromium =
  process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ??
  (existsSync("/usr/bin/chromium") ? "/usr/bin/chromium" : undefined);

export default defineConfig({
  testDir: "./e2e",
  // Auth tests share seeded accounts; TOTP replay protection rejects parallel
  // logins at the same time-step, so keep tests in one file sequential.
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 2 : 0,
  reporter: "list",
  use: {
    baseURL: process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:5173",
    trace: "on-first-retry",
    ...(systemChromium ? { launchOptions: { executablePath: systemChromium } } : {}),
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  ...(process.env.PLAYWRIGHT_BASE_URL
    ? {}
    : {
        webServer: [
          {
            command: "node e2e/mock-api.mjs",
            url: "http://127.0.0.1:8000/healthz",
            reuseExistingServer: true,
            timeout: 30_000,
          },
          {
            command: "npm run dev -- --port 5173 --strictPort",
            url: "http://127.0.0.1:5173/login",
            reuseExistingServer: !process.env.CI,
            timeout: 60_000,
          },
        ],
      }),
});
