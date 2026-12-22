import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "tests",
  testMatch: "*.spec.mjs",
  fullyParallel: true,
  // The default is half the cores, too few on a small CI runner.
  workers: process.env.CI ? "100%" : undefined,
  use: { baseURL: "http://127.0.0.1:4173", viewport: { width: 920, height: 640 } },
  webServer: { command: "npm run ae && node tests/serve.mjs", url: "http://127.0.0.1:4173", reuseExistingServer: true },
});
