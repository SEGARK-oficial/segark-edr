import { defineConfig, devices } from '@playwright/test';

// Runs against a REAL stack (nginx console + API), e.g. the one started by e2e/run.sh:
//   E2E_BASE_URL=https://127.0.0.1:19443 E2E_USER=... E2E_PASSWORD=... npm run test:e2e
// The stack uses a private CA, hence ignoreHTTPSErrors. No web server is started here.
export default defineConfig({
  testDir: './tests/e2e',
  testMatch: '**/*.spec.ts',
  timeout: 90_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  reporter: [['list']],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? 'https://127.0.0.1:19443',
    ignoreHTTPSErrors: true,
    locale: 'pt-BR',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
