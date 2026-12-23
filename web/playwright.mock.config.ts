import { defineConfig, devices } from '@playwright/test';

// Console flows against a MOCKED API (page.route) on the Vite dev server: no stack, no real data. Each spec says
// which fictitious fixtures it serves. Run with `npx playwright test -c playwright.mock.config.ts`.
// The real-stack suite stays in playwright.config.ts (tests/e2e).
const port = Number(process.env.E2E_MOCK_PORT ?? 5179);

export default defineConfig({
  testDir: './tests/e2e-mock',
  testMatch: '**/*.spec.ts',
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  reporter: [['list']],
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    locale: 'pt-BR',
    timezoneId: 'America/Sao_Paulo',
    trace: 'retain-on-failure',
  },
  webServer: {
    command: `npx vite --host 127.0.0.1 --port ${port} --strictPort`,
    url: `http://127.0.0.1:${port}`,
    reuseExistingServer: false,
    timeout: 60_000,
  },
  // E2E_CHROMIUM: an already installed Chromium (e.g. another Playwright build's), instead of downloading one.
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'], launchOptions: process.env.E2E_CHROMIUM ? { executablePath: process.env.E2E_CHROMIUM } : {} },
    },
  ],
});
