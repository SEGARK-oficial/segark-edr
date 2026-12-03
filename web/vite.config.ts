import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

// Development only: `npm run dev` serves the SPA and proxies /api to a running management API
// (nginx console on :9443 or the API itself). The production build is static and served by nginx.
const apiTarget = process.env.OPENEDR_API_URL ?? 'https://127.0.0.1:9443';

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    target: 'es2022',
    sourcemap: false,
    // Everything is emitted as files under /assets: no inline scripts, compatible with the
    // console's CSP (script-src 'self').
    assetsInlineLimit: 0,
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin: true,
        // The development stack uses a private CA; never use this proxy in production.
        secure: false,
      },
    },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    // tests/e2e/*.test.ts: unit tests of the e2e helpers (the Playwright specs are *.spec.ts).
    include: ['src/**/*.test.{ts,tsx}', 'tests/e2e/**/*.test.ts'],
    restoreMocks: true,
    unstubGlobals: true,
    css: false,
    // The CI pool runs several jobs on one host: the long form tests (policy editor, FIM, detections) pass
    // the 5 s default there. Locally the default stays, so a slow test is still noticed.
    testTimeout: process.env.CI ? 30_000 : 5_000,
  },
});
