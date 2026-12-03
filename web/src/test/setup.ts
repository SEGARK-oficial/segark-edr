import '@testing-library/jest-dom/vitest';
import { cleanup, configure } from '@testing-library/react';
import { afterEach } from 'vitest';
import { api } from '../api/client';

// Pages are lazy-loaded chunks (App.tsx): the first find* of a test file also waits for the
// page module to be transformed, which can pass the 1 s default when files run in parallel.
// On the CI pool (several jobs on one host) give it more room.
configure({ asyncUtilTimeout: process.env.CI ? 15_000 : 5000 });

afterEach(() => {
  cleanup();
  api.reset();
});
