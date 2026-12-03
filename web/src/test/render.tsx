import { render } from '@testing-library/react';
import { RouterProvider, createMemoryRouter } from 'react-router';
import { App } from '../App';

/**
 * Renders the whole console at `route` (auth bootstraps through the mocked /api/auth/refresh), on
 * the same kind of router as main.tsx: a data router with one catch-all route. `router` exposes where the
 * console navigated to (e.g. an old address redirected).
 */
export function renderApp(route = '/') {
  const router = createMemoryRouter([{ path: '*', element: <App /> }], { initialEntries: [route] });
  return Object.assign(render(<RouterProvider router={router} />), { router });
}
