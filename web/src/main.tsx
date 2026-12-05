import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { RouterProvider, createBrowserRouter } from 'react-router';
import { App } from './App';
import { installStaleBundleReload } from './lib/staleBundle';
import { applyDensity, applyTheme } from './lib/theme';
import './styles.css';
import './styles/console.css';
import './styles/design-system.css';

applyTheme();
applyDensity();
installStaleBundleReload();

const root = document.getElementById('root');
if (!root) throw new Error('#root not found');

// A data router with one catch-all route: the route table stays in App (<Routes>), and the screens
// gain what only a data router has, the navigation blocker (components/NavigationGuard.tsx).
const router = createBrowserRouter([{ path: '*', element: <App /> }]);

createRoot(root).render(
  <StrictMode>
    <RouterProvider router={router} />
  </StrictMode>,
);
