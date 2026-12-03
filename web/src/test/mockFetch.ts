import { vi } from 'vitest';
import type { Role, TokenResponse, User } from '../api/types';

export interface MockCall {
  method: string;
  url: string;
  path: string;
  query: URLSearchParams;
  headers: Headers;
  body: unknown;
  credentials: RequestCredentials | undefined;
}

export type Handler = (call: MockCall) => Response | Promise<Response>;
export type Route = [method: string, path: string | RegExp, handler: Handler];

export function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

export function apiError(status: number, code: string, message = code): Response {
  return json(status, { error: { code, message } });
}

/** Responds with each handler in turn (the last one repeats). */
export function sequence(...handlers: Handler[]): Handler {
  let i = 0;
  return (call) => handlers[Math.min(i++, handlers.length - 1)](call);
}

export function installFetch(routes: Route[]) {
  const calls: MockCall[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const parsed = new URL(url, 'https://console.test');
    const method = (init?.method ?? 'GET').toUpperCase();
    let body: unknown = init?.body;
    if (typeof body === 'string') {
      try {
        body = JSON.parse(body);
      } catch {
        // keep the raw string
      }
    }
    const call: MockCall = {
      method,
      url,
      path: parsed.pathname,
      query: parsed.searchParams,
      headers: new Headers(init?.headers),
      body,
      credentials: init?.credentials,
    };
    calls.push(call);
    const route = routes.find(
      ([m, p]) => m === method && (typeof p === 'string' ? p === parsed.pathname : p.test(parsed.pathname)),
    );
    if (!route) return apiError(404, 'not_found', `no mock for ${method} ${parsed.pathname}`);
    return route[2](call);
  });
  vi.stubGlobal('fetch', fn);
  return {
    calls,
    fn,
    to: (method: string, path: string | RegExp) =>
      calls.filter((c) => c.method === method && (typeof path === 'string' ? c.path === path : path.test(c.path))),
  };
}

export function makeUser(overrides: Partial<User> = {}): User {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    tenant_id: '99999999-9999-4999-8999-999999999999',
    username: 'ana',
    full_name: 'Ana Analista',
    email: null,
    role: 'analyst',
    is_platform_admin: false,
    disabled: false,
    must_change_password: false,
    last_login_at: '2026-10-21T20:00:00Z',
    created_at: '2026-10-01T12:00:00Z',
    ...overrides,
  };
}

export function session(user: User, token = 'access-1'): TokenResponse {
  return {
    access_token: token,
    token_type: 'bearer',
    expires_in: 900,
    must_change_password: user.must_change_password,
    user,
  };
}

/** Routes for an already authenticated session (boot refresh + /me). */
export function sessionRoutes(role: Role = 'analyst', overrides: Partial<User> = {}): Route[] {
  const user = makeUser({ role, ...overrides });
  return [
    ['POST', '/api/auth/refresh', () => json(200, session(user))],
    ['GET', '/api/auth/me', () => json(200, { ...user, tenant: { id: user.tenant_id, slug: 'acme', name: 'ACME' } })],
  ];
}
