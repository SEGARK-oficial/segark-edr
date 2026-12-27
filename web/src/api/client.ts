import type { MfaChallenge, MfaFactor, TokenResponse } from './types';

/**
 * HTTP client of the console.
 *
 * * The access token lives only in this object (memory): never in localStorage, sessionStorage
 *   or cookies, and it is never logged.
 * * The refresh token is an httpOnly cookie scoped to /api/auth; /api/auth/refresh and
 *   /api/auth/logout require the `x-openedr-csrf: 1` header.
 * * A request answered 401 triggers ONE refresh and ONE retry. If the refresh fails or the
 *   retry is 401 again, the session is considered lost and the UI goes back to the login.
 * * Refreshes are single-flight (and serialised across tabs with the Web Locks API when the
 *   browser has it): the server revokes the whole session when a rotated refresh token is
 *   presented twice, so two concurrent refreshes would log the user out.
 * * A GET whose connection dropped before any answer (the computer changed network: Wi-Fi, VPN, wake
 *   from sleep) is sent ONCE more. Nothing else is: a write may have reached the server.
 */

export const CSRF_HEADER = 'x-openedr-csrf';
/** Wait before repeating a GET whose connection dropped, in ms. */
export const RECONNECT_MS = 400;

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  /** Message sent by the server (English, technical). */
  readonly serverMessage: string;
  /** The structured `error.detail` of the response, when it sent one (e.g. where a SQL went wrong). */
  readonly detail: unknown;
  /** Seconds of the response's `Retry-After` (429/503), when it sent one. */
  readonly retryAfter: number | null;

  constructor(status: number, code: string, serverMessage: string, detail?: unknown, retryAfter: number | null = null) {
    super(serverMessage ? `${status} ${code}: ${serverMessage}` : `${status} ${code}`);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.serverMessage = serverMessage;
    this.detail = detail;
    this.retryAfter = retryAfter;
  }
}

export function isMfaChallenge(value: TokenResponse | MfaChallenge): value is MfaChallenge {
  return (value as MfaChallenge).mfa_required === true && !(value as TokenResponse).access_token;
}

export function isApiError(err: unknown, status?: number): err is ApiError {
  return err instanceof ApiError && (status === undefined || err.status === status);
}

/** Turns an error response into an ApiError. Accepts the API's `{"error": {code, message}}`,
 * FastAPI's `{"detail": ...}` and non-JSON bodies (nginx 429/502 pages). */
export async function decodeError(res: Response): Promise<ApiError> {
  let code = res.status === 429 ? 'rate_limited' : `http_${res.status}`;
  let message = '';
  let structured: unknown;
  const type = res.headers.get('content-type') ?? '';
  if (type.includes('json')) {
    try {
      const body: unknown = await res.json();
      if (body && typeof body === 'object') {
        const error = (body as { error?: unknown }).error;
        const detail = (body as { detail?: unknown }).detail;
        if (error && typeof error === 'object') {
          const e = error as { code?: unknown; message?: unknown };
          if (typeof e.code === 'string' && e.code) code = e.code;
          if (typeof e.message === 'string') message = e.message;
          structured = (error as { detail?: unknown }).detail;
        } else if (typeof detail === 'string') {
          message = detail;
        }
      }
    } catch {
      // Malformed JSON: keep the generic code.
    }
  }
  const retry = Number(res.headers.get('retry-after') ?? '');
  return new ApiError(res.status, code, message, structured, Number.isFinite(retry) && retry > 0 ? retry : null);
}

export type QueryValue = string | number | boolean | null | undefined | readonly (string | number)[];
export type Query = Record<string, QueryValue>;

/** Builds `path?query`, skipping empty values; lists are comma-joined (multi-value filters). */
export function buildUrl(path: string, query?: Query): string {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') continue;
    if (Array.isArray(value)) {
      if (value.length > 0) params.set(key, value.join(','));
      continue;
    }
    params.set(key, String(value));
  }
  const qs = params.toString();
  return qs ? `${path}?${qs}` : path;
}

export interface RequestOptions {
  query?: Query;
  /** JSON body. */
  body?: unknown;
  /** Multipart body (the browser sets the boundary). */
  form?: FormData;
  /** Raw file body, replayable after an access-token refresh. */
  blob?: Blob;
  signal?: AbortSignal;
}

export interface Download {
  blob: Blob;
  filename: string | null;
  /** The response headers (e.g. the digest the server recorded for the file). */
  headers: Headers;
}

async function withRefreshLock<T>(fn: () => Promise<T>): Promise<T> {
  const locks = typeof navigator !== 'undefined' ? navigator.locks : undefined;
  if (locks && typeof locks.request === 'function') {
    return locks.request('openedr-console-refresh', () => fn());
  }
  return fn();
}

function filenameFrom(disposition: string | null): string | null {
  if (!disposition) return null;
  const star = /filename\*=UTF-8''([^;]+)/i.exec(disposition);
  if (star) {
    try {
      return decodeURIComponent(star[1]);
    } catch {
      return null;
    }
  }
  const plain = /filename="?([^";]+)"?/i.exec(disposition);
  return plain ? plain[1] : null;
}

export class ApiClient {
  private accessToken: string | null = null;
  private refreshInFlight: Promise<TokenResponse> | null = null;

  /** The session could not be renewed: show the login screen. */
  onSessionLost: (() => void) | null = null;
  /** The server answered 403 password_change_required. */
  onPasswordChangeRequired: (() => void) | null = null;
  /** The server answered 403 mfa_enrollment_required. */
  onMfaEnrollmentRequired: (() => void) | null = null;
  /** A login or refresh succeeded (the user record may have changed, e.g. the role). */
  onSession: ((session: TokenResponse) => void) | null = null;

  get authenticated(): boolean {
    return this.accessToken !== null;
  }

  /** Forget the token and callbacks (tests, logout). */
  reset(): void {
    this.accessToken = null;
    this.refreshInFlight = null;
    this.onSessionLost = null;
    this.onPasswordChangeRequired = null;
    this.onMfaEnrollmentRequired = null;
    this.onSession = null;
  }

  private send(path: string, init: RequestInit): Promise<Response> {
    return globalThis.fetch(path, init);
  }

  /** `fetch` rejects with a TypeError when there was no HTTP answer at all. */
  private async sendAgain(method: string, url: string, opts: RequestOptions): Promise<Response> {
    try {
      return await this.send(url, this.init(method, opts));
    } catch (err) {
      if (method !== 'GET' || !(err instanceof TypeError) || opts.signal?.aborted) throw err;
      await new Promise((resolve) => setTimeout(resolve, RECONNECT_MS));
      if (opts.signal?.aborted) throw err;
      return this.send(url, this.init(method, opts));
    }
  }

  private accept(session: TokenResponse): TokenResponse {
    this.accessToken = session.access_token;
    this.onSession?.(session);
    return session;
  }

  /** Password step. With MFA the answer is a challenge (no session, no cookie) for verifyMfa(). */
  async login(username: string, password: string): Promise<TokenResponse | MfaChallenge> {
    const res = await this.send('/api/auth/login', {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
      credentials: 'include',
    });
    if (!res.ok) throw await decodeError(res);
    const body = (await res.json()) as TokenResponse | MfaChallenge;
    return isMfaChallenge(body) ? body : this.accept(body);
  }

  /** Second step: a TOTP code or a single-use recovery code for the pending login. */
  async verifyMfa(mfaToken: string, factor: MfaFactor): Promise<TokenResponse> {
    const res = await this.send('/api/auth/mfa/verify', {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfa_token: mfaToken, ...factor }),
      credentials: 'include',
    });
    if (!res.ok) throw await decodeError(res);
    return this.accept((await res.json()) as TokenResponse);
  }

  /** Exchanges the refresh cookie for a new access token (single-flight). */
  refresh(): Promise<TokenResponse> {
    if (!this.refreshInFlight) {
      this.refreshInFlight = withRefreshLock(() => this.doRefresh()).finally(() => {
        this.refreshInFlight = null;
      });
    }
    return this.refreshInFlight;
  }

  private async doRefresh(): Promise<TokenResponse> {
    const post = () =>
      this.send('/api/auth/refresh', {
        method: 'POST',
        headers: { Accept: 'application/json', [CSRF_HEADER]: '1' },
        credentials: 'include',
      });
    let res = await post();
    if (res.status === 409) {
      // Another tab rotated the refresh token a moment ago; the browser already holds the new
      // cookie. The server answers 409 (not a revocation) in that window: retry once.
      res = await post();
    }
    if (!res.ok) {
      this.accessToken = null;
      throw await decodeError(res);
    }
    return this.accept((await res.json()) as TokenResponse);
  }

  async logout(): Promise<void> {
    try {
      await this.send('/api/auth/logout', {
        method: 'POST',
        headers: { [CSRF_HEADER]: '1' },
        credentials: 'include',
      });
    } finally {
      this.accessToken = null;
    }
  }

  private init(method: string, opts: RequestOptions): RequestInit {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (this.accessToken) headers.Authorization = `Bearer ${this.accessToken}`;
    let body: BodyInit | undefined;
    if (opts.form) {
      body = opts.form;
    } else if (opts.blob !== undefined) {
      headers['Content-Type'] = 'application/octet-stream';
      body = opts.blob;
    } else if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(opts.body);
    }
    return { method, headers, body, credentials: 'same-origin', signal: opts.signal };
  }

  private sessionLost(): void {
    this.accessToken = null;
    this.onSessionLost?.();
  }

  /** Sends an authenticated request; refreshes once on 401; throws ApiError on any error status. */
  async raw(method: string, path: string, opts: RequestOptions = {}): Promise<Response> {
    const url = buildUrl(path, opts.query);
    const usedToken = this.accessToken;
    let res = await this.sendAgain(method, url, opts);
    if (res.status === 401) {
      const first = await decodeError(res);
      // A wrong password or code in an authenticated form (e.g. disabling MFA) is not an expired
      // session: no refresh, no logout.
      if (first.code === 'invalid_credentials') throw first;
      // Another request may already have renewed the token while this one was in flight.
      const alreadyRenewed = this.accessToken !== null && this.accessToken !== usedToken;
      if (!alreadyRenewed) {
        try {
          await this.refresh();
        } catch {
          this.sessionLost();
          throw first;
        }
      }
      res = await this.sendAgain(method, url, opts);
      if (res.status === 401) {
        const err = await decodeError(res);
        this.sessionLost();
        throw err;
      }
    }
    if (!res.ok) {
      const err = await decodeError(res);
      if (res.status === 403 && err.code === 'password_change_required') this.onPasswordChangeRequired?.();
      if (res.status === 403 && err.code === 'mfa_enrollment_required') this.onMfaEnrollmentRequired?.();
      throw err;
    }
    return res;
  }

  async request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
    const res = await this.raw(method, path, opts);
    if (res.status === 204) return undefined as T;
    const type = res.headers.get('content-type') ?? '';
    if (!type.includes('json')) return undefined as T;
    return (await res.json()) as T;
  }

  get<T>(path: string, query?: Query, signal?: AbortSignal): Promise<T> {
    return this.request<T>('GET', path, { query, signal });
  }

  post<T>(path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    return this.request<T>('POST', path, { body: body ?? {}, signal });
  }

  patch<T>(path: string, body: unknown): Promise<T> {
    return this.request<T>('PATCH', path, { body });
  }

  delete<T>(path: string): Promise<T> {
    return this.request<T>('DELETE', path);
  }

  /** Authenticated download: the caller turns the Blob into an object URL. */
  async download(path: string, query?: Query): Promise<Download> {
    const res = await this.raw('GET', path, { query });
    return { blob: await res.blob(), filename: filenameFrom(res.headers.get('content-disposition')), headers: res.headers };
  }
}

export const api = new ApiClient();

/** Saves a Blob through a temporary object URL (no navigation, works under the console CSP). */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.rel = 'noopener';
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/** Path segment encoding for ids coming from the UI or the server. */
export function seg(value: string | number): string {
  return encodeURIComponent(String(value));
}
