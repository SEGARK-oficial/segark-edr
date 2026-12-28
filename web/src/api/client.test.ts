import { describe, expect, it, vi } from 'vitest';
import { apiError, installFetch, json, makeUser, sequence, session } from '../test/mockFetch';
import { ApiClient, ApiError, buildUrl, CSRF_HEADER, decodeError } from './client';
import { describeError } from '../lib/errors';

async function loggedIn(client: ApiClient, token = 'tok-1') {
  const mock = installFetch([['POST', '/api/auth/login', () => json(200, session(makeUser(), token))]]);
  await client.login('ana', 'senha');
  return mock;
}

describe('ApiClient', () => {
  it('sends the access token as a Bearer header and never stores it in web storage', async () => {
    const client = new ApiClient();
    await loggedIn(client, 'secret-token');
    const mock = installFetch([['GET', '/api/devices', () => json(200, { items: [], total: 0 })]]);
    await client.get('/api/devices', { state: 'active', limit: 50 });
    expect(mock.calls).toHaveLength(1);
    expect(mock.calls[0].headers.get('Authorization')).toBe('Bearer secret-token');
    expect(mock.calls[0].query.get('state')).toBe('active');
    expect(mock.calls[0].credentials).toBe('same-origin');
    expect(JSON.stringify({ ...localStorage })).not.toContain('secret-token');
    expect(JSON.stringify({ ...sessionStorage })).not.toContain('secret-token');
    expect(document.cookie).not.toContain('secret-token');
  });

  it('login posts the credentials with credentials: include and no Authorization header', async () => {
    const client = new ApiClient();
    const mock = installFetch([['POST', '/api/auth/login', () => json(200, session(makeUser()))]]);
    const res = await client.login('ana', 'S3nh@-Muito-Forte');
    expect('user' in res && res.user.username).toBe('ana');
    expect(mock.calls[0].body).toEqual({ username: 'ana', password: 'S3nh@-Muito-Forte' });
    expect(mock.calls[0].credentials).toBe('include');
    expect(mock.calls[0].headers.get('Authorization')).toBeNull();
    expect(client.authenticated).toBe(true);
  });

  it('on 401 refreshes exactly once (CSRF header, cookie) and retries with the new token', async () => {
    const client = new ApiClient();
    await loggedIn(client, 'old');
    const mock = installFetch([
      ['GET', '/api/alerts', sequence(() => apiError(401, 'unauthorized'), () => json(200, { items: [], next_cursor: null }))],
      ['POST', '/api/auth/refresh', () => json(200, session(makeUser(), 'new'))],
    ]);
    const res = await client.get<{ items: unknown[] }>('/api/alerts');
    expect(res.items).toEqual([]);
    expect(mock.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      'GET /api/alerts',
      'POST /api/auth/refresh',
      'GET /api/alerts',
    ]);
    const refresh = mock.to('POST', '/api/auth/refresh')[0];
    expect(refresh.headers.get(CSRF_HEADER)).toBe('1');
    expect(refresh.credentials).toBe('include');
    expect(refresh.headers.get('Authorization')).toBeNull();
    expect(mock.calls[0].headers.get('Authorization')).toBe('Bearer old');
    expect(mock.calls[2].headers.get('Authorization')).toBe('Bearer new');
  });

  describe('a connection that drops before any answer (network change)', () => {
    const dropped = () => {
      throw new TypeError('Failed to fetch');
    };

    it('repeats a GET once', async () => {
      const client = new ApiClient();
      await loggedIn(client);
      const mock = installFetch([['GET', '/api/devices', sequence(dropped, () => json(200, { total: 1 }))]]);
      expect(await client.get('/api/devices')).toEqual({ total: 1 });
      expect(mock.calls).toHaveLength(2);
    });

    it('gives up after the second drop', async () => {
      const client = new ApiClient();
      await loggedIn(client);
      const mock = installFetch([['GET', '/api/devices', dropped]]);
      await expect(client.get('/api/devices')).rejects.toBeInstanceOf(TypeError);
      expect(mock.calls).toHaveLength(2);
    });

    it('never repeats a write: it may have reached the server', async () => {
      const client = new ApiClient();
      await loggedIn(client);
      const mock = installFetch([['POST', '/api/devices/1/isolate', dropped]]);
      await expect(client.post('/api/devices/1/isolate')).rejects.toBeInstanceOf(TypeError);
      expect(mock.calls).toHaveLength(1);
    });

    it('does not repeat for a page that was left meanwhile', async () => {
      const client = new ApiClient();
      await loggedIn(client);
      const ctrl = new AbortController();
      const mock = installFetch([['GET', '/api/devices', dropped]]);
      const pending = client.get('/api/devices', undefined, ctrl.signal);
      setTimeout(() => ctrl.abort(), 20);
      await expect(pending).rejects.toBeInstanceOf(TypeError);
      expect(mock.calls).toHaveLength(1);
    });
  });

  it('retries the refresh once when another tab just rotated the token (409 refresh_superseded)', async () => {
    const client = new ApiClient();
    await loggedIn(client, 'old');
    const mock = installFetch([
      ['GET', '/api/alerts', sequence(() => apiError(401, 'unauthorized'), () => json(200, { items: [], next_cursor: null }))],
      [
        'POST',
        '/api/auth/refresh',
        sequence(() => apiError(409, 'refresh_superseded'), () => json(200, session(makeUser(), 'new'))),
      ],
    ]);
    await client.get('/api/alerts');
    expect(mock.to('POST', '/api/auth/refresh')).toHaveLength(2);
    expect(mock.calls.at(-1)?.headers.get('Authorization')).toBe('Bearer new');
    expect(client.authenticated).toBe(true);
  });

  it('does not refresh a second time when the retry is 401 again; the session is lost', async () => {
    const client = new ApiClient();
    await loggedIn(client);
    const lost = vi.fn();
    client.onSessionLost = lost;
    const mock = installFetch([
      ['GET', '/api/devices', () => apiError(401, 'unauthorized')],
      ['POST', '/api/auth/refresh', () => json(200, session(makeUser(), 'new'))],
    ]);
    await expect(client.get('/api/devices')).rejects.toMatchObject({ status: 401 });
    expect(mock.to('POST', '/api/auth/refresh')).toHaveLength(1);
    expect(mock.to('GET', '/api/devices')).toHaveLength(2);
    expect(lost).toHaveBeenCalledTimes(1);
    expect(client.authenticated).toBe(false);
  });

  it('goes to login when the refresh itself fails', async () => {
    const client = new ApiClient();
    await loggedIn(client);
    const lost = vi.fn();
    client.onSessionLost = lost;
    const mock = installFetch([
      ['GET', '/api/devices', () => apiError(401, 'unauthorized')],
      ['POST', '/api/auth/refresh', () => apiError(401, 'unauthorized', 'refresh token is not valid')],
    ]);
    await expect(client.get('/api/devices')).rejects.toBeInstanceOf(ApiError);
    expect(mock.to('GET', '/api/devices')).toHaveLength(1);
    expect(lost).toHaveBeenCalledTimes(1);
  });

  it('shares one refresh between concurrent 401s (single-flight: a rotated token must not be reused)', async () => {
    const client = new ApiClient();
    await loggedIn(client, 'old');
    let refreshes = 0;
    const mock = installFetch([
      ['GET', /^\/api\/(a|b)$/, (c) => (c.headers.get('Authorization') === 'Bearer old' ? apiError(401, 'unauthorized') : json(200, {}))],
      [
        'POST',
        '/api/auth/refresh',
        async () => {
          refreshes += 1;
          await new Promise((r) => setTimeout(r, 5));
          return json(200, session(makeUser(), 'new'));
        },
      ],
    ]);
    await Promise.all([client.get('/api/a'), client.get('/api/b')]);
    expect(refreshes).toBe(1);
    expect(mock.calls.filter((c) => c.headers.get('Authorization') === 'Bearer new')).toHaveLength(2);
  });

  it('logout sends the CSRF header with credentials and forgets the token', async () => {
    const client = new ApiClient();
    await loggedIn(client);
    const mock = installFetch([['POST', '/api/auth/logout', () => json(200, {})]]);
    await client.logout();
    expect(mock.calls[0].headers.get(CSRF_HEADER)).toBe('1');
    expect(mock.calls[0].credentials).toBe('include');
    expect(client.authenticated).toBe(false);
  });

  it('reports 403 password_change_required to the auth layer', async () => {
    const client = new ApiClient();
    await loggedIn(client);
    const required = vi.fn();
    client.onPasswordChangeRequired = required;
    installFetch([['GET', '/api/devices', () => apiError(403, 'password_change_required', 'change your password')]]);
    await expect(client.get('/api/devices')).rejects.toMatchObject({ status: 403, code: 'password_change_required' });
    expect(required).toHaveBeenCalledTimes(1);
  });

  it('downloads a Blob with the authenticated request and the server file name', async () => {
    const client = new ApiClient();
    await loggedIn(client, 'tok');
    const mock = installFetch([
      [
        'GET',
        '/api/site-bundle',
        () =>
          new Response(new Uint8Array([31, 139, 8]), {
            status: 200,
            headers: { 'content-type': 'application/gzip', 'content-disposition': 'attachment; filename="openedr-site.tar.gz"' },
          }),
      ],
    ]);
    const res = await client.download('/api/site-bundle');
    expect(mock.calls[0].headers.get('Authorization')).toBe('Bearer tok');
    expect(res.filename).toBe('openedr-site.tar.gz');
    expect(res.blob.size).toBe(3);
  });

  it('sends multipart bodies without forcing a Content-Type', async () => {
    const client = new ApiClient();
    await loggedIn(client);
    const mock = installFetch([['POST', '/api/updates/packages', () => json(201, { id: 'p1' })]]);
    const form = new FormData();
    form.append('name', 'agent');
    await client.request('POST', '/api/updates/packages', { form });
    expect(mock.calls[0].headers.get('Content-Type')).toBeNull();
    expect(mock.calls[0].body).toBeInstanceOf(FormData);
  });
});

describe('ApiClient: MFA', () => {
  it('login with MFA returns the challenge and opens no session; verify opens it', async () => {
    const client = new ApiClient();
    const accepted = vi.fn();
    client.onSession = accepted;
    const mock = installFetch([
      ['POST', '/api/auth/login', () => json(200, { mfa_required: true, mfa_token: 'mfa-tok' })],
      ['POST', '/api/auth/mfa/verify', () => json(200, session(makeUser(), 'after-mfa'))],
      ['GET', '/api/devices', () => json(200, { items: [], total: 0 })],
    ]);
    const first = await client.login('ana@acme', 'S3nha-forte-2026');
    expect(first).toEqual({ mfa_required: true, mfa_token: 'mfa-tok' });
    expect(client.authenticated).toBe(false);
    expect(accepted).not.toHaveBeenCalled();

    await client.verifyMfa('mfa-tok', { code: '123456' });
    const verify = mock.to('POST', '/api/auth/mfa/verify')[0];
    expect(verify.body).toEqual({ mfa_token: 'mfa-tok', code: '123456' });
    expect(verify.credentials).toBe('include');
    expect(verify.headers.get('Authorization')).toBeNull();
    expect(accepted).toHaveBeenCalledTimes(1);
    await client.get('/api/devices');
    expect(mock.to('GET', '/api/devices')[0].headers.get('Authorization')).toBe('Bearer after-mfa');
  });

  it('a recovery code is sent as recovery_code', async () => {
    const client = new ApiClient();
    const mock = installFetch([['POST', '/api/auth/mfa/verify', () => json(200, session(makeUser()))]]);
    await client.verifyMfa('t', { recovery_code: 'abcd-efgh-ijkl-mnop' });
    expect(mock.calls[0].body).toEqual({ mfa_token: 't', recovery_code: 'abcd-efgh-ijkl-mnop' });
  });

  it('a 401 invalid_credentials (wrong password/code in a form) is not a lost session', async () => {
    const client = new ApiClient();
    await loggedIn(client);
    const lost = vi.fn();
    client.onSessionLost = lost;
    const mock = installFetch([
      ['POST', '/api/auth/mfa/disable', () => apiError(401, 'invalid_credentials', 'invalid password or code')],
      ['POST', '/api/auth/refresh', () => json(200, session(makeUser(), 'new'))],
    ]);
    await expect(client.post('/api/auth/mfa/disable', { password: 'x', code: '000000' })).rejects.toMatchObject({
      status: 401,
      code: 'invalid_credentials',
    });
    expect(mock.to('POST', '/api/auth/refresh')).toHaveLength(0);
    expect(lost).not.toHaveBeenCalled();
    expect(client.authenticated).toBe(true);
  });

  it('reports 403 mfa_enrollment_required to the auth layer', async () => {
    const client = new ApiClient();
    await loggedIn(client);
    const required = vi.fn();
    client.onMfaEnrollmentRequired = required;
    installFetch([['GET', '/api/devices', () => apiError(403, 'mfa_enrollment_required', 'set up a second factor')]]);
    await expect(client.get('/api/devices')).rejects.toMatchObject({ code: 'mfa_enrollment_required' });
    expect(required).toHaveBeenCalledTimes(1);
  });
});

describe('error decoding', () => {
  it('decodes the API error envelope', async () => {
    const err = await decodeError(apiError(409, 'invalid_state', 'device is revoked'));
    expect(err).toMatchObject({ status: 409, code: 'invalid_state', serverMessage: 'device is revoked' });
    expect(describeError(err).title).toMatch(/Conflito de estado/);
    expect(describeError(err).detail).toBe('device is revoked');
  });

  it('decodes a non-JSON nginx 429 page', async () => {
    const err = await decodeError(new Response('<html>429 Too Many Requests</html>', { status: 429, headers: { 'content-type': 'text/html' } }));
    expect(err).toMatchObject({ status: 429, code: 'rate_limited', serverMessage: '' });
    expect(describeError(err).title).toMatch(/Aguarde/);
  });

  it('decodes FastAPI {detail} bodies and keeps unknown statuses generic', async () => {
    const err = await decodeError(json(502, { detail: 'bad gateway' }));
    expect(err).toMatchObject({ status: 502, code: 'http_502', serverMessage: 'bad gateway' });
    expect(describeError(err).title).toBe('Erro interno do servidor.');
  });

  it('explains the four-eyes refusal in Portuguese', () => {
    expect(describeError(new ApiError(403, 'four_eyes', 'the requester cannot approve')).title).toMatch(/quatro olhos/);
    expect(describeError(new ApiError(409, 'author_unknown', 'the author no longer exists')).title).toMatch(
      /foi excluída.*Rejeite ou cancele/,
    );
  });

  it('points a refused behavioural promotion to the promotion tab', () => {
    const err = new ApiError(409, 'promotion_required', 'a rule goes to alert ... only through the behavioural promotion');
    expect(describeError(err).title).toMatch(/Promoção a alerta/);
    expect(describeError(err).detail).toMatch(/behavioural promotion/);
  });

  it('maps network failures', () => {
    expect(describeError(new TypeError('Failed to fetch')).title).toMatch(/contatar o servidor/);
  });
});

describe('buildUrl', () => {
  it('skips empty values and comma-joins lists', () => {
    expect(buildUrl('/api/alerts', { status: ['new', 'in_progress'], severity: [], q: '', device_id: undefined, limit: 50 })).toBe(
      '/api/alerts?status=new%2Cin_progress&limit=50',
    );
    expect(buildUrl('/api/x')).toBe('/api/x');
  });
});
