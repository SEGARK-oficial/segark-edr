import { describe, expect, it, vi } from 'vitest';
import { installFetch, json, makeUser, session } from '../test/mockFetch';
import { api } from './client';
import { liveDiscoverApi } from './liveDiscover';

async function loggedIn() {
  installFetch([['POST', '/api/auth/login', () => json(200, session(makeUser(), 'tok-ld'))]]);
  await api.login('ana', 'senha');
}

describe('liveDiscoverApi', () => {
  it('reads the library, the schema and the saved queries with the session token', async () => {
    await loggedIn();
    const mock = installFetch([
      ['GET', '/api/live-discover/library', () => json(200, { queries: [], categories: [] })],
      ['GET', '/api/live-discover/schema', () => json(200, { tables: [] })],
      ['GET', '/api/live-discover/queries', () => json(200, { items: [] })],
      ['GET', '/api/live-discover/device-facets', () => json(200, { groups: [], tags: [] })],
    ]);
    await liveDiscoverApi.library();
    await liveDiscoverApi.schema();
    await liveDiscoverApi.savedQueries();
    await liveDiscoverApi.deviceFacets();
    expect(mock.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      'GET /api/live-discover/library',
      'GET /api/live-discover/schema',
      'GET /api/live-discover/queries',
      'GET /api/live-discover/device-facets',
    ]);
    expect(mock.calls.every((c) => c.headers.get('Authorization') === 'Bearer tok-ld')).toBe(true);
  });

  it('saved query CRUD uses POST, PUT and DELETE with the JSON body', async () => {
    await loggedIn();
    const body = { name: 'Minha', description: '', category: 'custom', mitre: ['T1059'], sql: 'SELECT 1', variables: [] };
    const mock = installFetch([
      ['POST', '/api/live-discover/queries', () => json(201, { id: 'q1', ...body })],
      ['PUT', '/api/live-discover/queries/q1', () => json(200, { id: 'q1', ...body })],
      ['DELETE', '/api/live-discover/queries/q1', () => new Response(null, { status: 204 })],
    ]);
    await liveDiscoverApi.createQuery(body);
    await liveDiscoverApi.updateQuery('q1', body);
    await liveDiscoverApi.deleteQuery('q1');
    expect(mock.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      'POST /api/live-discover/queries',
      'PUT /api/live-discover/queries/q1',
      'DELETE /api/live-discover/queries/q1',
    ]);
    expect(mock.calls[0].body).toEqual(body);
    expect(mock.calls[1].body).toEqual(body);
  });

  it('previews targets, creates runs and pages a run with filters', async () => {
    await loggedIn();
    const mock = installFetch([
      ['POST', '/api/live-discover/targets/preview', () => json(200, { eligible: 1, devices: [] })],
      ['POST', '/api/live-discover/runs', () => json(201, { run: { id: 'r1' }, skipped: [] })],
      ['GET', '/api/live-discover/runs', () => json(200, { items: [], total: 0 })],
      ['GET', '/api/live-discover/runs/r1', () => json(200, { run: { id: 'r1' }, rows: [] })],
      ['GET', '/api/devices', () => json(200, { items: [], total: 0 })],
    ]);
    await liveDiscoverApi.previewTarget({ group: 'web' }, true);
    await liveDiscoverApi.createRun({
      query_ref: 'hunt:x',
      sql: 'SELECT 1',
      target: { device_ids: ['d1'] },
      online_only: true,
      reason: 'IR-1',
    });
    await liveDiscoverApi.runs({ limit: 20, offset: 40, mine: true });
    await liveDiscoverApi.run('r1', { offset: 200, limit: 200, device_id: 'd1', q: 'curl', column: 'cmdline' });
    await liveDiscoverApi.searchDevices('web', true);
    await liveDiscoverApi.searchDevices('', false);

    expect(mock.calls[0].body).toEqual({ target: { group: 'web' }, online_only: true });
    expect(mock.calls[1].body).toEqual({
      query_ref: 'hunt:x',
      sql: 'SELECT 1',
      target: { device_ids: ['d1'] },
      online_only: true,
      reason: 'IR-1',
    });
    expect(Object.fromEntries(mock.calls[2].query)).toEqual({ limit: '20', offset: '40', mine: 'true' });
    expect(Object.fromEntries(mock.calls[3].query)).toEqual({
      offset: '200',
      limit: '200',
      device_id: 'd1',
      q: 'curl',
      column: 'cmdline',
    });
    expect(Object.fromEntries(mock.calls[4].query)).toEqual({ q: 'web', state: 'active', online: 'true', limit: '50' });
    expect(Object.fromEntries(mock.calls[5].query)).toEqual({ state: 'active', limit: '50' });
  });

  it('exports the run as CSV through an authenticated download and saves it with the run id', async () => {
    await loggedIn();
    const mock = installFetch([
      [
        'GET',
        '/api/live-discover/runs/0123456789abcdef/export.csv',
        () => new Response('hostname,pid\nweb-01,1\n', { status: 200, headers: { 'content-type': 'text/csv' } }),
      ],
    ]);
    const createUrl = vi.fn(() => 'blob:csv');
    const original = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
    URL.createObjectURL = createUrl;
    URL.revokeObjectURL = vi.fn();
    const clicks: string[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      clicks.push(this.download);
    });
    try {
      await liveDiscoverApi.exportCsv('0123456789abcdef');
      await liveDiscoverApi.exportCsv('0123456789abcdef', { q: 'sshd', column: 'name' });
    } finally {
      URL.createObjectURL = original.create;
      URL.revokeObjectURL = original.revoke;
    }
    expect(mock.calls[0].headers.get('Authorization')).toBe('Bearer tok-ld');
    expect(createUrl).toHaveBeenCalledTimes(2);
    expect(click).toHaveBeenCalledTimes(2);
    expect(clicks).toEqual(['live-discover-01234567.csv', 'live-discover-01234567.csv']);
    expect(new URL(mock.calls[1].url, 'https://console.test').searchParams.get('q')).toBe('sshd');
    expect(new URL(mock.calls[1].url, 'https://console.test').searchParams.get('column')).toBe('name');
  });
});
