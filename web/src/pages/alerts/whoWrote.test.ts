import { describe, expect, it } from 'vitest';
import { processTreeLink } from '../investigation/EventTable';
import { whoWroteHref } from './AlertDetailPage';

const SHA = '79a47c33335fe1ed871a23cf7972652ee08a3ec0afed1c2dc6b5a8df675e153d';

describe('who wrote this file', () => {
  it('an av quarantine (no process) links to the writer search on its device, with the path and the hash', () => {
    const href = whoWroteHref({ source: 'av', device_id: 'dev-1', summary: { path: '/tmp/kuak', sha256: SHA.toUpperCase() } });
    expect(href).not.toBeNull();
    const url = new URL(href as string, 'https://console.test');
    expect(url.pathname).toBe('/investigation/data-lake');
    expect(Object.fromEntries(url.searchParams)).toEqual({
      catalog: 'file_writer_from_detections',
      'v.path': '/tmp/kuak',
      'v.sha256': SHA,
      run: '1',
      device_id: 'dev-1',
    });
  });

  it('a detection uses its target file; without a file path there is no link', () => {
    const href = whoWroteHref({ source: 'detection', device_id: 'd', summary: { target_path: '/etc/cron.d/x', sha256: 'nope' } });
    const url = new URL(href as string, 'https://console.test');
    expect(url.searchParams.get('v.path')).toBe('/etc/cron.d/x');
    expect(url.searchParams.has('v.sha256')).toBe(false); // not a SHA-256: the optional filter is left out
    expect(whoWroteHref({ source: 'detection', device_id: 'd', summary: { path: '/usr/bin/x' } })).toBeNull();
    expect(whoWroteHref({ source: 'av', device_id: 'd', summary: { path: 'relative/file' } })).toBeNull();
    expect(whoWroteHref({ source: 'av', device_id: 'd', summary: {} })).toBeNull();
  });

  it('an event row opens the exact process tree by its guid, or by PID and moment without one', () => {
    const at = '2026-11-28T02:34:07Z';
    const byGuid = processTreeLink({ device_id: 'd', observed_at: at, columns: { pid: '97782', process_guid: '0fa9f736:97782:9018284' } } as never);
    expect(new URL(byGuid as string, 'https://x').searchParams.get('guid')).toBe('0fa9f736:97782:9018284');
    const byPid = processTreeLink({ device_id: 'd', observed_at: at, columns: { pid: '97782' } } as never);
    const p = new URL(byPid as string, 'https://x').searchParams;
    expect([p.get('pid'), p.get('guid'), p.get('at')]).toEqual(['97782', null, at]);
    expect(processTreeLink({ device_id: 'd', observed_at: at, columns: {} } as never)).toBeNull();
  });
});
