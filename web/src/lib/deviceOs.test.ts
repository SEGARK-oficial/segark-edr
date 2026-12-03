import { describe, expect, it } from 'vitest';
import type { HealthCheck } from '../api/console';
import { actionSupported, alertOs, checkApplies, deviceOs, isLinux, isWindows, osLabel, relevantChecks } from './deviceOs';

const check = (key: string, state: HealthCheck['state'], codes: string[]): HealthCheck => ({ key, state, codes, metrics: {} });

describe('deviceOs', () => {
  it('a device without os is a Linux sensor (the API default)', () => {
    expect(deviceOs({})).toBe('linux');
    expect(deviceOs({ os: 'windows' })).toBe('windows');
    expect(isLinux({ os: null })).toBe(true);
    expect(isWindows({ os: 'windows' })).toBe(true);
    expect(osLabel('windows')).toBe('Windows');
    expect(osLabel('linux')).toBe('Linux');
    expect(osLabel(null)).toBe('—');
  });

  it('checks of the other system only when really reported', () => {
    expect(checkApplies(check('sensor', 'off', ['sensor_not_applicable']), 'windows')).toBe(false);
    expect(checkApplies(check('log_sources', 'off', ['log_sources_off']), 'windows')).toBe(false);
    expect(checkApplies(check('responder', 'unknown', ['no_data']), 'windows')).toBe(false);
    // a Windows agent that one day sends <sensorHealth> is judged like Linux
    expect(checkApplies(check('sensor', 'ok', ['sensor_connected']), 'windows')).toBe(true);
    expect(checkApplies(check('windows_runtime', 'off', ['windows_runtime_unreported']), 'linux')).toBe(false);
    expect(checkApplies(check('fim', 'off', ['fim_unreported']), 'linux')).toBe(false);
    // the device's own checks always, placeholders included
    expect(checkApplies(check('log_sources', 'off', ['log_sources_off']), 'linux')).toBe(true);
    expect(checkApplies(check('fim', 'off', ['fim_not_applicable']), 'windows')).toBe(true);
    // shared checks on both
    expect(checkApplies(check('clock', 'off', ['clock_unreported']), 'windows')).toBe(true);
    expect(relevantChecks([check('sensor', 'off', ['sensor_not_applicable']), check('policy', 'ok', ['policy_applied'])], 'windows')).toHaveLength(1);
  });

  it('Windows actions follow the announced capabilities; Linux runs the whole catalog', () => {
    const win = (caps: Record<string, string>) => ({ os: 'windows', status: { capabilities: { schema: '1', ...caps } } });
    expect(actionSupported({ os: 'linux' }, 'diagnostics')).toBe(true);
    expect(actionSupported(win({}), 'isolate')).toBe(true);
    expect(actionSupported(win({}), 'release')).toBe(true);
    expect(actionSupported(win({}), 'scan')).toBe(false);
    expect(actionSupported(win({ scan: 'true' }), 'scan')).toBe(true);
    expect(actionSupported(win({ liveQuery: 'true' }), 'livequery')).toBe(true);
    expect(actionSupported(win({ responseV1: 'true' }), 'uploadfolder')).toBe(false);
    expect(actionSupported(win({ responseV1: 'true' }), 'diagnostics')).toBe(false);
  });

  it('the alert system: the API field, else the context', () => {
    expect(alertOs({ device_os: 'windows' })).toBe('windows');
    expect(alertOs({})).toBeNull();
    const base = {
      source: 'proc',
      process: { guid: '', pid: 1, ppid: null, exe: '/usr/bin/x', cmdline: '', start: null, sha256: '' },
      parent: { guid: '', pid: null, exe: '', cmdline: '', user: '' },
      lineage: [],
      user: { uid: '', user: '', euid: '', euser: '', gid: '', loginuid: '', login_user: '', session_id: '', tty: '' },
      target: null,
      container: null,
    };
    expect(alertOs({ context: base })).toBe('linux');
    expect(alertOs({ context: { ...base, user: { ...base.user, user_sid: 'S-1-5-18' } } })).toBe('windows');
    expect(alertOs({ context: { ...base, process: { ...base.process, exe: String.raw`C:\x.exe` } } })).toBe('windows');
  });
});
