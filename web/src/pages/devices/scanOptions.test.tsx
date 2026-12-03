import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { AlertContext } from '../../api/types';
import { alertFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { scanTargetText, TargetCard } from '../alerts/DetectionContext';
import { buildPayload, supportedScanOptions } from './ActionLauncher';

// Varredura do Windows com memória e boot (PR #137 do agente): só para quem anuncia scanMemory/scanBoot.

const DRAFT = {
  isolationExpiry: '',
  sql: '',
  queryId: '',
  scanName: '',
  scanPaths: '',
  clearAll: false,
  correlationId: '',
  quarantineId: '',
  commands: '',
  reason: '',
};

describe('ScanNow com memória e boot', () => {
  it('sends only true members, and never to Linux', () => {
    expect(buildPayload('scan', DRAFT, 'windows')).toEqual({ payload: {} });
    expect(buildPayload('scan', { ...DRAFT, scanMemory: false, scanBoot: false }, 'windows')).toEqual({ payload: {} });
    expect(buildPayload('scan', { ...DRAFT, scanName: 'quick', scanMemory: true, scanBoot: true }, 'windows')).toEqual({
      payload: { name: 'quick', memory: true, boot: true },
    });
    expect(buildPayload('scan', { ...DRAFT, scanBoot: true }, 'linux')).toHaveProperty('error');
  });

  it('is offered per member, only to a Windows agent that announces it', () => {
    const both = { schema: '1', scan: 'true', scanMemory: 'true', scanBoot: 'true' };
    expect(supportedScanOptions({ os: 'windows', status: { capabilities: both } })).toEqual({ memory: true, boot: true });
    expect(supportedScanOptions({ os: 'windows', status: { capabilities: { schema: '1', scanMemory: 'true' } } })).toEqual({
      memory: true,
      boot: false,
    });
    expect(supportedScanOptions({ os: 'windows', status: { capabilities: { schema: '1', scan: 'true' } } })).toEqual({
      memory: false,
      boot: false,
    });
    expect(supportedScanOptions({ os: 'windows', status: null })).toEqual({ memory: false, boot: false });
    expect(supportedScanOptions({ os: 'linux', status: { capabilities: both } })).toEqual({ memory: false, boot: false });
  });
});

function scanContext(target: AlertContext['target']): AlertContext {
  return {
    source: 'legacy',
    process: { guid: '', pid: null, ppid: null, exe: '', cmdline: '', start: null, sha256: '' },
    parent: { guid: '', pid: null, exe: '', cmdline: '', user: '' },
    lineage: [],
    user: { uid: '', user: '', euid: '', euser: '', gid: '', loginuid: '', login_user: '', session_id: '', tty: '' },
    target,
    container: null,
  } as unknown as AlertContext;
}

describe('Detecções de memória e de boot', () => {
  it('names the scanned process and region, or the disk', () => {
    const mem = { kind: 'process', path: 'C:\\Windows\\notepad.exe', region: '0x1f0000', pid: 4242 };
    expect(scanTargetText(mem, 'memory')).toBe('Memória do processo 4242 C:\\Windows\\notepad.exe região 0x1f0000');
    expect(scanTargetText({ kind: 'boot', path: '\\\\.\\PhysicalDrive0', region: 'mbr' })).toBe(
      'Setor de boot \\\\.\\PhysicalDrive0 (mbr)',
    );
    // a file target and a process target outside a memory scan stay as they were
    expect(scanTargetText({ kind: 'file', path: 'C:\\x.exe' }, 'on_demand')).toBe('');
    expect(scanTargetText({ kind: 'process', path: '/usr/bin/nc' })).toBe('');
  });

  it('shows the target card with the PID and the region', () => {
    const ctx = scanContext({ kind: 'process', path: 'C:\\Windows\\notepad.exe', address: '', port: '', region: '0x1f0000', pid: 4242 });
    render(<TargetCard ctx={ctx} />);
    const card = screen.getByRole('region', { name: 'Alvo' });
    expect(within(card).getByText('Memória do processo 4242 C:\\Windows\\notepad.exe região 0x1f0000')).toBeInTheDocument();
    expect(within(card).getByText('Processo')).toBeInTheDocument();
    expect(within(card).getByText('0x1f0000')).toBeInTheDocument();
    expect(within(card).getByText('4242')).toBeInTheDocument();
  });

  it('shows a boot detection target even without a process context', async () => {
    const ctx = scanContext({ kind: 'boot', path: '\\\\.\\PhysicalDrive0', address: '', port: '', region: 'mbr' });
    installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/alerts/a21',
        () =>
          json(200, {
            ...alertFixture(21, { summary: { path: '\\\\.\\PhysicalDrive0', target_kind: 'boot', region: 'mbr', scan_type: 'boot' } }),
            notes: [],
            history: [],
            raw: {},
            context: ctx,
          }),
      ],
    ]);
    renderApp('/alerts/a21');
    const card = await screen.findByRole('region', { name: 'Alvo' });
    expect(within(card).getByText('Setor de boot')).toBeInTheDocument();
    expect(within(card).getByText('Setor de boot \\\\.\\PhysicalDrive0 (mbr)')).toBeInTheDocument();
    expect(within(card).getByText('Disco')).toBeInTheDocument();
  });
});
