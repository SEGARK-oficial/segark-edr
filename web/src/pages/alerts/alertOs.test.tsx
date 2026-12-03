import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { AlertContext } from '../../api/types';
import { alertFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

/** A detection shows the context of its device's system: Linux credentials, containers and systemd on Linux;
 *  SID, integrity level and token elevation on Windows. Never the other system's empty rows. */

function linuxContext(): AlertContext {
  return {
    source: 'proc',
    process: { guid: '1a2b:300:950', pid: 300, ppid: 200, exe: '/usr/bin/nc', cmdline: 'nc -e /bin/sh', start: null, sha256: '' },
    parent: { guid: '1a2b:200:900', pid: 200, exe: '/usr/bin/bash', cmdline: 'bash -i', user: 'ana' },
    lineage: [],
    user: {
      uid: '1000',
      user: 'ana',
      euid: '1000',
      euser: 'ana',
      gid: '1000',
      loginuid: '1000',
      login_user: 'ana',
      session_id: '7',
      tty: 'pts/3',
    },
    target: null,
    container: { id: 'c0ffee000000aaaa', image: 'nginx:1.27', name: 'web', pod: 'web-0', namespace: 'prod' },
  };
}

function windowsContext(): AlertContext {
  const ps = String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
  return {
    source: 'proc',
    process: { guid: 'win:4242:133000000000000000', pid: 4242, ppid: 900, exe: ps, cmdline: '', start: null, sha256: '' },
    parent: { guid: 'win:900:1', pid: 900, exe: String.raw`C:\Windows\explorer.exe`, cmdline: '', user: '' },
    lineage: [],
    user: {
      uid: '',
      user: String.raw`CORP\ana`,
      euid: '',
      euser: '',
      gid: '',
      loginuid: '',
      login_user: '',
      session_id: '2',
      tty: '',
      user_sid: 'S-1-5-21-1-2-3-1001',
      integrity: 'high',
      elevated: 'true',
      elevation_type: 'full',
    },
    target: { kind: 'registry', path: String.raw`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, address: '', port: '' },
    // A container never comes from the Windows agent: even if the payload had one, no row.
    container: { id: 'deadbeef00000000', image: 'x', name: 'x', pod: '', namespace: '' },
  };
}

function detail(n: number, device_os: string | undefined, context: AlertContext, summary: Record<string, unknown>) {
  return {
    ...alertFixture(n, { summary: summary as never }),
    ...(device_os ? { device_os } : {}),
    notes: [],
    history: [],
    raw: {},
    context,
  };
}

describe('Detecção por sistema operacional', () => {
  it('Linux: uid, login, terminal and container; no SID, integrity or token rows', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a31', () => json(200, detail(31, 'linux', linuxContext(), { pid: 300, unit: 'sensor-agentd.service' }))],
    ]);
    renderApp('/alerts/a31');
    expect(await screen.findByRole('heading', { name: 'Alerta 31' })).toBeInTheDocument();
    expect(screen.getByText('(Linux)')).toBeInTheDocument();
    const assets = screen.getByRole('region', { name: 'Ativos afetados' });
    for (const row of ['Quem logou', 'Terminal', 'Efetivo', 'Contêiner', 'Pod']) expect(within(assets).getByText(row)).toBeInTheDocument();
    for (const row of ['SID', 'Integridade', 'Token elevado']) expect(within(assets).queryByText(row)).not.toBeInTheDocument();
    expect(screen.getByText('Lido do /proc pelo agente ao exportar a detecção: o processo pode ter mudado.')).toBeInTheDocument();
    expect(screen.getByText('Unit do systemd')).toBeInTheDocument();
  });

  it('Windows: SID, integrity and elevated token; no uid, login, terminal, container or systemd rows', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/alerts/a32',
        // `unit` on a Windows device (a stray field) never shows as a systemd unit.
        () => json(200, detail(32, 'windows', windowsContext(), { pid: 4242, unit: 'x', container_id: 'deadbeef' })),
      ],
    ]);
    renderApp('/alerts/a32');
    expect(await screen.findByRole('heading', { name: 'Alerta 32' })).toBeInTheDocument();
    expect(screen.getByText('(Windows)')).toBeInTheDocument();
    const assets = screen.getByRole('region', { name: 'Ativos afetados' });
    for (const row of ['SID', 'Integridade', 'Token elevado', 'Sessão']) expect(within(assets).getByText(row)).toBeInTheDocument();
    for (const row of ['Quem logou', 'Terminal', 'Efetivo', 'Contêiner', 'Pod']) expect(within(assets).queryByText(row)).not.toBeInTheDocument();
    expect(within(assets).getByText(String.raw`CORP\ana`, { selector: 'dd' })).toBeInTheDocument();
    expect(screen.queryByText(/\/proc/)).not.toBeInTheDocument();
    expect(screen.getByText(/token e do Toolhelp/)).toBeInTheDocument();
    expect(screen.queryByText('Unit do systemd')).not.toBeInTheDocument();
    expect(screen.queryByText('Contêiner')).not.toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: 'Alvo' })).getByText('Chave do registro')).toBeInTheDocument();
  });

  it('an older API without device_os: the context tells the system', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a33', () => json(200, detail(33, undefined, windowsContext(), { pid: 4242 }))]]);
    renderApp('/alerts/a33');
    const assets = await screen.findByRole('region', { name: 'Ativos afetados' });
    expect(within(assets).getByText('SID')).toBeInTheDocument();
    expect(within(assets).queryByText('Quem logou')).not.toBeInTheDocument();
  });
});
