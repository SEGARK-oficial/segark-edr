import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { cmdlineMatches, validCmdlinePattern, validLineagePattern, type DetectionException } from '../../api/detectionExceptions';
import { alertFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { repeatLabel, repeatTargets, spanLabel, updateAuthorizedLabel } from './repeats';

const INSTALLER = '/opt/sensor-spl.previous/bin/sensor-installer';
const UNITS = ['sensor-responder', 'sensor-fanotify', 'sensor-ebpf', 'sensor-agentd', 'sensor-av', 'sensor-updater', 'sensor-promote'];

const detail = (a: ReturnType<typeof alertFixture>) => ({ ...a, case_id: null, notes: [], history: [], raw: {}, context: null });

// Lab, 18/12/2026: the 7 systemctl of the agent's update, grouped into one alert of the rule.
const GROUPED = alertFixture(14, {
  title: 'Operação de ciclo de vida de serviço via systemctl',
  policy_id: 'OEDR-LNX-0114',
  severity: 'medium',
  first_seen: '2026-12-18T10:00:00Z',
  last_seen: '2026-12-18T10:02:10Z',
  summary: {
    pid: 9001,
    exe: '/usr/bin/systemctl',
    parent_exe: INSTALLER,
    cmdline: `systemctl restart ${UNITS[0]}.service`,
    occurrences: '14',
    repeat_targets: UNITS.map((u) => `systemctl restart ${u}.service`),
    repeat_targets_omitted: '2',
  },
});

describe('Alertas agrupados e atualização do agente', () => {
  it('the grouped alert says how many times, over how long, and lists the targets', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a14', () => json(200, detail(GROUPED))]]);
    renderApp('/alerts/a14');
    const box = await screen.findByTestId('repeat-group');
    expect(box).toHaveTextContent('14 ocorrências em 2 min');
    expect(within(box).getAllByRole('listitem')).toHaveLength(7);
    expect(box).toHaveTextContent('systemctl restart sensor-fanotify.service');
    expect(box).toHaveTextContent('e mais 2 alvo(s)');
    expect(screen.queryByTestId('update-authorized')).not.toBeInTheDocument();
  });

  it('an alert of one occurrence shows no group', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a3', () => json(200, detail(alertFixture(3)))]]);
    renderApp('/alerts/a3');
    expect(await screen.findByRole('heading', { name: 'Alerta 3' })).toBeInTheDocument();
    expect(screen.queryByTestId('repeat-group')).not.toBeInTheDocument();
  });

  it('the agent’s own update says why it arrived closed', async () => {
    const authorized = {
      ...GROUPED,
      severity: 'informational' as const,
      status: 'resolved' as const,
      summary: { ...GROUPED.summary, update_authorized: 'version_confirmed', update_installer: INSTALLER },
    };
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a14', () => json(200, detail(authorized))]]);
    renderApp('/alerts/a14');
    const note = await screen.findByTestId('update-authorized');
    expect(note).toHaveTextContent('Autorizado: atualização do agente (nova versão publicada confirmada)');
    expect(note).toHaveTextContent(INSTALLER);
  });

  it('labels: span, count, targets and the update reason', () => {
    expect(spanLabel('2026-12-18T10:00:00Z', '2026-12-18T10:00:20Z')).toBe('menos de 1 min');
    expect(spanLabel('2026-12-18T10:00:00Z', '2026-12-18T11:05:00Z')).toBe('1 h 5 min');
    expect(repeatLabel({ occurrences: '1' }, null, null)).toBeNull();
    expect(repeatLabel({ occurrences: '3' }, null, null)).toBe('3 ocorrências');
    expect(repeatTargets({ repeat_targets: ['a', ''], repeat_targets_omitted: 'x' })).toEqual({ listed: ['a'], omitted: 0 });
    expect(updateAuthorizedLabel({})).toBeNull();
    expect(updateAuthorizedLabel({ update_authorized: 'update_now' })).toContain('Atualizar agora');
  });
});

describe('Exceções com condição', () => {
  it('the command-line matcher and the validators follow the API', () => {
    expect(cmdlineMatches('systemctl restart sensor-*.service', 'systemctl restart sensor-fanotify.service')).toBe(true);
    expect(cmdlineMatches('systemctl restart sensor-*.service', 'systemctl stop rsyslog.service')).toBe(false);
    expect(cmdlineMatches('systemctl * rsyslog*', 'systemctl stop rsyslog.service')).toBe(true);
    expect(cmdlineMatches('a*b*c', 'abxc')).toBe(true);
    expect(cmdlineMatches('a*b*c', 'acb')).toBe(false);
    expect(validCmdlinePattern('**')).toBe(false);
    expect(validCmdlinePattern('ab*')).toBe(false);
    expect(validCmdlinePattern('systemctl *')).toBe(true);
    expect(validLineagePattern('/*')).toBe(false);
    expect(validLineagePattern('/opt/*')).toBe(true);
  });

  it('an administrator narrows the rule by parent and command line from the detection', async () => {
    const user = userEvent.setup();
    const created: DetectionException = {
      id: 'x9',
      name: 'deployer reinicia sensor',
      reason: 'O deployer interno reinicia os serviços na janela de manutenção',
      policy_id: 'OEDR-LNX-0114',
      process_path: null,
      file_path: null,
      parent_path: '/opt/acme/bin/deployer',
      ancestor_path: null,
      cmdline_pattern: 'systemctl restart sensor-*.service',
      scope: 'device',
      device_id: 'd1',
      hostname: 'web-01',
      group_name: null,
      created_by: 'u1',
      created_at: '2026-12-18T10:00:00Z',
      expires_at: '2027-01-17T10:00:00Z',
      removed_at: null,
      hits: 0,
      last_hit_at: null,
      source_alert_id: 'a14',
      state: 'active',
    };
    const source = { ...GROUPED, summary: { ...GROUPED.summary, parent_exe: '/opt/acme/bin/deployer' } };
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/alerts/a14', () => json(200, detail(source))],
      ['GET', '/api/users', () => json(200, { items: [], total: 0 })],
      ['POST', '/api/detection-exceptions', () => json(201, created)],
    ]);
    renderApp('/alerts/a14');
    await screen.findByTestId('repeat-group');
    await user.click(screen.getByText('Mais'));
    await user.click(screen.getByRole('button', { name: 'Criar exceção (falso positivo conhecido)…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Criar exceção de detecção' });
    await user.click(within(dialog).getByRole('checkbox', { name: 'Processo' })); // not the systemctl itself
    await user.click(within(dialog).getByRole('checkbox', { name: 'Processo pai' }));
    expect(within(dialog).getByLabelText('Caminho do processo pai')).toHaveValue('/opt/acme/bin/deployer');
    await user.click(within(dialog).getByRole('checkbox', { name: 'Linha de comando' }));
    const pattern = within(dialog).getByLabelText('Padrão da linha de comando');
    expect(pattern).toHaveValue('systemctl restart sensor-responder.service');
    await user.clear(pattern);
    await user.type(pattern, 'systemctl stop *');
    expect(within(dialog).getByText(/não casa com a linha de comando da detecção/)).toBeInTheDocument();
    await user.clear(pattern);
    await user.type(pattern, 'systemctl restart sensor-*.service');
    expect(within(dialog).queryByText(/não casa com a linha de comando da detecção/)).not.toBeInTheDocument();
    await user.type(within(dialog).getByLabelText(/Motivo/), 'O deployer interno reinicia os serviços na janela de manutenção');
    await user.click(within(dialog).getByRole('button', { name: 'Criar exceção' }));
    await waitFor(() => expect(mock.to('POST', '/api/detection-exceptions')).toHaveLength(1));
    expect(mock.to('POST', '/api/detection-exceptions')[0]!.body).toMatchObject({
      policy_id: 'OEDR-LNX-0114',
      process_path: null,
      parent_path: '/opt/acme/bin/deployer',
      ancestor_path: null,
      cmdline_pattern: 'systemctl restart sensor-*.service',
      device_id: 'd1',
    });
  });

  it('the list shows the new conditions', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/detection-exceptions',
        () =>
          json(200, {
            items: [
              {
                id: 'x9',
                name: 'deployer',
                reason: 'O deployer interno reinicia os serviços',
                policy_id: 'OEDR-LNX-0108',
                process_path: null,
                file_path: null,
                parent_path: null,
                ancestor_path: '/opt/acme/*',
                cmdline_pattern: 'systemctl stop acme-*',
                scope: 'tenant',
                device_id: null,
                hostname: null,
                group_name: null,
                created_by: 'u1',
                created_at: '2026-12-18T10:00:00Z',
                expires_at: '2027-01-17T10:00:00Z',
                removed_at: null,
                hits: 5,
                last_hit_at: null,
                source_alert_id: null,
                state: 'active',
              },
            ],
          }),
      ],
    ]);
    renderApp('/alerts/exceptions');
    const table = await screen.findByRole('table', { name: 'Exceções de detecção' });
    const row = within(table).getAllByRole('row')[1]!;
    expect(row).toHaveTextContent('ancestral /opt/acme/*');
    expect(row).toHaveTextContent('linha de comando systemctl stop acme-*');
  });
});
