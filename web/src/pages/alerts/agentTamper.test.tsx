import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { Alert } from '../../api/types';
import { alertFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

function detail(alert: Alert) {
  return { ...alert, notes: [], history: [], raw: {} };
}

const unauthorizedStop = alertFixture(21, {
  title: 'Parada não autorizada do agente: sensor-agentd por root',
  severity: 'critical',
  policy_id: 'SENSOR-STOPPING',
  category: 'agent_tamper',
  mitre: ['T1562.001'],
  summary: {
    authorized: 'false',
    component: 'sensor-agentd',
    requested_by_user: 'root',
    requested_by_uid: '0',
    requested_by_tty: 'pts/0',
    requested_by_pid: '4242',
    requested_by_comm: 'systemctl',
    requested_by_cmdline: 'systemctl stop sensor-agentd',
  },
});

const silenced = alertFixture(22, {
  title: 'Sensor silenciado: sem contato com a plataforma há mais de 10 min',
  severity: 'high',
  source: 'platform',
  policy_id: 'SENSOR-SILENCED',
  category: 'agent_tamper',
  mitre: ['T1562.001'],
  summary: {
    device_kind: 'server',
    silence_state: 'closed',
    silenced_since: '2026-11-06T10:00:00Z',
    threshold_s: '600',
    returned_at: '2026-11-06T10:42:00Z',
    silence_duration_s: '2520',
    outcome: 'tamper_reported',
    tamper_reported: 'true',
    reported: [
      {
        id: 'a21',
        policy_id: 'SENSOR-STOPPING',
        title: 'Parada não autorizada do agente: sensor-agentd por root',
        severity: 'critical',
        observed_at: '2026-11-06T09:59:50Z',
        authorized: 'false',
        component: 'sensor-agentd',
        requested_by_user: 'root',
        requested_by_uid: '0',
        evidence: 'true',
      },
    ],
  },
});

describe('Adulteração do agente', () => {
  it('detail: an unauthorized stop shows the requester, the component and the authorization', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a21', () => json(200, detail(unauthorizedStop))]]);
    renderApp('/alerts/a21');
    expect(
      await screen.findByRole('heading', { name: 'Parada não autorizada do agente: sensor-agentd por root', level: 1 }),
    ).toBeInTheDocument();
    expect(screen.getAllByText('Adulteração do agente').length).toBeGreaterThan(0);
    const card = screen.getByRole('region', { name: 'Adulteração do agente' });
    expect(within(card).getByText('não autorizada')).toBeInTheDocument();
    expect(within(card).getByText('Componente').parentElement).toHaveTextContent('sensor-agentd');
    expect(within(card).getByText('Quem pediu: Usuário').parentElement).toHaveTextContent('root');
    expect(within(card).getByText('Quem pediu: Terminal (TTY)').parentElement).toHaveTextContent('pts/0');
    expect(within(card).getByText('Quem pediu: Linha de comando').parentElement).toHaveTextContent(
      'systemctl stop sensor-agentd',
    );
  });

  it('detail: a §18 intent shows the category, the operation and the verified device signature', async () => {
    const intent = alertFixture(24, {
      title: 'Adulteração do agente: arquivos do agente adulterados por uid 0',
      severity: 'high',
      policy_id: 'SENSOR-TAMPER-FILE',
      category: 'agent_tamper',
      summary: {
        authorized: 'false',
        authorized_by: 'none',
        tamper_category: 'file',
        tamper_operation: 'chmod',
        tamper_target: '/opt/sensor-spl/bin',
        tamper_via: 'exec',
        requested_by_uid: '0',
        requested_by_loginuid: '1000',
        requested_by_exe: '/usr/bin/chmod',
        requested_by_session: '3',
        requested_by_tty: 'pts/2',
        rule_id: 'SENSOR-TAMPER-FILE',
        device_signature: 'verified',
      },
    });
    const hostOnly = alertFixture(25, {
      title: 'Parada autorizada localmente (não verificada pela plataforma): agentd',
      severity: 'medium',
      policy_id: 'SENSOR-STOPPING',
      category: 'agent_tamper',
      summary: {
        authorized: 'true',
        authorized_by: 'installer',
        authorization: 'update',
        authorization_check: 'unverified',
        component: 'agentd',
        device_signature: 'invalid',
      },
    });
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a24', () => json(200, detail(intent))],
      ['GET', '/api/alerts/a25', () => json(200, detail(hostOnly))],
    ]);
    renderApp('/alerts/a24');
    let card = await screen.findByRole('region', { name: 'Adulteração do agente' });
    expect(within(card).getByText('Assinatura do dispositivo verificada')).toBeInTheDocument();
    expect(within(card).getByText('Categoria').parentElement).toHaveTextContent('Arquivos do agente');
    expect(within(card).getByText('Operação').parentElement).toHaveTextContent('chmod');
    expect(within(card).getByText('Quem pediu: UID de login (loginuid)').parentElement).toHaveTextContent('1000');
    expect(within(card).getByText('Regra').parentElement).toHaveTextContent('SENSOR-TAMPER-FILE');
    expect(within(card).getByText('Quem pediu: Sessão').parentElement).toHaveTextContent('3');
    expect(within(card).getByText('Quem pediu: Terminal (TTY)').parentElement).toHaveTextContent('pts/2');
    cleanup();
    renderApp('/alerts/a25');
    card = await screen.findByRole('region', { name: 'Adulteração do agente' });
    expect(within(card).getByText('autorizada só no host')).toBeInTheDocument();
    expect(within(card).getByText('Base no host').parentElement).toHaveTextContent('o root do host pode forjar');
    expect(within(card).getByText('Conferência da plataforma').parentElement).toHaveTextContent(
      'Autorizada localmente (não verificável pela plataforma)',
    );
    expect(within(card).getByText('Assinatura inválida (alerta alterado ou forjado)')).toBeInTheDocument();
  });

  it('detail: SENSOR-SILENCED shows the silence and what the agent reported when it came back', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a22', () => json(200, detail(silenced))]]);
    renderApp('/alerts/a22');
    const card = await screen.findByRole('region', { name: 'Adulteração do agente' });
    expect(within(card).getByText('Classe do dispositivo').parentElement).toHaveTextContent('Servidor');
    expect(within(card).getByText('Limite de silêncio').parentElement).toHaveTextContent('10 min');
    expect(within(card).getByText('Duração do silêncio').parentElement).toHaveTextContent('42 min');
    expect(within(card).getByText('Resultado').parentElement).toHaveTextContent('Voltou e relatou adulteração do agente');
    const table = within(card).getByRole('table', { name: 'O que o agente relatou ao voltar' });
    expect(within(table).getByRole('link', { name: /Parada não autorizada do agente/ })).toHaveAttribute('href', '/alerts/a21');
    expect(within(table).getByText('indício de adulteração')).toBeInTheDocument();
    expect(within(table).getByText('não autorizada')).toBeInTheDocument();
  });

  it('detail: an authorized stop is shown as authorized; other alerts get no card', async () => {
    const authorized = alertFixture(23, {
      title: 'Parada autorizada do agente: sensor-ebpf',
      severity: 'informational',
      policy_id: 'SENSOR-STOPPING',
      category: 'agent_tamper',
      summary: { authorized: 'true', component: 'sensor-ebpf' },
    });
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a23', () => json(200, detail(authorized))],
      ['GET', '/api/alerts/a1', () => json(200, detail(alertFixture(1)))],
    ]);
    renderApp('/alerts/a23');
    const card = await screen.findByRole('region', { name: 'Adulteração do agente' });
    expect(within(card).getByText('autorizada')).toBeInTheDocument();
    cleanup();
    renderApp('/alerts/a1');
    expect(await screen.findByRole('heading', { name: alertFixture(1).title, level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Adulteração do agente' })).not.toBeInTheDocument();
  });

  it('list: tamper alerts carry the category badge and the requester; the category facet filters', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', () => json(200, { items: [unauthorizedStop, alertFixture(1)], next_cursor: null })],
      [
        'GET',
        '/api/alerts/facets',
        () =>
          json(200, {
            total: 2,
            facets: {
              severity: [],
              status: [],
              source: [],
              mitre: [],
              device: [],
              policy: [],
              category: [{ value: 'agent_tamper', count: 1 }],
            },
            histogram: { bucket: 'day', from: '2026-11-01T00:00:00Z', to: '2026-11-06T00:00:00Z', items: [] },
          }),
      ],
    ]);
    renderApp('/alerts');
    const row = (await screen.findByRole('link', { name: 'Parada não autorizada do agente: sensor-agentd por root' })).closest('tr');
    expect(row).not.toBeNull();
    const cells = within(row as HTMLElement);
    expect(cells.getByText('Adulteração do agente')).toBeInTheDocument();
    expect(cells.getByText('não autorizada')).toBeInTheDocument();
    expect(cells.getByText(/root · sensor-agentd/)).toBeInTheDocument();
    // one colour channel per row: the category and the authorization are not red badges
    expect(cells.getByText('Adulteração do agente')).toHaveClass('badge-neutral');
    expect(cells.getByText('não autorizada')).toHaveClass('badge-warning');
    const other = screen.getByRole('link', { name: alertFixture(1).title }).closest('tr') as HTMLElement;
    expect(within(other).queryByText('Adulteração do agente')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /^Filtros/ }));
    const facet = screen.getByRole('region', { name: 'Categoria' });
    await user.click(within(facet).getByRole('checkbox', { name: /Adulteração do agente/ }));
    await screen.findByText('Categoria: Adulteração do agente');
    const last = mock.calls.filter((c) => c.path === '/api/alerts').pop();
    expect(last?.query.get('category')).toBe('agent_tamper');
  });
});
