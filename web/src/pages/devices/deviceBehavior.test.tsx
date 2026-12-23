import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { BehaviorObservation, DeviceBehavior } from '../../api/behavior';
import { roleHint } from '../../components/RoleGate';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const LINUX = deviceFixture({ os: 'linux', hostname: 'web-01' } as object);

function observation(overrides: Partial<BehaviorObservation> = {}): BehaviorObservation {
  return {
    observed_at: '2026-11-16T12:00:01Z',
    event_id: 'e'.repeat(64),
    device_id: 'd1',
    detection_id: 'bhv-00112233445566ff',
    rule_id: 'OEDR-BHV-0002',
    rule_version: 1,
    rule_title: 'Arquivo baixado e executado',
    severity: 'high',
    confidence: 'medium',
    mitre: ['T1105', 'T1222.002'],
    mitre_primary: 'T1105',
    mitre_tactics: ['TA0011'],
    mode: 'shadow',
    action: 'observed',
    scope: 'host',
    first_ts: '2026-11-16T12:00:00.100000000Z',
    last_ts: '2026-11-16T12:00:00.500000000Z',
    pack: 'builtin:0123456789ab',
    path: '/tmp/x',
    process_guid: '1a2b3c4d:4244:90031',
    parent_guid: '',
    chain: {
      v: 1,
      truncated: false,
      steps_total: 3,
      steps: [
        { n: 1, step: 'download', kind: 'file_write', seq: 1, ts: '2026-11-16T12:00:00.100000000Z', pid: 4242, count: 1, evidence: { image: '/usr/bin/curl', path: '/tmp/x' } },
        { n: 2, step: 'chmod', kind: 'file_chmod', seq: 2, ts: '2026-11-16T12:00:00.300000000Z', pid: 4243, count: 1, evidence: { mode: '755' } },
        { n: 3, step: 'exec', kind: 'process_start', seq: 3, ts: '2026-11-16T12:00:00.500000000Z', pid: 4244, count: 1, evidence: { cmdline: '/tmp/x --token=***' } },
      ],
    },
    chain_rejected: '',
    ...overrides,
  };
}

function page(overrides: Partial<DeviceBehavior> = {}): DeviceBehavior {
  return {
    notice: 'Modo sombra: só observação.',
    days: 7,
    since: '2026-11-09T12:00:00Z',
    until: '2026-11-16T12:00:00Z',
    engine: { mode: 'shadow', policyMode: 'shadow', pack: 'builtin:3f1a9c0e77b2', rulesLoaded: '13', rulesDisabled: '1', observations: '7', observationsDropped: '0' },
    available: true,
    counts: [
      {
        rule_id: 'OEDR-BHV-0002',
        rule_title: 'Arquivo baixado e executado',
        rule_version: 1,
        severity: 'high',
        confidence: 'medium',
        mitre_primary: 'T1105',
        observations: 2,
        devices: 1,
        first_seen: '2026-11-16T11:00:00Z',
        last_seen: '2026-11-16T12:00:01Z',
      },
    ],
    items: [
      observation(),
      observation({ detection_id: 'bhv-0000000000000001', rule_id: 'OEDR-BHV-0008', severity: 'info', confidence: 'low', chain: null, chain_rejected: 'chain needs 1 to 16 steps' }),
    ],
    ...overrides,
  };
}

const timeline = ['GET', '/api/devices/d1/timeline', () => json(200, { buckets: [], available: true })] as const;

describe('Dispositivo: motor comportamental (modo sombra)', () => {
  it('shows the AI agent instance of a mark_origin observation, its lineage and the containment entry (fictitious data)', async () => {
    installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/devices/d1', () => json(200, LINUX)],
      [...timeline],
      [
        'GET',
        '/api/devices/d1/behavior',
        () =>
          json(
            200,
            page({
              items: [
                observation({
                  scope: 'mark_origin',
                  ai_instance: '1a2b3c4d:4200:90000',
                  chain: {
                    v: 1,
                    truncated: false,
                    steps_total: 1,
                    steps: [{ n: 1, step: 'egress', kind: 'net_connect', seq: 1, ts: '2026-12-20T12:00:00.100000000Z', pid: 4244, process_guid: '1a2b3c4d:4244:90031', count: 1 }],
                  },
                }),
              ],
            }),
          ),
      ],
    ]);
    renderApp('/devices/d1?tab=events');
    expect(await screen.findByText(/Instância de agente de IA · PID 4200/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Conter a instância…' })).toBeInTheDocument();
    expect(screen.getByText(/por instância do agente de IA/)).toBeInTheDocument();
    const lineage = screen.getByRole('figure', { name: 'Instância de agente de IA desta detecção', hidden: true }) // inside the closed <details> of the chain;
    expect(lineage).toHaveTextContent('Raiz da instância PID 4200');
    expect(lineage).toHaveTextContent('herdou a marca');
    expect(lineage).toHaveTextContent('PID 4244');
    expect(lineage).toHaveTextContent('Confiança da regra: Média');
  });

  it('shows the shadow notice, the engine health, the count per rule and the chain step by step', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, LINUX)],
      [...timeline],
      ['GET', '/api/devices/d1/behavior', () => json(200, page())],
    ]);
    renderApp('/devices/d1?tab=events');
    expect(await screen.findByRole('heading', { name: 'Motor comportamental (modo sombra)' })).toBeInTheDocument();
    expect(await screen.findByText(/Modo sombra: só observação\./)).toBeInTheDocument();
    expect(screen.getByText(/nenhuma detecção, caso ou incidente foi aberto/)).toBeInTheDocument();
    // O aviso fica fora do Loadable e aparece antes da resposta: espere o estado do motor.
    expect(await screen.findByText('builtin:3f1a9c0e77b2')).toBeInTheDocument();
    expect(screen.getByText('13 / 1')).toBeInTheDocument();
    const counts = screen.getByRole('table', { name: 'Observações por regra no período' });
    expect(within(counts).getByText('OEDR-BHV-0002')).toBeInTheDocument();
    expect(within(counts).getByText('2')).toBeInTheDocument();
    expect(screen.getAllByText('Arquivo baixado e executado').length).toBeGreaterThan(1);
    expect(screen.getByText('confiança Média')).toBeInTheDocument();
    expect(screen.getByText('confiança Baixa')).toBeInTheDocument();
    expect(screen.getAllByText(/^T1105/)).toHaveLength(2);
    expect(screen.getAllByText('TA0011')).toHaveLength(2);
    const steps = screen.getByRole('list', { name: 'Cadeia passo a passo' });
    expect(within(steps).getAllByRole('listitem')).toHaveLength(3);
    expect(within(steps).getByText('Arquivo escrito')).toBeInTheDocument();
    expect(within(steps).getByText('Permissão alterada')).toBeInTheDocument();
    expect(within(steps).getByText('/tmp/x --token=***')).toBeInTheDocument();
    expect(screen.getByText(/Cadeia descartada pela plataforma \(chain needs 1 to 16 steps\)/)).toBeInTheDocument();

    // a rule of the count filters the list; the period is a query parameter
    await user.click(within(counts).getByRole('button', { name: 'OEDR-BHV-0002' }));
    expect(mock.to('GET', '/api/devices/d1/behavior').at(-1)?.query.get('rule_id')).toBe('OEDR-BHV-0002');
    await user.selectOptions(screen.getByLabelText('Período das observações'), '30');
    expect(mock.to('GET', '/api/devices/d1/behavior').at(-1)?.query.get('days')).toBe('30');
  });

  it('shows the v2, channel and v3 response attributes, and the version the platform sends', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, LINUX)],
      [...timeline],
      [
        'GET',
        '/api/devices/d1/behavior',
        () =>
          json(
            200,
            page({
              engine: {
                mode: 'shadow',
                policyMode: 'shadow',
                policyVersion: '3',
                rulesAlert: '1',
                rulesOverrideStale: '0',
                packSource: 'channel',
                packSequence: '7',
                packWeights: '0123456789ab',
                packSwaps: '2',
                packRefused: '1',
                packFallbacks: '0',
                packError: 'below_floor',
                responseLatch: 'on',
                responseDryRun: 'true',
                responseBreaker: 'closed',
                responseMaxPerMin: '5',
                responseRulesPermitted: '1',
                responseProposed: '4',
                responseRefused: '1',
                responseRefusedBy: 'reused=1',
                responseDryRunActions: '3',
                responseExecuted: '0',
                responseBreakerTrips: '0',
                sourceEventsFiltered: '0',
                sourceEventsDropped: '0',
              },
              policy_versions: [1, 2, 3],
              policy_version_sent: 3,
              response_refused_by: { reused: 1 },
            }),
          ),
      ],
    ]);
    renderApp('/devices/d1?tab=events');
    expect(await screen.findByText('Trava ligada · dry-run (só registra) · disjuntor fechado')).toBeInTheDocument();
    expect(screen.getByText('v3')).toBeInTheDocument();
    expect(screen.getByText('1, 2, 3 (recebe a v3)')).toBeInTheDocument();
    expect(screen.getByText('Canal de conteúdo assinado (sequência 7)')).toBeInTheDocument();
    expect(screen.getByText('below_floor')).toBeInTheDocument();
    expect(screen.getByText('0123456789ab')).toBeInTheDocument();
    expect(screen.getByText('Pesos das marcas')).toBeInTheDocument();
    expect(screen.getByText('4 / 1 / 3 / 0')).toBeInTheDocument();
    expect(screen.getByText('PID reaproveitado: 1')).toBeInTheDocument();
  });

  it('an older agent without the gate shows no response line, and one without v3 receives no response', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, LINUX)],
      [...timeline],
      ['GET', '/api/devices/d1/behavior', () => json(200, page({ policy_versions: [1, 2], policy_version_sent: 2 }))],
    ]);
    renderApp('/devices/d1?tab=events');
    expect(await screen.findByText('1, 2 (recebe a v2, sem resposta)')).toBeInTheDocument();
    expect(screen.queryByText(/^Trava (ligada|desligada)/)).not.toBeInTheDocument();
    expect(screen.queryByText('Pesos das marcas')).not.toBeInTheDocument(); // pacote sem pesos: linha omitida
  });

  it('says when the engine has not reported and when the data lake is down', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, LINUX)],
      [...timeline],
      ['GET', '/api/devices/d1/behavior', () => json(200, page({ engine: null, available: false, counts: [], items: [] }))],
    ]);
    renderApp('/devices/d1?tab=events');
    expect(await screen.findByText(/ainda não informou o estado do motor comportamental/)).toBeInTheDocument();
    expect(screen.getByText(/O Data Lake está indisponível agora/)).toBeInTheDocument();
    expect(screen.getByText('Nenhuma observação do motor comportamental no período.')).toBeInTheDocument();
  });

  it('asks for the analyst role and never calls the API for a viewer', async () => {
    const mock = installFetch([...sessionRoutes('viewer'), ['GET', '/api/devices/d1', () => json(200, LINUX)], [...timeline]]);
    renderApp('/devices/d1?tab=events');
    expect(await screen.findByRole('heading', { name: 'Motor comportamental (modo sombra)' })).toBeInTheDocument();
    expect(screen.getAllByText(roleHint('analyst')).length).toBeGreaterThan(0);
    expect(mock.to('GET', '/api/devices/d1/behavior')).toHaveLength(0);
  });
});
