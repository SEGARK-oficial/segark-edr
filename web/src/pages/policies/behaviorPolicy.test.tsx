import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { PromotionPreview, PromotionRule, ResponseStatus } from '../../api/behaviorPolicy';
import type { PolicyContent, PolicyDetail } from '../../api/policies';
import { apiError, installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { RECOMMENDED, detail, typesFixture, version } from '../../test/policyFixtures';
import { renderApp } from '../../test/render';
import { RISK_PHRASE, riskyResponseChanges } from './BehaviorResponse';

const SHA = 'a'.repeat(64);
const REPORT = JSON.stringify({ formato: 1, tipo: 'medicao-sombra', regras: [] });

function withBehavior(behavior: Record<string, unknown>): PolicyDetail {
  const content = JSON.parse(JSON.stringify(RECOMMENDED.threat_protection)) as PolicyContent;
  content.behavior = behavior;
  return detail('threat_protection', {
    versions: [version(1, { state: 'published', content, published_at: '2026-11-01T10:00:00Z' })],
  });
}

function routes(policy: PolicyDetail, extra: Route[] = [], secondApproval = false): Route[] {
  return [
    ['GET', `/api/policies/${policy.id}`, () => json(200, policy)],
    ['GET', '/api/policy-types', () => json(200, typesFixture())],
    ['GET', '/api/policy-settings', () => json(200, { require_second_approval: secondApproval, updated_by: null, updated_at: null })],
    ...extra,
  ];
}

function rule(overrides: Partial<PromotionRule> = {}): PromotionRule {
  return {
    id: 'OEDR-BHV-0101',
    title: 'Arquivo baixado e executado',
    version: 1,
    status: 'experimental',
    severity: 'high',
    confidence: 'medium',
    techniques: ['T1105'],
    observations: 0,
    distinct_hosts: 0,
    obs_per_host_day: 0,
    per_day: {},
    top_hosts: [],
    version_observed: null,
    top_processes: [],
    processes_sampled: false,
    laboratory: { executados: 2, detectados: 2, taxa: 1, execucoes: ['lab-1'] },
    review: { versao: 1, revisor: 'ana', data: '2026-11-10' },
    already_promoted: false,
    proposed: true,
    refusal_reasons: [],
    platform_version: 1,
    current: null,
    disabled: false,
    blockers: [],
    notes: [],
    acceptable: true,
    ...overrides,
  };
}

function preview(overrides: Partial<PromotionPreview> = {}): PromotionPreview {
  return {
    sha256: SHA,
    format: 1,
    origin: 'arquivo',
    platform: 'linux',
    window: { desde: '2026-11-10T00:00:00Z', ate: '2026-11-17T00:00:00Z', dias: 7 },
    reference_pack: 'builtin:3f1a9c0e77b2',
    complete: true,
    hosts: { selecionados: 12, saudaveis_em_sombra: 11, host_dias: 77 },
    criteria: {},
    global_refusals: [],
    proposed: ['OEDR-BHV-0101', 'OEDR-BHV-0102', 'OEDR-BHV-0104'],
    packs: { 'builtin:3f1a9c0e77b2': 3 },
    global_blockers: [],
    warnings: ['a medição terminou há 20 dias'],
    rules: [
      rule(),
      rule({ id: 'OEDR-BHV-0102', version: 2, platform_version: null, notes: ['sem observação recente da regra'] }),
      rule({
        id: 'OEDR-BHV-0104',
        platform_version: 3,
        blockers: ['a frota informa a regra na v3 (última observação) e a proposta é da v1'],
        acceptable: false,
      }),
      rule({
        id: 'OEDR-BHV-0103',
        proposed: false,
        acceptable: false,
        observations: 35,
        distinct_hosts: 6,
        obs_per_host_day: 0.5,
        refusal_reasons: ['observações/host/dia 0.5000 > 0.02'],
      }),
    ],
    base_version: 1,
    latest_version: 1,
    accepted: [],
    diff: [],
    content: null,
    risky_changes: [],
    ...overrides,
  };
}

describe('Política: promoção de regras a alerta', () => {
  it('validates the proposal, shows the evidence, asks a reason for a rule left out, shows the diff and saves only on confirmation', async () => {
    const user = userEvent.setup();
    const policy = withBehavior({ v: 1, mode: 'shadow', disabled_rules: [] });
    const created = {
      ...version(2, { content: {} }),
      promotion: { sha256: SHA, accepted: ['OEDR-BHV-0101'], refused: ['OEDR-BHV-0102'], diff: [] },
    };
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [
        [
          'POST',
          '/api/policies/p1/behavior/promotion/preview',
          (c) => {
            const accepted = (c.body as { accepted: string[] }).accepted;
            return json(
              200,
              accepted.length
                ? preview({
                    accepted,
                    diff: [{ rule: 'OEDR-BHV-0101', before: null, after: { mode: 'alert', version: 1 } }],
                    content: {},
                  })
                : preview(),
            );
          },
        ],
        ['POST', '/api/policies/p1/behavior/promotion', () => json(201, created)],
        ['POST', '/api/policies/p1/versions/2/publish', () => json(200, { ...created, state: 'published', approval_required: false, devices_changed: 3 })],
      ]),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: 'Promoção a alerta' }));
    await user.click(screen.getByLabelText('Conteúdo do sombra.json'));
    await user.paste(REPORT);
    await user.click(screen.getByRole('button', { name: 'Validar proposta' }));
    expect(mock.to('POST', '/api/policies/p1/behavior/promotion/preview')[0].body).toEqual({ report: REPORT, accepted: [] });

    const table = await screen.findByRole('table', { name: 'Regras propostas' });
    expect(screen.getByText(`Proposta SHA-256 ${SHA}`)).toBeInTheDocument();
    expect(screen.getByText('a medição terminou há 20 dias')).toBeInTheDocument();
    expect(within(table).getAllByText('2/2 detectados')).toHaveLength(3);
    expect(within(table).getByText('v2 · frota: sem observação')).toBeInTheDocument();
    // a rule the fleet reports in another version is blocked and cannot be ticked
    const blocked = screen.getByRole('checkbox', { name: 'Aceitar OEDR-BHV-0104 v1' });
    expect(blocked).toBeDisabled();
    expect(within(table).getByText(/a frota informa a regra na v3/)).toBeInTheDocument();
    // the rules the measurement keeps in shadow, with the reason
    expect(screen.getByRole('list', { name: 'Regras que ficam em sombra' })).toHaveTextContent('observações/host/dia 0.5000 > 0.02');

    // leave one proposed rule out: a reason is required before saving
    await user.click(screen.getByRole('checkbox', { name: 'Aceitar OEDR-BHV-0102 v2' }));
    await user.click(screen.getByRole('button', { name: 'Ver a diferença da nova versão' }));
    expect(mock.to('POST', '/api/policies/p1/behavior/promotion/preview')[1].body).toEqual({ report: REPORT, accepted: ['OEDR-BHV-0101'] });
    const diff = await screen.findByRole('table', { name: 'Diferença da nova versão' });
    expect(within(diff).getByText('modo do motor (sem ajuste)')).toBeInTheDocument();
    expect(within(diff).getByText('alerta na v1')).toBeInTheDocument();
    const create = screen.getByRole('button', { name: 'Criar a nova versão' });
    expect(create).toBeDisabled();
    await user.type(screen.getByLabelText('Motivo da recusa de OEDR-BHV-0102'), 'esperar a revisão');
    expect(create).toBeEnabled();

    await user.click(create);
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/Em alerta: OEDR-BHV-0101/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/policies/p1/behavior/promotion')).toHaveLength(0);
    await user.click(within(dialog).getByRole('button', { name: 'Criar versão' }));
    const apply = mock.to('POST', '/api/policies/p1/behavior/promotion')[0].body as Record<string, unknown>;
    expect(apply).toMatchObject({
      report: REPORT,
      sha256: SHA,
      base_version: 1,
      accepted: ['OEDR-BHV-0101'],
      refusals: { 'OEDR-BHV-0102': 'esperar a revisão' },
      confirm: true,
    });

    // publishing is a second, confirmed step
    expect(mock.to('POST', '/api/policies/p1/versions/2/publish')).toHaveLength(0);
    await user.click(await screen.findByRole('button', { name: 'Publicar a v2' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Publicar' }));
    expect(mock.to('POST', '/api/policies/p1/versions/2/publish')).toHaveLength(1);
  });

  it('generates the proposal from the shadow, with the attached files, and reviews it like an imported one', async () => {
    const user = userEvent.setup();
    const policy = withBehavior({ v: 1, mode: 'shadow', disabled_rules: [] });
    const generated = JSON.stringify({ formato: 1, tipo: 'medicao-sombra', origem: { gerador: 'plataforma' }, regras: [] });
    const created = {
      ...version(2, { content: {} }),
      promotion: { sha256: SHA, accepted: ['OEDR-BHV-0101', 'OEDR-BHV-0102'], refused: [], diff: [] },
    };
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [
        [
          'POST',
          '/api/policies/p1/behavior/promotion/generate',
          () =>
            json(200, {
              report: generated,
              sha256: SHA,
              window: { desde: '2026-11-12T00:00:00Z', ate: '2026-11-19T00:00:00Z', dias: 7 },
              hosts: { selecionados: 12, saudaveis_em_sombra: 11, host_dias: 77 },
              complete: true,
              global_refusals: [],
              proposed: ['OEDR-BHV-0101', 'OEDR-BHV-0102', 'OEDR-BHV-0104'],
            }),
        ],
        [
          'POST',
          '/api/policies/p1/behavior/promotion/preview',
          (c) => {
            const accepted = (c.body as { accepted: string[] }).accepted;
            return json(200, preview({ origin: 'plataforma', accepted, content: accepted.length ? {} : null }));
          },
        ],
        ['POST', '/api/policies/p1/behavior/promotion', () => json(201, created)],
      ]),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: 'Promoção a alerta' }));
    const section = screen.getByRole('region', { name: 'Revisar regras em observação' });
    await user.selectOptions(within(section).getByLabelText('Plataforma medida'), 'linux');
    const daysInput = within(section).getByLabelText('Janela (dias, 1–90)');
    await user.clear(daysInput);
    await user.type(daysInput, '14');
    const labRun = '{"formato":1,"tipo":"medicao-laboratorio-art"}';
    const reviews = '{"formato":1,"regras":{}}';
    await user.upload(
      within(section).getByLabelText('Resultados do laboratório (opcional)'),
      new File([labRun], 'resultados.json', { type: 'application/json' }),
    );
    await user.upload(
      within(section).getByLabelText('Revisões das regras experimentais (opcional)'),
      new File([reviews], 'revisadas.json', { type: 'application/json' }),
    );
    expect(within(section).getByText('Lidos: resultados.json')).toBeInTheDocument();
    await user.click(within(section).getByRole('button', { name: 'Gerar proposta' }));

    // the report the platform generated is the one validated (same preview as an imported file)
    expect(mock.to('POST', '/api/policies/p1/behavior/promotion/generate')[0].body).toEqual({
      platform: 'linux',
      days: 14,
      laboratory: [labRun],
      reviews,
    });
    await screen.findByRole('table', { name: 'Regras propostas' });
    expect(mock.to('POST', '/api/policies/p1/behavior/promotion/preview')[0].body).toEqual({ report: generated, accepted: [] });
    expect(screen.getByText('gerada pela plataforma')).toBeInTheDocument();
    expect(screen.getByLabelText('Conteúdo do sombra.json')).toHaveValue(generated);

    // the same diff and confirmation: the apply carries the generated report and its hash
    await user.click(screen.getByRole('button', { name: 'Ver a diferença da nova versão' }));
    await user.click(await screen.findByRole('button', { name: 'Criar a nova versão' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Criar versão' }));
    expect(mock.to('POST', '/api/policies/p1/behavior/promotion')[0].body).toMatchObject({
      report: generated,
      sha256: SHA,
      accepted: ['OEDR-BHV-0101', 'OEDR-BHV-0102'],
      confirm: true,
    });
  });

  it('says why the platform could not generate the proposal, and the file import stays available', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(withBehavior({ v: 1, mode: 'shadow' }), [
        [
          'POST',
          '/api/policies/p1/behavior/promotion/generate',
          () => apiError(400, 'invalid_input', 'resultados do laboratório #1: não é um resultados.json do laboratório'),
        ],
        ['POST', '/api/policies/p1/behavior/promotion/preview', () => json(200, preview())],
      ]),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: 'Promoção a alerta' }));
    await user.click(screen.getByRole('button', { name: 'Gerar proposta' }));
    expect(await screen.findByText(/não é um resultados.json do laboratório/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/policies/p1/behavior/promotion/generate')[0].body).toEqual({
      platform: 'linux',
      days: 7,
      laboratory: [],
    });
    expect(mock.to('POST', '/api/policies/p1/behavior/promotion/preview')).toHaveLength(0);
    await user.click(screen.getByLabelText('Conteúdo do sombra.json'));
    await user.paste(REPORT);
    await user.click(screen.getByRole('button', { name: 'Validar proposta' }));
    await screen.findByRole('table', { name: 'Regras propostas' });
    expect(screen.getByText('sombra.json importado')).toBeInTheDocument();
  });

  it('shows why the server refuses a proposal', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('admin'),
      ...routes(withBehavior({ v: 1, mode: 'shadow' }), [
        ['POST', '/api/policies/p1/behavior/promotion/preview', () => apiError(400, 'invalid_proposal', 'isto é a proposta-politica-behavior.json, sem evidência')],
      ]),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: 'Promoção a alerta' }));
    await user.click(screen.getByLabelText('Conteúdo do sombra.json'));
    await user.paste('{"v":2,"mode":"shadow"}');
    await user.click(screen.getByRole('button', { name: 'Validar proposta' }));
    expect(await screen.findByText(/sem evidência/)).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'Regras propostas' })).not.toBeInTheDocument();
  });

  it('is only in a threat protection policy and only administrators import', async () => {
    installFetch([...sessionRoutes('admin'), ...routes(detail('exclusions'))]);
    renderApp('/policies/p1');
    expect(await screen.findByRole('tab', { name: 'Histórico de versões' })).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'Promoção a alerta' })).not.toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'Resposta automática' })).not.toBeInTheDocument();
  });
});

function status(overrides: Partial<ResponseStatus> = {}): ResponseStatus {
  return {
    published_version: 1,
    mode: 'shadow',
    latch: { enabled: false, dry_run: true, max_per_min: 5 },
    promoted: { 'OEDR-BHV-0101': 1 },
    permitted: {},
    actions: ['kill_process'],
    max_per_min_limit: 60,
    devices: [
      {
        device_id: 'd1',
        hostname: 'web-01',
        os: 'linux',
        last_status_at: '2026-11-18T10:00:00Z',
        policy_versions: [1, 2, 3],
        policy_version_sent: 3,
        receives_response: true,
        reports_gate: true,
        engine: {
          responseLatch: 'on',
          responseDryRun: 'true',
          responseBreaker: 'closed',
          responseProposed: '4',
          responseRefused: '1',
          responseDryRunActions: '3',
          responseExecuted: '0',
        },
        refused_by: { no_executor: 1 },
      },
      {
        device_id: 'd2',
        hostname: 'db-01',
        os: 'linux',
        last_status_at: null,
        policy_versions: [1, 2],
        policy_version_sent: 2,
        receives_response: false,
        reports_gate: false,
        engine: {},
        refused_by: {},
      },
    ],
    total: 2,
    truncated: false,
    totals: { proposed: 4, refused: 1, dry_run: 3, executed: 0 },
    refused_by: { no_executor: 1 },
    ...overrides,
  };
}

describe('Política: resposta automática', () => {
  it('warns about the risk, asks a typed confirmation for a risky change and publishes as a second step', async () => {
    const user = userEvent.setup();
    const policy = withBehavior({ v: 2, mode: 'shadow', disabled_rules: [], rules: { 'OEDR-BHV-0101': { mode: 'alert', version: 1 } } });
    const risky = [{ path: ['behavior', 'response', 'enabled'], label: 'trava ligada', before: false, after: true }];
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(
        policy,
        [
          ['GET', '/api/policies/p1/behavior/response', () => json(200, status())],
          ['POST', '/api/policies/p1/versions', () => json(201, version(2, { risky_changes: risky }))],
          ['POST', '/api/policies/p1/versions/2/publish', () => json(200, { ...version(2, { state: 'pending_approval' }), approval_required: true, devices_changed: 0 })],
        ],
        true,
      ),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: 'Resposta automática' }));
    const notice = screen.getByRole('note', { name: 'Risco da resposta automática' });
    expect(notice).toHaveTextContent(/encerrar um processo automaticamente/);
    expect(notice).toHaveTextContent(/dry-run/);
    expect(notice).toHaveTextContent('no_executor');

    // per device: the gate, the counters and the refusals by reason; an agent before v3 gets no response
    const devices = await screen.findByRole('table', { name: 'Resposta por dispositivo' });
    expect(within(devices).getByText('Trava ligada · dry-run · disjuntor fechado')).toBeInTheDocument();
    expect(within(devices).getByText('4 / 1 / 3 / 0')).toBeInTheDocument();
    expect(within(devices).getAllByText('sem executor: 1').length).toBeGreaterThan(0);
    expect(within(devices).getByText(/Não recebe a resposta \(o agente lê até a v2\)/)).toBeInTheDocument();

    await user.click(screen.getByRole('checkbox', { name: /Trava global ligada/ }));
    await user.click(screen.getByRole('checkbox', { name: 'Encerrar o processo (kill_process) em OEDR-BHV-0101 v1' }));
    expect(screen.getByText(/exigem confirmação digitada e a aprovação de outro administrador/).parentElement).toHaveTextContent(
      'Permitir kill_process à regra OEDR-BHV-0101 v1',
    );
    await user.type(screen.getByLabelText('Nota da versão'), 'Resposta em dry-run no piloto');
    await user.click(screen.getByRole('button', { name: 'Criar a nova versão' }));
    const dialog = await screen.findByRole('dialog');
    const confirm = within(dialog).getByRole('button', { name: 'Criar versão' });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByLabelText(/Para confirmar, digite/), RISK_PHRASE);
    expect(confirm).toBeEnabled();
    await user.click(confirm);
    const body = mock.to('POST', '/api/policies/p1/versions')[0].body as { content: PolicyContent; note: string };
    expect(body.note).toBe('Resposta em dry-run no piloto');
    expect(body.content.behavior).toMatchObject({
      mode: 'shadow',
      rules: { 'OEDR-BHV-0101': { mode: 'alert', version: 1, response: ['kill_process'] } },
      response: { enabled: true, dry_run: true, max_per_min: 5 },
    });
    // the rest of the published content goes along (the server overlays on the recommended, not on the last version)
    expect(body.content.flags).toEqual((RECOMMENDED.threat_protection as { flags: unknown }).flags);

    expect(mock.to('POST', '/api/policies/p1/versions/2/publish')).toHaveLength(0);
    await user.click(await screen.findByRole('button', { name: 'Publicar a v2' }));
    const publishDialog = await screen.findByRole('dialog');
    await user.type(within(publishDialog).getByLabelText(/Para confirmar, digite/), RISK_PHRASE);
    await user.click(within(publishDialog).getByRole('button', { name: 'Publicar' }));
    expect(mock.to('POST', '/api/policies/p1/versions/2/publish')).toHaveLength(1);
    expect(await screen.findByText(/aguarda a aprovação de outro administrador \(Histórico de versões\)/)).toBeInTheDocument();
  });

  it('offers no permission without a rule in alert and a safe change needs no typed confirmation', async () => {
    const user = userEvent.setup();
    const policy = withBehavior({ v: 3, mode: 'shadow', response: { enabled: true, dry_run: true, max_per_min: 5 } });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [
        ['GET', '/api/policies/p1/behavior/response', () => json(200, status({ promoted: {}, latch: { enabled: true, dry_run: true, max_per_min: 5 } }))],
        ['POST', '/api/policies/p1/versions', () => json(201, version(2))],
      ]),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: 'Resposta automática' }));
    expect(await screen.findByText(/Nenhuma regra está em alerta na versão em vigor/)).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: /Trava global ligada/ }));
    await user.type(screen.getByLabelText('Nota da versão'), 'desliga a trava');
    await user.click(screen.getByRole('button', { name: 'Criar a nova versão' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).queryByLabelText(/Para confirmar, digite/)).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Criar versão' }));
    expect((mock.to('POST', '/api/policies/p1/versions')[0].body as { content: PolicyContent }).content.behavior).toMatchObject({
      response: { enabled: false, dry_run: true, max_per_min: 5 },
    });
  });

  it('a viewer sees the notice and the settings read-only, without the per-device state', async () => {
    const user = userEvent.setup();
    const mock = installFetch([...sessionRoutes('viewer'), ...routes(withBehavior({ v: 1, mode: 'shadow' }))]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: 'Resposta automática' }));
    expect(screen.getByRole('note', { name: 'Risco da resposta automática' })).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: /Trava global ligada/ })).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Criar a nova versão' })).not.toBeInTheDocument();
    expect(mock.to('GET', '/api/policies/p1/behavior/response')).toHaveLength(0);
  });
});

describe('riskyResponseChanges', () => {
  const off = { enabled: false, dry_run: true, max_per_min: 5 };
  it('offers to end the AI agent only for a sequence rule, warns, and trusts the dry-run the device reports', async () => {
    const user = userEvent.setup();
    const policy = withBehavior({
      v: 4,
      mode: 'shadow',
      disabled_rules: [],
      rules: { 'OEDR-BHV-0101': { mode: 'alert', version: 1 }, 'OEDR-BHV-0422': { mode: 'alert', version: 2 } },
      response: { enabled: true, dry_run: false, max_per_min: 5 },
    });
    const [linux, old] = status().devices;
    const latch = { enabled: true, dry_run: false, max_per_min: 5 };
    installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [
        [
          'GET',
          '/api/policies/p1/behavior/response',
          () =>
            json(
              200,
              status({
                latch,
                actions: ['kill_process', 'contain_ai_instance'],
                contain_rules: ['OEDR-BHV-0422'],
                devices: [
                  { ...linux, hostname: 'win-01', os: 'windows', engine: { ...linux.engine, responseDryRun: 'true' } },
                  { ...linux, device_id: 'd3', hostname: 'web-02', engine: { responseLatch: 'on' }, containment_dropped: ['OEDR-BHV-0422'] },
                  old,
                ],
              }),
            ),
        ],
      ]),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: 'Resposta automática' }));
    const devices = await screen.findByRole('table', { name: 'Resposta por dispositivo' });
    expect(within(devices).getByText(/a política pede execução, mas este dispositivo só simula/)).toBeInTheDocument();
    expect(within(devices).getByText(/dry-run não informado/)).toBeInTheDocument();
    expect(within(devices).getByText(/Não encerra agentes de IA: .*OEDR-BHV-0422/)).toBeInTheDocument();
    // off by default, and only for the sequence rule
    const contain = await screen.findByRole('checkbox', { name: 'Encerrar o agente de IA que disparou a regra em OEDR-BHV-0422 v2' });
    expect(contain).not.toBeChecked();
    expect(screen.queryByRole('checkbox', { name: /Encerrar o agente de IA .* OEDR-BHV-0101/ })).toBeNull();
    await user.click(contain);
    expect(screen.getByText(/O agente de IA será encerrado de verdade/)).toBeInTheDocument();
    expect(screen.getByText(/exige confirmação digitada|exigem confirmação digitada/)).toBeInTheDocument();
  });

  it('mirrors the server: latch on, dry-run left and an action permitted; narrowing is never risky', () => {
    expect(riskyResponseChanges(off, { ...off, enabled: true }, {}, {}, {})).toHaveLength(1);
    expect(riskyResponseChanges(off, { ...off, enabled: true, dry_run: false }, {}, {}, {})).toHaveLength(2);
    expect(riskyResponseChanges(off, off, {}, { 'OEDR-BHV-0101': ['kill_process'] }, { 'OEDR-BHV-0101': 1 })).toEqual([
      'Permitir kill_process à regra OEDR-BHV-0101 v1',
    ]);
    const on = { enabled: true, dry_run: false, max_per_min: 5 };
    expect(riskyResponseChanges(on, off, { 'OEDR-BHV-0101': ['kill_process'] }, {}, {})).toEqual([]);
  });
});
