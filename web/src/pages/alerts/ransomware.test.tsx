import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { RansomwareDetail } from '../../api/types';
import { alertFixture, deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { checkIpOrCidr } from '../policies/content';
import { detectionIdOf, stepResult } from './RansomwareCard';

function ransomware(over: Partial<RansomwareDetail> = {}): RansomwareDetail {
  return {
    detection_id: '4',
    group: '00000000000002bc',
    mode: 'block',
    algorithms: ['randomized', 'note'],
    processes: [
      { pid: 700, start: 7000, image: '/tmp/.x/locker' },
      { pid: 701, start: 7001, image: '/tmp/.x/<img src=x onerror=alert(1)>' },
    ],
    files: ['/home/ana/a.docx', '/home/ana/b.xlsx'],
    files_total: 9,
    remote_clients: ['10.1.2.3'],
    reason: '5 arquivos em 90 s',
    state: 'partially_rolled_back',
    containment: 'contained',
    recovery: 'partial',
    why: ['1 processo(s) encerrado(s) e nenhuma atividade do grupo depois.', 'Rollback restaurou 2 arquivo(s), com perdas ou falhas.'],
    response: {
      event_id: 'p-1',
      at: '2026-11-02T10:00:00Z',
      result: 'done',
      succeeded: true,
      rollback: true,
      killed: 1,
      restored: 2,
      removed: 1,
      conflicts: 1,
      unrecoverable: 1,
      restore_failed: 0,
      sessions_dropped: 0,
      kill_failed: ['701:vivo'],
      steps: [
        { step: 'restore', path: '/home/ana/a.docx', result: 'done' },
        { step: 'delete_created', path: '/home/ana/LEIA.txt', result: 'done' },
        { step: 'restore', path: '/home/ana/c.pdf', result: 'conflict:/home/ana/c.pdf.openedr-conflict' },
      ],
      warnings: ['b.xlsx sem cópia (maior que o teto)'],
      blocked_ips: ['10.1.2.3'],
      block_failed: [],
    },
    responses: [],
    ...over,
  };
}

function detail(rg: RansomwareDetail | null) {
  return {
    ...alertFixture(30, {
      source: 'av',
      title: 'Ransomware contido: OpenEDR.Ransom.Randomized',
      policy_id: 'openedr.ransomguard',
      mitre: ['T1486'],
      summary: { kind: 'ransomware_detected', rg_detection_id: rg?.detection_id ?? '' },
    }),
    notes: [],
    history: [],
    raw: {},
    context: null,
    ransomware: rg,
  };
}

const ACTION = (kind: string) => ({
  id: 'act-1',
  device_id: 'd1',
  app_id: 'AV',
  kind,
  state: 'queued',
  payload: { detectionId: 4 },
  reason: 'x',
  created_at: '2026-11-02T10:00:00Z',
});

describe('Alerta de ransomware (RansomGuard)', () => {
  it('says the containment failed, and why, when no process of the attack was killed (lab 2026-12-09)', async () => {
    const refused = Array.from({ length: 16 }, (_, i) => ({ pid: 10251 + i, reason: 'gone' }));
    const rg = ransomware({
      state: 'containment_failed',
      containment: 'failed',
      recovery: 'irreversible',
      why: [
        'Nenhum processo do ataque foi encerrado.',
        '16 processo(s) da lista de contenção já tinham saído (não eram o atacante ativo).',
      ],
      kills: [
        { event_id: 'k-1', at: '2026-12-09T02:24:15Z', action: 'kill-group', mode: 'enforce', killed: [], would_kill: [], refused, gone: 16, truncated: false, kernel_contained: [] },
        { event_id: 'k-2', at: '2026-12-09T02:24:16Z', action: 'kill-group', mode: 'enforce', killed: [10476], would_kill: [], refused: [], gone: 0, truncated: false, kernel_contained: [10476] },
      ],
      activity_count: 11000,
      system_destroyed: 1,
      response: { ...ransomware().response!, killed: 0, restored: 0, kill_failed: [], gone: 50, warnings: ['50 processo(s) da detecção já tinham saído antes da resposta (não contam como mortos)'] },
    });
    const body = detail(rg);
    body.title = 'Ransomware: contenção falhou: OpenEDR.Ransom.Note';
    body.summary = { ...body.summary, sensor_out_alert_id: 'a31', sensor_out_at: '2026-12-09T02:25:09Z' };
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a30', () => json(200, body)]]);
    renderApp('/alerts/a30');
    const state = await screen.findByRole('status', { name: 'Estado da contenção' });
    expect(within(state).getByText('Contenção falhou')).toBeInTheDocument();
    expect(within(state).getByText('Irreversível')).toBeInTheDocument();
    expect(within(state).getByText('Nenhum processo do ataque foi encerrado.')).toBeInTheDocument();
    expect(screen.queryByText('Contido')).toBeNull();
    const kills = screen.getByRole('table', { name: 'Encerramento pelo sensor' });
    expect(within(kills).getByText('nenhum')).toBeInTheDocument();
    expect(within(kills).getByText('16 já tinha saído')).toBeInTheDocument();
    expect(within(kills).getByText(/10476 \(contidos no kernel: 10476\)/)).toBeInTheDocument();
    expect(screen.getByText('Já tinham saído antes da resposta')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Ver o alerta' })).toHaveAttribute('href', '/alerts/a31');
    expect(screen.getByText(/O sensor ficou fora durante este incidente/)).toBeInTheDocument();
  });

  it('never shows an alert stored before the verification as contained', async () => {
    const legacy = ransomware({ state: 'rolled_back', containment: undefined, recovery: undefined, why: undefined });
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a30', () => json(200, detail(legacy))]]);
    renderApp('/alerts/a30');
    const state = await screen.findByRole('status', { name: 'Estado da contenção' });
    expect(within(state).getByText('Bloqueio pedido (contenção não verificada)')).toBeInTheDocument();
    expect(within(state).getByText(/anterior à verificação da contenção/)).toBeInTheDocument();
  });

  it('shows the group, the files and the rollback result as text', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a30', () => json(200, detail(ransomware()))],
    ]);
    renderApp('/alerts/a30');
    expect(await screen.findByRole('heading', { name: 'Ransomware contido: OpenEDR.Ransom.Randomized' })).toBeInTheDocument();
    const state = screen.getByRole('status', { name: 'Estado da contenção' });
    expect(within(state).getByText('Contido, revertido parcialmente')).toBeInTheDocument();
    expect(within(state).getByText('Revertido parcialmente')).toBeInTheDocument();
    expect(within(state).getByText('1 processo(s) encerrado(s) e nenhuma atividade do grupo depois.')).toBeInTheDocument();
    expect(screen.getByText('Conteúdo cifrado (aleatório)')).toBeInTheDocument();
    expect(screen.getByText('Nota de resgate')).toBeInTheDocument();

    const procs = screen.getByRole('table', { name: 'Processos do grupo de ataque' });
    const rows = within(procs).getAllByRole('row');
    expect(rows).toHaveLength(3);
    expect(within(rows[1]).getByText('/tmp/.x/locker')).toBeInTheDocument();
    // an agent value with markup is plain text, never an element
    expect(within(rows[2]).getByText('/tmp/.x/<img src=x onerror=alert(1)>')).toBeInTheDocument();
    expect(document.querySelector('img[src="x"]')).toBeNull();

    expect(screen.getByText('Arquivos afetados: 9 (mostrando 2)')).toBeInTheDocument();
    const steps = screen.getByRole('table', { name: 'Passos do rollback (até 16)' });
    expect(within(steps).getAllByRole('row')).toHaveLength(4);
    expect(within(steps).getByText('Remover arquivo criado pelo ataque')).toBeInTheDocument();
    expect(within(steps).getByText('Conflito: a versão atual foi mantida como /home/ana/c.pdf.openedr-conflict')).toBeInTheDocument();
    const result = screen.getByRole('region', { name: 'Resultado do rollback' });
    expect(within(result).getByText('Concluído')).toBeInTheDocument();
    expect(within(result).getByText('701:vivo')).toBeInTheDocument();
    expect(within(result).getByText('b.xlsx sem cópia (maior que o teto)')).toBeInTheDocument();
    // an analyst sees why the buttons are not there
    expect(screen.queryByRole('button', { name: 'Refazer rollback' })).toBeNull();
    expect(screen.getByText(/para refazer o rollback ou liberar a detecção/)).toBeInTheDocument();
  });

  it('Refazer rollback and Liberar send the signed AV actions with {detectionId} and a reason', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/alerts/a30', () => json(200, detail(ransomware({ response: null, state: 'contained' })))],
      ['GET', '/api/devices/d1', () => json(200, deviceFixture())],
      ['POST', '/api/devices/d1/actions', (call) => {
        const kind = (call.body as { kind: string }).kind;
        // releasing cannot be undone (A2): it waits for a second operator
        return json(201, { ...ACTION(kind), state: kind === 'RansomwareRelease' ? 'requested' : 'queued' });
      }],
    ]);
    renderApp('/alerts/a30');
    expect(await screen.findByText('Nenhum resultado de rollback recebido.')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Refazer rollback' }));
    let dialog = await screen.findByRole('dialog');
    const confirm = within(dialog).getByRole('button', { name: 'Refazer rollback' });
    expect(confirm).toBeDisabled(); // the reason is required
    await user.type(within(dialog).getByRole('textbox'), 'arquivos voltaram cifrados');
    await user.click(confirm);
    expect(await screen.findByText('Acompanhar a ação')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Liberar' }));
    dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/Programas liberados/)).toBeInTheDocument();
    expect(within(dialog).getByText(/Regra dos quatro olhos/)).toBeInTheDocument();
    await user.type(within(dialog).getByRole('textbox'), 'falso positivo: backup cifrado');
    await user.click(within(dialog).getByRole('button', { name: 'Liberar' }));

    await screen.findByText('Acompanhar a ação');
    expect(await screen.findByText(/Regra dos quatro olhos/)).toBeInTheDocument();
    const posts = mock.to('POST', '/api/devices/d1/actions');
    expect(posts.map((c) => c.body)).toEqual([
      { app_id: 'AV', kind: 'RansomwareRollback', payload: { detectionId: 4 }, reason: 'arquivos voltaram cifrados' },
      { app_id: 'AV', kind: 'RansomwareRelease', payload: { detectionId: 4 }, reason: 'falso positivo: backup cifrado' },
    ]);
  });

  it('never sends an id that is not an exact positive integer', async () => {
    expect(detectionIdOf(ransomware({ detection_id: '4' }))).toBe(4);
    for (const bad of ['', '0', '-1', '4.0', '1e3', '9007199254740993', ' 4']) {
      expect(detectionIdOf(ransomware({ detection_id: bad }))).toBeNull();
    }
    installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/alerts/a30', () => json(200, detail(ransomware({ detection_id: '' })))],
      ['GET', '/api/devices/d1', () => json(200, deviceFixture())],
    ]);
    renderApp('/alerts/a30');
    expect(await screen.findByRole('button', { name: 'Refazer rollback' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Liberar' })).toBeDisabled();
  });

  it('helpers: step outcomes and IP/CIDR entries', () => {
    expect(stepResult('done')).toBe('Feito');
    expect(stepResult('failed:EACCES: sem permissão')).toBe('Falhou: EACCES: sem permissão');
    for (const ok of ['10.0.0.0/8', '192.168.1.10', '::1', 'fd00::/8', '2001:db8::1/128', '::ffff:10.0.0.1']) {
      expect(checkIpOrCidr(ok)).toBeNull();
    }
    for (const bad of ['intranet', '10.0.0.0/33', '256.1.1.1', '10.0.0/8', '1::2::3', 'fd00::/129', '10.0.0.1/8/1', '10.0.0.1/+8']) {
      expect(checkIpOrCidr(bad)).not.toBeNull();
    }
  });
});
