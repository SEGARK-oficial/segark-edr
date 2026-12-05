import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { alertFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

function caseDetail(overrides: Record<string, unknown> = {}) {
  return {
    id: 'c1',
    title: 'Campanha financeira',
    status: 'open',
    priority: 'high',
    assignee_id: null,
    assignee_name: null,
    created_at: '2026-11-12T22:13:02Z',
    updated_at: '2026-11-13T09:04:12Z',
    closed_at: null,
    classification: null,
    resolution: null,
    alerts: [],
    actions: [],
    events: [
      { id: 2, kind: 'unlinked_alert', at: '2026-11-13T09:04:12Z', actor: 'Marina', detail: { id: 'a9', title: 'Alerta 9' } },
      { id: 1, kind: 'created', at: '2026-11-12T22:13:02Z', actor: 'Marina', detail: { assignee: 'Marina' } },
    ],
    alert_total: 1,
    action_total: 0,
    events_truncated: false,
    note_total: 0,
    ...overrides,
  };
}

describe('Casos', () => {
  it('an automatic case says why each detection is in it and shows the root cause', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/cases/c1',
        () =>
          json(
            200,
            caseDetail({
              auto: true,
              events: [
                {
                  id: 2,
                  kind: 'auto_linked',
                  at: '2026-12-04T21:27:02Z',
                  actor: 'SEGARK (correlação automática)',
                  detail: {
                    alerts: [
                      { id: 'a1', title: 'Manipulacao via ld.so.preload', reasons: ['abriu o caso'] },
                      { id: 'a2', title: 'Adulteração do agente', reasons: ['mesmo processo ou linhagem', 'mesma sessão de login'] },
                    ],
                    total: 3,
                  },
                },
                {
                  id: 1,
                  kind: 'created',
                  at: '2026-12-04T21:27:02Z',
                  actor: 'SEGARK (correlação automática)',
                  detail: { auto: true, alert_id: 'a1', title: 'Manipulacao via ld.so.preload' },
                },
              ],
            }),
          ),
      ],
      ['GET', '/api/alerts', () => json(200, { items: [], next_cursor: null })],
      [
        'GET',
        '/api/cases/c1/origin',
        () =>
          json(200, {
            alert_id: 'a1',
            device_id: 'd1',
            hostname: 'ubuntu24',
            entry: { kind: 'remote_login', service: 'ssh', address: '195.178.110.228', user: 'root', at: '2026-12-04T21:25:18Z' },
            files: [],
            downloads: [],
            chain: [{ at: '2026-12-04T21:25:18Z', kind: 'login', text: 'Login SSH como root de 195.178.110.228' }],
            summary: 'Entrada por SSH como root a partir de 195.178.110.228 depois de 7 falhas de login (força bruta).',
            gaps: [],
          }),
      ],
    ]);
    renderApp('/cases/c1');
    expect(await screen.findByText('Caso aberto automaticamente')).toBeInTheDocument();
    expect(screen.getAllByText('Automático').length).toBeGreaterThan(0);
    expect(screen.getByText(/Adulteração do agente — mesmo processo ou linhagem, mesma sessão de login/)).toBeInTheDocument();
    expect(screen.getByText(/e mais 1/)).toBeInTheDocument();
    expect(
      await screen.findByText('Entrada por SSH como root a partir de 195.178.110.228 depois de 7 falhas de login (força bruta).'),
    ).toBeInTheDocument();
  });

  it('a detection opens beside the case, steps to the next one and closes without leaving the case', async () => {
    const user = userEvent.setup();
    const detail = (n: number) => ({ ...alertFixture(n), notes: [], history: [], raw: {} });
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/cases/c1', () => json(200, caseDetail({ alert_total: 2 }))],
      ['GET', '/api/alerts', () => json(200, { items: [alertFixture(1), alertFixture(2)], next_cursor: null })],
      ['GET', '/api/alerts/a1', () => json(200, detail(1))],
      ['GET', '/api/alerts/a2', () => json(200, detail(2))],
    ]);
    const { router } = renderApp('/cases/c1?tab=detections');
    const table = await screen.findByRole('table', { name: 'Detecções vinculadas' });
    await user.click(within(table).getByRole('link', { name: 'Alerta 1' }));
    const panel = await screen.findByRole('complementary', { name: 'Alerta 1' });
    expect(router.state.location.pathname).toBe('/cases/c1');
    expect(router.state.location.search).toContain('det=a1');
    expect(within(panel).getByRole('link', { name: 'Abrir página inteira' })).toHaveAttribute('href', '/alerts/a1');

    await user.click(within(panel).getByRole('button', { name: 'Próxima detecção (j)' }));
    expect(await screen.findByRole('complementary', { name: 'Alerta 2' })).toBeInTheDocument();

    await user.keyboard('{Escape}');
    await vi.waitFor(() => expect(screen.queryByRole('complementary', { name: 'Alerta 2' })).not.toBeInTheDocument());
    expect(router.state.location.pathname).toBe('/cases/c1');
    expect(screen.getByRole('table', { name: 'Detecções vinculadas' })).toBeInTheDocument();
  });

  it('the timeline opens a linked detection beside the case too', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/cases/c1', () => json(200, caseDetail())],
      ['GET', '/api/alerts/a9', () => json(200, { ...alertFixture(9), notes: [], history: [], raw: {} })],
    ]);
    const { router } = renderApp('/cases/c1');
    await user.click(await screen.findByRole('link', { name: 'Alerta 9' }));
    expect(await screen.findByRole('complementary', { name: 'Alerta 9' })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/cases/c1');
  });

  it('a detection linked by mistake is removed from an open case, after a confirmation', async () => {
    const user = userEvent.setup();
    let linked = [alertFixture(1)];
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/cases/c1', () => json(200, caseDetail())],
      ['GET', '/api/alerts', () => json(200, { items: linked, next_cursor: null })],
      [
        'DELETE',
        '/api/cases/c1/alerts/a1',
        () => {
          linked = [];
          return json(200, caseDetail({ alert_total: 0 }));
        },
      ],
    ]);
    renderApp('/cases/c1?tab=detections');
    const table = await screen.findByRole('table', { name: 'Detecções vinculadas' });
    await user.click(within(table).getByRole('button', { name: 'Desvincular' }));
    const confirm = await screen.findByRole('dialog', { name: 'Desvincular “Alerta 1” deste caso?' });
    expect(mock.to('DELETE', '/api/cases/c1/alerts/a1')).toHaveLength(0);
    await user.click(within(confirm).getByRole('button', { name: 'Desvincular' }));
    expect(await screen.findByText('Detecção desvinculada do caso.')).toBeInTheDocument();
    await vi.waitFor(() => expect(mock.to('DELETE', '/api/cases/c1/alerts/a1')).toHaveLength(1));
    expect(await screen.findByText('Vincule uma detecção a este caso a partir da fila.')).toBeInTheDocument();
  });

  it('reassigning a case: a click on a name chooses the person and the dialog button saves', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/cases/c1', () => json(200, caseDetail())],
      ['GET', '/api/alerts', () => json(200, { items: [], next_cursor: null })],
      [
        'GET',
        '/api/triage/assignees',
        () => json(200, { items: [{ id: 'u-marina', name: 'Marina Ribeiro' }, { id: 'u-joao', name: 'João Lima' }], next_offset: null }),
      ],
      ['PUT', '/api/cases/c1/assignee', () => json(200, caseDetail({ assignee_id: 'u-joao', assignee_name: 'João Lima' }))],
    ]);
    renderApp('/cases/c1');
    await user.click(await screen.findByRole('button', { name: 'Atribuir' }));
    const dialog = await screen.findByRole('dialog', { name: 'Atribuir caso' });
    const save = within(dialog).getByRole('button', { name: 'Salvar responsável' });
    expect(save).toBeDisabled();
    const people = await within(dialog).findByRole('list', { name: 'Pessoas' });
    await user.click(within(people).getByRole('button', { name: 'João Lima' }));
    // Choosing does not save: the row is marked and the form's own button sends it.
    expect(within(people).getByRole('button', { name: /João Lima/ })).toHaveAttribute('aria-current', 'true');
    expect(mock.to('PUT', '/api/cases/c1/assignee')).toHaveLength(0);
    await user.click(within(dialog).getByRole('button', { name: 'Limpar' }));
    expect(save).toBeDisabled();
    await user.click(within(people).getByRole('button', { name: 'Marina Ribeiro' }));
    await user.click(within(people).getByRole('button', { name: 'João Lima' }));
    await user.click(save);
    await vi.waitFor(() => expect(mock.to('PUT', '/api/cases/c1/assignee')).toHaveLength(1));
    expect(mock.to('PUT', '/api/cases/c1/assignee')[0].body).toEqual({ assignee_id: 'u-joao' });
  });

  it('a closed case does not offer to remove detections; the timeline names the removal', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/cases/c1', () => json(200, caseDetail({ status: 'closed', closed_at: '2026-11-13T10:00:00Z', classification: 'inconclusive', resolution: 'x' }))],
      ['GET', '/api/alerts', () => json(200, { items: [alertFixture(1)], next_cursor: null })],
    ]);
    renderApp('/cases/c1');
    expect(await screen.findByText('Detecção desvinculada')).toBeInTheDocument();
    renderApp('/cases/c1?tab=detections');
    const table = await screen.findByRole('table', { name: 'Detecções vinculadas' });
    expect(within(table).queryByRole('button', { name: 'Desvincular' })).not.toBeInTheDocument();
  });

  it('an open case says its next step, names the evidence tab, and the opening record names the role only', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/cases/c1', () => json(200, caseDetail())],
      ['GET', '/api/cases/c1/notes', () => json(200, { items: [], next_before: null })],
    ]);
    renderApp('/cases/c1');
    const next = await screen.findByText('Próximo passo:');
    expect(next.parentElement).toHaveTextContent('Próximo passo: nenhuma evidência ou nota registrada.');
    expect(screen.getByRole('tab', { name: 'Evidências e notas (0)' })).toBeInTheDocument();
    // "Caso aberto · Marina" plus "Marina" again read as two people: the text says what changed
    const opened = screen.getByText('Caso aberto').closest('li')!;
    expect(opened).toHaveTextContent('Responsável: Marina');
    await user.click(screen.getByRole('button', { name: 'Ver evidências' }));
    expect(await screen.findByRole('tab', { name: 'Evidências e notas (0)' })).toHaveAttribute('aria-selected', 'true');
  });

  it('an empty list says which view is empty, with the action that fits it', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/cases', () => json(200, { items: [], next_cursor: null })]]);
    renderApp('/cases');
    expect(await screen.findByText(/Nenhum caso aberto\./)).toBeInTheDocument();
    // one "Criar caso" per page (the header's): the empty state's action has its own name
    expect(screen.getAllByRole('button', { name: 'Criar caso' })).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Criar um caso' })).toBeInTheDocument();
    cleanup();
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/cases', () => json(200, { items: [], next_cursor: null })]]);
    renderApp('/cases?q=ransomware');
    expect(await screen.findByText(/Nenhum caso corresponde a “ransomware”/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Limpar a busca' })).toBeInTheDocument();
  });

  it('an investigation kept in the case opens in the console, and every attachment shows its hash', async () => {
    const sha = 'ab'.repeat(32);
    const note = (id: number, filename: string, media_type: string) => ({
      id, body: `nota ${id}`, actor: 'Marina', at: '2026-11-13T09:04:12Z', attachment: { id: `at${id}`, filename, media_type, size: 4096, sha256: sha },
    });
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/cases/c1', () => json(200, caseDetail({ note_total: 2 }))],
      [
        'GET',
        '/api/cases/c1/notes',
        () => json(200, { items: [note(2, 'historia-a20-20261119T190500Z.json', 'application/json'), note(1, 'captura.png', 'image/png')], next_before: null }),
      ],
    ]);
    renderApp('/cases/c1?tab=notes');
    const story = (await screen.findByText('nota 2')).closest('li') as HTMLElement;
    expect(within(story).getByRole('link', { name: 'Abrir investigação' })).toHaveAttribute('href', '/cases/c1/evidence/at2');
    expect(within(story).getByText(`${sha.slice(0, 16)}…`)).toHaveAttribute('title', sha);
    const image = screen.getByText('nota 1').closest('li') as HTMLElement;
    expect(within(image).queryByRole('link', { name: 'Abrir investigação' })).not.toBeInTheDocument();
    expect(within(image).getByRole('button', { name: 'Visualizar imagem' })).toBeInTheDocument();
  });
});
