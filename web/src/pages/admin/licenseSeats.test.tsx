import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { SeatView } from '../../api/license';
import { freeLicense, licensed, seat, status } from '../../test/licenseFixtures';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const dashboard: Route = [
  'GET',
  '/api/dashboard',
  () => json(200, { devices: { total: 0, online: 0, isolated: 0, by_state: {} }, alerts: { open_by_severity: {} }, ingest_24h: [] }),
];

const full = (overrides: Partial<SeatView> = {}) => seat('full', { used: 50, seats: 50, ...overrides });
const FLEET = 'Os agentes existentes continuam protegidos.';

describe('Licença: admissão de novos endpoints', () => {
  it('50 of 50 says what to do and that the existing agents stay protected', async () => {
    installFetch([...sessionRoutes('admin'), ['GET', '/api/license', () => json(200, { ...freeLicense, used: 50, attention: true, seat: full() })]]);
    renderApp('/license');
    const alert = await screen.findByTestId('admission-alert');
    expect(alert).toHaveTextContent(`50 de 50 vagas ocupadas. Retire um endpoint ou adicione capacidade. ${FLEET}`);
    // Observe mode: the same sentence, plus the honest note that nothing is refused yet.
    expect(alert).toHaveTextContent('Modo de observação: a matrícula de novos endpoints ainda é aceita');
  });

  it('in enforce mode the note about observing is gone', async () => {
    const base = full();
    const enforcing = full({
      admission: { ...base.admission, refuses_now: true },
      enforcement: { ...base.enforcement, mode: 'enforce', effective: 'enforce' },
    });
    installFetch([...sessionRoutes('admin'), ['GET', '/api/license', () => json(200, { ...freeLicense, used: 50, attention: true, seat: enforcing })]]);
    renderApp('/license?section=admission');
    const alert = await screen.findByTestId('admission-alert');
    expect(alert).toHaveTextContent('50 de 50 vagas ocupadas. Retire um endpoint ou adicione capacidade.');
    expect(alert).not.toHaveTextContent('Modo de observação');
    expect(screen.getByText('Recusa ativa')).toBeInTheDocument();
  });

  it('53 of 50 keeps the 53 and says so', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, { ...freeLicense, used: 53, over_limit: true, attention: true, seat: full({ used: 53 }) })],
    ]);
    renderApp('/license');
    const alert = await screen.findByTestId('admission-alert');
    expect(alert).toHaveTextContent(`53 endpoints para 50 vagas (3 acima). Nenhum é desligado: ${FLEET}`);
    expect(alert).toHaveTextContent('Novas matrículas ficam recusadas até voltar ao limite');
  });

  it('shows the table of visible states with the current one marked', async () => {
    installFetch([...sessionRoutes('admin'), ['GET', '/api/license', () => json(200, { ...freeLicense, used: 50, attention: true, seat: full() })]]);
    renderApp('/license?section=admission');
    await userEvent.setup().click(await screen.findByText('Consultar todos os estados de admissão'));
    const table = screen.getByRole('table', { name: 'Estados de admissão' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(5);
    expect(rows[0]).toHaveTextContent('Licença válida, abaixo do teto');
    expect(rows[1]).toHaveTextContent('Recusada pelo limite');
    expect(rows[2]).toHaveTextContent('Carência assinada');
    expect(rows[3]).toHaveTextContent('Sem licença, inválida, expirada após a carência ou removida');
    expect(rows[4]).toHaveTextContent('Relógio inconsistente ou matrícula indisponível');
    expect(rows.map((r) => r.getAttribute('aria-current'))).toEqual([null, 'true', null, null, null]);
    expect(rows[1]).toHaveTextContent('Estado atual');
    expect(within(table).getAllByText('Estado atual')).toHaveLength(1);
  });

  it('below the cap there is no admission alert and the free seats are told', async () => {
    installFetch([...sessionRoutes('admin'), ['GET', '/api/license', () => json(200, freeLicense)]]);
    renderApp('/license');
    await screen.findByRole('meter', { name: 'Agentes em uso' });
    expect(screen.queryByTestId('admission-alert')).toBeNull();
    expect(screen.getByText('3 disponíveis')).toBeInTheDocument();
  });

  it.each([
    [{ cause: 'absent' }, 'Cadastre-se e instale a licença gratuita'],
    [{ cause: 'other_product' }, 'não é uma licença do SEGARK EDR'],
    [{ cause: 'ambiguous', reissue_recommended: true }, 'Peça a reemissão da licença à SEGARK; os agentes já matriculados não são afetados'],
    [{ cause: 'expired' }, 'o período de carência terminou'],
  ] as [Partial<SeatView>, string][])('a paused admission (%j) says its cause and that the fleet is protected', async (override, expected) => {
    installFetch([...sessionRoutes('admin'), ['GET', '/api/license', () => json(200, status({ seat: seat('paused', override) }))]]);
    renderApp('/license');
    const alert = await screen.findByTestId('admission-alert');
    expect(alert).toHaveTextContent('Novas matrículas em pausa.');
    expect(alert).toHaveTextContent(expected);
    expect(alert).toHaveTextContent(FLEET);
  });

  it('an inconsistent clock is a recoverable pause', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, { ...freeLicense, banner: 'clock', attention: true, seat: seat('unavailable', { used: 3, seats: 0 }) })],
    ]);
    renderApp('/license');
    const alert = await screen.findByTestId('admission-alert');
    expect(alert).toHaveTextContent('relógio deste servidor parece inconsistente');
    expect(alert).toHaveTextContent('erro recuperável');
    expect(alert).toHaveTextContent(FLEET);
  });

  it('in grace, new enrollments are accepted within the capacity and the end date is shown', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      [
        'GET',
        '/api/license',
        () => json(200, { ...licensed, state: 'grace', grace_until: '2026-11-20T12:00:00Z', attention: true, seat: seat('grace', { used: 47, seats: 200 }) }),
      ],
    ]);
    renderApp('/license');
    const alert = await screen.findByTestId('admission-alert');
    expect(alert).toHaveTextContent('em carência até 20 de novembro de 2026');
    expect(alert).toHaveTextContent('Novas matrículas seguem aceitas dentro da capacidade (47 de 200 vagas)');
  });

  it('shows what observe recorded and switches to enforce only after confirming', async () => {
    const user = userEvent.setup();
    const base = full();
    const observing = full({
      enforcement: { ...base.enforcement, would_refuse_total: 4, would_refuse_last_at: '2026-11-11T10:00:00Z', days_until_enforce: 12, enforce_from: '2026-11-23T12:00:00Z' },
    });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, { ...freeLicense, used: 50, attention: true, seat: observing })],
      [
        'PUT',
        '/api/license/enforcement',
        () => json(200, { ...freeLicense, seat: seat('open', { used: 40, seats: 50, enforcement: { ...observing.enforcement, mode: 'enforce', effective: 'enforce' } }) }),
      ],
    ]);
    renderApp('/license?section=admission');
    const card = (await screen.findByText('Recusa de novas matrículas')).closest('.card') as HTMLElement;
    expect(within(card).getByText('Modo de observação')).toBeInTheDocument();
    expect(card).toHaveTextContent('A recusa começa em 12 dias');
    expect(card).toHaveTextContent('Seriam recusadas (observação)4');
    expect(card).toHaveTextContent('Já tinha agentes quando foi atualizada');
    await user.click(within(card).getByRole('button', { name: 'Ativar recusa agora' }));
    expect(mock.to('PUT', '/api/license/enforcement')).toHaveLength(0); // asks first
    await user.click(screen.getByRole('button', { name: 'Confirmar' }));
    await waitFor(() => expect(mock.to('PUT', '/api/license/enforcement')).toHaveLength(1));
    expect(mock.to('PUT', '/api/license/enforcement')[0].body).toEqual({ mode: 'enforce' });
    expect(await screen.findByText('Recusa ativa')).toBeInTheDocument();
  });

  it('schedules the observation window and rolls back to observe', async () => {
    const user = userEvent.setup();
    const open = seat('open', { used: 10, seats: 50 });
    const enforcing = { ...open, enforcement: { ...open.enforcement, mode: 'enforce' as const, effective: 'enforce' as const } };
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, { ...freeLicense, seat: enforcing })],
      ['PUT', '/api/license/enforcement', () => json(200, { ...freeLicense, seat: open })],
    ]);
    renderApp('/license?section=admission');
    await user.click(await screen.findByRole('button', { name: 'Voltar para observação' }));
    await waitFor(() => expect(mock.to('PUT', '/api/license/enforcement')).toHaveLength(1));
    expect(mock.to('PUT', '/api/license/enforcement')[0].body).toEqual({ mode: 'observe' });
    await user.click(await screen.findByRole('button', { name: 'Agendar recusa em 30 dias' }));
    await waitFor(() => expect(mock.to('PUT', '/api/license/enforcement')).toHaveLength(2));
    const scheduled = mock.to('PUT', '/api/license/enforcement')[1].body as { mode: string; enforce_from: string };
    expect(scheduled.mode).toBe('observe');
    const days = (new Date(scheduled.enforce_from).getTime() - Date.now()) / 86400_000;
    expect(days).toBeGreaterThan(29.9);
    expect(days).toBeLessThan(30.1);
  });

  it('the console-wide notice at 50 of 50 uses the concrete text and links to the license page', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      dashboard,
      ['GET', '/api/license', () => json(200, { ...freeLicense, used: 50, attention: true, seat: full() })],
    ]);
    renderApp('/');
    const notice = await screen.findByTestId('license-notice');
    expect(notice).toHaveTextContent(`50 de 50 vagas ocupadas. Retire um endpoint ou adicione capacidade. ${FLEET}`);
    expect(within(notice).getByRole('link')).toHaveAttribute('href', '/license');
  });

  it('the notice for a foreign token asks for the EDR license', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      dashboard,
      ['GET', '/api/license', () => json(200, { ...licensed, banner: 'other_product', attention: true, seat: seat('paused', { cause: 'other_product' }) })],
    ]);
    renderApp('/');
    const notice = await screen.findByTestId('license-notice');
    expect(notice).toHaveTextContent('não é uma licença do SEGARK EDR');
  });
});
