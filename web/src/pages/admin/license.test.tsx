import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { apiError, installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { freeLicense, licensed, seat, status } from '../../test/licenseFixtures';
import { renderApp } from '../../test/render';

// Token falso (assinatura = "signature"), montado em partes para não parecer um JWT real ao gitleaks.
const TOKEN = ['eyJhbGciOiJFZERTQSIsImtpZCI6InNlZ2Fyay0yMDI2LTExIn0', 'eyJzdWIiOiJjdXNfYWNtZSJ9', 'c2lnbmF0dXJl'].join('.');

const dashboard: Route = [
  'GET',
  '/api/dashboard',
  () => json(200, { devices: { total: 0, online: 0, isolated: 0, by_state: {} }, alerts: { open_by_severity: {} }, ingest_24h: [] }),
];

describe('Licença', () => {
  it('without a license: no allowance, explains why and points to the free license', async () => {
    installFetch([...sessionRoutes('admin'), ['GET', '/api/license', () => json(200, status())]]);
    renderApp('/license');
    expect(await screen.findByRole('heading', { name: 'Licença', level: 1 })).toBeInTheDocument();
    expect((await screen.findAllByText('Sem licença')).length).toBeGreaterThan(0);
    expect(screen.getByText(/não tem licença SEGARK EDR/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Crie a conta e tire a licença gratuita/ })).toHaveAttribute('href', 'https://www.segark.com/pt-br/signup');
    expect(screen.queryByText(/plano gratuito/i)).toBeNull();
    expect(screen.getByRole('button', { name: 'Adicionar licença' })).toBeInTheDocument();
  });

  it('shows the free license, the usage meter and the pricing', async () => {
    installFetch([...sessionRoutes('admin'), ['GET', '/api/license', () => json(200, freeLicense)]]);
    renderApp('/license');
    expect(await screen.findByRole('heading', { name: 'Licença', level: 1 })).toBeInTheDocument();
    expect(await screen.findByText('Gratuito')).toBeInTheDocument();
    const meter = screen.getByRole('meter', { name: 'Agentes em uso' });
    expect(meter).toHaveAttribute('aria-valuenow', '47');
    expect(meter).toHaveAttribute('aria-valuemax', '50');
    expect(meter.closest('.license-usage')).toHaveClass('license-usage-warning');
    expect(screen.getByText(/Perto do limite · 94%/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Remover licença' })).not.toBeInTheDocument();
    const sections = within(screen.getByRole('navigation', { name: 'Seções da licença' }));
    await userEvent.setup().click(sections.getByRole('link', { name: 'Gestão da licença' }));
    expect(screen.queryByRole('meter', { name: 'Agentes em uso' })).not.toBeInTheDocument();
    expect(screen.getByText('Até 50 endpoints incluídos. Capacidade adicional mensal ou anual.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Ver opções de capacidade/ })).toHaveAttribute('href', 'https://www.segark.com/pt-br/portal/edr/capacity');
  });

  it.each([true, false])('previews locally and saves the selected sync mode (%s) only on confirmation', async (connected) => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, status({ sync: {
        allowed: true, enabled: false, default_enabled: true, running: false, next_at: null, validated_at: null,
        sent_at: null, pending_seq: null, error: null, overdue: false,
      } }))],
      [
        'PUT',
        '/api/license',
        (call) =>
          call.query.get('dry_run') === 'true'
            ? json(200, {
                preview: {
                  state: 'valid',
                  plan: 'business',
                  subject: 'cus_acme',
                  features: ['linux_agent', 'intel'],
                  license_seats: 200,
                  seats: 200,
                  license_kind: 'edr',
                  reissue_recommended: false,
                  max_organizations: null,
                  kid: 'segark-2026-11',
                  jti: 'a1b2c3',
                  fingerprint: '0123456789abcdef',
                  issued_at: '2026-11-01T00:00:00Z',
                  expires_at: '2026-12-15T12:00:00Z',
                  grace_days: 15,
                  grace_until: '2026-12-30T12:00:00Z',
                },
              })
            : json(200, licensed),
      ],
    ]);
    renderApp('/license');
    await user.click(await screen.findByRole('button', { name: 'Adicionar licença' }));
    const dialog = screen.getByRole('dialog');
    const choice = within(dialog).getByRole('checkbox', { name: /Sincronizar a licença/ });
    expect(choice).toBeChecked();
    if (!connected) await user.click(choice);
    await user.click(within(dialog).getByLabelText('Token da licença'));
    await user.paste(TOKEN);
    await user.click(within(dialog).getByRole('button', { name: 'Validar' }));
    const preview = await within(dialog).findByLabelText('Pré-visualização da licença');
    expect(within(preview).getByText('Business')).toBeInTheDocument();
    expect(within(preview).getByText('cus_acme')).toBeInTheDocument();
    expect(within(preview).getByText('200')).toBeInTheDocument();
    expect(within(preview).getByText('Agente Linux, Inteligência de ameaças SEGARK')).toBeInTheDocument();
    expect(mock.to('PUT', '/api/license')).toHaveLength(1);
    expect(mock.to('PUT', '/api/license')[0].query.get('dry_run')).toBe('true');

    await user.click(within(dialog).getByRole('button', { name: 'Salvar licença' }));
    await waitFor(() => expect(mock.to('PUT', '/api/license')).toHaveLength(2));
    const saved = mock.to('PUT', '/api/license')[1];
    expect(saved.query.get('dry_run')).toBeNull();
    expect(saved.body).toEqual({ token: TOKEN, sync_enabled: connected });
    expect(await screen.findByText('Ativa', { selector: '.license-summary .badge' })).toBeInTheDocument();
    expect(screen.getByText('Conteúdo antimalware (assinaturas e atualizações)')).toBeInTheDocument();
    await user.click(screen.getByRole('link', { name: 'Gestão da licença' }));
    expect(screen.getByText('cus_acme')).toBeInTheDocument();
    expect(screen.getByText('0123456789abcdef')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Atualizar licença' })).toBeInTheDocument();
  });

  it('explains a refused license in Portuguese', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, status())],
      ['PUT', '/api/license', () => apiError(400, 'license_unknown_kid', 'unknown kid')],
    ]);
    renderApp('/license');
    await user.click(await screen.findByRole('button', { name: 'Adicionar licença' }));
    await user.click(screen.getByLabelText('Token da licença'));
    await user.paste('eyJbogus');
    await user.click(screen.getByRole('button', { name: 'Validar' }));
    expect(await screen.findByText(/assinada por uma chave que esta plataforma não reconhece/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Salvar licença' })).toBeNull();
  });

  it('removes the license after typed confirmation', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, licensed)],
      ['DELETE', '/api/license', () => json(200, status())],
    ]);
    renderApp('/license?section=management');
    await user.click(await screen.findByRole('button', { name: 'Remover licença' }));
    await user.type(screen.getByLabelText(/Para confirmar, digite/), 'REMOVER');
    await user.click(screen.getByRole('button', { name: 'Confirmar' }));
    await waitFor(() => expect(mock.to('DELETE', '/api/license')).toHaveLength(1));
    expect(await screen.findByRole('button', { name: 'Adicionar licença' })).toBeInTheDocument();
    expect(screen.getByText(/não tem licença SEGARK EDR/)).toBeInTheDocument();
  });

  it('shows over the limit as critical, says nothing is blocked, and the env token precedence', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      [
        'GET',
        '/api/license',
        () =>
          json(200, {
            ...licensed,
            seats: 50,
            license_seats: 50,
            used: 53,
            usage: 'critical',
            over_limit: true,
            over_limit_since: '2026-11-05T10:00:00Z',
            attention: true,
            env_tokens: { release_index: true, intel: false },
            seat: seat('full', { used: 53, seats: 50 }),
          }),
      ],
    ]);
    renderApp('/license');
    const meter = await screen.findByRole('meter', { name: 'Agentes em uso' });
    expect(meter.closest('.license-usage')).toHaveClass('license-usage-critical');
    expect(screen.getByText('3 acima do limite')).toBeInTheDocument();
    expect(screen.getByTestId('admission-alert')).toHaveTextContent('53 endpoints para 50 vagas');
    await userEvent.setup().click(screen.getByRole('link', { name: 'Gestão da licença' }));
    expect(
      screen.getByText(/OPENEDR_AGENT_RELEASE_INDEX_TOKEN: ela vale só para índices de terceiros e é ignorada para o servidor de distribuição SEGARK/),
    ).toBeInTheDocument();
    expect(screen.queryByText(/exportador de inteligência; ele tem precedência/)).toBeNull();
    expect(screen.queryByTestId('license-notice')).toBeNull(); // the page has the full explanation
  });

  it('a license in grace shows the chip and the date', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      [
        'GET',
        '/api/license',
        () => json(200, { ...licensed, state: 'grace', grace_until: '2026-11-20T12:00:00Z', days_left: 15, attention: true, seat: seat('grace', { used: 47, seats: 200 }) }),
      ],
    ]);
    renderApp('/license');
    expect((await screen.findAllByText('Em carência')).length).toBeGreaterThan(0);
    expect(screen.getByText(/está em carência até/)).toBeInTheDocument();
  });
});

describe('Licença: navigation and console-wide notice', () => {
  it('administrators see the entry and the notice when over the limit', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      dashboard,
      ['GET', '/api/license', () => json(200, { ...freeLicense, used: 61, usage: 'critical', over_limit: true, attention: true, banner: 'over_limit', seat: seat('full', { used: 61, seats: 50 }) })],
    ]);
    renderApp('/');
    const notice = await screen.findByTestId('license-notice');
    const nav = within(screen.getByRole('navigation', { name: 'Navegação principal' }));
    expect(nav.getByRole('link', { name: 'Licença' })).toHaveAttribute('href', '/license');
    expect(notice).toHaveTextContent('61 endpoints para 50 vagas (11 acima)');
    expect(notice).toHaveTextContent('Os agentes existentes continuam protegidos.');
    expect(within(notice).getByRole('link')).toHaveAttribute('href', '/license');
  });

  it('without a license the console-wide notice links to the free license', async () => {
    installFetch([...sessionRoutes('admin'), dashboard, ['GET', '/api/license', () => json(200, status())]]);
    renderApp('/');
    const notice = await screen.findByTestId('license-notice');
    expect(notice).toHaveTextContent('ainda não tem licença SEGARK');
    expect(within(notice).getByRole('link', { name: 'Tirar a licença na SEGARK' })).toHaveAttribute('href', 'https://www.segark.com/pt-br/signup');
    expect(within(notice).getByRole('link', { name: /Administração › Licença/ })).toHaveAttribute('href', '/license');
  });

  it('no notice when the license needs nothing; analysts neither see the entry nor ask for the status', async () => {
    const mock = installFetch([...sessionRoutes('admin'), dashboard, ['GET', '/api/license', () => json(200, freeLicense)]]);
    const { unmount } = renderApp('/');
    await waitFor(() => expect(mock.to('GET', '/api/license')).toHaveLength(1));
    expect(screen.queryByTestId('license-notice')).toBeNull();
    unmount();

    const analyst = installFetch([...sessionRoutes('analyst'), dashboard, ['GET', '/api/license', () => json(200, status())]]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    const nav = within(screen.getByRole('navigation', { name: 'Navegação principal' }));
    expect(nav.queryByRole('link', { name: 'Licença' })).toBeNull();
    expect(analyst.to('GET', '/api/license')).toHaveLength(0);
  });
});
