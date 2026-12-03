import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { SettingsResponse, TenantSetting, TenantSettingKey } from '../../api/settings';
import { apiError, installFetch, json, makeUser, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { isWeaker } from './catalog';

const SPECS: Record<TenantSettingKey, { recommended: TenantSetting['value']; choices: TenantSetting['choices'] }> = {
  mfa_min_role: { recommended: 'viewer', choices: ['viewer', 'analyst', 'responder', 'admin'] },
  session_idle_minutes: { recommended: 30, choices: [30, 60, 120, 240, 0] },
  session_max_hours: { recommended: 8, choices: [1, 4, 8, 12] },
  enrollment_token_max_days: { recommended: 90, choices: [7, 30, 90, 180, 365] },
};

/** What GET /api/settings answers: the secure defaults, with `overrides` chosen explicitly. */
function settings(overrides: Partial<Record<TenantSettingKey, TenantSetting['value']>> = {}): SettingsResponse {
  return {
    settings: (Object.keys(SPECS) as TenantSettingKey[]).map((key) => {
      const spec = SPECS[key];
      const explicit = key in overrides;
      const value = explicit ? (overrides[key] as TenantSetting['value']) : spec.recommended;
      return {
        key,
        value,
        default: spec.recommended,
        recommended: spec.recommended,
        choices: spec.choices,
        explicit,
        weaker_than_recommended: isWeaker(spec, value),
        updated_at: explicit ? '2026-11-05T10:00:00Z' : null,
        updated_by: explicit ? '11111111-1111-4111-8111-111111111111' : null,
      };
    }),
    server: {
      password_min_length: 12,
      password_min_classes: 3,
      login_max_failures: 5,
      login_lockout_minutes: 15,
      access_token_minutes: 15,
      session_ceiling_hours: 12,
      reputation_enabled: true,
      reputation_fleet_verdicts: true,
      reputation_fleet_min_devices: 2,
      intel_enabled: false,
      push_enabled: true,
      tls_pins: 2,
      agent_release_auto_promote: true,
      content_rings_auto: true,
      content_rollback_enabled: true,
      retention_days: { telemetry: 90, detections: 365, fim: 365, audit_anchor: 400 },
    },
  };
}

const intel: Route = [
  'GET',
  '/api/intel/sharing',
  () =>
    json(200, {
      configured: false,
      missing: ['OPENEDR_INTEL_URL'],
      level: 0,
      terms_version: null,
      current_terms_version: 'v1',
      terms_outdated: false,
      accepted_by: null,
      accepted_at: null,
      revoked_at: null,
      revoked_by: null,
      last_export_at: null,
      last_export_error: null,
      erasure_state: 'none',
      erasure_requested_at: null,
      erasure_done_at: null,
      erasure_error: null,
      batches_30d: {},
    }),
];
const license: Route = [
  'GET',
  '/api/license',
  () => json(200, { state: 'valid', used: 12, seats: 50, attention: false, plan: 'business' }),
];
const users: Route = [
  'GET',
  '/api/users',
  () =>
    json(200, {
      items: [makeUser({ mfa_enabled: true }), makeUser({ id: 'u2', username: 'bia', mfa_enabled: false })],
      total: 2,
      limit: 200,
      offset: 0,
    }),
];
const nav = () => within(screen.getByRole('navigation', { name: 'Navegação principal' }));

describe('Configurações (hub)', () => {
  it('shows one area at a time and uses shareable navigation for each section', async () => {
    const user = userEvent.setup();
    const mock = installFetch([...sessionRoutes('admin'), ['GET', '/api/settings', () => json(200, settings())], intel, license, users]);
    renderApp('/settings');
    expect(await screen.findByRole('heading', { name: 'Configurações', level: 1 })).toBeInTheDocument();
    const account = await screen.findByRole('region', { name: 'Segurança da conta' });
    expect(within(account).getByText('Todos os usuários')).toBeInTheDocument();
    expect(within(account).getByText('30 min')).toBeInTheDocument();
    expect(within(account).getByRole('link', { name: 'Ajustar segurança' })).toHaveAttribute('href', '/settings/security');
    expect(within(account).getByRole('link', { name: 'Gerenciar usuários' })).toHaveAttribute('href', '/users');
    expect(screen.queryByRole('region', { name: 'Agentes e instalação' })).not.toBeInTheDocument();
    const sections = within(screen.getByRole('navigation', { name: 'Seções de configurações' }));
    const agents = sections.getByRole('link', { name: 'Agentes' });
    expect(agents).toHaveAttribute('href', '/settings?section=agents');
    await user.click(agents);
    expect(await screen.findByRole('region', { name: 'Agentes e instalação' })).toBeInTheDocument();
    expect(agents).toHaveAttribute('aria-current', 'page');
    expect(screen.queryByRole('region', { name: 'Segurança da conta' })).not.toBeInTheDocument();
    expect(nav().getByRole('link', { name: 'Configurações' })).toHaveAttribute('aria-current', 'page');
    expect(mock.to('GET', '/api/users')).toHaveLength(0);
  });

  it('calls out what is below the recommended value and links to where it changes', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/settings', () => json(200, settings({ mfa_min_role: 'admin', session_idle_minutes: 0 }))],
      intel,
      license,
      users,
    ]);
    renderApp('/settings');
    expect(await screen.findByText('2 configurações abaixo do recomendado')).toBeInTheDocument();
    const callout = screen.getByText('2 configurações abaixo do recomendado').closest('.settings-callout') as HTMLElement;
    expect(callout).toHaveTextContent('Segundo fator (MFA) obrigatório · Encerrar a sessão sem uso');
    expect(within(callout).getByRole('link')).toHaveAttribute('href', '/settings/security');
    const account = screen.getByRole('region', { name: 'Segurança da conta' });
    expect(within(account).getByText('Somente administradores')).toBeInTheDocument();
    expect(within(account).getByText('Sem limite')).toBeInTheDocument();
    expect(within(account).getAllByText('Abaixo do recomendado')).toHaveLength(2);
  });

  it('an analyst sees the hub without the administrators-only parts', async () => {
    const mock = installFetch([...sessionRoutes('analyst'), ['GET', '/api/settings', () => json(200, settings())], intel]);
    renderApp('/settings');
    expect(await screen.findByRole('heading', { name: 'Segurança da conta' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Licença' })).not.toBeInTheDocument();
    expect(screen.queryByText('Usuários sem MFA cadastrado')).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Ver detalhes' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Gerenciar usuários' })).not.toBeInTheDocument();
    expect(mock.to('GET', '/api/users')).toHaveLength(0);
    expect(mock.to('GET', '/api/license')).toHaveLength(0);
  });

  it('shows the error with a retry when the settings cannot be read', async () => {
    installFetch([...sessionRoutes('admin'), ['GET', '/api/settings', () => apiError(500, 'internal')], intel, license, users]);
    renderApp('/settings');
    expect(await screen.findByRole('button', { name: 'Tentar de novo' })).toBeInTheDocument();
  });

  it('navigation: one "Configurações" entry for analysts and up; its sub-pages keep it current', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/intel/terms', () => json(200, { version: 'v1', title: 'Termos', sections: [], levels: [] })],
      intel,
    ]);
    renderApp('/settings/intelligence');
    await waitFor(() => expect(nav().getByRole('link', { name: 'Configurações' })).toHaveAttribute('aria-current', 'page'));
    expect(nav().queryByRole('link', { name: 'Compartilhar inteligência' })).not.toBeInTheDocument();
    expect(await screen.findByRole('navigation', { name: 'Trilha de navegação' })).toHaveTextContent('Configurações');
  });

  it('a viewer has no Configurações entry', async () => {
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/dashboard', () => json(200, { devices: { total: 0, online: 0, isolated: 0, by_state: {} }, alerts: { open_by_severity: {} }, ingest_24h: [] })],
    ]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    expect(nav().queryByRole('link', { name: 'Configurações' })).not.toBeInTheDocument();
  });
});

describe('Segurança da organização', () => {
  it('saves a stronger value without asking for a reason', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/settings', () => json(200, settings())],
      ['PATCH', '/api/settings', () => json(200, settings({ session_max_hours: 4 }))],
    ]);
    renderApp('/settings/security');
    const group = await screen.findByRole('group', { name: 'Duração máxima da sessão' });
    expect(within(group).getByRole('radio', { name: /8 h/ })).toBeChecked();
    expect(within(group).getByText('Recomendado', { exact: false })).toBeInTheDocument();
    await user.click(within(group).getByRole('radio', { name: '4 h' }));
    const bar = screen.getByRole('region', { name: 'Alterações não salvas' });
    expect(bar).toHaveTextContent('1 alteração não salva');
    expect(within(bar).queryByText('Reduz a proteção')).not.toBeInTheDocument();
    await user.click(within(bar).getByRole('button', { name: 'Salvar alterações' }));
    await waitFor(() => expect(mock.to('PATCH', '/api/settings')).toHaveLength(1));
    expect(mock.to('PATCH', '/api/settings')[0].body).toEqual({ changes: { session_max_hours: 4 }, reset: [] });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('region', { name: 'Alterações não salvas' })).not.toBeInTheDocument());
    expect(await screen.findByText('Configuração salva.')).toBeInTheDocument();
  });

  it('weakening a secure setting asks for confirmation and a reason, which goes to the server', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/settings', () => json(200, settings())],
      ['PATCH', '/api/settings', () => json(200, settings({ mfa_min_role: 'admin' }))],
    ]);
    renderApp('/settings/security');
    const group = await screen.findByRole('group', { name: 'Segundo fator (MFA) obrigatório' });
    await user.click(within(group).getByRole('radio', { name: 'Somente administradores' }));
    expect(screen.getByText(/Contas sem MFA podem ser tomadas só com a senha/)).toBeInTheDocument();
    const bar = screen.getByRole('region', { name: 'Alterações não salvas' });
    expect(within(bar).getByText('Reduz a proteção')).toBeInTheDocument();
    await user.click(within(bar).getByRole('button', { name: 'Salvar alterações' }));
    const dialog = screen.getByRole('dialog', { name: 'Reduzir a proteção da organização?' });
    expect(dialog).toHaveTextContent('Todos os usuários → Somente administradores');
    const confirm = within(dialog).getByRole('button', { name: 'Reduzir mesmo assim' });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /Motivo/ }), 'curto');
    expect(confirm).toBeDisabled();
    expect(mock.to('PATCH', '/api/settings')).toHaveLength(0);
    await user.type(within(dialog).getByRole('textbox', { name: /Motivo/ }), ' demais para valer');
    await user.click(confirm);
    await waitFor(() => expect(mock.to('PATCH', '/api/settings')).toHaveLength(1));
    expect(mock.to('PATCH', '/api/settings')[0].body).toEqual({
      changes: { mfa_min_role: 'admin' },
      reset: [],
      reason: 'curto demais para valer',
    });
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('going back to the recommended value resets the explicit choice; discard drops pending changes', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/settings', () => json(200, settings({ enrollment_token_max_days: 365 }))],
      ['PATCH', '/api/settings', () => json(200, settings())],
    ]);
    renderApp('/settings/security');
    const group = await screen.findByRole('group', { name: 'Validade máxima dos tokens de instalação' });
    expect(within(group).getByRole('radio', { name: '365 dias' })).toBeChecked();
    await user.click(within(group).getByRole('radio', { name: '30 dias' }));
    await user.click(screen.getByRole('button', { name: 'Descartar' }));
    expect(within(group).getByRole('radio', { name: '365 dias' })).toBeChecked();
    const section = screen.getByRole('region', { name: 'Instalação de agentes' });
    expect(within(section).getByText(/Aplica-se a:/)).toHaveTextContent('agentes Linux e Windows');
    await user.click(within(section).getByRole('button', { name: /Usar o recomendado/ }));
    expect(within(group).getByRole('radio', { name: /90 dias/ })).toBeChecked();
    await user.click(screen.getByRole('button', { name: 'Salvar alterações' }));
    await waitFor(() => expect(mock.to('PATCH', '/api/settings')).toHaveLength(1));
    expect(mock.to('PATCH', '/api/settings')[0].body).toEqual({ changes: {}, reset: ['enrollment_token_max_days'] });
  });

  it('shows the server refusal next to the save bar', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/settings', () => json(200, settings())],
      ['PATCH', '/api/settings', () => apiError(400, 'invalid_value')],
    ]);
    renderApp('/settings/security');
    const group = await screen.findByRole('group', { name: 'Encerrar a sessão sem uso' });
    await user.click(within(group).getByRole('radio', { name: /30 min/ }));
    // 30 min is the value in use: no pending change.
    expect(screen.queryByRole('region', { name: 'Alterações não salvas' })).not.toBeInTheDocument();
    await user.click(within(screen.getByRole('group', { name: 'Duração máxima da sessão' })).getByRole('radio', { name: '1 h' }));
    await user.click(screen.getByRole('button', { name: 'Salvar alterações' }));
    expect(await screen.findByText('Valor não permitido para esta configuração.')).toBeInTheDocument();
  });

  it('an analyst reads the values but cannot change them', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/settings', () => json(200, settings({ session_idle_minutes: 60 }))]]);
    renderApp('/settings/security');
    expect(await screen.findByText(/Somente administradores alteram estas configurações/)).toBeInTheDocument();
    for (const radio of screen.getAllByRole('radio')) expect(radio).toBeDisabled();
    expect(screen.queryByRole('button', { name: /Usar o recomendado/ })).not.toBeInTheDocument();
    expect(within(screen.getByRole('group', { name: 'Encerrar a sessão sem uso' })).getByRole('radio', { name: '1 h' })).toBeChecked();
  });
});

describe('isWeaker', () => {
  it('orders choices from the most protective; unknown values (optional MFA) count as weaker', () => {
    const mfa = { choices: SPECS.mfa_min_role.choices, recommended: 'viewer' as const };
    expect(isWeaker(mfa, 'viewer')).toBe(false);
    expect(isWeaker(mfa, 'admin')).toBe(true);
    expect(isWeaker(mfa, null)).toBe(true);
    const idle = { choices: SPECS.session_idle_minutes.choices, recommended: 30 };
    expect(isWeaker(idle, 0)).toBe(true);
    expect(isWeaker(idle, 30)).toBe(false);
  });
});
