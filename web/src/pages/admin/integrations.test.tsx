import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { ServiceAccount } from '../../api/integrations';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { neededRole } from './IntegrationsPage';

const SOAR: ServiceAccount = {
  id: 'sa1',
  name: 'XSOAR',
  scopes: ['alerts:read', 'alerts:write', 'devices:read', 'actions:read', 'response:contain'],
  feeds: [],
  ip_allowlist: [],
  max_role: 'responder',
  device_group_ids: ['g1'],
  action_cap_per_hour: 20,
  created_at: '2026-11-30T10:00:00Z',
  expires_at: '2099-01-01T00:00:00Z',
  revoked_at: null,
  last_used_at: '2026-11-30T11:00:00Z',
  last_used_ip: '203.0.113.7',
  previous_expires_at: null,
};

const SETTINGS = { require_second_approval: false, automation_paused: false, updated_by: null, updated_at: null };
const GROUPS = { items: [{ id: 'g1', name: 'web', kind: 'static', description: null, rule: null, is_default: false }] };

describe('Integrações', () => {
  it('derives the least role from the scopes', () => {
    expect(neededRole(['alerts:read'])).toBe('viewer');
    expect(neededRole(['alerts:read', 'cases:write'])).toBe('analyst');
    expect(neededRole(['devices:read', 'response:remediate'])).toBe('responder');
  });

  it('lists accounts with role, groups, cap and last use, and rotates a token', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/service-accounts', () => json(200, { items: [SOAR] })],
      ['GET', '/api/policy-settings', () => json(200, SETTINGS)],
      ['POST', '/api/service-accounts/sa1/rotate', () => json(200, { account: SOAR, token: 'oedrsvc_new-secret' })],
    ]);
    renderApp('/integrations');
    await screen.findByText('XSOAR');
    const table = screen.getByRole('table');
    expect(within(table).getByText('XSOAR')).toBeInTheDocument();
    expect(within(table).getByText(/Papel Respondente · 1 grupo\(s\) · até 20 ações\/h/)).toBeInTheDocument();
    expect(within(table).getByText('203.0.113.7')).toBeInTheDocument();
    await user.click(within(table).getByRole('button', { name: 'Trocar token' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Gerar token novo' }));
    expect(await screen.findByDisplayValue('oedrsvc_new-secret')).toBeInTheDocument();
    expect(mock.to('POST', '/api/service-accounts/sa1/rotate')[0].body).toEqual({ overlap_hours: 24 });
  });

  it('creates a SOAR account with the needed role, groups and cap', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/service-accounts', () => json(200, { items: [] })],
      ['GET', '/api/policy-settings', () => json(200, SETTINGS)],
      ['GET', '/api/device-groups', () => json(200, GROUPS)],
      ['POST', '/api/service-accounts', () => json(201, { account: SOAR, token: 'oedrsvc_created' })],
    ]);
    renderApp('/integrations');
    await user.click(await screen.findByRole('button', { name: 'Nova conta de serviço' }));
    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByLabelText('Nome'), 'XSOAR');
    await user.click(within(dialog).getByLabelText('Detecções'));
    await user.click(within(dialog).getByLabelText('Conter: isolar host ou contêiner'));
    expect(within(dialog).getByText('Respondente')).toBeInTheDocument();
    await user.click(within(dialog).getByLabelText('Todos os dispositivos'));
    await user.click(await within(dialog).findByLabelText('web'));
    await user.click(within(dialog).getByRole('button', { name: 'Criar conta' }));
    expect(await screen.findByDisplayValue('oedrsvc_created')).toBeInTheDocument();
    expect(mock.to('POST', '/api/service-accounts')[0].body).toMatchObject({
      name: 'XSOAR',
      scopes: ['alerts:read', 'response:contain'],
      max_role: 'responder',
      device_group_ids: ['g1'],
      action_cap_per_hour: 20,
    });
  });

  it('pauses the automation of the organization', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/service-accounts', () => json(200, { items: [SOAR] })],
      ['GET', '/api/policy-settings', () => json(200, SETTINGS)],
      ['PUT', '/api/policy-settings', () => json(200, { ...SETTINGS, automation_paused: true })],
    ]);
    renderApp('/integrations');
    await user.click(await screen.findByRole('switch', { name: /Pausar todas as escritas/ }));
    expect(mock.to('PUT', '/api/policy-settings')[0].body).toEqual({ automation_paused: true });
  });
});
