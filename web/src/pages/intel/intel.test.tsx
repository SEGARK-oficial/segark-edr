import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const terms = {
  version: '2026-11-02',
  title: 'Compartilhar inteligência de ameaças com a SEGARK',
  sections: [{ heading: 'Finalidade', body: 'Só para detectar ameaças.' }],
  levels: [
    { level: 0, name: 'Desligado', summary: 'Nada é enviado.' },
    { level: 1, name: 'Metadados', summary: 'Hash e veredito.' },
    { level: 2, name: 'Metadados e amostras automáticas', summary: 'Executáveis detectados.' },
    { level: 3, name: 'Metadados, amostras automáticas e envio manual', summary: 'Botão no alerta.' },
  ],
};

function sharing(overrides: Record<string, unknown> = {}) {
  return {
    configured: true,
    missing: [],
    level: 0,
    terms_version: null,
    current_terms_version: '2026-11-02',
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
    ...overrides,
  };
}

describe('Compartilhar inteligência', () => {
  it('shows the versioned terms and accepts only after the admin ticks them', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/intel/terms', () => json(200, terms)],
      ['GET', '/api/intel/sharing', () => json(200, sharing())],
      ['PUT', '/api/intel/sharing', () => json(200, sharing({ level: 2, terms_version: '2026-11-02' }))],
    ]);
    renderApp('/settings/intelligence');
    expect(await screen.findByText('Só para detectar ameaças.')).toBeInTheDocument();
    const accept = screen.getByRole('button', { name: 'Aceitar e ativar' });
    expect(accept).toBeDisabled();
    await user.click(screen.getByRole('radio', { name: /2: Metadados e amostras automáticas/ }));
    await user.click(screen.getByRole('checkbox', { name: /Li os termos da versão 2026-11-02/ }));
    await user.click(screen.getByRole('button', { name: 'Aceitar e ativar' }));
    await user.click(screen.getByRole('button', { name: 'Confirmar' }));
    await waitFor(() => expect(mock.to('PUT', '/api/intel/sharing')).toHaveLength(1));
    expect(mock.to('PUT', '/api/intel/sharing')[0].body).toEqual({ level: 2, terms_version: '2026-11-02' });
  });

  it('says what is missing when the installation is not configured', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/intel/terms', () => json(200, terms)],
      ['GET', '/api/intel/sharing', () => json(200, sharing({ configured: false, missing: ['OPENEDR_INTEL_URL'] }))],
    ]);
    renderApp('/settings/intelligence');
    expect(await screen.findByText(/faltam: OPENEDR_INTEL_URL/)).toBeInTheDocument();
  });

  it('revokes with typed confirmation and shows the erasure', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/intel/terms', () => json(200, terms)],
      ['GET', '/api/intel/sharing', () => json(200, sharing({ level: 1, terms_version: '2026-11-02', accepted_at: '2026-11-02T10:00:00Z' }))],
      ['DELETE', '/api/intel/sharing', () => json(200, sharing({ revoked_at: '2026-11-02T11:00:00Z', erasure_state: 'done' }))],
    ]);
    renderApp('/settings/intelligence');
    await user.click(await screen.findByRole('button', { name: 'Revogar' }));
    await user.type(screen.getByLabelText(/Para confirmar, digite/), 'REVOGAR');
    await user.click(screen.getByRole('button', { name: 'Confirmar' }));
    await waitFor(() => expect(mock.to('DELETE', '/api/intel/sharing')).toHaveLength(1));
  });

  it('analysts read but cannot accept', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/intel/terms', () => json(200, terms)],
      ['GET', '/api/intel/sharing', () => json(200, sharing())],
    ]);
    renderApp('/settings/intelligence');
    expect(await screen.findByText('Só para detectar ameaças.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Aceitar e ativar' })).toBeNull();
  });
});
