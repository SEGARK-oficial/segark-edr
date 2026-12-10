import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { PolicyContent } from '../../api/policies';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { RANSOMGUARD_OFF, RECOMMENDED, detail, typesFixture, version } from '../../test/policyFixtures';
import { renderApp } from '../../test/render';

function rec(): PolicyContent {
  return JSON.parse(JSON.stringify(RECOMMENDED.threat_protection)) as PolicyContent;
}

describe('Política: proteção contra ransomware (RansomGuard)', () => {
  it('mode with the recommendation, limits validated, lists checked and the chunk saved as the agent reads it', async () => {
    const user = userEvent.setup();
    const policy = detail('threat_protection');
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', `/api/policies/${policy.id}`, () => json(200, policy)],
      ['GET', '/api/policy-types', () => json(200, typesFixture())],
      ['POST', '/api/policies/p1/versions', () => json(201, version(2))],
    ]);
    renderApp('/policies/p1');
    const section = await screen.findByRole('region', { name: 'Proteção contra ransomware (RansomGuard)' });
    const mode = within(section).getByRole('combobox', { name: 'Modo' });
    expect(mode).toHaveValue('off');
    expect(within(section).getByText('Recomendado: audit por 2 semanas, depois block.')).toBeInTheDocument();
    await user.selectOptions(mode, 'audit');
    // sensitive: said in the help of the field (one administrator publishes, so nothing waits for approval)
    expect(within(within(section).getByRole('group', { name: 'Modo' })).getByRole('button', { name: 'Ajuda: Modo' })).toBeInTheDocument();

    // a value out of the contract's range is flagged before saving
    const shortFiles = within(section).getByRole('spinbutton', { name: 'Janela curta: arquivos' });
    await user.clear(shortFiles);
    await user.type(shortFiles, '0');
    expect(screen.getByRole('alert')).toHaveTextContent('Janela curta: arquivos: valor entre 1 e 1000.');
    await user.clear(shortFiles);
    await user.type(shortFiles, '10');
    const quota = within(section).getByRole('spinbutton', { name: 'Cópia: cota do sistema de arquivos' });
    expect(within(section).getByText('‰')).toBeInTheDocument();
    await user.clear(quota);
    await user.type(quota, '100');
    await user.click(within(section).getByRole('switch', { name: 'Snapshot preventivo' }));

    // never_block: an IP or a CIDR; anything else is refused in the form
    const ipInput = within(section).getByRole('textbox', { name: 'Novo item: Endereços nunca bloqueados' });
    await user.type(ipInput, 'intranet');
    await user.click(within(within(section).getByRole('group', { name: 'Endereços nunca bloqueados' })).getByRole('button', { name: /Adicionar/ }));
    expect(within(section).getByText(/"intranet" não é um IP nem uma rede/)).toBeInTheDocument();
    await user.clear(ipInput);
    await user.type(ipInput, '10.0.0.0/8{Enter}');
    // exclusions and canaries are absolute paths; thumbprints are SHA-256
    const canary = within(section).getByRole('textbox', { name: 'Novo item: Diretórios com arquivos-isca' });
    await user.type(canary, 'srv/compartilhado{Enter}');
    expect(within(section).getByText('O caminho precisa ser absoluto (começar com /).')).toBeInTheDocument();
    await user.clear(canary);
    await user.type(canary, '/srv/compartilhado{Enter}');
    const thumb = within(section).getByRole('textbox', { name: 'Novo item: Programas liberados (thumbprints)' });
    await user.type(thumb, `${'A'.repeat(64)}{Enter}`); // lowered like the other hash lists

    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'ransomguard em auditoria');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    const body = mock.to('POST', '/api/policies/p1/versions')[0].body as { content: PolicyContent };
    expect(body.content.ransomguard).toEqual({
      ...RANSOMGUARD_OFF,
      mode: 'audit',
      windows: { ...RANSOMGUARD_OFF.windows, short_files: 10 },
      backup: { ...RANSOMGUARD_OFF.backup, quota_permille: 100, preventive_snapshot: true },
      exclusions: { path_prefixes: [], allow_thumbprints: ['a'.repeat(64)] },
      canary_dirs: ['/srv/compartilhado'],
      remote: { ...RANSOMGUARD_OFF.remote, never_block: ['10.0.0.0/8'] },
    });
    const { ransomguard: _rg, ...rest } = body.content;
    const { ransomguard: _off, ...others } = rec();
    expect(rest).toEqual(others); // nothing else changed
  });

  it('the policy page counts the Linux hosts that get audit until their agent is updated', async () => {
    const policy = detail('threat_protection', { ransomguard_downgraded: 2 });
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', `/api/policies/${policy.id}`, () => json(200, policy)],
      ['GET', '/api/policy-types', () => json(200, typesFixture())],
    ]);
    renderApp('/policies/p1');
    const note = await screen.findByText(/RansomGuard: bloqueio desativado em 2 hosts Linux até atualizar o agente/);
    expect(note).toHaveTextContent('recebem auditar, só alerta, sem rollback');
  });

  it('no notice when every host has the safe engine', async () => {
    const policy = detail('threat_protection', { ransomguard_downgraded: 0 });
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', `/api/policies/${policy.id}`, () => json(200, policy)],
      ['GET', '/api/policy-types', () => json(200, typesFixture())],
    ]);
    renderApp('/policies/p1');
    await screen.findByRole('region', { name: 'Proteção contra ransomware (RansomGuard)' });
    expect(screen.queryByText(/bloqueio desativado/)).toBeNull();
  });

  it('a version saved before the section existed shows the agent default (off) without unsaved changes', async () => {
    const old = rec();
    delete old.ransomguard;
    const policy = detail('threat_protection', { versions: [version(1, { state: 'published', content: old })] });
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', `/api/policies/${policy.id}`, () => json(200, policy)],
      ['GET', '/api/policy-types', () => json(200, typesFixture())],
    ]);
    renderApp('/policies/p1');
    const section = await screen.findByRole('region', { name: 'Proteção contra ransomware (RansomGuard)' });
    expect(within(section).getByRole('combobox', { name: 'Modo' })).toHaveValue('off');
    expect(screen.queryByText('Alterações não salvas')).toBeNull();
  });
});
