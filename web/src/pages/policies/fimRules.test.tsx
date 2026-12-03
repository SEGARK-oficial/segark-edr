import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { PolicyDetail } from '../../api/policies';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { detail, typesFixture, version } from '../../test/policyFixtures';
import { renderApp } from '../../test/render';
import { checkFimPath } from './content';

function routes(policy: PolicyDetail, extra: Route[] = []): Route[] {
  return [
    ['GET', `/api/policies/${policy.id}`, () => json(200, policy)],
    ['GET', '/api/policy-types', () => json(200, typesFixture())],
    ...extra,
  ];
}

describe('FIM rule paths (client pre-check; the server applies the agent grammar)', () => {
  it('accepts file and registry shapes', () => {
    for (const ok of ['C:\\inetpub\\wwwroot', 'D:', 'C:\\', '%SystemRoot%\\System32\\drivers', '%UserProfile%\\AppData\\*', '%SystemDrive%']) {
      expect(checkFimPath('file', ok)).toBeNull();
    }
    for (const ok of ['HKLM\\SOFTWARE\\Vendor', 'HKEY_LOCAL_MACHINE\\SYSTEM\\', 'hkcu\\Software\\Run', 'HKCR\\*\\shellex']) {
      expect(checkFimPath('registry', ok)).toBeNull();
    }
  });
  it('refuses what can never be valid, with a reason', () => {
    for (const bad of ['', 'C:/x', '\\\\server\\share', 'relative\\x', 'C:\\a\\..\\b', 'C:\\a\\\\b', 'C:\\**\\x', 'C:\\a|b']) {
      expect(checkFimPath('file', bad)).toMatch(/./);
    }
    for (const bad of ['SOFTWARE\\x', 'HKCC\\x', 'HKLM\\a\\\\b', 'C:\\x']) {
      expect(checkFimPath('registry', bad)).toMatch(/./);
    }
  });
});

describe('Política de integridade de arquivos (FIM)', () => {
  it('edits inclusions (file with extensions and alert, registry value) and exclusions, and saves them explicit', async () => {
    const user = userEvent.setup();
    const policy = detail('file_integrity', { id: 'pf', type: 'file_integrity' });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [['POST', '/api/policies/pf/versions', () => json(201, version(2))]]),
    ]);
    renderApp('/policies/pf');
    await user.click(await screen.findByRole('switch', { name: 'Monitorar a integridade' }));
    await user.click(screen.getByRole('button', { name: 'Adicionar inclusão' }));
    await user.type(screen.getByLabelText('Caminho da inclusão 1'), 'C:/inetpub');
    expect(screen.getAllByText(/Use \\ como separador/).length).toBeGreaterThan(0);
    await user.clear(screen.getByLabelText('Caminho da inclusão 1'));
    await user.type(screen.getByLabelText('Caminho da inclusão 1'), 'C:\\inetpub\\wwwroot');
    await user.type(screen.getByLabelText('Extensões da inclusão 1'), 'config, .aspx');
    await user.click(screen.getByLabelText('Alertar (inclusão 1)'));
    await user.click(screen.getByRole('button', { name: 'Adicionar inclusão' }));
    await user.selectOptions(screen.getByLabelText('Tipo da inclusão 2'), 'registry');
    await user.type(screen.getByLabelText('Caminho da inclusão 2'), 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon');
    await user.type(screen.getByLabelText('Valor da inclusão 2'), 'Shell');
    expect(screen.getByLabelText('Recursivo (inclusão 2)')).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Adicionar exclusão' }));
    expect(screen.queryByLabelText('Alertar (exclusão 1)')).toBeNull();
    await user.type(screen.getByLabelText('Caminho da exclusão 1'), 'C:\\inetpub\\wwwroot\\logs');
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'iis');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    const body = mock.to('POST', '/api/policies/pf/versions')[0].body as { content: { fim: Record<string, unknown> } };
    expect(body.content.fim.enabled).toBe(true);
    expect(body.content.fim.include).toEqual([
      { kind: 'file', path: 'C:\\inetpub\\wwwroot', recursive: true, extensions: ['config', 'aspx'], value: null, values: true, alert: true },
      {
        kind: 'registry',
        path: 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon',
        recursive: false,
        extensions: [],
        value: 'Shell',
        values: true,
        alert: false,
      },
    ]);
    expect(body.content.fim.exclude).toEqual([
      { kind: 'file', path: 'C:\\inetpub\\wwwroot\\logs', recursive: true, extensions: [], value: null, values: true, alert: false },
    ]);
  });
});
