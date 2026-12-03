import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { BundleDiff, LicenseStatus } from '../../api/license';
import { licensed, seat } from '../../test/licenseFixtures';
import { apiError, installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const base: LicenseStatus = {
  ...licensed,
  installation: {
    ready: true,
    install_id: '2f6c0b1e-8f5a-4c3e-9a57-0d1c2b3a4f5e',
    install_pubkey: 'PUB',
    fingerprint: 'NNC-988Os73gGX3awbj1w6p7-eUMi74b48eh59odErM',
    created_at: '2026-11-11T12:00:00Z',
  },
  maintenance: {
    present: true,
    state: 'valid',
    valid: true,
    scope: ['agent-stable', 'content-stable'],
    window_ends_at: '2027-06-01T00:00:00Z',
    days_left: 200,
    published_until: '2027-05-01T00:00:00Z',
  },
  content: { updated_at: '2026-11-08T00:00:00Z', age_days: 3, last_outcome: 'error', last_error: 'HTTP 503 from dl', failures: 4 },
};

const diff: BundleDiff = {
  license: {
    before: { present: true, seats: 50, rev: 1, expires_at: '2027-01-01T00:00:00Z' },
    after: { present: true, seats: 200, rev: 2, expires_at: '2027-12-01T00:00:00Z' },
  },
  maintenance: {
    before: { present: false },
    after: { present: true, window_ends_at: '2028-05-01T00:00:00Z', scope: ['agent-stable'] },
  },
  seats_in_use: 60,
  keys_added: ['segark-maint-next'],
  keys_ignored: [{ kid: 'segark-2099-01', reason: 'x' }],
  warnings: ['no_maintenance_credential'],
  changed: { seats: true, validity: true, maintenance_window: true, rev: true },
};

let downloaded: Blob[] = [];

beforeEach(() => {
  downloaded = [];
  vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: (b: Blob) => (downloaded.push(b), 'blob:x'), revokeObjectURL: () => undefined }));
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
});
afterEach(() => vi.restoreAllMocks());

describe('Licença: caminhos offline', () => {
  it('generates the request, shows its exact content and says to import the bundle right after', async () => {
    const user = userEvent.setup();
    const doc = { payload: { kind: 'segark-edr-request', seats_in_use: 7 }, sig: 'SIG' };
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, base)],
      ['GET', '/api/license/usage-reports', () => json(200, { reports: [] })],
      ['POST', '/api/license/request', () => json(200, doc)],
    ]);
    renderApp('/license?section=offline');
    await user.click(await screen.findByRole('button', { name: 'Gerar pedido de licença' }));
    const shown = await screen.findByTestId('request-document');
    expect(within(shown).getByLabelText('Conteúdo do pedido')).toHaveTextContent('"sig": "SIG"');
    expect(shown).toHaveTextContent('Nada é enviado pela plataforma');
    expect(shown).toHaveTextContent('Importe o pacote');
    expect(shown).toHaveTextContent('nenhum agente matriculado perde proteção');
    await user.click(within(shown).getByRole('button', { name: 'Baixar segark-edr-request.json' }));
    expect(downloaded).toHaveLength(1);
    expect(JSON.parse(await downloaded[0].text())).toEqual(doc);
  });

  it('shows the diff before confirming a bundle, then imports it', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, base)],
      ['GET', '/api/license/usage-reports', () => json(200, { reports: [] })],
      [
        'POST',
        '/api/license/bundle',
        (call) =>
          call.query.get('dry_run') === 'true'
            ? json(200, { preview: diff })
            : json(200, { imported: diff, license: { ...base, seats: 200 } }),
      ],
    ]);
    renderApp('/license?section=offline');
    const file = new File(['{"kind":"segark-edr-bundle"}'], 'segark-edr-bundle.json', { type: 'application/json' });
    await user.upload(await screen.findByLabelText('Pacote de licença'), file);
    const shown = await screen.findByTestId('bundle-diff');
    expect(shown).toHaveTextContent('Vagas: 50');
    expect(shown).toHaveTextContent('Vagas: 200');
    expect(shown).toHaveTextContent('a capacidade muda');
    expect(shown).toHaveTextContent('Revisão: 2');
    expect(shown).toHaveTextContent('Chaves de manutenção adicionadas');
    expect(mock.to('POST', '/api/license/bundle')).toHaveLength(1); // verified, not yet imported
    await user.click(within(shown).getByRole('button', { name: 'Confirmar importação' }));
    await waitFor(() => expect(mock.to('POST', '/api/license/bundle')).toHaveLength(2));
    expect(mock.to('POST', '/api/license/bundle')[1].query.get('dry_run')).toBeNull();
    await waitFor(() => expect(screen.queryByTestId('bundle-diff')).toBeNull());
  });

  it('explains a refused bundle in Portuguese and offers no confirmation', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, base)],
      ['GET', '/api/license/usage-reports', () => json(200, { reports: [] })],
      ['POST', '/api/license/bundle', () => apiError(400, 'bundle_wrong_installation')],
    ]);
    renderApp('/license?section=offline');
    await user.upload(await screen.findByLabelText('Pacote de licença'), new File(['{}'], 'b.json'));
    expect(await screen.findByText(/emitido para outra instalação/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Confirmar importação' })).toBeNull();
  });

  it('shows the maintenance window, the content age and the sync failures', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, base)],
      ['GET', '/api/license/usage-reports', () => json(200, { reports: [] })],
    ]);
    renderApp('/license?section=management');
    const card = (await screen.findByText('Manutenção e conteúdo')).closest('section, .card, div') as HTMLElement;
    const text = document.body.textContent ?? '';
    expect(card).toBeTruthy();
    expect(text).toContain('Janela de suporte ativa');
    expect(text).toContain('200 dias restantes');
    expect(text).toContain('Atualizado há 3 dias');
    expect(text).toContain('4 seguidas · HTTP 503 from dl');
  });

  it('previews the whole usage report, declares a gap, then generates and downloads it', async () => {
    const user = userEvent.setup();
    const payload = { kind: 'segark-edr-usage', seq: 3, gaps: [] };
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, base)],
      ['GET', '/api/license/usage-reports', () => json(200, { reports: [] })],
      ['POST', '/api/license/usage-report/preview', () => json(200, { payload })],
      ['POST', '/api/license/usage-report', () => json(200, { payload, sig: 'S' })],
    ]);
    renderApp('/license?section=offline');
    await user.type(await screen.findByLabelText('Lacuna: de'), '01/11/2026 00:00');
    await user.type(screen.getByLabelText('Lacuna: até'), '02/11/2026 00:00');
    await user.click(screen.getByRole('button', { name: 'Declarar lacuna' }));
    expect(screen.getByLabelText('Lacunas declaradas')).toHaveTextContent('restauração de backup');
    await user.click(screen.getByRole('button', { name: 'Pré-visualizar relatório' }));
    const shown = await screen.findByTestId('usage-preview');
    expect(within(shown).getByLabelText('Conteúdo do relatório de uso')).toHaveTextContent('"seq": 3');
    const sent = mock.to('POST', '/api/license/usage-report/preview')[0].body as { gaps: { reason: string }[] };
    expect(sent.gaps).toHaveLength(1);
    expect(sent.gaps[0].reason).toBe('restore');
    expect(mock.to('POST', '/api/license/usage-report')).toHaveLength(0); // nothing generated by a preview
    await user.click(within(shown).getByRole('button', { name: 'Gerar e baixar relatório 3' }));
    await waitFor(() => expect(downloaded).toHaveLength(1));
    expect(JSON.parse(await downloaded[0].text())).toEqual({ payload, sig: 'S' });
  });

  it('imports an air-gap release bundle and reports what happened', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, base)],
      ['GET', '/api/license/usage-reports', () => json(200, { reports: [] })],
      [
        'POST',
        '/api/agent-releases/bundle',
        () => json(200, { outcome: 'partial', error: null, counts: { imported: 1, rejected: 1 }, imported: [], rejections: [{ release: 'b', asset: 'x.tar.gz', reason: 'sha mismatch' }] }),
      ],
    ]);
    renderApp('/license?section=offline');
    await user.upload(await screen.findByLabelText('Pacote de versões (.tar)'), new File(['t'], 'r.tar'));
    const shown = await screen.findByTestId('airgap-result');
    expect(shown).toHaveTextContent('partial');
    expect(shown).toHaveTextContent('x.tar.gz: sha mismatch');
    expect(mock.to('POST', '/api/agent-releases/bundle')).toHaveLength(1);
  });

  it('postpones the observation window from the rollout card', async () => {
    const user = userEvent.setup();
    const s = seat('open', { used: 47, seats: 200 });
    const observing = { ...base, seat: { ...s, enforcement: { ...s.enforcement, days_until_enforce: 12 } } };
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/license', () => json(200, observing)],
      ['GET', '/api/license/usage-reports', () => json(200, { reports: [] })],
      ['POST', '/api/license/enforcement/postpone', () => json(200, observing)],
    ]);
    renderApp('/license?section=admission');
    await user.click(await screen.findByRole('button', { name: 'Adiar a recusa em 30 dias' }));
    await waitFor(() => expect(mock.to('POST', '/api/license/enforcement/postpone')).toHaveLength(1));
    expect(mock.to('POST', '/api/license/enforcement/postpone')[0].body).toEqual({ days: 30 });
  });

  it('says plainly when the license belongs to another installation', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      [
        'GET',
        '/api/license',
        () => json(200, { ...base, banner: 'bound_elsewhere', attention: true, seat: seat('paused', { cause: 'bound_elsewhere' }) }),
      ],
      ['GET', '/api/license/usage-reports', () => json(200, { reports: [] })],
    ]);
    renderApp('/license');
    const alert = await screen.findByTestId('admission-alert');
    expect(alert).toHaveTextContent('emitida para outra instalação');
    expect(alert).toHaveTextContent('Os agentes existentes continuam protegidos.');
  });
});
