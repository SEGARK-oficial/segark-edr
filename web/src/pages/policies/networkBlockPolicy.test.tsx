import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { PolicyDetail } from '../../api/policies';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { detail, typesFixture, version } from '../../test/policyFixtures';
import { renderApp } from '../../test/render';
import { controlContentIssues } from './controlContent';
import { checkBlockAddress, checkBlockDomain, checkNetworkBlockEntry } from './networkBlockContent';

function routes(policy: PolicyDetail, extra: Route[] = []): Route[] {
  return [
    ['GET', `/api/policies/${policy.id}`, () => json(200, policy)],
    ['GET', '/api/policy-types', () => json(200, typesFixture())],
    ...extra,
  ];
}

function saved(mock: ReturnType<typeof installFetch>, id: string): { network_block: Record<string, unknown> } {
  return (mock.to('POST', `/api/policies/${id}/versions`)[0].body as { content: { network_block: Record<string, unknown> } }).content;
}

describe('bloqueio de rede: conferências do lado do cliente', () => {
  it('aceita host, rede, mapeado e rejeita o que o agente recusa', () => {
    for (const ok of ['203.0.113.7', '198.51.100.0/24', '10.0.0.0/8', '2001:db8::/32', '2001:db8::1', '::ffff:203.0.113.7', '::ffff:198.51.100.0/120'])
      expect(checkBlockAddress(ok)).toBeNull();
    expect(checkBlockAddress('10.0.0.0/7')).toMatch(/ampla demais.*\/8/);
    expect(checkBlockAddress('0.0.0.0/0')).toMatch(/ampla demais/);
    expect(checkBlockAddress('2000::/15')).toMatch(/ampla demais.*\/16/);
    expect(checkBlockAddress('::ffff:0:0/96')).toMatch(/ampla demais/);
    expect(checkBlockAddress('198.51.100.1/24')).toMatch(/bits de host/);
    expect(checkBlockAddress('127.0.0.1')).toMatch(/protegida 127\.0\.0\.0\/8/);
    expect(checkBlockAddress('169.254.10.0/24')).toMatch(/169\.254\.0\.0\/16/);
    expect(checkBlockAddress('224.0.0.0/8')).toMatch(/224\.0\.0\.0\/4/);
    expect(checkBlockAddress('240.1.2.3')).toMatch(/240\.0\.0\.0\/4/);
    expect(checkBlockAddress('0.0.0.0/8')).toMatch(/0\.0\.0\.0\/8/);
    expect(checkBlockAddress('::1')).toMatch(/::1\/128/);
    expect(checkBlockAddress('::')).toMatch(/::\/128/);
    expect(checkBlockAddress('fe80::1')).toMatch(/fe80::\/10/);
    expect(checkBlockAddress('ff02::1')).toMatch(/ff00::\/8/);
    expect(checkBlockAddress('::ffff:127.0.0.1')).toMatch(/127\.0\.0\.0\/8/);
    expect(checkBlockAddress('not-an-ip')).toMatch(/não é um IP/);
    expect(checkBlockAddress('1.2.3.4/33')).toMatch(/não é um IP/);
  });

  it('domínio: LDH minúsculo, 2+ rótulos, punycode, sem ponto final', () => {
    for (const ok of ['exemplo.com', 'a-b.example.co', 'xn--bcher-kva.example']) expect(checkBlockDomain(ok)).toBeNull();
    expect(checkBlockDomain('localhost')).toMatch(/dois rótulos/);
    expect(checkBlockDomain('Exemplo.com')).toMatch(/minúsculas/);
    expect(checkBlockDomain('exemplo.com.')).toMatch(/ponto no fim/);
    expect(checkBlockDomain('-a.com')).toMatch(/hífen/);
    expect(checkBlockDomain('a-.com')).toMatch(/hífen/);
    expect(checkBlockDomain('a_b.com')).toMatch(/letras minúsculas, dígitos e hífen/);
    expect(checkBlockDomain('bücher.example')).toMatch(/punycode/);
    expect(checkBlockDomain('1.2.3.4')).toMatch(/só de dígitos/);
    expect(checkBlockDomain(`${'a'.repeat(64)}.com`)).toMatch(/1 a 63/);
    expect(checkBlockDomain(`${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(63)}.com`)).toMatch(/253/);
  });

  it('entrada: um só entre endereço e domínio, direção, subdomínios, ID, vencimento e motivo', () => {
    expect(checkNetworkBlockEntry({ id: 'a:1', address: '203.0.113.0/24', direction: 'out', reason: 'x' })).toEqual([]);
    expect(checkNetworkBlockEntry({ id: 'd', domain: 'exemplo.com', include_subdomains: true, direction: 'out', expires_at: 1900000000 })).toEqual([]);
    expect(checkNetworkBlockEntry({ id: 'd', domain: 'exemplo.com', direction: 'in' }).join()).toMatch(/só vale no sentido de saída/);
    expect(checkNetworkBlockEntry({ id: 'a', address: '203.0.113.7', include_subdomains: true }).join()).toMatch(/Subdomínios só valem para domínio/);
    expect(checkNetworkBlockEntry({ id: 'a', address: '203.0.113.7', domain: 'exemplo.com' }).join()).toMatch(/só o endereço ou só o domínio/);
    expect(checkNetworkBlockEntry({ id: 'a' }).join()).toMatch(/só o endereço ou só o domínio/);
    expect(checkNetworkBlockEntry({ id: 'a b', address: '203.0.113.7' }).join()).toMatch(/^ID:/);
    expect(checkNetworkBlockEntry({ id: 'a', address: '203.0.113.7' }, [{ id: 'a' }]).join()).toMatch(/repetido/);
    expect(checkNetworkBlockEntry({ id: 'a', address: '203.0.113.7', direction: 'sideways' }).join()).toMatch(/Sentido/);
    expect(checkNetworkBlockEntry({ id: 'a', address: '203.0.113.7', expires_at: 0 }).join()).toMatch(/vencimento inválida/);
    expect(checkNetworkBlockEntry({ id: 'a', address: '203.0.113.7', expires_at: 7258118401 }).join()).toMatch(/vencimento inválida/);
    expect(checkNetworkBlockEntry({ id: 'a', address: '203.0.113.7', reason: 'x'.repeat(129) }).join()).toMatch(/Motivo: 1 a 128/);
    expect(checkNetworkBlockEntry({ id: 'a', address: '203.0.113.7', reason: 'a\nb' }).join()).toMatch(/Motivo/);
  });

  it('o conteúdo cobra a validade padrão dentro da máxima e os limites da lista', () => {
    const meta = typesFixture().types.find((t) => t.type === 'network_block')!;
    expect(
      controlContentIssues(meta, { network_block: { entries: [], dynamic: { default_ttl_secs: 90000, max_ttl_secs: 86400 } } }).join(),
    ).toMatch(/validade padrão não pode passar/);
    const many = Array.from({ length: 1025 }, (_, i) => ({ id: `d${i}`, domain: `a${i}.example.com` }));
    expect(controlContentIssues(meta, { network_block: { entries: many } }).join()).toMatch(/No máximo 1024 domínios \(há 1025\)/);
  });
});

describe('Política de bloqueio de rede (editor)', () => {
  it('adiciona endereço e domínio, mostra os contadores, recusa o inválido e salva', async () => {
    const user = userEvent.setup();
    const base = detail('network_block', { id: 'pn', type: 'network_block' });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(base, [['POST', '/api/policies/pn/versions', () => json(201, version(2))]]),
    ]);
    renderApp('/policies/pn');
    const form = await screen.findByRole('form', { name: 'Adicionar entrada de bloqueio' });
    expect(screen.getByText(/0 de 4096 endereços · 0 de 1024 domínios/)).toBeInTheDocument();

    const target = within(form).getByLabelText(/Endereço ou rede \(CIDR\)/);
    await user.type(target, '10.0.0.0/7');
    await user.click(within(form).getByRole('button', { name: 'Adicionar entrada' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(/ampla demais/);
    await user.clear(target);
    await user.type(target, '127.0.0.1');
    await user.click(within(form).getByRole('button', { name: 'Adicionar entrada' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(/127\.0\.0\.0\/8/);
    await user.clear(target);
    await user.type(target, '198.51.100.1/24');
    await user.click(within(form).getByRole('button', { name: 'Adicionar entrada' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(/bits de host/);
    await user.clear(target);
    await user.type(target, '198.51.100.0/24');
    await user.selectOptions(within(form).getByLabelText(/Sentido/), 'out');
    await user.type(within(form).getByLabelText(/Motivo/), 'C2 conhecido');
    await user.click(within(form).getByRole('button', { name: 'Adicionar entrada' }));
    expect(await screen.findByLabelText('Endereço ou rede da entrada 1')).toHaveValue('198.51.100.0/24');

    await user.selectOptions(within(form).getByLabelText('Tipo'), 'domain');
    const domain = within(form).getByLabelText(/Domínio/);
    await user.type(domain, 'Exemplo.COM');
    await user.click(within(form).getByRole('button', { name: 'Adicionar entrada' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(/minúsculas/);
    await user.clear(domain);
    await user.type(domain, 'exemplo.com');
    await user.click(within(form).getByLabelText('Incluir subdomínios'));
    await user.click(within(form).getByRole('button', { name: 'Adicionar entrada' }));
    expect(await screen.findByLabelText('Domínio da entrada 2')).toHaveValue('exemplo.com');
    expect(screen.getByLabelText('Sentido da entrada 1')).toHaveValue('out');
    expect(screen.queryByLabelText('Sentido da entrada 2')).toBeNull();
    expect(screen.getByLabelText('Incluir subdomínios da entrada 2')).toBeChecked();
    expect(screen.getByText(/1 de 4096 endereços · 1 de 1024 domínios/)).toBeInTheDocument();

    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'bloqueio de teste');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    expect(saved(mock, 'pn').network_block.entries).toEqual([
      { id: 'rede-1', address: '198.51.100.0/24', direction: 'out', reason: 'C2 conhecido' },
      { id: 'dominio-2', domain: 'exemplo.com', direction: 'out', include_subdomains: true },
    ]);
  });

  it('um ID repetido na lista e um domínio com sentido de entrada bloqueiam o salvamento', async () => {
    const base = detail('network_block', { id: 'pn', type: 'network_block' });
    base.versions[0].content = {
      network_block: {
        v: 1,
        mode: 'audit',
        entries: [
          { id: 'x', address: '203.0.113.7' },
          { id: 'x', domain: 'exemplo.com', direction: 'in' },
        ],
        never_block: [],
        dynamic: { mode: 'off', default_ttl_secs: 3600, max_ttl_secs: 86400, max_entries: 1024, max_per_minute: 60 },
      },
    };
    installFetch([...sessionRoutes('admin'), ...routes(base)]);
    renderApp('/policies/pn');
    expect((await screen.findAllByText('ID "x" repetido.')).length).toBeGreaterThan(0);
    expect(screen.getAllByText('Domínio só vale no sentido de saída.').length).toBeGreaterThan(0);
    expect(screen.getByRole('button', { name: 'Salvar como nova versão' })).toBeDisabled();
  });

  it('a lista de DoH pede confirmação, avisa e acrescenta sem repetir', async () => {
    const user = userEvent.setup();
    const base = detail('network_block', { id: 'pn', type: 'network_block' });
    base.versions[0].content = {
      network_block: {
        v: 1,
        mode: 'off',
        entries: [{ id: 'doh-1', address: '198.51.100.1', direction: 'out' }],
        never_block: [],
        dynamic: { mode: 'off', default_ttl_secs: 3600, max_ttl_secs: 86400, max_entries: 1024, max_per_minute: 60 },
      },
    };
    installFetch([...sessionRoutes('admin'), ...routes(base)]);
    renderApp('/policies/pn');
    await user.click(await screen.findByRole('button', { name: 'Bloquear resolvedores DoH públicos' }));
    const dialog = await screen.findByRole('dialog', { name: 'Bloquear resolvedores DoH públicos' });
    expect(dialog).toHaveTextContent('Pode quebrar hosts que usam esses resolvedores de forma legítima.');
    await user.click(within(dialog).getByRole('button', { name: 'Adicionar entradas' }));
    expect(await screen.findByText(/1 entrada adicionada/)).toBeInTheDocument();
    expect(screen.getByLabelText('ID da entrada 2')).toHaveValue('doh-2');
    expect(screen.queryByLabelText('ID da entrada 3')).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Bloquear resolvedores DoH públicos' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Adicionar entradas' }));
    expect(await screen.findByText(/Nenhuma entrada nova/)).toBeInTheDocument();
    expect(screen.queryByLabelText('ID da entrada 3')).toBeNull();
  });

  it('cancelar a confirmação do DoH não acrescenta nada; sem permissão o editor é só leitura', async () => {
    const user = userEvent.setup();
    const base = detail('network_block', { id: 'pn', type: 'network_block' });
    installFetch([...sessionRoutes('admin'), ...routes(base)]);
    const first = renderApp('/policies/pn');
    await user.click(await screen.findByRole('button', { name: 'Bloquear resolvedores DoH públicos' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Voltar' }));
    expect(screen.queryByLabelText('ID da entrada 1')).toBeNull();
    first.unmount();

    const ro = detail('network_block', { id: 'pn', type: 'network_block' });
    ro.versions[0].content = { network_block: { v: 1, mode: 'audit', entries: [{ id: 'a', address: '203.0.113.7' }], never_block: [], dynamic: {} } };
    installFetch([...sessionRoutes('analyst'), ...routes(ro)]);
    renderApp('/policies/pn');
    expect(await screen.findByLabelText('ID da entrada 1')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Adicionar entrada' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Remover a entrada 1' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Bloquear resolvedores DoH públicos' })).toBeNull();
  });
});
