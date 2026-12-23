import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, type Route } from '@playwright/test';
import { FX_AGENT, FX_CONNECTORS, FX_SPECS, fxAgentDetail, fxIdentityList } from '../../src/pages/ai/aiIdentityFixtures';
import { FX_HEALTH, FX_INSTANCES, FX_CHANGES, fxAsset, fxAssets, fxOrder } from '../../src/pages/ai/aiFixtures';
import { FX_BR_COVERAGE, FX_BR_SIMULATION, FX_TOKENS, fxBrowserPolicy, fxDecisions, fxNetwork } from '../../src/pages/ai/browserFixtures';
import {
  FX_ACCESS,
  FX_ACCESSES,
  FX_CAPTURE,
  FX_ERASURES,
  FX_GRANTS,
  FX_KEY_CODE,
  FX_SEARCH,
  FX_TREE,
  fxSessionDetail,
  fxSessions,
  fxSettings,
} from '../../src/pages/ai/conversationFixtures';
import { FX_ENFORCEMENT, FX_EXCEPTIONS, FX_LEARNED, FX_OVERVIEW, fxProposal } from '../../src/pages/ai/execTrustFixtures';
import { FX_COVERAGE, FX_HOSTS, FX_POLICY, FX_SIMULATION, fxApproval, fxCalls, fxLock, fxPending } from '../../src/pages/ai/governanceFixtures';
import { fxHostCoverage, fxOverview } from '../../src/pages/ai/overviewFixtures';
import { FX_AUTOMATION, FX_METRICS, FX_TARGETS, fxSummary } from '../../src/pages/ai/responseFixtures';
import { licensed } from '../../src/test/licenseFixtures';
import { FX_AIBOM_SUMMARY, FX_CONTROLS, fxAssessmentList } from '../../src/pages/ai/supplyChainFixtures';

/*
 * A API da governança de IA inteira, SIMULADA e com DADOS FICTÍCIOS, para as specs que andam entre os destinos. As
 * listas grandes são geradas aqui (volume), com total e página como o servidor devolve.
 */

export type Role = 'analyst' | 'responder' | 'admin';
export type Handler = (url: URL, method: string, body: unknown) => unknown;
/** Um handler que devolve isto responde com o erro dele. */
export const fail = (status: number, message = 'indisponível (fictício)') => ({ __status: status, error: { code: 'unavailable', message } });

export function user(role: Role) {
  return {
    id: '77777777-7777-4777-8777-777777777777',
    tenant_id: '99999999-9999-4999-8999-999999999999',
    username: 'ana',
    full_name: 'Ana Exemplo (fictícia)',
    email: null,
    role,
    is_platform_admin: false,
    disabled: false,
    must_change_password: false,
    last_login_at: '2026-12-20T08:00:00Z',
    created_at: '2026-10-01T12:00:00Z',
  };
}

/** `total` ativos fictícios, com a página e a ordem que a tela pediu. */
export function manyAssets(url: URL, total = 620) {
  const limit = Number(url.searchParams.get('limit') ?? 50);
  const offset = Number(url.searchParams.get('offset') ?? 0);
  const items = Array.from({ length: Math.max(0, Math.min(limit, total - offset)) }, (_, i) => {
    const n = offset + i + 1;
    return fxAsset({
      asset_id: `mcp:ficticio-${n}`,
      name: `servidor-ficticio-${String(n).padStart(3, '0')}`,
      hostname: `estacao-ficticia-${String((n % 90) + 1).padStart(3, '0')}`,
      risk: n < 20 ? 'high' : n < 120 ? 'medium' : 'none',
    });
  });
  const page = fxAssets(items);
  return { ...page, total, limit, offset, counts: { ...page.counts, all: total, hosts: 90, by_type: { ...page.counts!.by_type, mcp_server: total } } };
}

export function aiRoutes(role: Role): Record<string, Handler> {
  const u = user(role);
  const empty = { items: [], total: 0, limit: 50, offset: 0 };
  return {
    'POST /api/auth/refresh': () => ({ access_token: 'fict', token_type: 'bearer', expires_in: 900, must_change_password: false, user: u }),
    'GET /api/auth/me': () => ({ ...u, tenant: { id: u.tenant_id, slug: 'ficticio', name: 'Cliente fictício' } }),
    'GET /api/users': () => empty,
    'GET /api/license': () => licensed,
    'GET /api/ai/overview': (url) => fxOverview({ window_days: Number(url.searchParams.get('days') ?? 7) }),
    'GET /api/ai/overview/hosts': (url) => fxHostCoverage(url.searchParams.get('state')),
    'GET /api/ai/assets': (url) => {
      const type = url.searchParams.get('type');
      return fxAssets(fxAssets().items.filter((i) => !type || i.asset_type === type));
    },
    'GET /api/ai/changes': () => ({ available: true, days: 30, total: FX_CHANGES.length, limit: 50, offset: 0, items: FX_CHANGES }),
    'GET /api/ai/health': () => ({ available: true, items: FX_HEALTH }),
    'GET /api/ai/instances': () => ({ available: true, days: 7, items: FX_INSTANCES }),
    'GET /api/ai/containments': () => {
      const o = fxOrder();
      const row = { id: o.id, state: o.state, device_id: o.device.id, hostname: o.device.hostname, instance: o.instance, app: null, rule_id: 'OEDR-BHV-0422', rule_title: 'Agente de IA transfere dados para fora (fictício)', requested_by: o.requested_by, approved_by: null, created_at: o.created_at, attempts: 0, confirmed: null, processes: 3 };
      return { items: [row], total: 1, limit: 50, offset: 0 };
    },
    'GET /api/ai/supply-chain/assessments': (url) => fxAssessmentList(url.searchParams.get('status')),
    'GET /api/ai/supply-chain/aibom': () => FX_AIBOM_SUMMARY,
    'GET /api/ai/supply-chain/controls': () => FX_CONTROLS,
    'GET /api/ai/identities': () => fxIdentityList(),
    [`GET /api/ai/identities/agent/${FX_AGENT}`]: () => fxAgentDetail(),
    'GET /api/ai/connectors': () => ({ items: FX_CONNECTORS, can_manage: role === 'admin' }),
    'GET /api/ai/connectors/kinds': () => ({ items: FX_SPECS }),
    'GET /api/ai/response-orders': () => ({ items: [fxSummary()], total: 1, limit: 50, offset: 0, automation: FX_AUTOMATION }),
    'GET /api/ai/response-orders/metrics': () => FX_METRICS,
    'GET /api/ai/response-orders/targets': () => FX_TARGETS,
    'GET /api/ai/governance/approvals/pending': () => ({ available: true, items: [fxPending()], total: 1 }),
    'GET /api/ai/governance/approvals': () => ({ items: [fxApproval()], total: 1, limit: 20, offset: 0 }),
    'GET /api/ai/governance/calls': () => fxCalls(),
    'GET /api/ai/governance/coverage': () => FX_COVERAGE,
    'GET /api/ai/governance/hosts': () => ({ items: FX_HOSTS }),
    'GET /api/ai/governance/locks': () => ({ items: [fxLock()], total: 1, limit: 25, offset: 0 }),
    'GET /api/ai/governance/policy': () => FX_POLICY,
    'POST /api/ai/governance/simulate': () => FX_SIMULATION,
    'GET /api/ai/exec-trust/overview': () => FX_OVERVIEW,
    'GET /api/ai/exec-trust/proposals': () => ({ items: [fxProposal()], current_rev: '2026-12-20.1' }),
    'GET /api/ai/exec-trust/learned': () => FX_LEARNED,
    'GET /api/ai/exec-trust/exceptions': () => FX_EXCEPTIONS,
    'GET /api/ai/exec-trust/enforcement': () => FX_ENFORCEMENT,
    'GET /api/ai/browser/coverage': () => FX_BR_COVERAGE,
    'GET /api/ai/browser/decisions': () => fxDecisions(),
    'GET /api/ai/browser/network': () => fxNetwork(),
    'GET /api/ai/browser/policy': () => fxBrowserPolicy(),
    'GET /api/ai/browser/tokens': () => ({ items: FX_TOKENS }),
    'POST /api/ai/browser/simulate': () => FX_BR_SIMULATION,
    'GET /api/ai/conversations/sessions': (url) => fxSessions(url),
    [`GET /api/ai/conversations/sessions/${FX_KEY_CODE}`]: () => fxSessionDetail(true, false),
    [`GET /api/ai/conversations/sessions/${FX_KEY_CODE}/tree`]: () => FX_TREE,
    'GET /api/ai/conversations/settings': () => fxSettings(true),
    'GET /api/ai/conversations/capture': () => ({ ...FX_CAPTURE, windows_hosts: { total: 7, honoring: 4, not_honoring: 3 } }),
    'GET /api/ai/conversations/grants': () => ({ items: FX_GRANTS }),
    'GET /api/ai/conversations/accesses': () => ({ items: FX_ACCESSES }),
    'GET /api/ai/conversations/erasures': () => ({ items: FX_ERASURES }),
    'POST /api/ai/conversations/access': () => FX_ACCESS,
    'POST /api/ai/conversations/search': () => FX_SEARCH,
  };
}

/** Responde à API inteira; devolve os erros de página e as rotas sem resposta simulada. */
export async function mockAi(page: Page, role: Role, extra: Record<string, Handler> = {}) {
  const problems: string[] = [];
  page.on('pageerror', (e) => problems.push(e.message));
  const routes = { ...aiRoutes(role), ...extra };
  await page.route(
    (url) => url.pathname.startsWith('/api/'),
    async (route: Route) => {
      const url = new URL(route.request().url());
      const key = `${route.request().method()} ${url.pathname}`;
      const handler = routes[key];
      if (!handler) problems.push(`sem simulação: ${key}`);
      const out = handler ? handler(url, route.request().method(), route.request().postDataJSON()) : fail(404, `no mock for ${key}`);
      const status = (out as { __status?: number }).__status ?? 200;
      await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(out) });
    },
  );
  return problems;
}

export async function settle(page: Page) {
  await page.evaluate(async () => {
    // o navegador congela a transição do que não desenha (dentro de um <details> fechado): ela nunca terminaria
    const drawn = document.getAnimations().filter((a) => (a.effect as KeyframeEffect | null)?.target?.checkVisibility() ?? true);
    await Promise.all(drawn.map((a) => a.finished.catch(() => undefined)));
  });
}

export async function axe(page: Page, label: string) {
  await settle(page);
  const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
  expect(result.passes.length, `axe avaliou regras em ${label}`).toBeGreaterThan(10);
  const summary = result.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join(' | ')}`);
  expect.soft(summary, `axe em ${label}`).toEqual([]);
}

/** Refluxo (1.4.10): a página não rola na horizontal a 320 px; tabela larga rola dentro da própria região. */
export async function narrow(page: Page, label: string) {
  await page.setViewportSize({ width: 320, height: 800 });
  await settle(page);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect.soft(overflow, `rolagem horizontal da página em 320 px (${label})`).toBeLessThanOrEqual(0);
  await axe(page, `${label} a 320 px`);
  await page.setViewportSize({ width: 1280, height: 900 });
}

export async function theme(page: Page, name: 'dark' | 'light') {
  await page.evaluate((t) => {
    window.localStorage.setItem('openedr.theme', t);
    document.documentElement.dataset.theme = t;
  }, name);
}
