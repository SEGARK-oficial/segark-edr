import { Suspense, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import { Tabs, type TabDef } from '../../components/Tabs';
import { Loading, PageHeader, Segmented } from '../../components/ui';
import { usePageTitle } from '../../hooks/usePageTitle';
import { AI_INVENTORY, AI_POLICIES, AI_RESPONSE, AI_SESSIONS, aiHref } from '../../lib/aiRoutes';
import './ai.css';

/**
 * O que os cinco destinos da governança de IA têm em comum: a navegação entre eles, o título e uma linha de abas (um
 * nível só). A aba fica em `tab`; quando a aba tem mais de uma visão, a visão fica em `secao`.
 */

const DESTINATIONS = [
  { to: aiHref(), label: 'Visão geral' },
  { to: AI_INVENTORY, label: 'Inventário' },
  { to: AI_SESSIONS, label: 'Sessões' },
  { to: AI_RESPONSE, label: 'Aprovações e resposta' },
  { to: AI_POLICIES, label: 'Políticas e cobertura' },
] as const;

export function AiNav({ current }: { current: string }) {
  return (
    <nav className="ai-nav" aria-label="Governança de IA">
      {DESTINATIONS.map((d) => (
        <Link key={d.to} to={d.to} aria-current={d.to === current ? 'page' : undefined}>
          {d.label}
        </Link>
      ))}
    </nav>
  );
}

export function AiPage({ current, title, subtitle, actions, children }: { current: string; title: string; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  usePageTitle(title);
  return (
    <div className="ai-page">
      <AiNav current={current} />
      <PageHeader title={title} subtitle={subtitle} actions={actions} />
      <Suspense fallback={<Loading />}>{children}</Suspense>
    </div>
  );
}

/** As abas de um destino, com a escolhida na URL; trocar de aba começa sem os filtros da anterior. */
export function AiTabs<K extends string>({ tabs, label, children }: { tabs: TabDef<K>[]; label: string; children: (tab: K) => ReactNode }) {
  const [params, setParams] = useSearchParams();
  const tab = tabs.find((t) => t.key === params.get('tab'))?.key ?? tabs[0].key;
  return (
    <Tabs tabs={tabs} current={tab} onChange={(next) => setParams(next === tabs[0].key ? {} : { tab: next })} label={label}>
      <Suspense fallback={<Loading />}>{children(tab)}</Suspense>
    </Tabs>
  );
}

/** As visões de uma aba (`secao` na URL): o mesmo assunto por outro ângulo, não outra navegação. */
export function AiViews<K extends string>({ views, legend, children }: { views: { value: K; label: string }[]; legend: string; children: (view: K) => ReactNode }) {
  const [params, setParams] = useSearchParams();
  const view = views.find((v) => v.value === params.get('secao'))?.value ?? views[0].value;
  const go = (next: K) => {
    const p = new URLSearchParams();
    const tab = params.get('tab');
    if (tab) p.set('tab', tab);
    if (next !== views[0].value) p.set('secao', next);
    setParams(p);
  };
  return (
    <>
      <div className="ai-views">
        <Segmented legend={legend} value={view} onChange={go} options={views} />
      </div>
      {children(view)}
    </>
  );
}
