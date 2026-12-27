import { browserApi, type AccountKind, type BrowserCoverage, type CoverageState } from '../../api/browserData';
import { CardTable } from '../../components/CardTable';
import { DeviceRef } from '../../components/DeviceRef';
import { Badge, Card, KeyValue, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { LakeDown } from './LakeDown';
import {
  ACCOUNT_LABEL,
  BROWSER_MODE_LABEL,
  COVERAGE_LABEL,
  COVERAGE_NOTE,
  COVERAGE_ORDER,
  COVERAGE_TONE,
  COVERAGE_WHY,
  browserName,
} from './browserLabels';
import './ai.css';

function CoverageBadge({ state }: { state: CoverageState }) {
  return (
    <>
      <Badge tone={COVERAGE_TONE[state]}>{COVERAGE_LABEL[state]}</Badge>
      <div className="cell-sub">{COVERAGE_WHY[state]}</div>
    </>
  );
}

// ----------------------------------------------------------------------------- cobertura

type Row = { browser: string; state: CoverageState };

function byBrowser(d: BrowserCoverage) {
  const rows: Row[] = [...d.items.map((i) => ({ browser: i.browser, state: i.state })), ...d.gaps.map((g) => ({ browser: g.browser, state: g.state }))];
  const out = new Map<string, { covered: number; audit: number; none: number }>();
  for (const r of rows) {
    const cur = out.get(r.browser) ?? { covered: 0, audit: 0, none: 0 };
    if (r.state === 'covered' || r.state === 'policy_stale') cur.covered += 1;
    else if (r.state === 'audit_only') cur.audit += 1;
    else cur.none += 1;
    out.set(r.browser, cur);
  }
  return [...out.entries()].sort(([a], [b]) => a.localeCompare(b));
}

export function BrowserCoverage() {
  const page = useAsync((signal) => browserApi.coverage(signal), []);
  return (
    <Loadable state={page} skeleton="table">
      {(d) => {
        const browsers = byBrowser(d);
        const accounts = d.items.reduce<Record<AccountKind, number>>(
          (acc, i) => ({ corporate: acc.corporate + i.accounts.corporate, personal: acc.personal + i.accounts.personal, unknown: acc.unknown + i.accounts.unknown }),
          { corporate: 0, personal: 0, unknown: 0 },
        );
        const audit = d.totals.audit_only ?? 0;
        const stale = d.totals.policy_stale ?? 0;
        const states = COVERAGE_ORDER.filter((s) => (d.totals[s] ?? 0) > 0);
        return (
          <>
            <p className="ai-summary" role="status">
              {plural(d.covered, 'instalação coberta', 'instalações cobertas')}
              {audit ? <> (das quais {formatNumber(audit)} só relatam)</> : null}
              {stale ? <> · {plural(stale, 'instalação com política antiga', 'instalações com política antiga')}</> : null} · {plural(d.not_covered, 'sem cobertura', 'sem cobertura')}
            </p>
            <p className="muted small">
              Sem cobertura não é bloqueio: nesses navegadores a extensão não decide nada e o envio segue sem passar por ela. Digitar e a
              resposta do app só relatam, nunca retêm.
            </p>
            {d.catalog.account < d.catalog.apps || d.catalog.response < d.catalog.apps ? (
              <p className="muted small">
                Coberto é o que se cola, envia e anexa. Dos {formatNumber(d.catalog.apps)} apps do catálogo, a extensão lê a conta em{' '}
                {formatNumber(d.catalog.account)} e a resposta em {formatNumber(d.catalog.response)}: nos outros, a conta é desconhecida e a resposta não é
                lida.
              </p>
            ) : null}
            {!d.inventory_available ? <LakeDown what="a lista de navegadores sem extensão (inventário de pacotes)" /> : null}
            <div className="ai-order-grid">
              <Card title="Por navegador" subtitle="Instalações que relatam e navegadores que o inventário do agente vê sem a extensão." flush>
                {browsers.length === 0 ? (
                  <p className="ai-card-pad muted">Nenhuma extensão relatou ainda e o inventário não mostra navegadores.</p>
                ) : (
                  <div className="table-wrap">
                    <CardTable className="table table-dense">
                      <caption className="sr-only">Cobertura por navegador</caption>
                      <thead>
                        <tr>
                          <th scope="col">Navegador</th>
                          <th scope="col" className="num">Coberto</th>
                          <th scope="col" className="num">Só relata</th>
                          <th scope="col" className="num">Sem cobertura</th>
                        </tr>
                      </thead>
                      <tbody>
                        {browsers.map(([b, c]) => (
                          <tr key={b}>
                            <td>{browserName(b)}</td>
                            <td className="num">{formatNumber(c.covered)}</td>
                            <td className="num">{formatNumber(c.audit)}</td>
                            <td className="num">{formatNumber(c.none)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </CardTable>
                  </div>
                )}
              </Card>
              <Card title="Por conta" subtitle="Decisões relatadas por tipo de conta no app de IA. Só o domínio da conta corporativa sai do navegador." flush>
                <div className="ai-card-pad">
                  <KeyValue
                    items={[
                      [ACCOUNT_LABEL.corporate, formatNumber(accounts.corporate)],
                      [ACCOUNT_LABEL.personal, formatNumber(accounts.personal)],
                      [
                        ACCOUNT_LABEL.unknown,
                        <span key="u">
                          {formatNumber(accounts.unknown)} <span className="muted small">coberto, conta desconhecida: valem as regras de conta desconhecida</span>
                        </span>,
                      ],
                    ]}
                  />
                </div>
              </Card>
            </div>
            {states.length ? (
              <Card title="Estados" flush>
                <div className="ai-card-pad">
                  <KeyValue
                    items={states.map((s) => [
                      <span key={s}>
                        {COVERAGE_LABEL[s]}: {COVERAGE_WHY[s]}
                      </span>,
                      <span key={`${s}-n`}>
                        {formatNumber(d.totals[s] ?? 0)} <span className="muted small">{COVERAGE_NOTE[s]}</span>
                      </span>,
                    ])}
                  />
                </div>
              </Card>
            ) : null}
            <Card title="Instalações da extensão" subtitle="Uma por perfil de navegador. O estado sai do último batimento e da data dele." flush>
              {d.items.length === 0 ? (
                <p className="ai-card-pad muted">Nenhuma extensão relatou ainda. Distribua a política pela aba Distribuição.</p>
              ) : (
                <div className="table-wrap">
                  <CardTable className="table table-dense">
                    <caption className="sr-only">Instalações da extensão, da mais recente</caption>
                    <thead>
                      <tr>
                        <th scope="col">Host</th>
                        <th scope="col">Navegador</th>
                        <th scope="col">Cobertura</th>
                        <th scope="col">Política</th>
                        <th scope="col">Contas vistas</th>
                        <th scope="col">Último batimento</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.items.map((i) => (
                        <tr key={i.install_id}>
                          <td className="cell-stack">
                            {i.device_id ? <DeviceRef deviceId={i.device_id} hostname={i.hostname} /> : <span>{i.device_ref ?? 'sem referência'}</span>}
                            <div className="cell-sub">
                              perfil <Mono>{i.install_id.slice(0, 8)}</Mono>
                            </div>
                          </td>
                          <td className="cell-stack">
                            {browserName(i.browser)} {i.browser_version ?? ''}
                            <div className="cell-sub">extensão {i.extension_version ?? '—'}</div>
                          </td>
                          <td className="cell-stack">
                            <CoverageBadge state={i.state} />
                            {(i.state === 'policy_invalid' || i.state === 'policy_stale') && i.state_reason ? (
                              <div className="cell-sub">
                                campo <Mono>{i.state_reason}</Mono>
                              </div>
                            ) : null}
                            {i.policy_since ? (
                              <div className="cell-sub">
                                desde <Time value={i.policy_since} />
                              </div>
                            ) : null}
                          </td>
                          <td className="cell-stack">
                            {i.policy_rev ? <Mono>{i.policy_rev}</Mono> : '—'}
                            {i.mode ? <div className="cell-sub">{BROWSER_MODE_LABEL[i.mode]}</div> : null}
                          </td>
                          <td className="cell-stack">
                            {(['corporate', 'personal', 'unknown'] as const)
                              .filter((k) => i.accounts[k] > 0)
                              .map((k) => `${ACCOUNT_LABEL[k].toLowerCase()} ${formatNumber(i.accounts[k])}`)
                              .join(' · ') || '—'}
                            {i.allowed ? <div className="cell-sub">{plural(i.allowed, 'envio limpo permitido', 'envios limpos permitidos')}</div> : null}
                            {i.dropped ? <div className="cell-sub">{plural(i.dropped, 'evento descartado na fila', 'eventos descartados na fila')}</div> : null}
                          </td>
                          <td>
                            <Time value={i.last_heartbeat_at ?? i.last_seen_at} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </CardTable>
                </div>
              )}
            </Card>
            {d.gaps.length ? (
              <Card title="Navegadores sem a extensão" subtitle="O inventário de pacotes do agente (últimos 30 dias) mostra o navegador e nenhuma extensão relata deste host." flush>
                <div className="table-wrap">
                  <CardTable className="table table-dense">
                    <caption className="sr-only">Navegadores sem a extensão</caption>
                    <thead>
                      <tr>
                        <th scope="col">Host</th>
                        <th scope="col">Navegador</th>
                        <th scope="col">Cobertura</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.gaps.map((g) => (
                        <tr key={`${g.device_id}:${g.browser}`}>
                          <td>
                            <DeviceRef deviceId={g.device_id} hostname={g.hostname} />
                          </td>
                          <td>{browserName(g.browser)}</td>
                          <td className="cell-stack">
                            <CoverageBadge state={g.state} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </CardTable>
                </div>
              </Card>
            ) : null}
          </>
        );
      }}
    </Loadable>
  );
}
