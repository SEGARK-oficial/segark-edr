import type { DependencyList } from 'react';
import type { RootCause } from '../../api/rootCause';
import { Icon, type IconName } from '../../components/icons';
import { Card, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';

const STEP_ICON: Record<string, IconName> = {
  auth_failures: 'warning',
  login: 'users',
  scheduled: 'refresh',
  file: 'audit',
  exec: 'actions',
  alert: 'detections',
};

const VIA_LABEL: Record<RootCause['files'][number]['via'], string> = {
  ssh_upload: 'enviado pela sessão SSH',
  download: 'baixado',
  local: 'gravado no host',
};

/** Causa raiz (backend openedr/root_cause.py): por onde o atacante entrou, de onde veio o executável e a cadeia até
 * a detecção, lidos da telemetria do host. O que não pôde ser sabido aparece como lacuna, nunca como certeza. */
export function RootCauseCard({ load, deps }: { load: (signal: AbortSignal) => Promise<RootCause>; deps: DependencyList }) {
  const state = useAsync(load, deps);
  return (
    <Card title="Causa raiz" subtitle="Como o ataque chegou até aqui, segundo a telemetria do host">
      <Loadable state={state} loadingText="Remontando a origem…">
        {(o) => (
          <div className="stack-tight">
            {o.summary ? <p><strong>{o.summary}</strong></p> : <p className="muted">A origem não aparece na telemetria.</p>}
            {o.chain.length ? (
              <ol className="evidence-trace" aria-label="Cadeia até a detecção">
                {o.chain.map((step, i) => (
                  <li key={`${step.kind}:${i}`} className={step.kind === 'alert' ? 'evidence-signal' : undefined}>
                    <span className="evidence-marker"><Icon name={STEP_ICON[step.kind] ?? 'audit'} size={15} /></span>
                    <div>
                      {step.kind === 'exec' ? <Mono>{step.text}</Mono> : <span>{step.text}</span>}
                      {step.at ? <span className="muted small evidence-time"><Time value={step.at} /></span> : null}
                    </div>
                  </li>
                ))}
              </ol>
            ) : null}
            {o.files.map((f) => (
              <p key={f.path} className="small">
                <Mono>{f.path}</Mono> {VIA_LABEL[f.via]} por <Mono>{f.by.exe || 'processo desconhecido'}</Mono>
                {f.by.cmdline ? <> (<Mono>{f.by.cmdline}</Mono>)</> : null}
                {f.by.link === 'pid_window' ? <span className="muted"> — vínculo só por pid e horário</span> : null}
              </p>
            ))}
            {o.downloads.length ? (
              <div className="small">
                <strong>Downloads do executável</strong>
                <ul>{o.downloads.map((d) => <li key={`${d.at}:${d.cmdline}`}><Mono>{d.cmdline}</Mono></li>)}</ul>
              </div>
            ) : null}
            {o.gaps.length ? (
              <ul className="muted small" aria-label="Lacunas">
                {o.gaps.map((g) => <li key={g}>{g}</li>)}
              </ul>
            ) : null}
          </div>
        )}
      </Loadable>
    </Card>
  );
}
