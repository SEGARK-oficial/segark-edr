import type { ReactNode } from 'react';
import { type CallSummary } from '../../api/aiGovernance';
import { KeyValue, Mono } from '../../components/ui';
import { CLIENT_LABEL, VIA_LABEL } from './governanceLabels';
import './ai.css';

export function ToolName({ s }: { s: Pick<CallSummary, 'tool' | 'server' | 'server_version' | 'client' | 'channel'> }) {
  return (
    <>
      <span className="ai-tool">
        <Mono>{s.tool}</Mono> <span className="muted">em</span> <Mono>{s.server}</Mono>
        {s.server_version ? <span className="muted small"> {s.server_version}</span> : null}
      </span>
      <div className="cell-sub">
        {CLIENT_LABEL[s.client] ?? s.client}, {VIA_LABEL[s.channel] ?? s.channel}
      </div>
    </>
  );
}

/** Só os nomes das chaves de primeiro nível: os valores nunca saem do host. */
export function ArgNames({ keys }: { keys: string[] }) {
  if (!keys.length) return <span className="muted">nenhum</span>;
  return (
    <span>
      {keys.map((k, i) => (
        <span key={k}>
          {i ? ', ' : ''}
          <code>{k}</code>
        </span>
      ))}
    </span>
  );
}

/** O que só o suporte e a auditoria procuram, recolhido: identificadores opacos, tamanhos e datas exatas. */
export function TechFacts({ items }: { items: [string, ReactNode][] }) {
  return (
    <details className="tech-details ai-tech">
      <summary>Detalhes técnicos</summary>
      <KeyValue items={items} />
    </details>
  );
}
