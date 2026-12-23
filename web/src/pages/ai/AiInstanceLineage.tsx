import { useId } from 'react';
import type { BehaviorChain } from '../../api/behavior';
import { Mono } from '../../components/ui';
import { BEHAVIOR_STEP_LABEL, confidenceText } from '../../lib/labels';
import { parseInstance } from './aiLabels';
import './ai.css';

/**
 * The AI agent instance of a `mark_origin` detection, as a minimal graph read top to bottom: the instance root (where
 * the context mark was born), the processes of the chain that carried the inherited mark, and the detection. Each
 * relation says where it comes from and how much it can be trusted (once, in the legend: the same two relations repeat
 * along the path), so the analyst knows what the containment would aim at before preparing it.
 */
export function AiInstanceLineage({
  instance,
  chain,
  processGuid,
  ruleId,
  confidence,
}: {
  instance: string;
  chain: BehaviorChain | null | undefined;
  processGuid?: string;
  ruleId: string;
  confidence?: string;
}) {
  const captionId = useId();
  const root = parseInstance(instance);
  if (!root) return null;
  // the processes of the chain (first time each appears), the root excluded
  const seen = new Set<string>([instance]);
  const procs: { guid: string; pid: number | null; steps: string[] }[] = [];
  for (const s of chain?.steps ?? []) {
    const guid = s.process_guid ?? '';
    if (!guid) continue;
    const what = `passo ${s.n} · ${BEHAVIOR_STEP_LABEL[s.kind] ?? s.kind}`;
    const known = procs.find((p) => p.guid === guid);
    if (known) {
      known.steps.push(what);
      continue;
    }
    if (seen.has(guid)) continue;
    seen.add(guid);
    procs.push({ guid, pid: s.pid ?? parseInstance(guid)?.pid ?? null, steps: [what] });
  }
  if (processGuid && !seen.has(processGuid)) {
    procs.push({ guid: processGuid, pid: parseInstance(processGuid)?.pid ?? null, steps: [] });
  }
  const conf = confidence ? confidenceText(confidence) : 'não informada';
  const lastEdge = procs.length ? 'agiu na cadeia da regra' : 'agregada pela instância';
  return (
    <figure className="ai-lineage" aria-labelledby={captionId}>
      <figcaption id={captionId}>Instância de agente de IA desta detecção</figcaption>
      <ol className="ai-lin">
        <li className="ai-lin-node ai-lin-root">
          <span className="ai-lin-kind">Raiz da instância</span>{' '}
          <span className="ai-lin-title">PID {root.pid}</span>{' '}
          <span className="ai-lin-sub">
            <Mono title="Partida do sistema, PID e início do processo">{instance}</Mono> · onde a marca de agente de IA nasceu, o alvo da contenção
          </span>
        </li>
        {procs.map((p) => (
          <li key={p.guid} className="ai-lin-node">
            <span className="ai-lin-edge">herdou a marca</span>{' '}
            <span className="ai-lin-kind">Processo da cadeia</span>{' '}
            <span className="ai-lin-title">{p.pid !== null ? `PID ${p.pid}` : <Mono>{p.guid}</Mono>}</span>{' '}
            {p.steps.length ? <span className="ai-lin-sub">{p.steps.join('; ')}</span> : null}
          </li>
        ))}
        <li className="ai-lin-node ai-lin-detection">
          <span className="ai-lin-edge">{lastEdge}</span>{' '}
          <span className="ai-lin-kind">Detecção</span>{' '}
          <span className="ai-lin-title">
            <Mono>{ruleId}</Mono>
          </span>
        </li>
      </ol>
      <dl className="ai-lin-legend">
        <div>
          <dt>herdou a marca</dt>
          <dd>Fonte: motor comportamental do agente, pela árvore de processos. Confiança alta enquanto a marca não for despejada pelos tetos do motor.</dd>
        </div>
        <div>
          <dt>{lastEdge}</dt>
          <dd>
            Fonte: cadeia da regra <Mono>{ruleId}</Mono>, revalidada pela plataforma (escopo origem da marca). Confiança da regra: {conf}.
          </dd>
        </div>
      </dl>
    </figure>
  );
}
