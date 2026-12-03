import { useMemo } from 'react';
import type { IncidentStory } from '../../api/story';
import { Icon } from '../../components/icons';
import { Time } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { KIND_ICON } from './StoryGraph';
import { processId } from './storyGraphModel';
import { buildTimeline, offset, type TimelineEvent } from './storyTimelineModel';

/**
 * The story in time order, under the graph and in step with it: a line selects its node in the graph, and the node
 * selected in the graph lights up its lines here. The offset of each line is counted from the detection that opened
 * the story (or from the process's start when there is none), so "what happened just before" reads at a glance.
 */

const ICON: Record<TimelineEvent['kind'], Parameters<typeof Icon>[0]['name']> = {
  start: 'cpu',
  exit: 'close',
  trigger: 'warning',
  detections: KIND_ICON.detections,
  observations: KIND_ICON.observations,
  files: KIND_ICON.files,
  network: KIND_ICON.network,
  dns: KIND_ICON.dns,
};

export function StoryTimeline({ story, selected, onSelect }: { story: IncidentStory; selected: string | null; onSelect: (id: string) => void }) {
  const timeline = useMemo(() => buildTimeline(story), [story]);
  const anchor = story.trigger?.observed_at ?? story.window.anchor_at ?? null;
  // A selected process lights up everything it did; a selected group or the trigger, its own lines.
  const owner = selected?.startsWith('p:') ? selected.slice(2) : null;
  const lit = (e: TimelineEvent) => (owner ? e.owner === owner : e.node === selected);
  return (
    <details className="details st" open>
      <summary>
        Linha do tempo <span className="muted">({formatNumber(timeline.events.length)} eventos)</span>
      </summary>
      {timeline.events.length === 0 ? (
        <p className="muted small st-empty">Nenhum evento com horário na janela desta história.</p>
      ) : (
        <ol className="st-list" aria-label="Linha do tempo da investigação">
          {timeline.events.map((e) => (
            <li key={e.key} className={`st-row kind-${e.kind}${lit(e) ? ' is-lit' : ''}`}>
              <button
                type="button"
                className="st-event"
                aria-current={e.node === selected ? 'true' : undefined}
                onClick={() => onSelect(e.kind === 'start' || e.kind === 'exit' ? processId(e.owner) : e.node)}
                title={e.detail || undefined}
              >
                <span className="st-offset">{offset(anchor, e.at)}</span>
                <span className="st-time">
                  <Time value={e.at} />
                </span>
                <span className={`st-icon${e.severity ? ` sev-${e.severity}` : ''}`} aria-hidden="true">
                  <Icon name={ICON[e.kind]} size={13} />
                </span>
                <span className="st-text">
                  {e.text}
                  {e.kind !== 'start' && e.kind !== 'exit' && e.detail ? <span className="st-detail"> {e.detail}</span> : null}
                </span>
                {e.link === 'pid_window' ? (
                  <span className="st-weak" title="Associado por PID e horário dentro da vida do processo, não identificado pelo GUID">
                    associado
                  </span>
                ) : e.link === 'alert' ? (
                  <span className="st-weak" title="Dados do alerta do console: a telemetria não tem a linha deste evento">
                    registro
                  </span>
                ) : null}
              </button>
            </li>
          ))}
        </ol>
      )}
      {timeline.truncated > 0 ? (
        <p className="muted small st-note">
          {formatNumber(timeline.truncated)} {timeline.truncated === 1 ? 'lista foi cortada' : 'listas foram cortadas'} pelo limite de itens por
          processo: os itens além dele não aparecem aqui.
        </p>
      ) : null}
    </details>
  );
}
