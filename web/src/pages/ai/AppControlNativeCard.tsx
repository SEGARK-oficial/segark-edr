import type { ReactNode } from 'react';
import type { AppControlNative } from '../../api/aiGovernance';
import { Badge, Card, KeyValue, type Tone } from '../../components/ui';
import { formatNumber, plural } from '../../lib/format';
import { NATIVE_HOLD, NATIVE_SKIP, nativePhase } from './governanceLabels';

const PHASE_TONE: Record<NonNullable<AppControlNative['phase']>, Tone> = { off: 'neutral', audit: 'info', confirm: 'warning', enforced: 'success', removing: 'warning' };

/** Regras de aplicativos impostas pelo próprio Windows: em que ponto estão, o que ficou de fora e por quê. */
export function AppControlNativeCard({ n }: { n: AppControlNative }) {
  const left = n.skipped ?? [];
  const rows: [ReactNode, ReactNode][] = [['Estado', <Badge key="p" tone={n.phase ? PHASE_TONE[n.phase] : 'neutral'}>{nativePhase(n)}</Badge>]];
  if (n.hold) rows.push(['Parado porque', NATIVE_HOLD[n.hold] ?? n.hold]);
  if (n.denials !== null) rows.push([n.phase === 'audit' ? 'Execuções que seriam negadas' : 'Execuções negadas', formatNumber(n.denials)]);
  if (!left.length) rows.push(['O que o Windows não aplica', n.skipped ? 'nada: tudo foi traduzido' : 'não há regra a traduzir, ou o agente não informou']);
  return (
    <Card title="Regras de aplicativos pelo Windows" subtitle="O próprio Windows aplica as regras de execução da política.">
      <KeyValue items={rows} />
      {left.length ? (
        <>
          <p className="ai-guard-title">O que o Windows não aplica</p>
          <ul className="ai-guard-list">
            {left.map((s) => (
              <li key={s.code}>
                {plural(s.items, 'item', 'itens')}: {NATIVE_SKIP[s.code] ?? s.code}
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </Card>
  );
}
