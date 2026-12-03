import type { ReactNode } from "react";
import { reputationApi, type IntelFeedStatus } from "../../api/reputation";
import {
  Badge,
  Card,
  KeyValue,
  Mono,
  Time,
  type Tone,
} from "../../components/ui";
import { useAsync } from "../../hooks/useAsync";
import { formatNumber } from "../../lib/format";

const RING_LABEL: Record<string, string> = {
  internal: "Interno",
  pilot: "Piloto",
  stable: "Estável",
};
const OUTCOME_LABEL: Record<string, string> = {
  applied: "Pacote aplicado",
  up_to_date: "Em dia",
  rejected: "Pacote recusado",
  error: "Falha ao baixar",
};

/** "3 min", "5 h", "2 dias": how old the applied package is. */
export function ageText(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || seconds < 0) return "—";
  if (seconds < 60) return "menos de 1 min";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h`;
  const days = Math.floor(seconds / 86400);
  return `${days} ${days === 1 ? "dia" : "dias"}`;
}

function stateBadge(s: IntelFeedStatus): { tone: Tone; text: string } {
  if (!s.enabled) return { tone: "neutral", text: "Desligado na instalação" };
  if (!s.applied) return { tone: "neutral", text: "Nenhum pacote aplicado" };
  if (s.suspended)
    return { tone: "warning", text: "Suspenso pela SEGARK: só alerta" };
  if (s.expired) return { tone: "warning", text: "Vencido: só alerta" };
  return { tone: "success", text: "Em vigor" };
}

/**
 * The SEGARK global reputation feed (SEGARK Labs phase 2, contract C10): the package the installation applied (ring,
 * sequence, age, suspension, active entries) and the last check of the sync cycle or import. Installation-wide, read
 * only: prevention is turned on per threat protection policy ("Aplicar a inteligência da SEGARK na prevenção").
 */
export function IntelFeedCard() {
  const state = useAsync((signal) => reputationApi.intelFeed(signal), []);
  const s = state.data;
  let body: ReactNode;
  if (state.error && !s) {
    body = (
      <p className="muted">
        O estado do pacote global não está disponível agora.
      </p>
    );
  } else if (!s) {
    body = <p className="muted">Carregando o estado do pacote…</p>;
  } else {
    const badge = stateBadge(s);
    const items: [ReactNode, ReactNode][] = [
      [
        "Situação",
        <Badge key="b" tone={badge.tone}>
          {badge.text}
        </Badge>,
      ],
      [
        "Anel",
        RING_LABEL[s.ring ?? s.configured_ring] ?? s.ring ?? s.configured_ring,
      ],
    ];
    if (s.applied) {
      items.push(
        [
          "Sequência",
          `${formatNumber(s.seq)}${s.kind === "delta" ? ` (delta; último snapshot ${formatNumber(s.snapshot_seq)})` : " (snapshot)"}`,
        ],
        [
          "Idade do pacote",
          <span key="age">
            {ageText(s.age_s)} · emitido em <Time value={s.issued_at} />
          </span>,
        ],
        ["Válido até", <Time key="exp" value={s.expires_at} />],
        ["Entradas ativas", formatNumber(s.entries)],
        [
          "Origem",
          s.source === "import"
            ? "Importado (openedr intel import)"
            : "Servidor de distribuição",
        ],
      );
    }
    items.push([
      "Recebimento",
      s.mode === "dist"
        ? `${s.server ?? "Servidor de distribuição"}, a cada ${Math.round(s.interval_s / 60)} min`
        : "Importação manual (openedr intel import), sem servidor configurado",
    ]);
    if (s.last_checked_at) {
      items.push([
        "Última verificação",
        <span key="chk">
          {OUTCOME_LABEL[s.last_outcome ?? ""] ?? s.last_outcome ?? "—"} ·{" "}
          <Time value={s.last_checked_at} />
        </span>,
      ]);
    }
    if (s.last_error) {
      items.push([
        "Último erro",
        <span key="err" className="text-danger">
          <Mono>{s.last_error}</Mono>
          {s.failures > 1 ? ` (${formatNumber(s.failures)} seguidas)` : ""}
        </span>,
      ]);
    }
    body = (
      <>
        <KeyValue items={items} />
        {s.trusted_keys === 0 && s.enabled ? (
          <p className="muted small">
            Nenhuma chave do pacote é confiável nesta instalação ainda: nada é
            aplicado até a SEGARK publicar a chave.
          </p>
        ) : null}
        <p className="muted small">
          Um arquivo do pacote gera alerta em toda a instalação. Vira prevenção
          (nota de malware ou PUA) só nos dispositivos cuja política de proteção
          liga “Aplicar a inteligência da SEGARK na prevenção”, e nunca com o
          pacote suspenso ou vencido. A permissão do administrador sempre vence.
        </p>
      </>
    );
  }
  return (
    <Card
      title="Pacote global de reputação da SEGARK"
      actions={
        <button type="button" className="btn btn-small" onClick={state.reload}>
          Atualizar
        </button>
      }
    >
      <div role="region" aria-label="Estado do pacote global">
        {body}
      </div>
    </Card>
  );
}
