import type { AdmissionState, LicenseStatus, SeatCause } from '../../api/license';
import { formatNumber } from '../../lib/format';

const DATE = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'long' });

function day(value: string | null): string {
  return value ? DATE.format(new Date(value)) : '—';
}

/** The sentence every protected-fleet message ends with: a license state never touches an enrolled agent. */
export const FLEET_PROTECTED = 'Os agentes existentes continuam protegidos.';

const PAUSE_CAUSE: Record<Exclude<SeatCause, 'ok' | 'clock'>, string> = {
  bound_elsewhere:
    'A licença instalada foi emitida para outra instalação e não abre vagas aqui. Gere o pedido desta instalação e importe a licença reemitida.',
  absent: 'Esta instalação não tem licença SEGARK EDR. Cadastre-se e instale a licença gratuita (até 50 endpoints) ou importe uma licença.',
  invalid: 'A licença instalada não pôde ser verificada. Instale uma licença válida.',
  expired: 'A licença expirou e o período de carência terminou. Renove ou importe uma licença nova.',
  other_product: 'A licença instalada não é uma licença do SEGARK EDR (é de outro produto). Instale a licença do EDR.',
  ambiguous: 'A licença instalada não identifica o produto EDR. Peça a reemissão da licença à SEGARK; os agentes já matriculados não são afetados.',
  seats_missing: 'A licença do EDR não informa a capacidade. Peça a reemissão da licença à SEGARK.',
};

/**
 * What a new endpoint meets, in concrete words (the license page and the console-wide notice share it). The fleet is
 * always said to be protected: no admission state turns anything off.
 */
export function admissionText(l: LicenseStatus): string {
  const s = l.seat;
  const used = formatNumber(s.used);
  const seats = formatNumber(s.seats);
  const observing = s.enforcement.effective === 'observe';
  const note = observing ? ' Modo de observação: a matrícula de novos endpoints ainda é aceita; este seria o motivo da recusa.' : '';
  switch (s.admission.state) {
    case 'open':
      return `${used} de ${seats} vagas ocupadas; ${formatNumber(s.remaining)} livres para novos endpoints.`;
    case 'full':
      if (s.over_by > 0) {
        return (
          `${used} endpoints para ${seats} vagas (${formatNumber(s.over_by)} acima). Nenhum é desligado: ${FLEET_PROTECTED} ` +
          `Novas matrículas ficam recusadas até voltar ao limite. Retire endpoints ou adicione capacidade.${note}`
        );
      }
      return `${used} de ${seats} vagas ocupadas. Retire um endpoint ou adicione capacidade. ${FLEET_PROTECTED}${note}`;
    case 'grace':
      return (
        `A licença expirou e está em carência até ${day(l.grace_until)}. Novas matrículas seguem aceitas dentro da capacidade ` +
        `(${used} de ${seats} vagas). Renove ou importe uma licença. ${FLEET_PROTECTED}`
      );
    case 'unavailable':
      return (
        'O relógio deste servidor parece inconsistente com a licença: novas matrículas estão em pausa (erro recuperável). ' +
        `Verifique o relógio e o serviço de matrícula. ${FLEET_PROTECTED}${note}`
      );
    case 'paused': {
      const cause = s.cause === 'ok' || s.cause === 'clock' ? 'invalid' : s.cause;
      return `Novas matrículas em pausa. ${PAUSE_CAUSE[cause]} ${FLEET_PROTECTED}${note}`;
    }
  }
}

/** The table of visible states (spec section 3): new enrollment, then the fleet and the administrator's action. */
export const STATE_ROWS: Record<AdmissionState, { when: string; enrollment: string; fleet: string }> = {
  open: {
    when: 'Licença válida, abaixo do teto',
    enrollment: 'Aceita',
    fleet: 'Mostra a capacidade e as vagas restantes.',
  },
  full: {
    when: 'No teto ou acima (inclusive após reduzir a capacidade)',
    enrollment: 'Recusada pelo limite',
    fleet: 'Mantém toda a frota. Retire um endpoint, substitua ou amplie a capacidade.',
  },
  grace: {
    when: 'Carência assinada',
    enrollment: 'Aceita dentro da capacidade anterior',
    fleet: 'Mostra a data final. Renove ou importe uma licença.',
  },
  paused: {
    when: 'Sem licença, inválida, expirada após a carência ou removida',
    enrollment: 'Em pausa',
    fleet: 'Mantém toda a frota. Mostra a causa; cadastre-se, renove ou importe.',
  },
  unavailable: {
    when: 'Relógio inconsistente ou matrícula indisponível',
    enrollment: 'Em pausa, com erro recuperável',
    fleet: 'Mantém a gestão. Verifique o relógio e o serviço.',
  },
};
