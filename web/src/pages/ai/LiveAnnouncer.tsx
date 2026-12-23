import { useEffect, useRef, useState, type RefObject } from 'react';

/**
 * Anúncios de mudança de estado nas telas de governança de IA. As ordens, as travas e as aprovações mudam sozinhas
 * (atualização automática enquanto esperam o agente, o assinador ou o provedor): quem usa leitor de tela precisa ouvir
 * que a camada confirmou ou que o recibo chegou, sem procurar na página. Só a MUDANÇA é anunciada, nunca o valor ao
 * abrir a tela (que o leitor já lê pelo título e pelo selo).
 */

/**
 * A mensagem a anunciar quando ``key`` muda ('' até lá). ``null`` = ainda sem dados: a primeira carga não é anunciada,
 * só o que muda depois dela.
 */
export function useChangeAnnouncement(key: string | null, message: string): string {
  const [seen, setSeen] = useState(key);
  const [text, setText] = useState('');
  if (key !== seen) {
    // estado derivado na renderização (padrão do React para "valor anterior"): sem efeito e sem ref lida aqui
    setSeen(key);
    if (seen !== null && key !== null) setText(message);
  }
  return text;
}

/** Região viva educada e invisível: o texto anunciado quando muda. */
export function LiveAnnouncer({ text, label }: { text: string; label: string }) {
  return (
    <div className="sr-only" role="status" aria-live="polite" aria-atomic="true" aria-label={label}>
      {text}
    </div>
  );
}

/**
 * Quando ``key`` muda e o controle que tinha o foco sumiu (o botão da etapa concluída), o foco vai para ``target``
 * (um título com ``tabIndex={-1}``), e não para o início da página.
 */
export function useFocusRescue(key: string, target: RefObject<HTMLElement | null>): void {
  const last = useRef(key);
  useEffect(() => {
    // compara com a chave anterior: contar execuções daria foco sozinho ao abrir, na montagem dupla do modo estrito
    if (last.current === key) return;
    last.current = key;
    const active = document.activeElement;
    if (!active || active === document.body) target.current?.focus();
  }, [key, target]);
}
