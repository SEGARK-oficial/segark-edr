import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useRef, useState } from 'react';
import { describe, expect, it } from 'vitest';
import { LiveAnnouncer, useChangeAnnouncement, useFocusRescue } from './LiveAnnouncer';

function Step() {
  const [state, setState] = useState('pendente');
  const region = useRef<HTMLElement>(null);
  useFocusRescue(state, region);
  const text = useChangeAnnouncement(state, `Ordem: ${state}.`);
  return (
    <>
      <LiveAnnouncer text={text} label="Mudanças" />
      <section ref={region} tabIndex={-1} role="region" aria-label="Próximo passo">
        {state === 'pendente' ? (
          <button type="button" onClick={() => setState('confirmada')}>
            Executar
          </button>
        ) : (
          <p>Feito.</p>
        )}
      </section>
    </>
  );
}

describe('anúncios de mudança de estado', () => {
  it('announces only the change, never the state on opening, and rescues the focus when its control disappears', async () => {
    const user = userEvent.setup();
    render(<Step />);
    const live = screen.getByRole('status', { name: 'Mudanças' });
    expect(live).toHaveAttribute('aria-live', 'polite');
    expect(live).toHaveAttribute('aria-atomic', 'true');
    expect(live).toBeEmptyDOMElement();
    await user.click(screen.getByRole('button', { name: 'Executar' }));
    expect(live).toHaveTextContent('Ordem: confirmada.');
    expect(screen.getByRole('region', { name: 'Próximo passo' })).toHaveFocus();
  });
});
