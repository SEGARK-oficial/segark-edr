import { render, screen } from '@testing-library/react';
import { StrictMode, useRef } from 'react';
import { describe, expect, it } from 'vitest';
import { useFocusRescue } from './LiveAnnouncer';

function Step({ step }: { step: string }) {
  const title = useRef<HTMLHeadingElement>(null);
  useFocusRescue(step, title);
  return (
    <h2 ref={title} tabIndex={-1}>
      Etapa
    </h2>
  );
}

describe('useFocusRescue', () => {
  it('does not take the focus when the screen opens, only when the step changes', () => {
    const { rerender } = render(<Step step="a" />, { wrapper: StrictMode });
    expect(document.body).toHaveFocus();
    rerender(<Step step="b" />);
    expect(screen.getByRole('heading')).toHaveFocus();
  });
});
