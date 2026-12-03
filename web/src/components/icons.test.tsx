import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { OsIcon } from './icons';

describe('OsIcon', () => {
  it('names the platform (img with an accessible name and a tooltip) and draws in the text colour', () => {
    render(
      <>
        <OsIcon os="linux" />
        <OsIcon os="windows" size={16} />
      </>,
    );
    const linux = screen.getByRole('img', { name: 'Linux' });
    expect(linux.querySelector('title')).toHaveTextContent('Linux');
    expect(linux).toHaveAttribute('stroke', 'currentColor');
    expect(linux).toHaveAttribute('width', '14');
    expect(screen.getByRole('img', { name: 'Windows' })).toHaveAttribute('width', '16');
  });

  it('is hidden from screen readers when a visible text already names the platform', () => {
    render(
      <label>
        <input type="radio" />
        <OsIcon os="linux" decorative /> Linux
      </label>,
    );
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
    expect(screen.getByRole('radio', { name: 'Linux' })).toBeInTheDocument();
  });
});
