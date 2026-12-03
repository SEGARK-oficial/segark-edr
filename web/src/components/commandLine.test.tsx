import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { CommandLine, cmdlineCutByAgent } from './CommandLine';

describe('CommandLine', () => {
  it('shows the whole command line with a copy button', () => {
    const long = `bash -c '${'x'.repeat(900)}'`;
    render(<CommandLine value={long} />);
    expect(screen.getByLabelText('Linha de comando')).toHaveTextContent(long);
    expect(screen.getByRole('button', { name: 'Copiar' })).toBeInTheDocument();
    expect(screen.queryByText(/Cortada pelo agente/)).not.toBeInTheDocument();
  });

  it('says when the agent cut it at its limit (its own ellipsis), never for a short line ending in one', () => {
    const cut = `${'a'.repeat(1023)}…`;
    expect(cmdlineCutByAgent(cut)).toBe(true);
    expect(cmdlineCutByAgent('echo …')).toBe(false);
    render(<CommandLine value={cut} />);
    expect(screen.getByText(/Cortada pelo agente no limite de 1\.024 caracteres/)).toBeInTheDocument();
  });
});
