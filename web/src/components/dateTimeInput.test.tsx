import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { CardTable } from './CardTable';
import { DateTimeInput, formatLocalDateTime, parseLocalDateTime } from './DateTimeInput';
import { plural } from '../lib/format';
import { mitreName } from '../lib/mitre';

describe('DateTimeInput', () => {
  it('reads and writes dd/mm/aaaa hh:mm, with the same value contract as datetime-local', () => {
    expect(parseLocalDateTime('21/10/2026 17:30')).toBe('2026-10-21T17:30');
    expect(parseLocalDateTime('1/2/2026')).toBe('2026-02-01T00:00');
    expect(parseLocalDateTime('31/02/2026 10:00')).toBeNull(); // not a real date
    expect(parseLocalDateTime('10/21/2026 10:00')).toBeNull(); // month first is refused, not guessed
    expect(parseLocalDateTime('21/10/2026 25:00')).toBeNull();
    expect(formatLocalDateTime('2026-10-21T17:30')).toBe('21/10/2026 17:30');
  });

  it('reports a valid value, "" while the text is not a date, and says the expected format', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<DateTimeInput value="" onChange={onChange} aria-label="De" />);
    const input = screen.getByLabelText('De');
    await user.type(input, '21/10/2026 17:30');
    expect(onChange).toHaveBeenLastCalledWith('2026-10-21T17:30');
    await user.clear(input);
    await user.type(input, '21/13/2026');
    expect(onChange).toHaveBeenLastCalledWith('');
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByRole('alert')).toHaveTextContent('Use dd/mm/aaaa hh:mm.');
  });
});

describe('CardTable', () => {
  it('labels each cell with its column, skipping screen-reader-only headers and spanning cells', () => {
    render(
      <CardTable className="table">
        <thead>
          <tr>
            <th>Caso</th>
            <th>Status</th>
            <th>
              <span className="sr-only">Ações</span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Financeiro</td>
            <td>Aberto</td>
            <td>
              <button type="button">Abrir</button>
            </td>
          </tr>
          <tr>
            <td colSpan={3}>detalhes</td>
          </tr>
        </tbody>
      </CardTable>,
    );
    expect(screen.getByRole('table')).toHaveClass('table', 'table-cards');
    expect(screen.getByText('Financeiro')).toHaveAttribute('data-label', 'Caso');
    expect(screen.getByText('Aberto')).toHaveAttribute('data-label', 'Status');
    expect(screen.getByRole('button', { name: 'Abrir' }).closest('td')).not.toHaveAttribute('data-label');
    expect(screen.getByText('detalhes')).not.toHaveAttribute('data-label');
  });
});

describe('plural', () => {
  it('chooses the form of the noun by the count', () => {
    expect(plural(1, 'dispositivo', 'dispositivos')).toBe('1 dispositivo');
    expect(plural(0, 'dispositivo', 'dispositivos')).toBe('0 dispositivos');
    expect(plural(1250, 'detecção', 'detecções')).toBe('1.250 detecções');
  });
});

describe('mitreName', () => {
  it('names a technique, falls back to the parent for an unlisted sub-technique, and admits what it does not know', () => {
    expect(mitreName('T1059')).toBe('Command and Scripting Interpreter');
    expect(mitreName('T1059.001')).toBe('PowerShell');
    expect(mitreName('t1059.999')).toBe('Command and Scripting Interpreter');
    expect(mitreName('T9999')).toBeNull();
  });
});
