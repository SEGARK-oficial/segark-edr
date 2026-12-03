
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import type { HuntVariableDef } from '../../api/hunt';
import { VariablesForm } from '../queries/Parameters';
import { deviceOutcomeLabel, outcomeLabel } from './liveDiscoverModel';

const HOURS: HuntVariableDef = {
  name: 'hours',
  label: 'Janela (horas)',
  type: 'integer',
  required: true,
  default: '1',
  description: 'Quantas horas para trás olhar no histórico do agente.',
};

function Harness({ initial }: { initial: string }) {
  const [values, setValues] = useState<Record<string, string>>({ hours: initial });
  return (
    <>
      <VariablesForm live variables={[HOURS]} values={values} onValue={(name, value) => setValues({ ...values, [name]: value })} />
      <output data-testid="value">{values.hours}</output>
    </>
  );
}

describe('Consultas ao vivo: janela de tempo', () => {
  it('offers the window as periods, still sending the number of hours the SQL expects', async () => {
    const user = userEvent.setup();
    render(<Harness initial="1" />);
    const window = screen.getByRole('combobox', { name: 'Janela (horas)' });
    expect(window).toHaveDisplayValue('Última hora');
    await user.selectOptions(window, 'Últimas 24 horas');
    expect(screen.getByTestId('value')).toHaveTextContent('24');
    // anything else: "Outro valor" opens the number
    await user.selectOptions(window, 'Outro valor…');
    const hours = screen.getByRole('textbox', { name: 'Janela (horas): valor em horas' });
    await user.clear(hours);
    await user.type(hours, '12');
    expect(screen.getByTestId('value')).toHaveTextContent('12');
  });

  it('a value that is not a period opens the number directly', () => {
    render(<Harness initial="12" />);
    expect(screen.getByRole('combobox', { name: 'Janela (horas)' })).toHaveDisplayValue('Outro valor…');
    expect(screen.getByRole('textbox', { name: 'Janela (horas): valor em horas' })).toHaveValue('12');
  });

  it('the SQL budget of the agent is its own outcome, not "result too large"', () => {
    expect(outcomeLabel('too_expensive')).toBe('Consulta cara demais: reduza a janela de tempo ou os JOINs');
    expect(outcomeLabel('too_large')).toBe('Resultado grande demais (use LIMIT)');
  });

  it('a result the agent cut at whole rows says how many rows arrived (contract §6.7)', () => {
    expect(deviceOutcomeLabel({ outcome: 'truncated', rows: 480, rows_total: 1000 })).toBe(
      'Resultado parcial: 480 de 1.000 linhas (o agente envia até 128 KiB): refine a consulta',
    );
    expect(deviceOutcomeLabel({ outcome: 'truncated', rows: 12, rows_total: null })).toBe(
      'Resultado parcial: 12 linhas (o agente envia até 128 KiB): refine a consulta',
    );
    // an older agent sends the cut result empty
    expect(deviceOutcomeLabel({ outcome: 'truncated', rows: null })).toBe(
      'Resultado descartado pelo agente (acima de 128 KiB): refine a consulta',
    );
    expect(deviceOutcomeLabel({ outcome: 'ok', rows: 3, rows_total: null })).toBe('Concluído');
  });
});
