import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ConfirmButton } from './ConfirmButton';
import { Modal } from './Modal';

/** A click that starts and ends on the backdrop, as a real pointer does. */
function clickOutside() {
  const backdrop = document.querySelector('.modal-backdrop') as HTMLElement;
  fireEvent.mouseDown(backdrop);
  fireEvent.click(backdrop);
}

describe('Modal', () => {
  it('closes with the close button and opens on its own first control, not on the close button', async () => {
    const onClose = vi.fn();
    render(
      <Modal title="Novo usuário" onClose={onClose}>
        <input aria-label="Usuário" />
      </Modal>,
    );
    expect(screen.getByLabelText('Usuário')).toHaveFocus();
    await userEvent.click(screen.getByRole('button', { name: 'Fechar diálogo' }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('closes with a click outside, but not with a click inside or a press that started inside', () => {
    const onClose = vi.fn();
    render(
      <Modal title="Atalhos" onClose={onClose}>
        <p>conteúdo</p>
      </Modal>,
    );
    fireEvent.click(screen.getByText('conteúdo'));
    expect(onClose).not.toHaveBeenCalled();
    // Selecting text inside and releasing over the backdrop: the click lands on the backdrop.
    fireEvent.mouseDown(screen.getByText('conteúdo'));
    fireEvent.click(document.querySelector('.modal-backdrop') as HTMLElement);
    expect(onClose).not.toHaveBeenCalled();
    clickOutside();
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('keeps the dialog on a click outside once something was typed in it', async () => {
    const onClose = vi.fn();
    render(
      <Modal title="Criar caso" onClose={onClose}>
        <input aria-label="Título" />
      </Modal>,
    );
    await userEvent.type(screen.getByLabelText('Título'), 'Financeiro');
    clickOutside();
    expect(onClose).not.toHaveBeenCalled();
    await userEvent.keyboard('{Escape}');
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('a secret shown once is closed only by its own control: no Escape, no click outside, no close button', async () => {
    const onClose = vi.fn();
    render(
      <Modal title="Credencial temporária" explicitCloseOnly onClose={onClose}>
        <p>segredo</p>
        <button type="button" onClick={onClose}>
          Já guardei, ocultar
        </button>
      </Modal>,
    );
    clickOutside();
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('button', { name: 'Fechar diálogo' })).not.toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: 'Já guardei, ocultar' }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe('ConfirmButton quietTrigger', () => {
  it('draws a neutral trigger and keeps the danger tone on the confirmation', async () => {
    render(
      <ConfirmButton label="Desativar" title="Desativar ana?" confirmLabel="Desativar" tone="danger" quietTrigger onConfirm={async () => undefined} />,
    );
    const trigger = screen.getByRole('button', { name: 'Desativar' });
    expect(trigger).not.toHaveClass('btn-danger');
    await userEvent.click(trigger);
    const confirm = screen.getAllByRole('button', { name: 'Desativar' }).find((b) => b !== trigger);
    expect(confirm).toHaveClass('btn-danger');
  });
});
