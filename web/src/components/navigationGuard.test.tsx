import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Link, MemoryRouter, Route, RouterProvider, Routes, createMemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import { NavigationGuard } from './NavigationGuard';

function Screen({ when }: { when: boolean }) {
  return (
    <>
      <NavigationGuard when={when} title="Sair sem salvar?" leaveLabel="Sair sem salvar">
        <p>As alterações serão perdidas.</p>
      </NavigationGuard>
      <Link to="/b">Outra página</Link>
      <Link to="/a?tab=history">Outra aba</Link>
      <Routes>
        <Route path="/a" element={<p>página A</p>} />
        <Route path="/b" element={<p>página B</p>} />
      </Routes>
    </>
  );
}

function renderAt(when: boolean) {
  const router = createMemoryRouter([{ path: '*', element: <Screen when={when} /> }], { initialEntries: ['/a'] });
  return render(<RouterProvider router={router} />);
}

describe('NavigationGuard', () => {
  it('asks before leaving the page, stays on "Continuar aqui" and leaves on the other button', async () => {
    const user = userEvent.setup();
    renderAt(true);
    await user.click(screen.getByRole('link', { name: 'Outra página' }));
    const dialog = await screen.findByRole('dialog', { name: 'Sair sem salvar?' });
    expect(screen.getByText('página A')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Continuar aqui' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByText('página A')).toBeInTheDocument();

    await user.click(screen.getByRole('link', { name: 'Outra página' }));
    await user.click(within(await screen.findByRole('dialog', { name: 'Sair sem salvar?' })).getByRole('button', { name: 'Sair sem salvar' }));
    expect(await screen.findByText('página B')).toBeInTheDocument();
  });

  it('does not ask for a change inside the same page (tabs and filters in the query string)', async () => {
    const user = userEvent.setup();
    renderAt(true);
    await user.click(screen.getByRole('link', { name: 'Outra aba' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByText('página A')).toBeInTheDocument();
  });

  it('with nothing to lose, navigation is free', async () => {
    const user = userEvent.setup();
    renderAt(false);
    await user.click(screen.getByRole('link', { name: 'Outra página' }));
    expect(await screen.findByText('página B')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('under a plain router (a component test) it renders nothing instead of failing', () => {
    render(
      <MemoryRouter initialEntries={['/a']}>
        <Screen when />
      </MemoryRouter>,
    );
    expect(screen.getByText('página A')).toBeInTheDocument();
  });
});
