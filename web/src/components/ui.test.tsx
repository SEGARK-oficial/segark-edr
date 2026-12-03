import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api/client';
import type { AsyncState } from '../hooks/useAsync';
import { MIN_POLL_MS, usePolling } from '../hooks/usePolling';
import { DataTable, type Column } from './DataTable';
import { NoticeProvider, useNotify } from './Notices';
import {
  Breadcrumbs,
  Button,
  EmptyState,
  ErrorBox,
  Field,
  IconButton,
  InlineError,
  Loadable,
  Loading,
  PageHeader,
  Segmented,
  StatTile,
  Toolbar,
} from './ui';

const inRouter = (ui: React.ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>);

function asyncState<T>(over: Partial<AsyncState<T>>): AsyncState<T> {
  return { data: undefined, error: undefined, loading: false, reload: vi.fn(), setData: vi.fn(), ...over };
}

afterEach(() => {
  window.localStorage.clear();
  vi.useRealTimers();
});

describe('buttons', () => {
  it('a busy button is disabled, announces it and keeps its label', () => {
    render(
      <Button variant="primary" loading>
        Salvar
      </Button>,
    );
    const button = screen.getByRole('button', { name: 'Salvar' });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('aria-busy', 'true');
    expect(button).toHaveClass('btn', 'btn-primary');
  });

  it('an icon button needs a label: accessible name and tooltip', async () => {
    const onClick = vi.fn();
    render(<IconButton icon="refresh" label="Atualizar a lista" onClick={onClick} />);
    const button = screen.getByRole('button', { name: 'Atualizar a lista' });
    expect(button).toHaveAttribute('title', 'Atualizar a lista');
    await userEvent.click(button);
    expect(onClick).toHaveBeenCalledOnce();
  });
});

describe('layout pieces', () => {
  it('breadcrumbs link the trail and mark the current page', () => {
    inRouter(<Breadcrumbs items={[{ label: 'Dispositivos', to: '/devices' }, { label: 'web-01' }]} />);
    const trail = screen.getByRole('navigation', { name: 'Trilha de navegação' });
    expect(within(trail).getByRole('link', { name: 'Dispositivos' })).toHaveAttribute('href', '/devices');
    expect(within(trail).getByText('web-01')).toHaveAttribute('aria-current', 'page');
  });

  it('the page header has one h1, the trail, the meta line and the actions', () => {
    inRouter(
      <PageHeader
        title="web-01"
        breadcrumbs={[{ label: 'Dispositivos', to: '/devices' }, { label: 'web-01' }]}
        meta={<span>Online</span>}
        actions={<Button>Atualizar</Button>}
      />,
    );
    expect(screen.getByRole('heading', { level: 1, name: 'web-01' })).toBeInTheDocument();
    expect(screen.getByText('Online')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Atualizar' })).toBeInTheDocument();
  });

  it('the toolbar is a named group', () => {
    render(<Toolbar label="Filtros da lista" end={<Button>Exportar</Button>} />);
    expect(within(screen.getByRole('group', { name: 'Filtros da lista' })).getByRole('button', { name: 'Exportar' })).toBeInTheDocument();
  });

  it('a stat tile is a link to the filtered list', () => {
    inRouter(<StatTile title="Detecções abertas" value={1234} to="/alerts?status=new" icon="detections" tone="danger" />);
    const link = screen.getByRole('link', { name: /Detecções abertas/ });
    expect(link).toHaveAttribute('href', '/alerts?status=new');
    expect(link).toHaveTextContent('1.234');
  });
});

describe('forms', () => {
  it('a field links its hint and error to the control and marks it invalid', () => {
    render(
      <Field label="Motivo" hint="Mínimo de 8 caracteres." error="Informe o motivo." required>
        <input />
      </Field>,
    );
    const input = screen.getByRole('textbox', { name: /Motivo/ });
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription('Informe o motivo. Mínimo de 8 caracteres.');
  });

  it('segmented options are a radio group', async () => {
    const onChange = vi.fn();
    render(
      <Segmented
        legend="Densidade"
        value="comfortable"
        onChange={onChange}
        options={[
          { value: 'comfortable', label: 'Confortável' },
          { value: 'compact', label: 'Compacta' },
        ]}
      />,
    );
    expect(screen.getByRole('radio', { name: 'Confortável' })).toBeChecked();
    await userEvent.click(screen.getByRole('radio', { name: 'Compacta' }));
    expect(onChange).toHaveBeenCalledWith('compact');
  });

  it('an option that cannot be chosen stays focusable, says why and does not change the value', async () => {
    const onChange = vi.fn();
    render(
      <Segmented
        legend="Leitura"
        value="path"
        onChange={onChange}
        options={[
          { value: 'path', label: 'Caminho' },
          { value: 'full', label: 'Árvore', disabled: 'Nada além do caminho.' },
        ]}
      />,
    );
    const full = screen.getByRole('radio', { name: 'Árvore' });
    expect(full).toHaveAttribute('aria-disabled', 'true');
    expect(full).toBeEnabled(); // still reachable by keyboard and announced
    expect(full).toHaveAccessibleDescription('Nada além do caminho.');
    expect(full.closest('label')).toHaveAttribute('title', 'Nada além do caminho.');
    await userEvent.click(full);
    expect(onChange).not.toHaveBeenCalled();
    expect(screen.getByRole('radio', { name: 'Caminho' })).toBeChecked();
    expect(full).not.toBeChecked();
  });
});

describe('states', () => {
  it('loading shows a skeleton and tells screen readers what is loading', () => {
    const { container } = render(<Loading text="Carregando dispositivos…" kind="table" />);
    expect(screen.getByRole('status')).toHaveTextContent('Carregando dispositivos…');
    expect(container.querySelector('.skeleton-table')).not.toBeNull();
    expect(container.querySelector('.spinner')).toBeNull();
  });

  it('an empty state has a title, the next step and an action', () => {
    render(
      <EmptyState title="Nenhum dispositivo" action={<Button>Gerar comando de instalação</Button>}>
        Instale o agente para ver os hosts aqui.
      </EmptyState>,
    );
    expect(screen.getByText('Nenhum dispositivo')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Gerar comando de instalação' })).toBeInTheDocument();
  });

  it('a server error is in Portuguese, with the technical detail folded and a retry', async () => {
    const retry = vi.fn();
    render(<ErrorBox error={new ApiError(503, 'datalake_unavailable', 'clickhouse down')} onRetry={retry} />);
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent(/indisponível/);
    expect(within(alert).getByText('Detalhes técnicos')).toBeInTheDocument();
    expect(alert).toHaveTextContent(/datalake_unavailable \(HTTP 503\)/);
    await userEvent.click(within(alert).getByRole('button', { name: 'Tentar de novo' }));
    expect(retry).toHaveBeenCalledOnce();
  });

  it('403 explains the missing permission and offers no retry', () => {
    render(<ErrorBox error={new ApiError(403, 'forbidden', 'requires role admin')} onRetry={vi.fn()} />);
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('Sem permissão para ver isto');
    expect(within(alert).queryByRole('button', { name: 'Tentar de novo' })).toBeNull();
  });

  it('404 is neutral (it may belong to another tenant)', () => {
    render(<ErrorBox error={new ApiError(404, 'not_found', 'device not found')} onRetry={vi.fn()} />);
    expect(screen.getByRole('alert')).toHaveTextContent(/não pertencer ao seu tenant/);
    expect(screen.queryByRole('button', { name: 'Tentar de novo' })).toBeNull();
  });

  it('429 offers to try again', () => {
    render(<ErrorBox error={new ApiError(429, 'rate_limited', '')} onRetry={vi.fn()} />);
    expect(screen.getByRole('alert')).toHaveTextContent(/Muitas requisições/);
    expect(screen.getByRole('button', { name: 'Tentar de novo' })).toBeInTheDocument();
  });

  it('a four-eyes refusal stays an inline error with its own message', () => {
    render(<InlineError error={new ApiError(403, 'four_eyes', 'same author')} />);
    expect(screen.getByRole('alert')).toHaveTextContent(/quatro olhos/);
  });

  it('Loadable: skeleton, error with retry, empty, then the content', () => {
    const view = (state: AsyncState<string[]>) => (
      <Loadable state={state} skeleton="table" isEmpty={(d) => d.length === 0} empty="Nenhum item.">
        {(d) => <p>{d.join(',')}</p>}
      </Loadable>
    );
    const { rerender, container } = render(view(asyncState({ loading: true })));
    expect(container.querySelector('.skeleton-table')).not.toBeNull();
    rerender(view(asyncState({ error: new ApiError(500, 'internal', '') })));
    expect(screen.getByRole('button', { name: 'Tentar de novo' })).toBeInTheDocument();
    rerender(view(asyncState<string[]>({ data: [] })));
    expect(screen.getByText('Nenhum item.')).toBeInTheDocument();
    rerender(view(asyncState({ data: ['a', 'b'] })));
    expect(screen.getByText('a,b')).toBeInTheDocument();
  });

  it('Loadable: a failed background refresh keeps the data on screen; losing access replaces it', async () => {
    const reload = vi.fn();
    const view = (state: AsyncState<string[]>) => (
      <Loadable state={state}>{(d) => <p>{d.join(',')}</p>}</Loadable>
    );
    const { rerender } = render(view(asyncState({ data: ['a', 'b'], error: new ApiError(503, 'unavailable', ''), reload })));
    expect(screen.getByText('a,b')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(/mostrando os últimos dados/);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Tentar de novo' }));
    expect(reload).toHaveBeenCalledOnce();
    rerender(view(asyncState({ data: ['a', 'b'], error: new ApiError(429, 'rate_limited', '') })));
    expect(screen.getByText('a,b')).toBeInTheDocument();
    rerender(view(asyncState({ data: ['a', 'b'], error: new ApiError(403, 'forbidden', '') })));
    expect(screen.queryByText('a,b')).not.toBeInTheDocument();
    expect(screen.getByText('Sem permissão para ver isto')).toBeInTheDocument();
  });
});

describe('toasts', () => {
  function Trigger({ onAction }: { onAction: () => void }) {
    const notify = useNotify();
    return (
      <button type="button" onClick={() => notify('success', 'Política publicada.', { action: { label: 'Ver versão', onClick: onAction } })}>
        avisar
      </button>
    );
  }

  it('are non-blocking, carry one action and close by themselves', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const onAction = vi.fn();
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    render(
      <NoticeProvider>
        <Trigger onAction={onAction} />
      </NoticeProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'avisar' }));
    const toast = screen.getByRole('status');
    expect(toast).toHaveTextContent('Sucesso: Política publicada.');
    await user.click(within(toast).getByRole('button', { name: 'Ver versão' }));
    expect(onAction).toHaveBeenCalledOnce();
    expect(screen.queryByRole('status')).toBeNull();

    await user.click(screen.getByRole('button', { name: 'avisar' }));
    expect(screen.getByRole('status')).toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(7_000);
    });
    expect(screen.queryByRole('status')).toBeNull();
  });
});

interface Row {
  id: string;
  host: string;
  count: number;
}
const COLUMNS: Column<Row>[] = [
  { key: 'host', header: 'Host', cell: (r) => r.host, sort: (a, b) => a.host.localeCompare(b.host) },
  { key: 'count', header: 'Detecções', align: 'right', cell: (r) => r.count, sort: (a, b) => a.count - b.count },
  { key: 'id', header: 'ID', cell: (r) => r.id, defaultHidden: true },
];
const ROWS: Row[] = [
  { id: 'r1', host: 'web-02', count: 3 },
  { id: 'r2', host: 'db-01', count: 10 },
];

describe('DataTable', () => {
  it('names the table, aligns numbers right and sorts by a header', async () => {
    render(<DataTable caption="Lista de hosts" columns={COLUMNS} rows={ROWS} rowKey={(r) => r.id} />);
    const table = screen.getByRole('table', { name: 'Lista de hosts' });
    expect(within(table).getByRole('columnheader', { name: /Detecções/ })).toHaveClass('num');
    const firstHost = () => within(table).getAllByRole('row')[1];
    expect(firstHost()).toHaveTextContent('web-02');
    await userEvent.click(within(table).getByRole('button', { name: /Host/ }));
    expect(within(table).getByRole('columnheader', { name: /Host/ })).toHaveAttribute('aria-sort', 'ascending');
    expect(firstHost()).toHaveTextContent('db-01');
    await userEvent.click(within(table).getByRole('button', { name: /Host/ }));
    expect(firstHost()).toHaveTextContent('web-02');
  });

  it('hides and shows columns and remembers the choice per viewer', async () => {
    const { unmount } = render(
      <DataTable caption="Lista de hosts" columns={COLUMNS} rows={ROWS} rowKey={(r) => r.id} storageKey="hosts" />,
    );
    expect(screen.queryByRole('columnheader', { name: 'ID' })).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Colunas' }));
    await userEvent.click(screen.getByRole('checkbox', { name: 'ID' }));
    expect(screen.getByRole('columnheader', { name: 'ID' })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('checkbox', { name: 'Detecções' }));
    expect(screen.queryByRole('columnheader', { name: /Detecções/ })).toBeNull();
    unmount();
    render(<DataTable caption="Lista de hosts" columns={COLUMNS} rows={ROWS} rowKey={(r) => r.id} storageKey="hosts" />);
    expect(screen.getByRole('columnheader', { name: 'ID' })).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: /Detecções/ })).toBeNull();
  });

  it('loading, error and empty states', async () => {
    const retry = vi.fn();
    const { rerender, container } = render(
      <DataTable caption="Lista de hosts" columns={COLUMNS} rows={undefined} rowKey={(r) => r.id} loading />,
    );
    expect(screen.getByRole('status')).toHaveTextContent('Carregando: Lista de hosts…');
    expect(container.querySelector('.skeleton-table')).not.toBeNull();
    rerender(
      <DataTable caption="Lista de hosts" columns={COLUMNS} rows={undefined} rowKey={(r) => r.id} error={new ApiError(503, 'x', '')} onRetry={retry} />,
    );
    await userEvent.click(screen.getByRole('button', { name: 'Tentar de novo' }));
    expect(retry).toHaveBeenCalledOnce();
    rerender(<DataTable caption="Lista de hosts" columns={COLUMNS} rows={[]} rowKey={(r) => r.id} empty="Instale o agente." />);
    expect(screen.getByText('Instale o agente.')).toBeInTheDocument();
  });

  it('renders only a window of the rows above the threshold', () => {
    const many = Array.from({ length: 2000 }, (_, i) => ({ id: `r${i}`, host: `host-${i}`, count: i }));
    render(<DataTable caption="Lista de hosts" columns={COLUMNS} rows={many} rowKey={(r) => r.id} virtualizeAbove={500} />);
    const rendered = within(screen.getByRole('table', { name: 'Lista de hosts' })).getAllByRole('row');
    expect(rendered.length).toBeLessThan(100);
    expect(screen.getByText('host-0')).toBeInTheDocument();
  });
});

describe('usePolling', () => {
  function Poller({ tick, ms }: { tick: () => void; ms: number }) {
    usePolling(tick, ms);
    return null;
  }

  it('never polls faster than the minimum and pauses while the tab is hidden', () => {
    vi.useFakeTimers();
    const tick = vi.fn();
    render(<Poller tick={tick} ms={1_000} />);
    act(() => {
      vi.advanceTimersByTime(MIN_POLL_MS - 1);
    });
    expect(tick).not.toHaveBeenCalled();
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(tick).toHaveBeenCalledTimes(1);

    const visibility = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden');
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
      vi.advanceTimersByTime(MIN_POLL_MS * 3);
    });
    expect(tick).toHaveBeenCalledTimes(1);

    visibility.mockReturnValue('visible');
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(tick).toHaveBeenCalledTimes(2);
  });
});
