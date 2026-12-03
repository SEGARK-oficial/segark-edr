import { useEffect, useState } from 'react';
import { casesApi, type Assignee } from '../api/cases';
import { useAuth } from '../auth/AuthContext';
import { useAsync } from '../hooks/useAsync';
import { useDebounced } from '../hooks/useDebounced';
import { PickList } from './PickList';
import { Button, InlineError, SearchInput } from './ui';

const PAGE = 25;

/**
 * The people of the SOC directory (just a name and an ID; its pagination is independent of the admin
 * user list): typing narrows the list as it is typed and a click on a name picks the person.
 */
export function PeopleList({
  currentId,
  currentHint,
  disabled,
  onPick,
}: {
  currentId?: string | null;
  currentHint: string;
  disabled?: boolean;
  onPick: (person: Assignee) => void;
}) {
  const auth = useAuth();
  const [search, setSearch] = useState('');
  const query = useDebounced(search.trim(), 250);
  const [offset, setOffset] = useState(0);
  useEffect(() => setOffset(0), [query]);
  const list = useAsync((signal) => casesApi.assignees(query, offset, signal), [query, offset]);
  const items = list.data?.items ?? [];
  const me = auth.user?.id;
  return (
    <>
      <SearchInput
        label="Buscar responsável"
        placeholder="Nome ou login"
        value={search}
        maxLength={128}
        disabled={disabled}
        onChange={(e) => setSearch(e.target.value)}
        onKeyDown={(e) => {
          // Inside a form, Enter in the search must not submit it.
          if (e.key === 'Enter') e.preventDefault();
        }}
      />
      <PickList
        label="Pessoas"
        items={items}
        keyOf={(u) => u.id}
        isCurrent={(u) => u.id === currentId}
        currentHint={currentHint}
        disabled={disabled}
        onPick={onPick}
      >
        {(u) => `${u.name}${u.id === me ? ' (você)' : ''}`}
      </PickList>
      {list.loading && !items.length ? <span role="status" className="muted small">Buscando pessoas…</span> : null}
      {!list.loading && !list.error && !items.length ? <span className="muted small">Nenhuma pessoa encontrada.</span> : null}
      <InlineError error={list.error} />
      {offset > 0 || list.data?.next_offset != null ? (
        <div className="button-row">
          <Button size="sm" disabled={disabled || offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Pessoas anteriores</Button>
          <Button size="sm" disabled={disabled || list.data?.next_offset == null} onClick={() => setOffset(list.data?.next_offset ?? offset)}>Mais pessoas</Button>
        </div>
      ) : null}
    </>
  );
}

/**
 * The assignee as a field of a larger form (create a case, reassign one): the same list of people of
 * the assign dialog; a click chooses, and the form's own button saves.
 */
export function AssigneePicker({
  value, onChange, initial, disabled,
}: {
  value: string;
  onChange: (value: string) => void;
  initial?: Assignee;
  disabled?: boolean;
}) {
  const auth = useAuth();
  const [selected, setSelected] = useState<Assignee | undefined>(initial);
  const chosen = value && selected?.id === value ? selected : undefined;
  return (
    <fieldset className="pick-field stack-tight" disabled={disabled}>
      <legend className="field-label">Responsável</legend>
      <p className="pick-chosen" role="status">
        {chosen ? (
          <>
            <strong>
              {chosen.name}
              {chosen.id === auth.user?.id ? ' (você)' : ''}
            </strong>
            <Button size="sm" variant="ghost" onClick={() => onChange('')}>Limpar</Button>
          </>
        ) : (
          <span className="muted">Ninguém escolhido. Clique em um nome abaixo.</span>
        )}
      </p>
      <PeopleList
        currentId={chosen?.id}
        currentHint="escolhido"
        disabled={disabled}
        onPick={(person) => {
          setSelected(person);
          onChange(person.id);
        }}
      />
    </fieldset>
  );
}
