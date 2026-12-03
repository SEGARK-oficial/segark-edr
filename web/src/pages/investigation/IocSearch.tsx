import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useLocation, useSearchParams } from 'react-router';
import { savedSearchesApi, type SavedSearch } from '../../api/datalake';
import { searchApi } from '../../api/endpoints';
import type { IocHit, IocType } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { rangeFromParams, rangeSpanMs, resolveRange, TimeRangeFields, type RangeValue } from '../../components/TimeRange';
import { Card, Field, Loadable, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber } from '../../lib/format';
import { CardTable } from '../../components/CardTable';
import { iocDefinitionFrom, iocToParams, isIocType, originParams, sameDefinition } from './datalakeDefinition';
import { SaveSearchDialog } from './SaveSearchDialog';
import { SearchOrigin } from './SearchOrigin';

export const IOC_TYPES: { value: IocType; label: string; placeholder: string }[] = [
  { value: 'ip', label: 'Endereço IP', placeholder: '203.0.113.10' },
  { value: 'domain', label: 'Domínio', placeholder: 'exemplo.com' },
  { value: 'sha256', label: 'Hash SHA-256', placeholder: '64 caracteres hexadecimais' },
  { value: 'path', label: 'Caminho de arquivo', placeholder: '/tmp/payload' },
  { value: 'user', label: 'Usuário', placeholder: 'root' },
];

function validate(type: IocType, value: string): string | null {
  const v = value.trim();
  if (!v) return 'Informe o valor do indicador.';
  if (type === 'sha256' && !/^[A-Fa-f0-9]{64}$/.test(v)) return 'Um SHA-256 tem 64 caracteres hexadecimais.';
  if (type === 'path' && !v.startsWith('/')) return 'Informe um caminho absoluto (começando com /).';
  return null;
}

export function IocSearch() {
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const auth = useAuth();
  const initialType: IocType = isIocType(params.get('type')) ? (params.get('type') as IocType) : 'ip';
  const [type, setType] = useState<IocType>(initialType);
  const [value, setValue] = useState(params.get('value') ?? '');
  const [range, setRange] = useState<RangeValue>(() => rangeFromParams(params, '7d'));
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState<{
    type: IocType;
    value: string;
    from?: string;
    to?: string;
    n: number;
    savedId?: string;
  } | null>(null);
  const savedId = params.get('saved');
  const saved = useAsync((signal) => savedSearchesApi.get(savedId as string, signal), [savedId], { enabled: !!savedId });
  const [savedNow, setSavedNow] = useState<SavedSearch | null>(null);
  const [saving, setSaving] = useState(false);
  const openSaved = savedNow ?? saved.data ?? null;

  const run = () => {
    const problem = validate(type, value);
    if (problem) {
      setError(problem);
      return;
    }
    const span = rangeSpanMs(range);
    if (span !== null && span > 31 * 86_400_000) {
      setError('O período máximo de busca é de 31 dias.');
      return;
    }
    setError(null);
    const v = type === 'sha256' ? value.trim().toLowerCase() : value.trim();
    const asSaved =
      openSaved && sameDefinition(iocDefinitionFrom(type, v, range), openSaved.definition) ? openSaved.id : undefined;
    setSubmitted((s) => ({ type, value: v, ...resolveRange(range), n: (s?.n ?? 0) + 1, savedId: asSaved }));
  };

  const autoRan = useRef(false);
  useEffect(() => {
    if (autoRan.current || saved.loading) return;
    autoRan.current = true;
    if (!params.has('draft') && params.get('value')) run();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [saved.loading]);

  const hits = useAsync(
    async (signal): Promise<{ hits: IocHit[] }> => {
      if (submitted?.savedId) {
        const r = await savedSearchesApi.run(submitted.savedId, {}, signal);
        return { hits: r.kind === 'ioc' ? r.hits : [] };
      }
      return searchApi.ioc({ type: submitted!.type, value: submitted!.value, from: submitted!.from, to: submitted!.to }, signal);
    },
    [submitted?.n],
    { enabled: submitted !== null },
  );

  // "Buscar": the lookup goes to the URL (back, reload and links bring it back); the page remounts this tool for a
  // new query string and the effect above runs it. The same lookup again runs here.
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const problem = validate(type, value);
    if (problem) {
      setError(problem);
      return;
    }
    const v = type === 'sha256' ? value.trim().toLowerCase() : value.trim();
    const next = iocToParams(iocDefinitionFrom(type, v, range), originParams(params));
    if (next.toString() === params.toString()) run();
    else setParams(next, { state });
  };

  const startSave = () => {
    const problem = validate(type, value);
    if (problem) {
      setError(problem);
      return;
    }
    setError(null);
    setSaving(true);
  };
  const placeholder = IOC_TYPES.find((t) => t.value === type)?.placeholder;

  return (
    <>
      <SearchOrigin saved={openSaved} />
      <Card title="Busca de indicador (IOC)">
        <form onSubmit={submit} className="filters filters-plain" aria-label="Busca de IOC">
          <Field label="Tipo de indicador">
            <select value={type} onChange={(e) => setType(e.target.value as IocType)}>
              {IOC_TYPES.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Valor">
            <input className="mono" value={value} onChange={(e) => setValue(e.target.value)} placeholder={placeholder} maxLength={4096} />
          </Field>
          <TimeRangeFields value={range} onChange={setRange} presets={['24h', '7d', '30d', 'custom']} />
          <div className="filters-actions button-row">
            <button type="submit" className="btn btn-primary">
              Buscar
            </button>
            {auth.can('analyst') ? (
              <button type="button" className="btn" onClick={startSave}>
                Salvar busca
              </button>
            ) : null}
          </div>
          {error ? (
            <div className="inline-error" role="alert">
              {error}
            </div>
          ) : null}
        </form>
      </Card>
      {saving ? (
        <SaveSearchDialog
          definition={iocDefinitionFrom(type, type === 'sha256' ? value.trim().toLowerCase() : value, range)}
          existing={openSaved}
          onClose={() => setSaving(false)}
          onSaved={(s) => {
            setSaving(false);
            setSavedNow(s);
            const v = type === 'sha256' ? value.trim().toLowerCase() : value.trim();
            const next = iocToParams(iocDefinitionFrom(type, v, range), originParams(params));
            if (params.has('draft')) next.set('draft', '1');
            next.set('saved', s.id);
            setParams(next, { replace: true, state });
          }}
        />
      ) : null}
      {submitted ? (
        <Card title={`Ocorrências de ${submitted.value}`}>
          <Loadable skeleton="table" state={hits} isEmpty={(d) => d.hits.length === 0} empty="O indicador não aparece nos dados do período.">
            {(d) => (
              <div className="table-wrap">
                <CardTable className="table">
                  <caption className="sr-only">Dispositivos onde o indicador aparece</caption>
                  <thead>
                    <tr>
                      <th scope="col">Dispositivo</th>
                      <th scope="col">Fonte</th>
                      <th scope="col" className="num">
                        Ocorrências
                      </th>
                      <th scope="col">Primeira</th>
                      <th scope="col">Última</th>
                      <th scope="col">
                        <span className="sr-only">Ações</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.hits.map((h, i) => (
                      <tr key={`${h.device_id}-${h.feed}-${i}`}>
                        <td>
                          <Link to={`/devices/${encodeURIComponent(h.device_id)}`}>{h.hostname || h.device_id}</Link>
                        </td>
                        <td className="mono">{h.feed}</td>
                        <td className="num">{formatNumber(h.count)}</td>
                        <td>
                          <Time value={h.first_seen} />
                        </td>
                        <td>
                          <Time value={h.last_seen} />
                        </td>
                        <td>
                          <Link
                            className="btn btn-small"
                            to={`/investigation?tab=events&device_id=${encodeURIComponent(h.device_id)}&feed=${encodeURIComponent(
                              h.feed,
                            )}&text=${encodeURIComponent(submitted.value)}&range=7d`}
                          >
                            Ver eventos
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </CardTable>
              </div>
            )}
          </Loadable>
        </Card>
      ) : null}
    </>
  );
}
