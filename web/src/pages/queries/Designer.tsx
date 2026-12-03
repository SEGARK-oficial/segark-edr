import { useState } from 'react';
import type { HuntCategory, HuntSource } from '../../api/hunt';
import { Card, Field, Segmented, Select, TextArea, TextInput } from '../../components/ui';
import { MitrePills } from './Cells';
import { SOURCE_LABEL, type QueryDraft } from './model';

/** Modo designer: name, category, description, source (and systems), MITRE, visibility. The SQL and the variable table follow on the page. */
export function Designer({
  draft,
  onChange,
  categories,
  canTenant,
  titleError,
}: {
  draft: QueryDraft;
  onChange: (patch: Partial<QueryDraft>) => void;
  categories: HuntCategory[];
  canTenant: boolean;
  titleError?: string;
}) {
  // The text as typed ("T1059, " keeps its comma); the list of ids is what goes to the draft.
  const [mitreText, setMitreText] = useState(draft.mitre.join(', '));
  const toggleOs = (os: string) =>
    onChange({ os: draft.os.includes(os) ? draft.os.filter((o) => o !== os) : [...draft.os, os] });
  return (
    <Card title="Consulta" subtitle="Nome, categoria e fonte. O SQL e as variáveis ficam logo abaixo.">
      <div className="q-designer">
        <Field label="Nome" required error={titleError}>
          <TextInput id="q-title" required aria-required="true" value={draft.title} maxLength={120} onChange={(e) => onChange({ title: e.target.value })} />
        </Field>
        <Field label="Categoria">
          <Select value={draft.category} onChange={(e) => onChange({ category: e.target.value })}>
            {categories.filter((c) => c.id !== 'recent').map((c) => (
              <option key={c.id} value={c.id}>{c.title}</option>
            ))}
          </Select>
        </Field>
        <Field label="Descrição" className="q-wide">
          <TextArea rows={2} value={draft.description} onChange={(e) => onChange({ description: e.target.value })} />
        </Field>
        <div className="q-source-field">
          <Segmented<HuntSource>
            legend="Fonte"
            value={draft.source}
            onChange={(source) => onChange({ source, os: source === 'live' ? (draft.os.length ? draft.os : ['linux']) : [] })}
            options={[{ value: 'datalake', label: SOURCE_LABEL.datalake }, { value: 'live', label: SOURCE_LABEL.live }]}
          />
          {draft.source === 'live' ? (
            <fieldset className="q-os">
              <legend>Sistemas</legend>
              {['linux', 'windows'].map((os) => (
                <label key={os} className="menu-check">
                  <input type="checkbox" checked={draft.os.includes(os)} onChange={() => toggleOs(os)} />
                  {os === 'linux' ? 'Linux' : 'Windows'}
                </label>
              ))}
            </fieldset>
          ) : null}
        </div>
        <Field label="MITRE ATT&CK" hint="Técnicas separadas por vírgula (T1059, T1105).">
          <TextInput
            value={mitreText}
            onChange={(e) => {
              setMitreText(e.target.value);
              onChange({ mitre: e.target.value.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean) });
            }}
          />
        </Field>
        <div>
          <span className="field-label">Técnicas</span>
          <div><MitrePills ids={draft.mitre} names /></div>
        </div>
        <Field label="Período padrão">
          <Select value={draft.defaultRange} onChange={(e) => onChange({ defaultRange: e.target.value })}>
            {[['15m', '15 min'], ['1h', '1 hora'], ['24h', '24 horas'], ['7d', '7 dias'], ['30d', '30 dias']].map(([r, label]) => <option key={r} value={r}>{label}</option>)}
          </Select>
        </Field>
        <Field label="Quem vê" hint={canTenant ? undefined : 'Só administradores compartilham com a equipe.'}>
          <Select value={draft.visibility} onChange={(e) => onChange({ visibility: e.target.value as 'private' | 'tenant' })}>
            <option value="private">Só eu</option>
            <option value="tenant" disabled={!canTenant}>Toda a equipe</option>
          </Select>
        </Field>
      </div>
    </Card>
  );
}
