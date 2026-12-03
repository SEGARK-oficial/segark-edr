/**
 * "Aplica-se a": device groups, hosts assigned directly, every device of the policy's type, and
 * tags (advanced). The base policy is fixed: every device of its type.
 */
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { devicesApi } from '../../api/endpoints';
import { policiesApi, type PolicyDetail, type PolicyTarget, type TargetType } from '../../api/policies';
import type { Device } from '../../api/types';
import { useNotify } from '../../components/Notices';
import {
  DEVICE_TYPE_LABEL,
  DEVICE_TYPE_SINGULAR,
  LinuxMark,
  WindowsMark,
} from '../../components/policy/PolicyBadges';
import { Badge, Card, Field, InlineError, Loadable } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { deepEqual } from './content';
import { ALL_DEVICES_LABEL, deviceTypeOf, targetText } from './policyLabels';
import { plural } from '../../lib/format';

function same(a: PolicyTarget, b: PolicyTarget): boolean {
  return a.type === b.type && a.value === b.value;
}

function strip(targets: PolicyTarget[]): { type: TargetType; value: string }[] {
  return targets.map((t) => ({ type: t.type, value: t.value }));
}

function OsMark({ os }: { os?: string }) {
  return os === 'windows' ? <WindowsMark title="Windows" /> : <LinuxMark title="Linux" />;
}

export function TargetsPicker({
  policy,
  readOnly,
  onSaved,
}: {
  policy: PolicyDetail;
  readOnly: boolean;
  onSaved: () => void;
}) {
  const deviceType = deviceTypeOf(policy);
  if (policy.is_base) {
    return (
      <Card title="Aplica-se a">
        <p>
          <strong>Aplica-se a {ALL_DEVICES_LABEL[deviceType].toLowerCase()} (fixo).</strong>
        </p>
        <p className="muted">
          A política base vale para todo {deviceType === 'server' ? 'servidor' : 'estação de trabalho'} em que nenhuma
          outra política deste tipo se aplica. Ela não pode ser redirecionada, reordenada, desativada nem arquivada;
          edite as configurações para mudar o padrão da empresa.
        </p>
        <p>Dispositivos usando esta política agora: {policy.device_count}</p>
      </Card>
    );
  }
  return <TargetsEditor policy={policy} readOnly={readOnly} onSaved={onSaved} />;
}

function TargetsEditor({ policy, readOnly, onSaved }: { policy: PolicyDetail; readOnly: boolean; onSaved: () => void }) {
  const notify = useNotify();
  const deviceType = deviceTypeOf(policy);
  const [targets, setTargets] = useState<PolicyTarget[]>(policy.targets);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const options = useAsync((signal) => policiesApi.targetOptions(signal), []);
  const dirty = !deepEqual(strip(targets), strip(policy.targets));
  const all = targets.some((t) => t.type === 'all');
  const groups = targets.filter((t) => t.type === 'group');
  const devices = targets.filter((t) => t.type === 'device');
  const tags = targets.filter((t) => t.type === 'tag');

  const add = (t: PolicyTarget) => {
    if (!targets.some((x) => same(x, t))) setTargets([...targets, t]);
  };
  const remove = (t: PolicyTarget) => setTargets(targets.filter((x) => !same(x, t)));
  const toggle = (t: PolicyTarget, on: boolean) => (on ? add(t) : remove(t));

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await policiesApi.setTargets(policy.id, strip(targets));
      notify('success', `Alvos salvos; ${plural(res.devices_changed, 'dispositivo', 'dispositivos')} com política alterada.`);
      onSaved();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const kindCount = (g: { servers?: number; workstations?: number; devices: number }) =>
    deviceType === 'server' ? (g.servers ?? g.devices) : (g.workstations ?? 0);

  return (
    <div className="stack">
      <Card title="Aplica-se a">
        <p className="field-hint">
          A política vale para um {deviceType === 'server' ? 'servidor' : 'estação de trabalho'} quando ele está num
          dos grupos escolhidos ou foi atribuído diretamente, e nenhuma política acima dela na lista se aplica.{' '}
          {DEVICE_TYPE_LABEL[deviceType === 'server' ? 'workstation' : 'server']} nunca recebem esta política, mesmo
          dentro dos grupos. Dispositivos usando esta política agora: {policy.device_count}.
        </p>
        {targets.length === 0 ? (
          <p className="state state-warning">Sem alvos: a política não se aplica a nenhum dispositivo.</p>
        ) : (
          <ul className="pol-targets" aria-label="Alvos da política">
            {targets.map((t) => (
              <li key={`${t.type}:${t.value}`}>
                <span className="pol-target-text">
                  {t.type === 'device' ? <OsMark os={t.os} /> : null}
                  {targetText(t)}
                  {t.type === 'group' && t.group_kind === 'dynamic' ? <Badge tone="info">dinâmico</Badge> : null}
                  {t.type === 'device' && t.device_type && t.device_type !== deviceType ? (
                    <Badge tone="warning" title="Uma política de outro tipo de dispositivo nunca se aplica a este host">
                      é {DEVICE_TYPE_SINGULAR[t.device_type].toLowerCase()}: não recebe esta política
                    </Badge>
                  ) : null}
                </span>
                {!readOnly ? (
                  <button
                    type="button"
                    className="btn btn-small"
                    aria-label={`Remover alvo ${targetText(t)}`}
                    onClick={() => remove(t)}
                  >
                    Remover
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </Card>
      {!readOnly ? (
        <>
          <Card title="Grupos de dispositivos" subtitle="Marque os grupos que recebem esta política.">
            <label className="pol-all-toggle">
              <input type="checkbox" checked={all} onChange={(e) => toggle({ type: 'all', value: '' }, e.target.checked)} />
              <span>
                <strong>{ALL_DEVICES_LABEL[deviceType]}</strong>
                <span className="muted small"> — qualquer {deviceType === 'server' ? 'servidor' : 'estação'} da empresa</span>
              </span>
            </label>
            <Loadable state={options} isEmpty={(d) => d.groups.length === 0} empty="Nenhum grupo ainda.">
              {(d) => (
                <ul className="pol-group-picks" aria-label="Grupos disponíveis">
                  {d.groups.map((g) => {
                    const target: PolicyTarget = { type: 'group', value: g.name, group_kind: g.kind ?? null };
                    const checked = groups.some((t) => t.value === g.name);
                    return (
                      <li key={g.name}>
                        <label className={`pol-group-pick ${checked ? 'pol-group-pick-on' : ''}`}>
                          <input type="checkbox" checked={checked} onChange={(e) => toggle(target, e.target.checked)} />
                          <span className="pol-group-pick-name">{g.name}</span>
                          {g.kind === 'dynamic' ? <Badge tone="info">dinâmico</Badge> : null}
                          <span className="muted small">
                            {deviceType === 'server' ? plural(kindCount(g), 'servidor', 'servidores') : plural(kindCount(g), 'estação', 'estações')} de{' '}
                            {plural(g.devices, 'host', 'hosts')}
                          </span>
                        </label>
                      </li>
                    );
                  })}
                </ul>
              )}
            </Loadable>
            <p className="field-hint">
              Crie e organize grupos em <Link to="/policies?view=groups">Grupos de dispositivos</Link>.
            </p>
          </Card>
          <Card title="Atribuir diretamente a hosts" subtitle="Para exceções: um host específico, fora dos grupos.">
            <DeviceSearch onAdd={add} deviceType={deviceType} chosen={devices} />
          </Card>
          <details className="details">
            <summary>Avançado: tags ({tags.length})</summary>
            <TagPicker onAdd={add} tags={options.data?.tags ?? []} />
          </details>
          <InlineError error={error} />
          <div className="button-row pol-sticky-actions">
            <button type="button" className="btn btn-primary" disabled={!dirty || busy} onClick={save}>
              {busy ? 'Salvando…' : 'Salvar alvos'}
            </button>
            <button type="button" className="btn" disabled={!dirty || busy} onClick={() => setTargets(policy.targets)}>
              Descartar
            </button>
            {dirty ? <span className="muted small">Alterações não salvas.</span> : null}
          </div>
        </>
      ) : null}
    </div>
  );
}

function deviceTypeOfDevice(d: Device): 'server' | 'workstation' {
  const isServer = d.is_server;
  if (isServer === true) return 'server';
  if (isServer === false) return 'workstation';
  return d.os === 'windows' ? 'workstation' : 'server';
}

function DeviceSearch({
  onAdd,
  deviceType,
  chosen,
}: {
  onAdd: (t: PolicyTarget) => void;
  deviceType: 'server' | 'workstation';
  chosen: PolicyTarget[];
}) {
  const [q, setQ] = useState('');
  const [submitted, setSubmitted] = useState<string | null>(null);
  const results = useAsync(
    (signal) => devicesApi.list({ q: submitted ?? '', limit: 20, offset: 0 }, signal),
    [submitted],
    { enabled: submitted !== null },
  );
  const search = (e: FormEvent) => {
    e.preventDefault();
    setSubmitted(q.trim());
  };
  return (
    <div className="stack-tight">
      <form className="inline-form" onSubmit={search} aria-label="Busca de dispositivos">
        <Field label="Buscar dispositivo">
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="nome do host" />
        </Field>
        <button type="submit" className="btn btn-small">
          Buscar
        </button>
      </form>
      {submitted !== null ? (
        <Loadable state={results} isEmpty={(d) => d.items.length === 0} empty="Nenhum dispositivo encontrado.">
          {(d) => (
            <ul className="pol-results">
              {d.items.map((dev: Device) => {
                const kind = deviceTypeOfDevice(dev);
                const already = chosen.some((t) => t.value === dev.id);
                return (
                  <li key={dev.id}>
                    <span className="pol-target-text">
                      <OsMark os={dev.os} />
                      {dev.hostname} <span className="muted small">grupo {dev.group ?? '—'}</span>
                      {kind !== deviceType ? (
                        <Badge tone="warning">{DEVICE_TYPE_SINGULAR[kind].toLowerCase()}: não recebe</Badge>
                      ) : null}
                    </span>
                    {already ? (
                      <span className="muted small">já atribuído</span>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-small"
                        aria-label={`Adicionar ${dev.hostname}`}
                        onClick={() =>
                          onAdd({ type: 'device', value: dev.id, label: dev.hostname, os: dev.os, device_type: kind })
                        }
                      >
                        Adicionar
                      </button>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </Loadable>
      ) : null}
    </div>
  );
}

function TagPicker({
  onAdd,
  tags,
}: {
  onAdd: (t: PolicyTarget) => void;
  tags: { key: string; value: string; devices: number }[];
}) {
  const [text, setText] = useState('');
  const [problem, setProblem] = useState<string | null>(null);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const value = text.trim();
    if (!value || value.length > 256) {
      setProblem('Informe a tag como chave ou chave:valor.');
      return;
    }
    if (value.startsWith(':') || /\s/.test(value.split(':')[0])) {
      setProblem('A chave da tag não pode ser vazia nem ter espaços.');
      return;
    }
    onAdd({ type: 'tag', value });
    setText('');
    setProblem(null);
  };
  return (
    <div className="stack-tight pol-tag-picker">
      <p className="field-hint">Prefira grupos dinâmicos por tag; o alvo por tag continua disponível.</p>
      {tags.length ? (
        <div className="pol-suggestions" role="group" aria-label="Tags existentes">
          {tags.map((t) => (
            <button
              key={`${t.key}:${t.value}`}
              type="button"
              className="btn btn-small"
              onClick={() => onAdd({ type: 'tag', value: `${t.key}:${t.value}` })}
            >
              {t.key}:{t.value} ({t.devices})
            </button>
          ))}
        </div>
      ) : null}
      <form className="inline-form" onSubmit={submit} aria-label="Novo alvo: tag">
        <Field label="Tag (chave ou chave:valor)">
          <input value={text} onChange={(e) => setText(e.target.value)} maxLength={256} />
        </Field>
        <button type="submit" className="btn btn-small">
          Adicionar tag
        </button>
      </form>
      {problem ? (
        <div className="inline-error" role="alert">
          {problem}
        </div>
      ) : null}
    </div>
  );
}
