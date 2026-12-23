import { useMemo, useState, type FormEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router';
import { aiResponseApi, newOrderId, type GatewayScope, type IdentityAction, type PrepareBody } from '../../api/aiResponse';
import { useAuth } from '../../auth/AuthContext';
import { DeviceRef } from '../../components/DeviceRef';
import { roleHint } from '../../components/RoleGate';
import { Card, Field, InlineError, Loadable, Mono, PageHeader, Segmented } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { aiHref, responseOrderHref, responseOrdersHref } from '../../lib/routes';
import { GATEWAY_SCOPE_LABEL, IDENTITY_ACTION_LABEL } from './responseLabels';
import './ai.css';

type Action = Exclude<IdentityAction, 'enable_identity'>;

/**
 * Preparar uma ordem central da resposta coordenada (etapa 1), a partir de uma detecção num host (instância de IA,
 * alerta ou contenção) ou de uma identidade. Só prepara: o endpoint simula (dryRun), as outras camadas mostram a
 * prévia, e nada muda em nenhuma camada até um segundo operador autorizar.
 */
export function ResponseNewPage() {
  usePageTitle('Preparar a resposta coordenada');
  const auth = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const device = params.get('device');
  const detection = params.get('detection');
  const instance = params.get('instance');
  const hostname = params.get('host');
  const principalParam = params.get('principal');
  const agent = params.get('agent');
  const fromDetection = Boolean(device && detection);
  const orderId = useMemo(() => newOrderId(), []);
  const targets = useAsync(
    (signal) =>
      aiResponseApi.targets(
        { device_id: device ?? undefined, principal_id: principalParam ?? undefined, agent_id: agent ?? undefined },
        signal,
      ),
    [device, principalParam, agent],
  );
  const [reason, setReason] = useState('');
  const [gateway, setGateway] = useState(fromDetection);
  const [scope, setScope] = useState<GatewayScope>('ai_instance');
  const [recovery, setRecovery] = useState('');
  const [endpoint, setEndpoint] = useState(fromDetection);
  const [identity, setIdentity] = useState(!fromDetection);
  const [principal, setPrincipal] = useState('');
  const [action, setAction] = useState<Action>('disable_identity');
  const [grant, setGrant] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const items = targets.data?.items ?? [];
  const chosen = items.find((t) => t.principal_id === (principal || items[0]?.principal_id));
  const grantKind = action === 'revoke_delegated_grant' ? 'delegated' : action === 'remove_app_role_assignment' ? 'app_role' : null;
  const grants = (chosen?.grants ?? []).filter((g) => g.kind === grantKind);
  const nothing = !gateway && !endpoint && !(identity && chosen);
  const invalid =
    reason.trim().length < 4 || nothing || (gateway && scope === 'host' && recovery.trim().length < 10) || (identity && grantKind !== null && !grant);

  if (!auth.can('responder')) {
    return (
      <div className="ai-response">
        <PageHeader title="Preparar a resposta coordenada" breadcrumbs={[{ label: 'Governança de IA', to: aiHref() }, { label: 'Resposta coordenada', to: responseOrdersHref() }]} />
        <p className="muted">{roleHint('responder', 'para preparar uma ordem')}</p>
      </div>
    );
  }
  if (!fromDetection && !principalParam && !agent) {
    return (
      <div className="ai-response">
        <PageHeader title="Preparar a resposta coordenada" breadcrumbs={[{ label: 'Governança de IA', to: aiHref() }, { label: 'Resposta coordenada', to: responseOrdersHref() }]} />
        <p className="state state-info">
          A ordem parte de uma detecção (o alerta ou a contenção da instância) ou de uma identidade: abra-a por lá.
        </p>
      </div>
    );
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const body: PrepareBody = {
      order_id: orderId,
      source: fromDetection ? { device_id: device!, detection_id: detection! } : agent ? { agent_id: agent } : { principal_id: principalParam! },
      reason: reason.trim(),
      layers: {
        ...(gateway ? { gateway: { scope } } : {}),
        endpoint,
        ...(identity && chosen ? { identity: { principal_id: chosen.principal_id, action, ...(grantKind ? { grant_id: grant } : {}) } } : {}),
      },
      ...(gateway && scope === 'host' ? { escalation: { recovery_plan: recovery.trim() } } : {}),
    };
    try {
      const r = await aiResponseApi.prepare(body);
      navigate(responseOrderHref(r.id));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="ai-response">
      <PageHeader
        title="Preparar a resposta coordenada"
        breadcrumbs={[{ label: 'Governança de IA', to: aiHref() }, { label: 'Resposta coordenada', to: responseOrdersHref() }, { label: 'Preparar' }]}
        subtitle="Este passo só simula e mostra o efeito por camada. Nada muda até um segundo operador autorizar."
      />
      <form className="ai-response-form stack" onSubmit={submit}>
        <Card title="Origem">
          {fromDetection ? (
            <p>
              Detecção <Mono>{detection}</Mono> em <DeviceRef deviceId={device!} hostname={hostname} />
              {instance ? (
                <>
                  , instância <Mono title="Partida do sistema, PID e início do processo">{instance}</Mono>
                </>
              ) : null}
              .
            </p>
          ) : (
            <p>{agent ? 'A identidade de execução confirmada do agente.' : 'A identidade escolhida.'} Sem instância no host: o gateway e o endpoint ficam fora.</p>
          )}
          <Field label="Motivo" required hint="O incidente ou o alerta. Fica na ordem, na trava do gateway e no histórico.">
            <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={2} minLength={4} maxLength={500} required />
          </Field>
        </Card>

        <Card title="Camadas">
          <fieldset className="aiid-fieldset ai-layer-choice" disabled={!fromDetection}>
            <legend>
              <label className="ai-check">
                <input type="checkbox" checked={gateway} onChange={(e) => setGateway(e.target.checked)} /> Gateway MCP: travar as chamadas de ferramenta
              </label>
            </legend>
            {gateway ? (
              <>
                <Segmented
                  legend="Alcance da trava"
                  value={scope}
                  onChange={setScope}
                  options={[
                    { value: 'ai_instance', label: GATEWAY_SCOPE_LABEL.ai_instance },
                    { value: 'host', label: GATEWAY_SCOPE_LABEL.host },
                  ]}
                />
                {scope === 'host' ? (
                  <Field label="Plano de recuperação" required hint="Escalada: trava todo agente de IA do host. Um administrador autoriza.">
                    <textarea value={recovery} onChange={(e) => setRecovery(e.target.value)} rows={2} minLength={10} maxLength={1000} required />
                  </Field>
                ) : null}
              </>
            ) : null}
          </fieldset>
          <fieldset className="aiid-fieldset ai-layer-choice" disabled={!fromDetection}>
            <legend>
              <label className="ai-check">
                <input type="checkbox" checked={endpoint} onChange={(e) => setEndpoint(e.target.checked)} /> Endpoint: encerrar a árvore da instância
              </label>
            </legend>
            {endpoint ? <p className="small muted">O agente simula antes (dryRun) e devolve os processos e os protegidos.</p> : null}
          </fieldset>
          <fieldset className="aiid-fieldset ai-layer-choice">
            <legend>
              <label className="ai-check">
                <input type="checkbox" checked={identity} onChange={(e) => setIdentity(e.target.checked)} /> Identidade e SaaS
              </label>
            </legend>
            {identity ? (
              <Loadable state={targets} loadingText="Procurando as identidades ligadas…">
                {() =>
                  items.length === 0 ? (
                    <p className="small">
                      Nenhuma identidade ligada a este alvo por vínculo verificável. Vincule o agente ou a identidade ao ativo do host na página da
                      identidade.
                    </p>
                  ) : (
                    <div className="aiid-form-grid">
                      <Field label="Identidade" required>
                        <select value={chosen?.principal_id ?? ''} onChange={(e) => { setPrincipal(e.target.value); setGrant(''); }} required>
                          {items.map((t) => (
                            <option key={t.principal_id} value={t.principal_id}>
                              {t.display_name ?? t.external_id} ({t.why})
                            </option>
                          ))}
                        </select>
                      </Field>
                      <Field label="Ação" required hint="Suspender só vale para identidade dedicada; de terceiro, revogue a concessão.">
                        <select value={action} onChange={(e) => { setAction(e.target.value as Action); setGrant(''); }}>
                          {(['disable_identity', 'revoke_delegated_grant', 'remove_app_role_assignment'] as Action[]).map((a) => (
                            <option key={a} value={a}>
                              {IDENTITY_ACTION_LABEL[a]}
                            </option>
                          ))}
                        </select>
                      </Field>
                      {grantKind ? (
                        <Field label="Concessão" required hint={grants.length ? undefined : 'Esta identidade não tem concessão deste tipo.'}>
                          <select value={grant} onChange={(e) => setGrant(e.target.value)} required>
                            <option value="">Escolha a concessão</option>
                            {grants.map((g) => (
                              <option key={g.id} value={g.id}>
                                {g.permission}
                                {g.resource ? ` · ${g.resource}` : ''}
                              </option>
                            ))}
                          </select>
                        </Field>
                      ) : null}
                    </div>
                  )
                }
              </Loadable>
            ) : null}
          </fieldset>
        </Card>
        <InlineError error={error} />
        <div className="button-row">
          <button type="submit" className="btn btn-primary" disabled={busy || invalid}>
            {busy ? 'Aguarde…' : 'Preparar e simular'}
          </button>
          <span className="muted small">
            Ordem <Mono>{orderId}</Mono>: repetir o envio devolve a mesma ordem.
          </span>
        </div>
      </form>
    </div>
  );
}
