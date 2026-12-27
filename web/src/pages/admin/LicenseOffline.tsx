import { useRef, useState, type ChangeEvent } from 'react';
import { isApiError } from '../../api/client';
import {
  licenseApi,
  type BundleDiff,
  type LicenseStatus,
  type OfflineRequest,
  type ReleaseBundleResult,
  type SignedDocument,
  type UsageGap,
  type UsageReportPayload,
} from '../../api/license';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Badge, Button, Card, Field, InlineError, JsonBlock, KeyValue, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber } from '../../lib/format';
import { DateTimeInput } from '../../components/DateTimeInput';

/**
 * The offline paths of the SEGARK license (docs/licensing-contract-v2.md): identity and request, bundle import,
 * maintenance, usage report and the air-gap release import. Nothing here talks to SEGARK: every document is a file
 * an operator carries to another machine, shown in full before it is downloaded.
 */

const DATE = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'long' });

function day(value: string | null | undefined): string {
  return value ? DATE.format(new Date(value)) : '—';
}

/** Download a JSON document the operator has just seen, exactly as shown. */
export function downloadJson(filename: string, value: unknown): void {
  const blob = new Blob([JSON.stringify(value, null, 2) + '\n'], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

const OFFLINE_ERROR: Record<string, string> = {
  bundle_not_json: 'O arquivo não é um JSON válido. Envie o segark-edr-bundle.json como veio do portal.',
  bundle_not_a_bundle: 'O arquivo não é um pacote de licença do SEGARK EDR (segark-edr-bundle.json).',
  bundle_too_large: 'O arquivo é grande demais para ser um pacote de licença.',
  bundle_no_identity: 'Esta instalação ainda não gerou o pedido. Gere o pedido, leve-o ao portal e importe o pacote devolvido.',
  bundle_wrong_installation: 'Este pacote foi emitido para outra instalação. Gere o pedido nesta instalação e peça um pacote novo.',
  bundle_license_stale_revision: 'Já foi importada uma revisão mais nova desta licença. Este pacote é antigo e não substitui nada.',
  bundle_license_bound_elsewhere: 'A licença do pacote pertence a outra instalação. Nada foi alterado.',
  bundle_license_not_v2: 'A licença do pacote não é do formato atual (v2). Peça um pacote novo ao portal.',
  bundle_license_expired: 'A licença do pacote expirou e o período de carência terminou. Peça um pacote novo.',
  bundle_license_unknown_kid: 'A licença do pacote foi assinada por uma chave que esta plataforma não reconhece.',
  bundle_license_invalid: 'A licença do pacote é inválida (assinatura ou conteúdo não conferem).',
  bundle_license_not_yet_valid: 'A licença do pacote ainda não começou a valer. Confira o relógio do servidor.',
  bundle_maintenance_invalid: 'A credencial de manutenção do pacote é inválida ou não corresponde à licença.',
  bundle_maintenance_unknown_kid: 'A credencial de manutenção foi assinada por uma chave que esta plataforma não reconhece.',
  bundle_maintenance_bound_elsewhere: 'A credencial de manutenção pertence a outra instalação.',
  bundle_maintenance_expired: 'A credencial de manutenção do pacote já expirou.',
  bundle_maintenance_stale_revision: 'A credencial de manutenção do pacote é mais antiga que a instalada.',
  maintenance_unknown_kid: 'Credencial recusada: assinada por uma chave que esta plataforma não reconhece.',
  maintenance_bound_elsewhere: 'Credencial recusada: pertence a outra instalação (ou esta ainda não tem identidade).',
  maintenance_expired: 'Credencial recusada: a janela de suporte já terminou.',
  maintenance_invalid: 'Credencial recusada: assinatura, tipo ou conteúdo não conferem.',
  maintenance_stale_revision: 'Credencial recusada: é mais antiga que a instalada.',
  maintenance_malformed: 'O texto colado não é uma credencial de manutenção.',
  maintenance_algorithm: 'Credencial recusada: não foi assinada com EdDSA.',
  maintenance_absent: 'Cole a credencial de manutenção recebida da SEGARK.',
  usage_no_license: 'Não há licença instalada para o relatório se referir.',
  usage_no_identity: 'Esta instalação ainda não gerou o pedido (identidade). Gere o pedido primeiro.',
  usage_invalid_gap: 'Intervalo inválido: informe início antes do fim, com data e hora.',
  identity_unavailable: 'O armazenamento de segredos da plataforma não está configurado (OPENEDR_MFA_KEY).',
  bundle_not_a_tar: 'O arquivo não é um pacote de versões (.tar) legível.',
  bundle_incomplete: 'O pacote de versões está incompleto (faltam release.json ou timestamp.json).',
  bundle_unsafe_member: 'O pacote de versões contém itens não permitidos e foi recusado.',
  bundle_too_many_members: 'O pacote de versões tem arquivos demais e foi recusado.',
  bundle_bad_timestamp: 'O timestamp do pacote de versões é inválido.',
  payload_too_large: 'O arquivo é maior que o limite aceito.',
  busy: 'Outra importação está em andamento. Tente de novo em instantes.',
};

export function offlineError(err: unknown): string | null {
  if (isApiError(err) && err.code in OFFLINE_ERROR) return OFFLINE_ERROR[err.code];
  return null;
}

function ErrorLine({ error }: { error: unknown }) {
  if (!error) return null;
  const known = offlineError(error);
  return known ? (
    <div className="inline-error" role="alert">
      {known}
    </div>
  ) : (
    <InlineError error={error} />
  );
}

const NOTHING_SENT = 'Nada é enviado pela plataforma nesta operação. Leve o arquivo ao portal SEGARK por uma máquina com acesso.';

// ------------------------------------------------------------------------------------ identity and request

export function InstallationCard({ l }: { l: LicenseStatus }) {
  const notify = useNotify();
  const [doc, setDoc] = useState<SignedDocument<OfflineRequest> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const ident = l.installation;

  const generate = async () => {
    setBusy(true);
    setError(null);
    try {
      setDoc(await licenseApi.request());
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      title="Identidade e pedido offline"
      subtitle="Para obter, ampliar ou renovar a licença sem conexão desta instalação com a SEGARK"
      className="license-offline"
    >
      <KeyValue
        items={[
          ['ID da instalação', ident?.ready ? <Mono key="i">{ident.install_id}</Mono> : 'Será criada ao gerar o primeiro pedido'],
          ['Impressão da chave', ident?.ready ? <Mono key="f">{ident.fingerprint}</Mono> : null],
          ['Criada', ident?.ready ? <Time key="c" value={ident.created_at} /> : null],
        ]}
      />
      <p className="muted small">
        A identidade é criada uma única vez; a chave privada fica no armazenamento de segredos da plataforma e nunca sai
        dela. Uma licença emitida para esta identidade só vale aqui: em outra instalação ela não abre vagas novas (os
        agentes já matriculados nunca são afetados).
      </p>
      <div className="license-offline-actions">
        <Button variant="primary" icon="license" loading={busy} onClick={() => void generate()}>
          Gerar pedido de licença
        </Button>
      </div>
      <ErrorLine error={error} />
      {doc ? (
        <div className="stack" data-testid="request-document">
          <p>
            Este é o conteúdo exato do arquivo. Ele não tem nome de máquina, endereço IP, usuário, e-mail nem eventos do
            EDR. {NOTHING_SENT}
          </p>
          <p className="inline-error" role="status">
            Atenção: o primeiro pedido vinculado a esta instalação substitui a licença antiga no portal. Importe o pacote
            devolvido logo em seguida; até lá o token antigo deixa de autenticar novos downloads (use a credencial de
            manutenção, se houver, ou aguarde). A frota não é afetada: nenhum agente matriculado perde proteção.
          </p>
          <JsonBlock value={doc} label="Conteúdo do pedido" />
          <div className="license-offline-actions">
            <Button
              variant="primary"
              onClick={() => {
                downloadJson('segark-edr-request.json', doc);
                notify('success', 'Pedido baixado: segark-edr-request.json');
              }}
            >
              Baixar segark-edr-request.json
            </Button>
          </div>
        </div>
      ) : null}
    </Card>
  );
}

// ------------------------------------------------------------------------------------------ bundle import

function Side({ label, seats, validity, rev, window }: { label: string; seats?: number; validity?: string; rev?: number | null; window?: string }) {
  return (
    <td aria-label={label}>
      <div>Vagas: {seats === undefined ? '—' : formatNumber(seats)}</div>
      <div>Validade: {day(validity)}</div>
      <div>Revisão: {rev ?? '—'}</div>
      <div>Manutenção até: {day(window)}</div>
    </td>
  );
}

export function DiffTable({ diff }: { diff: BundleDiff }) {
  const { license: lic, maintenance: mnt, changed } = diff;
  return (
    <div className="stack" aria-label="O que muda com o pacote">
      <table className="license-states" aria-label="Antes e depois">
        <thead>
          <tr>
            <th scope="col" />
            <th scope="col">Antes</th>
            <th scope="col">Depois</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <th scope="row">Licença e manutenção</th>
            <Side label="Antes" seats={lic.before.seats} validity={lic.before.expires_at} rev={lic.before.rev} window={mnt.before.window_ends_at} />
            <Side label="Depois" seats={lic.after.seats} validity={lic.after.expires_at} rev={lic.after.rev} window={mnt.after.window_ends_at} />
          </tr>
        </tbody>
      </table>
      <p>
        {[
          changed.seats ? 'a capacidade muda' : null,
          changed.validity ? 'a validade muda' : null,
          changed.maintenance_window ? 'a janela de manutenção muda' : null,
          changed.rev ? 'a revisão muda' : null,
        ]
          .filter(Boolean)
          .join(' · ') || 'Nada muda: este pacote repete o que já está instalado.'}
      </p>
      <p className="muted small">Endpoints em uso agora: {formatNumber(diff.seats_in_use)}.</p>
      {diff.warnings.includes('seats_below_use') ? (
        <p className="inline-error" role="status">
          A capacidade do pacote é menor que o uso atual. Nenhum agente é desligado: só novas matrículas ficam recusadas
          até voltar ao limite.
        </p>
      ) : null}
      {diff.warnings.includes('license_in_grace') ? (
        <p className="inline-error" role="status">
          A licença do pacote já venceu e está em período de carência.
        </p>
      ) : null}
      {diff.warnings.includes('no_maintenance_credential') ? (
        <p className="muted small">O pacote não traz credencial de manutenção: a que está instalada (se houver) é mantida.</p>
      ) : null}
      {diff.keys_added.length ? (
        <p className="muted small">
          Chaves de manutenção adicionadas: <Mono>{diff.keys_added.join(', ')}</Mono>.
        </p>
      ) : null}
      {diff.keys_ignored.length ? (
        <p className="muted small">
          Chaves ignoradas (chaves de licença só entram por configuração da plataforma):{' '}
          <Mono>{diff.keys_ignored.map((k) => k.kid).join(', ')}</Mono>.
        </p>
      ) : null}
    </div>
  );
}

export function BundleCard({ onImported }: { onImported: (next: LicenseStatus) => void }) {
  const notify = useNotify();
  const input = useRef<HTMLInputElement>(null);
  const [text, setText] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [diff, setDiff] = useState<BundleDiff | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const reset = () => {
    setText(null);
    setDiff(null);
    setName('');
    setError(null);
    if (input.current) input.current.value = '';
  };

  const pick = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    setError(null);
    setDiff(null);
    try {
      const content = await file.text();
      setName(file.name);
      setText(content);
      setDiff((await licenseApi.previewBundle(content)).preview);
    } catch (err) {
      setError(err);
      setText(null);
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    if (text === null) return;
    setBusy(true);
    setError(null);
    try {
      const done = await licenseApi.importBundle(text);
      notify('success', 'Pacote importado. A licença, a manutenção e a revisão foram atualizadas.');
      reset();
      onImported(done.license);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      title="Importar pacote de licença"
      subtitle="O arquivo segark-edr-bundle.json devolvido pelo portal (licença, manutenção e chaves)"
      className="license-offline"
    >
      <Field
        label="Pacote de licença"
        hint="Tudo é verificado como no fluxo conectado antes de qualquer alteração; você vê o que muda e confirma."
      >
        <input ref={input} type="file" accept=".json,application/json" onChange={(e) => void pick(e)} disabled={busy} />
      </Field>
      <ErrorLine error={error} />
      {diff ? (
        <div className="stack" data-testid="bundle-diff">
          <p>
            Arquivo <Mono>{name}</Mono> verificado. Ao importar, a validação da licença passa a ser local e o envio
            automático de uso para o portal é desativado.
          </p>
          <DiffTable diff={diff} />
          <div className="license-offline-actions">
            <Button variant="primary" loading={busy} onClick={() => void confirm()}>
              Confirmar importação
            </Button>
            <Button disabled={busy} onClick={reset}>
              Cancelar
            </Button>
          </div>
        </div>
      ) : null}
    </Card>
  );
}

// -------------------------------------------------------------------------------------------- maintenance

function MaintenanceDialog({ onClose, onSaved }: { onClose: () => void; onSaved: (l: LicenseStatus) => void }) {
  const [token, setToken] = useState('');
  const [preview, setPreview] = useState<{ window_ends_at: string; scope: string[]; published_until: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const validate = async () => {
    setBusy(true);
    setError(null);
    try {
      setPreview((await licenseApi.previewMaintenance(token.trim())).preview);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const save = async () => {
    setBusy(true);
    try {
      onSaved(await licenseApi.installMaintenance(token.trim()));
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };
  return (
    <Modal title="Instalar credencial de manutenção" onClose={() => (busy ? undefined : onClose())}>
      <div className="stack">
        <Field
          label="Credencial de manutenção"
          hint="Texto recebido da SEGARK. Ela libera as versões estáveis do agente e do conteúdo até o fim da janela de suporte; não concede vagas."
        >
          <textarea
            className="license-token mono"
            rows={5}
            value={token}
            spellCheck={false}
            autoComplete="off"
            onChange={(e) => {
              setToken(e.target.value);
              setPreview(null);
              setError(null);
            }}
          />
        </Field>
        <ErrorLine error={error} />
        {preview ? (
          <KeyValue
            items={[
              ['Janela de suporte até', day(preview.window_ends_at)],
              ['Versões publicadas até', day(preview.published_until)],
              ['Escopo', preview.scope.join(', ')],
            ]}
          />
        ) : null}
        <div className="modal-actions">
          <Button onClick={onClose} disabled={busy}>
            Cancelar
          </Button>
          {preview ? (
            <Button variant="primary" onClick={() => void save()} loading={busy}>
              Salvar credencial
            </Button>
          ) : (
            <Button variant="primary" onClick={() => void validate()} loading={busy} disabled={!token.trim()}>
              Validar
            </Button>
          )}
        </div>
      </div>
    </Modal>
  );
}

function contentAgeText(l: LicenseStatus): string {
  const c = l.content;
  if (!c || c.age_days === null) return 'Nunca atualizado';
  if (c.age_days === 0) return 'Atualizado hoje';
  return c.age_days === 1 ? 'Atualizado há 1 dia' : `Atualizado há ${formatNumber(c.age_days)} dias`;
}

export function MaintenanceCard({ l, onChange }: { l: LicenseStatus; onChange: (next: LicenseStatus) => void }) {
  const notify = useNotify();
  const [dialog, setDialog] = useState(false);
  const m = l.maintenance;
  const c = l.content;
  const present = !!m?.present;
  return (
    <Card
      title="Manutenção e conteúdo"
      subtitle="Versões e conteúdo estáveis continuam chegando depois que a licença vence, durante a janela de suporte"
      className="license-offline"
    >
      <p>
        {!present ? (
          <Badge tone="neutral">Sem credencial</Badge>
        ) : m?.valid ? (
          <Badge tone="success">Janela de suporte ativa</Badge>
        ) : (
          <Badge tone="danger">Janela de suporte encerrada</Badge>
        )}
      </p>
      <KeyValue
        items={[
          ['Janela de suporte até', m?.window_ends_at ? <span key="w">{day(m.window_ends_at)}{m.valid && m.days_left !== undefined ? ` (${m.days_left === 1 ? '1 dia' : `${formatNumber(m.days_left)} dias`} restantes)` : ''}</span> : null],
          ['Versões publicadas até', m?.published_until ? day(m.published_until) : null],
          ['Escopo', m?.scope?.length ? m.scope.join(', ') : null],
          ['Idade do conteúdo', contentAgeText(l)],
          [
            'Falhas de sincronização',
            c && c.failures > 0 ? (
              <span key="f" className="license-days-soon">
                {formatNumber(c.failures)} seguidas{c.last_error ? ` · ${c.last_error}` : ''}
              </span>
            ) : (
              'Nenhuma'
            ),
          ],
        ]}
      />
      {c?.last_outcome === 'no_license' ? (
        <p className="inline-error" role="status">
          O importador está sem autorização: a licença não vale para o EDR e não há credencial de manutenção válida. As
          versões já importadas continuam sendo servidas e os agentes seguem protegidos.
        </p>
      ) : null}
      <p className="muted small">
        A credencial de manutenção só autentica o download das versões estáveis; ela não concede vagas nem substitui a
        licença. Sem conexão, importe o pacote de licença (com a credencial) e o pacote de versões abaixo.
      </p>
      <div className="license-offline-actions">
        <Button icon="license" onClick={() => setDialog(true)}>
          {present ? 'Substituir credencial' : 'Instalar credencial'}
        </Button>
        {present ? (
          <ConfirmButton
            label="Remover credencial"
            title="Remover a credencial de manutenção?"
            tone="danger"
            description={<p>As versões estáveis só voltam a ser baixadas com uma licença válida do EDR. Nenhum agente é afetado.</p>}
            onConfirm={() => licenseApi.removeMaintenance()}
            onDone={(next) => {
              notify('success', 'Credencial removida.');
              onChange(next as LicenseStatus);
            }}
          />
        ) : null}
      </div>
      {dialog ? (
        <MaintenanceDialog
          onClose={() => setDialog(false)}
          onSaved={(next) => {
            setDialog(false);
            notify('success', 'Credencial de manutenção salva.');
            onChange(next);
          }}
        />
      ) : null}
    </Card>
  );
}

// ------------------------------------------------------------------------------------------- usage report

interface GapDraft {
  from: string;
  to: string;
  reason: 'restore' | 'missing';
}

function toGap(d: GapDraft): UsageGap {
  return { from: new Date(d.from).toISOString().replace(/\.\d{3}Z$/, 'Z'), to: new Date(d.to).toISOString().replace(/\.\d{3}Z$/, 'Z'), reason: d.reason };
}

const GAP_TEXT: Record<UsageGap['reason'], string> = {
  restore: 'restauração de backup',
  clock: 'relógio inconsistente',
  missing: 'dados ausentes',
};

export function UsageReportCard() {
  const notify = useNotify();
  const history = useAsync(() => licenseApi.usageList().then((r) => r.reports), []);
  const [payload, setPayload] = useState<UsageReportPayload | null>(null);
  const [gaps, setGaps] = useState<GapDraft[]>([]);
  const [draft, setDraft] = useState<GapDraft>({ from: '', to: '', reason: 'restore' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const declared = (): UsageGap[] => gaps.map(toGap);

  const preview = async () => {
    setBusy(true);
    setError(null);
    try {
      setPayload((await licenseApi.usagePreview(declared())).payload);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const generate = async () => {
    setBusy(true);
    setError(null);
    try {
      const doc = await licenseApi.usageGenerate(declared());
      downloadJson('segark-edr-usage.json', doc);
      notify('success', `Relatório ${doc.payload.seq} gerado e baixado. Este arquivo não foi enviado.`);
      setPayload(null);
      setGaps([]);
      history.reload();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const addGap = () => {
    if (!draft.from || !draft.to) return;
    setGaps((g) => [...g, draft]);
    setDraft({ from: '', to: '', reason: 'restore' });
    setPayload(null);
  };

  return (
    <Card
      title="Relatório de uso (opcional)"
      subtitle="Esta exportação manual gera um arquivo para você enviar ao portal."
      className="license-offline"
    >
      <p className="muted small">
        O relatório não tem nomes de máquina, endereços IP, usuários nem identificadores de endpoint. Cada relatório tem um
        número de sequência crescente e começa onde o anterior terminou. Restaurações de backup não deixam rastro: declare-as
        abaixo para o portal saber que há uma lacuna.
      </p>
      {gaps.length ? (
        <ul className="license-features" aria-label="Lacunas declaradas">
          {gaps.map((g, i) => (
            <li key={i}>
              <span>
                {GAP_TEXT[g.reason]}: {g.from.replace('T', ' ')} → {g.to.replace('T', ' ')}
              </span>
              <Button size="sm" variant="ghost" onClick={() => setGaps((all) => all.filter((_, j) => j !== i))}>
                Remover
              </Button>
            </li>
          ))}
        </ul>
      ) : null}
      <div className="license-gap-form">
        <Field label="Lacuna: de">
          <DateTimeInput value={draft.from} onChange={(from) => setDraft({ ...draft, from })} />
        </Field>
        <Field label="Lacuna: até">
          <DateTimeInput value={draft.to} onChange={(to) => setDraft({ ...draft, to })} />
        </Field>
        <Field label="Motivo">
          <select value={draft.reason} onChange={(e) => setDraft({ ...draft, reason: e.target.value as GapDraft['reason'] })}>
            <option value="restore">Restauração de backup</option>
            <option value="missing">Dados ausentes</option>
          </select>
        </Field>
        <Button onClick={addGap} disabled={!draft.from || !draft.to}>
          Declarar lacuna
        </Button>
      </div>
      <div className="license-offline-actions">
        <Button variant="primary" loading={busy} onClick={() => void preview()}>
          Pré-visualizar relatório
        </Button>
      </div>
      <ErrorLine error={error} />
      {payload ? (
        <div className="stack" data-testid="usage-preview">
          <p>
            Este é o conteúdo completo do relatório nº {payload.seq} (ainda não gerado). Ao gerar, ele é assinado, ganha o
            número de sequência e é baixado exatamente assim.
          </p>
          <JsonBlock value={payload} label="Conteúdo do relatório de uso" />
          {payload.gaps.length ? (
            <p className="muted small">
              Lacunas: {payload.gaps.map((g) => `${GAP_TEXT[g.reason]} (${g.from} → ${g.to})`).join('; ')}
            </p>
          ) : null}
          <div className="license-offline-actions">
            <Button variant="primary" loading={busy} onClick={() => void generate()}>
              Gerar e baixar relatório {payload.seq}
            </Button>
          </div>
        </div>
      ) : null}
      {history.data && history.data.length ? (
        <table className="license-states" aria-label="Relatórios gerados">
          <thead>
            <tr>
              <th scope="col">Nº</th>
              <th scope="col">Período</th>
              <th scope="col">Gerado em</th>
              <th scope="col" />
            </tr>
          </thead>
          <tbody>
            {history.data.map((r) => (
              <tr key={r.seq}>
                <th scope="row">{r.seq}</th>
                <td>
                  {day(r.period_start)} → {day(r.period_end)}
                </td>
                <td>
                  <Time value={r.created_at} />
                </td>
                <td>
                  <Button
                    size="sm"
                    onClick={() =>
                      void licenseApi
                        .usageFetch(r.seq)
                        .then((doc) => downloadJson(`segark-edr-usage-${r.seq}.json`, doc))
                        .catch((err: unknown) => notify('error', isApiError(err) ? err.message : 'Não foi possível baixar.'))
                    }
                  >
                    Baixar {r.seq}
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </Card>
  );
}

// ------------------------------------------------------------------------------------ air-gap release import

export function AirgapCard({ onDone }: { onDone: () => void }) {
  const notify = useNotify();
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<ReleaseBundleResult | null>(null);

  const pick = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const out = await licenseApi.importReleaseBundle(file);
      setResult(out);
      notify(out.outcome === 'ok' ? 'success' : 'info', 'Pacote de versões processado.');
      onDone();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
      if (input.current) input.current.value = '';
    }
  };

  return (
    <Card
      title="Importar pacote de versões (sem internet)"
      subtitle="O arquivo /v1/bundle/<trilha>/<release>.tar baixado do servidor de distribuição"
      className="license-offline"
    >
      <Field
        label="Pacote de versões (.tar)"
        hint="Verificado como o importador conectado: assinatura da versão, timestamp assinado da trilha, tamanho e SHA-256 de cada arquivo e regras de versão. Não precisa de licença nem de rede."
      >
        <input ref={input} type="file" accept=".tar,application/x-tar" onChange={(e) => void pick(e)} disabled={busy} />
      </Field>
      <ErrorLine error={error} />
      {result ? (
        <div className="stack" data-testid="airgap-result">
          <p>
            Resultado: <Badge tone={result.outcome === 'ok' ? 'success' : result.outcome === 'partial' ? 'warning' : 'danger'}>{result.outcome}</Badge>
          </p>
          <KeyValue
            items={[
              ['Versões importadas', formatNumber(result.counts.imported ?? 0)],
              ['Pacotes de conteúdo importados', formatNumber(result.counts.content_imported ?? 0)],
              ['Recusados', formatNumber(result.counts.rejected ?? 0)],
              ['Adiados', formatNumber(result.counts.failed ?? 0)],
            ]}
          />
          {result.error ? (
            <p className="inline-error" role="alert">
              {result.error}
            </p>
          ) : null}
          {result.rejections.length ? (
            <ul className="license-features">
              {result.rejections.slice(0, 10).map((r, i) => (
                <li key={i}>
                  <span>
                    {r.asset}: {r.reason}
                  </span>
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}
