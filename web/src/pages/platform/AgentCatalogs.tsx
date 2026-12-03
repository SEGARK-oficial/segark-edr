import { agentUpdatesApi, type ContentPack } from '../../api/updates';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Badge, Card, Loadable, Mono, Time, type Tone } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatBytes } from '../../lib/format';
import { CardTable } from '../../components/CardTable';

const STATUS: Record<string, { tone: Tone; label: string }> = {
  signed: { tone: 'success', label: 'Assinado' },
  pending: { tone: 'pending', label: 'Aguardando o assinador' },
  failed: { tone: 'danger', label: 'Recusado pelo assinador' },
};

function WithdrawPack({ pack, onDone }: { pack: ContentPack; onDone: () => void }) {
  const notify = useNotify();
  return (
    <ConfirmButton
      small
      tone="danger"
      label="Retirar"
      title={`Retirar o conteúdo ${pack.channel} sequência ${pack.sequence}?`}
      description={
        <>
          <p>
            Os catálogos deixam de oferecer este pacote{pack.offered ? ' e passam a oferecer o anterior do canal (a maior sequência não retirada)' : ''}, e
            o arquivo é apagado da plataforma. Não há como desfazer: o mesmo pacote não é importado de novo.
          </p>
          <p>
            Hosts que já instalaram esta sequência ficam com ela: o agente nunca instala uma sequência menor. A retirada só
            protege os hosts que ainda não o baixaram.
          </p>
        </>
      }
      confirmLabel="Retirar pacote"
      onConfirm={() => agentUpdatesApi.withdrawContentPack(pack.id)}
      onDone={() => {
        notify('success', `Conteúdo ${pack.channel} ${pack.sequence} retirado.`);
        onDone();
      }}
    />
  );
}

/**
 * The automatic-update catalogs the platform signs per architecture (agent payload of the release selection plus the
 * newest AV content pack of each channel) and the content packs imported from the agent's releases, each of which a
 * platform administrator can withdraw.
 */
export function AgentCatalogsCard() {
  const catalogs = useAsync((signal) => agentUpdatesApi.catalogs(signal), []);
  const packs = useAsync((signal) => agentUpdatesApi.contentPacks(signal), []);
  return (
    <Card
      title="Catálogos de atualização"
      actions={
        <button
          type="button"
          className="btn btn-small"
          onClick={() => {
            catalogs.reload();
            packs.reload();
          }}
        >
          Atualizar status
        </button>
      }
    >
      <Loadable skeleton="table" state={catalogs}>
        {(d) => (
          <div className="table-wrap" role="region" aria-label="Catálogos de atualização" tabIndex={0}>
            <CardTable className="table table-compact">
              <caption className="sr-only">Catálogos de atualização por arquitetura</caption>
              <thead>
                <tr>
                  <th scope="col">Arquitetura</th>
                  <th scope="col">Anel</th>
                  <th scope="col">Status</th>
                  <th scope="col">Pacotes</th>
                  <th scope="col">Assinado em</th>
                  <th scope="col">Expira</th>
                  <th scope="col">Chave</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map(({ arch, ring, default: isDefault, catalog }) => (
                  <tr key={`${arch}:${ring ?? ''}`}>
                    <td className="mono">{arch}</td>
                    <td>
                      {ring ? <Mono>{ring}</Mono> : null} {isDefault ? <Badge tone="success">Padrão</Badge> : null}
                    </td>
                    <td>
                      {catalog ? (
                        <>
                          <Badge tone={STATUS[catalog.status]?.tone ?? 'neutral'}>{STATUS[catalog.status]?.label ?? catalog.status}</Badge>
                          {catalog.error ? <div className="cell-sub text-danger">{catalog.error}</div> : null}
                        </>
                      ) : (
                        <span className="muted">sem catálogo</span>
                      )}
                    </td>
                    <td>
                      {catalog?.packages.length ? (
                        catalog.packages.map((p) => (
                          <div key={p.name} className="nowrap">
                            <Mono>{p.name}</Mono> {p.version}
                            {p.kind.startsWith('av_content') && p.sequence !== undefined ? ` (sequência ${p.sequence})` : ''}
                          </div>
                        ))
                      ) : (
                        <span className="muted">nenhum</span>
                      )}
                    </td>
                    <td>
                      <Time value={catalog?.signed_at ?? null} />
                    </td>
                    <td>
                      <Time value={catalog?.exp ?? null} />
                    </td>
                    <td>{catalog?.kid ? <Mono>{catalog.kid}</Mono> : <span className="muted">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
      <details className="details">
        <summary>Pacotes de conteúdo importados</summary>
        <Loadable skeleton="table"
          state={packs}
          isEmpty={(d) => d.items.length === 0}
          empty="Nenhum pacote de conteúdo AV importado (eles vêm no release.json das versões do agente)."
        >
          {(d) => (
            <div className="table-wrap" role="region" aria-label="Pacotes de conteúdo AV" tabIndex={0}>
              <CardTable className="table table-compact">
                <caption className="sr-only">Pacotes de conteúdo AV</caption>
                <thead>
                  <tr>
                    <th scope="col">Canal</th>
                    <th scope="col">Sequência</th>
                    <th scope="col">Versão</th>
                    <th scope="col">Motor mínimo</th>
                    <th scope="col">Tamanho</th>
                    <th scope="col">Da versão</th>
                    <th scope="col">Importado em</th>
                    <th scope="col">Estado</th>
                    <th scope="col">
                      <span className="sr-only">Ações</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((p) => (
                    <tr key={p.id}>
                      <td>{p.channel}</td>
                      <td>{p.sequence}</td>
                      <td className="mono">{p.version}</td>
                      <td>{p.min_engine}</td>
                      <td>{formatBytes(p.size)}</td>
                      <td className="mono">{p.release_version}</td>
                      <td>
                        <Time value={p.imported_at} />
                      </td>
                      <td>
                        {p.withdrawn_at ? (
                          <Badge tone="neutral">Removido</Badge>
                        ) : p.offered ? (
                          <Badge tone="success">No catálogo</Badge>
                        ) : (
                          <Badge tone="info">Guardado</Badge>
                        )}
                      </td>
                      <td>
                        {p.withdrawn_at ? null : (
                          <WithdrawPack
                            pack={p}
                            onDone={() => {
                              packs.reload();
                              catalogs.reload();
                            }}
                          />
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </CardTable>
            </div>
          )}
        </Loadable>
      </details>
      <details className="details">
        <summary>Endereços e assinatura dos catálogos</summary>
        <p className="muted small">
          Cada arquitetura e anel tem seu catálogo assinado em <Mono>/sus/agent/&lt;arch&gt;/&lt;anel&gt;/catalog.json</Mono>.
          O anel padrão também responde em <Mono>/sus/agent/&lt;arch&gt;/catalog.json</Mono>.
          O agente verifica a assinatura dos pacotes com as chaves da instalação.
        </p>
      </details>
    </Card>
  );
}
