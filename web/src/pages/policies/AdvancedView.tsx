/** "Avançado": read-only JSON of a version and the exact agent chunks it produces (audit / export). */
import { useState } from 'react';
import { saveBlob } from '../../api/client';
import { policiesApi, type PolicyDetail } from '../../api/policies';
import { CopyButton } from '../../components/CopyButton';
import { Card, Field, JsonBlock, Loadable } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { prettyJson } from '../../lib/format';

function slug(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'politica';
}

export function AdvancedView({ policy }: { policy: PolicyDetail }) {
  const versions = [...policy.versions].sort((a, b) => b.version - a.version);
  const [selected, setSelected] = useState(versions[0]?.version ?? 1);
  const version = versions.find((v) => v.version === selected);
  const chunks = useAsync((signal) => policiesApi.chunks(policy.id, selected, signal), [policy.id, selected]);
  const contentText = prettyJson(version?.content ?? {});
  return (
    <div className="stack">
      <p className="state state-info">
        Somente leitura. As configurações são editadas pelos formulários; este JSON serve para auditoria e exportação.
      </p>
      <div className="filters filters-plain">
        <Field label="Versão">
          <select value={selected} onChange={(e) => setSelected(Number(e.target.value))}>
            {versions.map((v) => (
              <option key={v.version} value={v.version}>
                v{v.version}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <Card
        title={`Conteúdo da política (v${selected})`}
        actions={
          <span className="button-row">
            <CopyButton value={contentText} label="Copiar JSON" className="btn btn-small" />
            <button
              type="button"
              className="btn btn-small"
              onClick={() =>
                saveBlob(
                  new Blob([contentText], { type: 'application/json' }),
                  `${slug(policy.name)}-v${selected}.json`,
                )
              }
            >
              Baixar JSON
            </button>
          </span>
        }
      >
        <JsonBlock value={version?.content ?? {}} label={`Conteúdo da versão ${selected} (somente leitura)`} />
      </Card>
      <Card title="Chunks enviados ao agente">
        <p className="field-hint">
          O que a plataforma assina e entrega ao agente para esta versão, por tipo de chunk. As flags (feature_flags)
          deste tipo são combinadas com as do outro tipo que também as define.
        </p>
        <Loadable state={chunks} isEmpty={(d) => Object.keys(d.chunks).length === 0} empty="Esta versão não gera chunks.">
          {(d) => (
            <div className="stack">
              {Object.entries(d.chunks).map(([kind, body]) => (
                <div key={kind} className="stack-tight">
                  <h3 className="h3">{kind}</h3>
                  <JsonBlock value={body} label={`Chunk ${kind}`} />
                </div>
              ))}
              <div>
                <button
                  type="button"
                  className="btn btn-small"
                  onClick={() =>
                    saveBlob(
                      new Blob([prettyJson(d.chunks)], { type: 'application/json' }),
                      `${slug(policy.name)}-v${selected}-chunks.json`,
                    )
                  }
                >
                  Baixar chunks
                </button>
              </div>
            </div>
          )}
        </Loadable>
      </Card>
    </div>
  );
}
