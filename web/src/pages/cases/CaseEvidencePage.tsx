import { Link, useLocation, useParams } from 'react-router';
import { saveBlob } from '../../api/client';
import { casesApi } from '../../api/cases';
import { STORY_SNAPSHOT_SCHEMA, type StoryDocument } from '../../api/story';
import { Badge, Breadcrumbs, Button, Card, KeyValue, Loadable, Mono, SeverityBadge, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { formatNumber } from '../../lib/format';
import { StoredStory } from '../investigation/IncidentStoryPage';

interface Evidence {
  blob: Blob;
  filename: string;
  /** SHA-256 of the bytes this browser received (null when the browser cannot compute it). */
  sha256: string | null;
  /** The digest the case recorded when the file was attached (`X-Evidence-SHA256`); null from an older server. */
  recorded: string | null;
  document: StoryDocument | null;
}

const HEX64 = /^[0-9a-f]{64}$/;

async function sha256Hex(bytes: ArrayBuffer): Promise<string | null> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  try {
    return [...new Uint8Array(await subtle.digest('SHA-256', bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    return null;
  }
}

/** The attachment as the story document it claims to be, or null: nothing else is ever rendered from it. */
function parseDocument(text: string): StoryDocument | null {
  try {
    const doc = JSON.parse(text) as Partial<StoryDocument> | null;
    if (!doc || doc.schema !== STORY_SNAPSHOT_SCHEMA) return null;
    const story = doc.story;
    if (!story || typeof story !== 'object' || !Array.isArray(story.nodes) || !story.window || !story.limits) return null;
    return doc as StoryDocument;
  } catch {
    return null;
  }
}

function recordedDigest(headers: Headers | undefined): string | null {
  const value = headers?.get('x-evidence-sha256')?.trim().toLowerCase() ?? '';
  return HEX64.test(value) ? value : null;
}

async function load(caseId: string, attachment: string): Promise<Evidence> {
  const file = await casesApi.evidence(caseId, attachment);
  const bytes = await new Response(file.blob).arrayBuffer();
  return {
    blob: file.blob,
    filename: file.filename ?? '',
    sha256: await sha256Hex(bytes),
    recorded: recordedDigest(file.headers),
    document: parseDocument(new TextDecoder().decode(bytes)),
  };
}

export type IntegrityState = 'verified' | 'divergent' | 'no_reference' | 'not_computed';

/** The bytes received against the digest the case recorded: never "verified" without both. */
export function integrityState(computed: string | null, recorded: string | null): IntegrityState {
  if (!computed) return 'not_computed';
  if (!recorded) return 'no_reference';
  return computed === recorded ? 'verified' : 'divergent';
}

const INTEGRITY: Record<IntegrityState, { tone: 'success' | 'danger' | 'warning' | 'neutral'; label: string; detail: string }> = {
  verified: { tone: 'success', label: 'Verificada', detail: 'O arquivo recebido confere com o SHA-256 registrado no caso.' },
  divergent: { tone: 'danger', label: 'Divergente', detail: 'O arquivo recebido difere do SHA-256 registrado no caso. Não use esta cópia como evidência.' },
  no_reference: { tone: 'warning', label: 'Referência indisponível', detail: 'O caso não informou o SHA-256 registrado: não há com o que comparar.' },
  not_computed: { tone: 'neutral', label: 'Não verificada', detail: 'Este navegador não calcula SHA-256 (exige HTTPS).' },
};

function Integrity({ computed, recorded }: { computed: string | null; recorded: string | null }) {
  const state = integrityState(computed, recorded);
  const text = INTEGRITY[state];
  return (
    <div>
      <Badge tone={text.tone}>{text.label}</Badge> <span className="muted small">{text.detail}</span>
      {computed ? (
        <div className="small">
          Recebido <Mono title={computed}>{computed}</Mono>
        </div>
      ) : null}
      {recorded && recorded !== computed ? (
        <div className="small">
          Registrado no caso <Mono title={recorded}>{recorded}</Mono>
        </div>
      ) : null}
    </div>
  );
}

/**
 * An investigation kept in a case, opened as it was captured: the same graph, timeline and inspector as the live
 * story, over the stored copy. It never asks the telemetry again, so it still opens when the data lake's retention has
 * removed the rows, and it says it is a copy.
 */
export function CaseEvidencePage() {
  const { id = '', attachment = '' } = useParams();
  // The case's own record first; the case page's link state only stands in for a server that does not send it.
  const linked = (useLocation().state as { sha256?: string } | null)?.sha256?.toLowerCase() ?? null;
  const evidence = useAsync(() => load(id, attachment), [id, attachment]);
  usePageTitle('Investigação guardada');
  return (
    <>
      <Breadcrumbs items={[{ label: 'Casos', to: '/cases' }, { label: 'Caso', to: `/cases/${id}` }, { label: 'Investigação guardada' }]} />
      <Loadable state={evidence} skeleton="page">
        {(data) => {
          const doc = data.document;
          const download = (
            <Button icon="download" size="sm" onClick={() => saveBlob(data.blob, data.filename || 'evidencia.json')}>
              Baixar o arquivo
            </Button>
          );
          if (!doc) {
            return (
              <Card title="Evidência do caso">
                <p className="muted">
                  Pré-visualização indisponível: este anexo não é uma investigação guardada pela plataforma neste formato (
                  {STORY_SNAPSHOT_SCHEMA}). Baixe o anexo para abri-lo.
                </p>
                <div className="button-row">
                  {download} <Link to={`/cases/${id}`}>voltar ao caso</Link>
                </div>
              </Card>
            );
          }
          const masked = doc.redaction?.command_line_secrets_masked ?? 0;
          return (
            <div className="stack">
              <Card title="Investigação guardada como evidência" actions={download}>
                <p className="state state-info" role="status">
                  Cópia feita em <Time value={doc.captured_at} />
                  {doc.captured_by ? ` por ${doc.captured_by}` : ''}. Mostra o que a plataforma tinha naquele momento e não é atualizada: a
                  telemetria ao vivo pode ter recebido mais eventos ou já ter saído da retenção.
                </p>
                <KeyValue
                  items={[
                    [
                      'Detecção',
                      <span key="d">
                        <SeverityBadge severity={doc.alert.severity} /> <Link to={`/alerts/${doc.alert.id}`}>{doc.alert.title}</Link>
                      </span>,
                    ],
                    ['Ocorrida em', <Time key="o" value={doc.alert.observed_at} />],
                    ['Dispositivo', doc.story.hostname ?? '—'],
                    [
                      'Linhas de comando',
                      masked > 0
                        ? `${formatNumber(masked)} ${masked === 1 ? 'credencial mascarada' : 'credenciais mascaradas'} na cópia (a redação é conservadora: confira antes de compartilhar)`
                        : 'nenhuma credencial reconhecida (a redação é conservadora: confira antes de compartilhar)',
                    ],
                    ['Formato', <Mono key="f">{doc.schema}</Mono>],
                    ['Integridade', <Integrity key="h" computed={data.sha256} recorded={data.recorded ?? (linked && HEX64.test(linked) ? linked : null)} />],
                  ]}
                />
              </Card>
              <StoredStory story={doc.story} />
            </div>
          );
        }}
      </Loadable>
    </>
  );
}
