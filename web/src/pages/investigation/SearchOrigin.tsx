import { Link, useSearchParams } from 'react-router';
import { datalakeApi, type SavedSearch } from '../../api/datalake';
import { Badge } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { checkValues, liveDiscoverHref, readVars } from './datalakeDefinition';

/** "Conferir agora nos endpoints": the same question asked to the online agents (Live Discover). */
export function LiveCheckLink({ href, className = 'btn btn-small' }: { href: string; className?: string }) {
  return (
    <Link
      className={className}
      to={href}
      title="Abre a consulta equivalente no Live Discover: roda agora nos dispositivos online, não no histórico."
    >
      Conferir agora nos endpoints
    </Link>
  );
}

/**
 * Where the search on screen came from: a catalog entry (`?catalog=<id>&v.<var>=…`), with the shortcut to the
 * equivalent live query, or a saved search (`?saved=<id>`). Nothing for a free search.
 */
export function SearchOrigin({ saved }: { saved?: SavedSearch | null }) {
  const [params] = useSearchParams();
  const catalogId = params.get('catalog');
  const library = useAsync((signal) => datalakeApi.library(signal), [], { enabled: !!catalogId });
  const entry = catalogId ? library.data?.searches.find((s) => s.id === catalogId) : undefined;
  if (saved) {
    return (
      <div className="state state-info state-flex search-origin" role="note">
        <span>
          Busca salva: <strong>{saved.name}</strong>{' '}
          <Badge tone={saved.visibility === 'tenant' ? 'info' : 'neutral'}>
            {saved.visibility === 'tenant' ? 'Da organização' : 'Privada'}
          </Badge>
          {saved.description ? <span className="muted small"> — {saved.description}</span> : null}
        </span>
      </div>
    );
  }
  if (!entry) return null;
  const checked = checkValues(entry, readVars(params));
  const live = 'values' in checked ? liveDiscoverHref(entry, checked.values) : null;
  return (
    <div className="state state-info state-flex search-origin" role="note">
      <span>
        Do catálogo: <strong>{entry.title}</strong> <Badge tone="info">Data lake (histórico)</Badge>
      </span>
      {live ? <LiveCheckLink href={live} /> : null}
    </div>
  );
}
