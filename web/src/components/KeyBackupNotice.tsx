import { Link } from 'react-router';
import { agentUpdatesApi } from '../api/updates';
import { useAsync } from '../hooks/useAsync';

/** Console-wide notice for platform administrators while the backup is not confirmed (fails silently). */
export function KeyBackupNotice() {
  const keys = useAsync((signal) => agentUpdatesApi.keys(signal), []);
  const k = keys.data;
  if (!k || k.backup_confirmed || k.keys.length === 0) return null;
  return (
    <div className="state state-warning" role="status">
      As chaves de assinatura da plataforma ainda não têm backup offline confirmado.{' '}
      <Link to="/platform?section=keys">Confirmar em Plataforma › Chaves da plataforma</Link>.
    </div>
  );
}
