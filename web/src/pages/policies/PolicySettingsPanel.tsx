/** "Configurações" of the policies area: the tenant's optional second-administrator approval (off by default), for
 * risky policy publications, the sensitive response actions and the reputation allow list (second_approval.py). */
import { useState } from 'react';
import { policiesApi } from '../../api/policies';
import { useAuth } from '../../auth/AuthContext';
import { useNotify } from '../../components/Notices';
import { Card, InlineError, Loadable, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';

export function PolicySettingsPanel() {
  const auth = useAuth();
  const notify = useNotify();
  const isAdmin = auth.can('admin');
  const state = useAsync((signal) => policiesApi.settings(signal), []);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const toggle = async (next: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await policiesApi.saveSettings({ require_second_approval: next });
      notify(
        'success',
        next
          ? 'Aprovação por um segundo administrador ligada: alterações e ações sensíveis aguardam aprovação.'
          : 'Aprovação por um segundo administrador desligada: o papel de cada usuário decide o que ele faz.',
      );
      state.reload();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Aprovação de um segundo administrador">
      <Loadable state={state} loadingText="Carregando as configurações…">
        {(s) => (
          <div className="stack">
            <div className="pol-setting">
              <span className="pol-switch">
                <input
                  id="pol-second-approval"
                  type="checkbox"
                  role="switch"
                  checked={s.require_second_approval}
                  disabled={!isAdmin || busy}
                  aria-describedby="pol-second-approval-hint"
                  onChange={(e) => toggle(e.target.checked)}
                />
              </span>
              <div>
                <label htmlFor="pol-second-approval" className="pol-setting-label">
                  Exigir aprovação de um segundo administrador
                </label>
                <p id="pol-second-approval-hint" className="field-hint">
                  Desligado (padrão): o papel de cada usuário decide o que ele faz. Um administrador publica as
                  políticas e permite um hash; um respondente restaura ou exclui arquivos da quarentena e libera uma
                  contenção de ransomware. Tudo fica na auditoria com quem, quando e o que mudou. Ligado (clientes
                  regulados): publicar uma alteração sensível (que desliga uma proteção, inclui uma exclusão ou abre o
                  isolamento), permitir um hash na reputação, restaurar ou excluir da quarentena, liberar uma
                  contenção de ransomware e rodar comandos nomeados aguardam a aprovação de outro administrador,
                  independente de quem pediu.
                </p>
                <p className="muted small">
                  {s.updated_at ? (
                    <>
                      Alterado por {s.updated_by?.username ?? 'usuário removido'} em <Time value={s.updated_at} />.
                    </>
                  ) : (
                    'Valor padrão da plataforma.'
                  )}
                </p>
              </div>
            </div>
            {!isAdmin ? <p className="muted small">Somente administradores alteram esta configuração.</p> : null}
            <InlineError error={error} />
          </div>
        )}
      </Loadable>
    </Card>
  );
}
