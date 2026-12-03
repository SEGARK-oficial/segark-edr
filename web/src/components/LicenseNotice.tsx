import { Link, useLocation } from 'react-router';
import { licenseApi } from '../api/license';
import { useAsync } from '../hooks/useAsync';
import { admissionText } from '../pages/admin/seatText';

const DATE = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'long' });

/**
 * Console-wide notice for administrators when the installation has no license, is over its license's agents, or the
 * license is in grace, expired or invalid (fails silently: a 403 or a network error shows nothing). Hidden on the
 * license page, which has the full explanation; reloaded when the operator leaves it.
 *
 * Every installation needs a SEGARK license, the free one included (up to 50 agents): it is what lets the platform
 * download and update the agent. Without it, enrolled agents keep protecting; nothing is switched off.
 */
export function LicenseNotice() {
  const onPage = useLocation().pathname === '/license';
  const status = useAsync((signal) => licenseApi.status(signal), [onPage], { enabled: !onPage });
  const l = status.data;
  if (onPage || !l || !l.attention) return null;
  let text: string;
  let signup = false;
  const admission = l.seat?.admission.state;
  if (l.banner === 'absent') {
    text = 'Esta instalação ainda não tem licença SEGARK. A licença gratuita cobre até 50 agentes e libera o download e a atualização do agente.';
    signup = true;
  } else if (
    admission === 'unavailable' ||
    l.banner === 'clock' ||
    l.banner === 'other_product' ||
    l.banner === 'bound_elsewhere'
  ) {
    text = admissionText(l);
  } else if (l.over_limit || admission === 'full') {
    text = admissionText(l);
  } else if (l.state === 'grace') {
    text = `A licença expirou e está em carência${l.grace_until ? ` até ${DATE.format(new Date(l.grace_until))}` : ''}.`;
  } else if (l.state === 'expired') {
    text = 'A licença expirou: os agentes continuam protegendo, mas o download e a atualização do agente estão parados até a renovação.';
    signup = true;
  } else {
    text = 'A licença instalada não pôde ser verificada.';
  }
  const severe =
    l.over_limit || admission === 'full' || admission === 'unavailable' || l.state === 'expired' || l.state === 'invalid' || l.banner === 'absent';
  return (
    <div className={`state ${severe ? 'state-error' : 'state-warning'}`} role="status" data-testid="license-notice">
      {text}{' '}
      {signup && l.signup_url ? (
        <>
          <a href={l.signup_url} target="_blank" rel="noopener noreferrer">
            Tirar a licença na SEGARK
          </a>
          {' · '}
        </>
      ) : null}
      <Link to="/license">Ver Administração › Licença</Link>.
    </div>
  );
}
