import type { ReactNode } from 'react';
import type { Role } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { ROLE_LABEL } from '../lib/labels';

export function AccessDenied({ requirement }: { requirement: string }) {
  return (
    <div className="access-denied" role="alert">
      <h1>Acesso negado</h1>
      <p>Esta área requer {requirement}. O servidor também recusa estas operações para o seu perfil.</p>
    </div>
  );
}

/** Page-level guard (UI only: the server enforces the same rule). */
export function RequireRole({ min, children }: { min: Role; children: ReactNode }) {
  const auth = useAuth();
  if (!auth.can(min)) return <AccessDenied requirement={`o papel ${ROLE_LABEL[min]} ou superior`} />;
  return <>{children}</>;
}

export function RequirePlatformAdmin({ children }: { children: ReactNode }) {
  const auth = useAuth();
  if (!auth.isPlatformAdmin) return <AccessDenied requirement="um administrador da plataforma" />;
  return <>{children}</>;
}

/** Renders children only when the user has the role; otherwise the optional fallback. */
export function RoleGate({ min, children, fallback = null }: { min: Role; children: ReactNode; fallback?: ReactNode }) {
  const auth = useAuth();
  return <>{auth.can(min) ? children : fallback}</>;
}

export function roleHint(min: Role, action?: string): string {
  return `Requer o papel ${ROLE_LABEL[min]} ou superior${action ? ` ${action}` : ''}.`;
}
