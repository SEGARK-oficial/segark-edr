import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, isMfaChallenge } from '../api/client';
import { authApi } from '../api/endpoints';
import type { MfaFactor, Role, TenantRef, User } from '../api/types';
import { hasRole, isPlatformAdmin } from './roles';

export type AuthStatus = 'loading' | 'anonymous' | 'authenticated';

interface AuthState {
  status: AuthStatus;
  user: User | null;
  tenant: TenantRef | null;
  /** Shown on the login screen (e.g. the session expired). */
  notice: string | null;
}

export interface AuthValue extends AuthState {
  mustChangePassword: boolean;
  /** The tenant requires a second factor for this role and none is enrolled yet. */
  mustEnrollMfa: boolean;
  can: (minimum: Role) => boolean;
  isPlatformAdmin: boolean;
  /** Password step. Resolves to the MFA challenge token when a second factor is needed. */
  login: (username: string, password: string) => Promise<{ mfaToken: string } | null>;
  /** Second step of an MFA login. */
  verifyMfa: (mfaToken: string, factor: MfaFactor) => Promise<void>;
  logout: () => Promise<void>;
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  /** Re-reads /api/auth/me (after enabling or disabling MFA). */
  reloadUser: () => Promise<void>;
}

const AuthContext = createContext<AuthValue | null>(null);

const ANONYMOUS: AuthState = { status: 'anonymous', user: null, tenant: null, notice: null };

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ status: 'loading', user: null, tenant: null, notice: null });

  useEffect(() => {
    api.onSession = (session) => {
      const user = { ...session.user, must_change_password: session.must_change_password || session.user.must_change_password };
      setState((s) => ({ status: 'authenticated', user, tenant: s.user?.id === user.id ? s.tenant : null, notice: null }));
    };
    api.onSessionLost = () => {
      setState({ ...ANONYMOUS, notice: 'Sua sessão expirou ou foi encerrada. Entre novamente.' });
    };
    api.onPasswordChangeRequired = () => {
      setState((s) => (s.user ? { ...s, user: { ...s.user, must_change_password: true } } : s));
    };
    api.onMfaEnrollmentRequired = () => {
      setState((s) => (s.user ? { ...s, user: { ...s.user, mfa_enrollment_required: true } } : s));
    };
    // The access token is kept only in memory: after a reload, the httpOnly refresh cookie
    // (if any) gives a new one. Single-flight in the client, so StrictMode's double effect
    // does not rotate the refresh token twice.
    let active = true;
    api.refresh().catch(() => {
      if (active) setState((s) => (s.status === 'loading' ? ANONYMOUS : s));
    });
    return () => {
      active = false;
      api.onSession = null;
      api.onSessionLost = null;
      api.onPasswordChangeRequired = null;
      api.onMfaEnrollmentRequired = null;
    };
  }, []);

  // Tenant name for the header (GET /api/auth/me is allowed even before the password change).
  const userId = state.user?.id;
  const hasTenant = state.tenant !== null;
  useEffect(() => {
    if (state.status !== 'authenticated' || !userId || hasTenant) return;
    const ctrl = new AbortController();
    authApi.me(ctrl.signal).then(
      (me) => setState((s) => (s.user?.id === me.id ? { ...s, tenant: me.tenant ?? null } : s)),
      () => undefined,
    );
    return () => ctrl.abort();
  }, [state.status, userId, hasTenant]);

  const login = useCallback(async (username: string, password: string) => {
    const result = await api.login(username, password);
    return isMfaChallenge(result) ? { mfaToken: result.mfa_token } : null;
  }, []);

  const verifyMfa = useCallback(async (mfaToken: string, factor: MfaFactor) => {
    await api.verifyMfa(mfaToken, factor);
  }, []);

  const reloadUser = useCallback(async () => {
    const me = await authApi.me();
    setState((s) => (s.user ? { ...s, user: me, tenant: me.tenant ?? s.tenant } : s));
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // The local token is gone anyway; the cookie expires on its own.
    }
    setState(ANONYMOUS);
  }, []);

  const changePassword = useCallback(async (currentPassword: string, newPassword: string) => {
    await authApi.changePassword(currentPassword, newPassword);
    let me: User | null = null;
    try {
      me = await authApi.me();
    } catch {
      me = null;
    }
    setState((s) => {
      if (!s.user) return s;
      const user = me ? { ...me } : { ...s.user, must_change_password: false };
      return { ...s, user, tenant: me?.tenant ?? s.tenant };
    });
  }, []);

  const value = useMemo<AuthValue>(
    () => ({
      ...state,
      mustChangePassword: !!state.user?.must_change_password,
      mustEnrollMfa: !!state.user?.mfa_enrollment_required,
      can: (minimum: Role) => hasRole(state.user, minimum),
      isPlatformAdmin: isPlatformAdmin(state.user),
      login,
      verifyMfa,
      logout,
      changePassword,
      reloadUser,
    }),
    [state, login, verifyMfa, logout, changePassword, reloadUser],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error('useAuth outside AuthProvider');
  return value;
}
