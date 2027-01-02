import { useQueryClient } from '@tanstack/react-query';
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, ApiError, fetchCsrfToken, setCsrfToken } from '../api/client';
import type { MeResponse, TenantMembership } from '../api/types';
import { AuthContext, type AuthContextValue, type AuthStatus } from './AuthContext';

interface ResolvedSession {
  me: MeResponse;
  memberships: TenantMembership[];
}

function bootstrapErrorMessage(error: unknown): string | null {
  if (error instanceof ApiError) {
    if (error.status === 401 || error.status === 403) {
      return null;
    }
    return 'The service returned an unexpected error while restoring your session.';
  }
  return 'Unable to reach the service. Check that the API is running and try again.';
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<AuthStatus>('loading');
  const [user, setUser] = useState<MeResponse | null>(null);
  const [tenants, setTenants] = useState<TenantMembership[]>([]);
  const [bootstrapError, setBootstrapError] = useState<string | null>(null);

  const clearSession = useCallback(() => {
    setCsrfToken(null);
    setUser(null);
    setTenants([]);
    setStatus('unauthenticated');
    queryClient.clear();
  }, [queryClient]);

  const fetchSession = useCallback(async (): Promise<ResolvedSession> => {
    setCsrfToken(null);
    // Confirm the cookie session before fetching a CSRF token: /auth/csrf
    // itself requires authentication, so unauthenticated visitors must not
    // call it during startup.
    const [me, memberships] = await Promise.all([
      api.get<MeResponse>('/api/v1/me', { skipAuthEvent: true }),
      api.get<TenantMembership[]>('/api/v1/me/tenants', { skipAuthEvent: true }),
    ]);
    await fetchCsrfToken();
    return { me, memberships };
  }, []);

  const applySession = useCallback((session: ResolvedSession) => {
    setUser(session.me);
    setTenants(session.memberships);
    setBootstrapError(null);
    setStatus('authenticated');
  }, []);

  const retryBootstrap = useCallback(async () => {
    setStatus('loading');
    setBootstrapError(null);
    try {
      applySession(await fetchSession());
    } catch (error) {
      clearSession();
      setBootstrapError(bootstrapErrorMessage(error));
    }
  }, [applySession, clearSession, fetchSession]);

  useEffect(() => {
    let cancelled = false;

    async function bootstrap() {
      try {
        const session = await fetchSession();
        if (cancelled) return;
        applySession(session);
      } catch (error) {
        if (cancelled) return;
        clearSession();
        setBootstrapError(bootstrapErrorMessage(error));
      }
    }

    void bootstrap();
    return () => {
      cancelled = true;
    };
  }, [applySession, clearSession, fetchSession]);

  useEffect(() => {
    const handleUnauthorized = () => {
      clearSession();
      setBootstrapError(null);
    };
    window.addEventListener('aida:unauthorized', handleUnauthorized);
    return () => window.removeEventListener('aida:unauthorized', handleUnauthorized);
  }, [clearSession]);

  const login = useCallback(
    async (token: string) => {
      setBootstrapError(null);
      await api.post<MeResponse>('/api/v1/auth/session', { token }, { skipAuthEvent: true });
      queryClient.clear();
      applySession(await fetchSession());
    },
    [applySession, fetchSession, queryClient],
  );

  const logout = useCallback(async () => {
    try {
      // Logout is CSRF-protected for cookie sessions. Refresh the in-memory
      // token first so a page left open past the token's age still signs out.
      await fetchCsrfToken();
      await api.post<void>('/api/v1/auth/logout', undefined, { skipAuthEvent: true });
    } catch {
      // Local session state is cleared even if the server is unreachable.
    } finally {
      setBootstrapError(null);
      clearSession();
    }
  }, [clearSession]);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user,
      tenants,
      bootstrapError,
      login,
      logout,
      retryBootstrap,
    }),
    [status, user, tenants, bootstrapError, login, logout, retryBootstrap],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
