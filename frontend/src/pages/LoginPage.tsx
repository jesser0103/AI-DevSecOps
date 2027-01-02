import { useQuery } from '@tanstack/react-query';
import { useEffect, useState, type FormEvent } from 'react';
import { Navigate, useSearchParams } from 'react-router-dom';
import { api, ApiError } from '../api/client';
import type { AuthConfig } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import {
  ArrowRightIcon,
  EyeIcon,
  EyeOffIcon,
  FingerprintIcon,
  LockIcon,
  ShieldIcon,
} from '../components/icons';
import { BrandMark, Spinner } from '../components/ui';

const oidcErrorMessages: Record<string, string> = {
  invalid_state:
    'Sign-in could not be verified because the login state was invalid or expired. Please try again.',
  invalid_nonce:
    'Sign-in could not be verified because the identity token did not match this login attempt.',
  invalid_token: 'The identity provider returned a token that could not be validated.',
  oidc_denied: 'Sign-in was cancelled or denied by the identity provider.',
  oidc_unavailable: 'The identity provider is not available right now. Please try again shortly.',
};

function loginErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return 'That token is invalid or expired.';
    }
    if (error.status === 422) {
      return 'Enter a valid service token.';
    }
    if (error.status === 404) {
      return 'Local token sign-in is disabled on this server.';
    }
    return 'Sign-in failed. Please try again.';
  }
  return 'Unable to reach the service. Check that the API is running.';
}

function BrandLockup() {
  return (
    <div className="flex items-center gap-3">
      <BrandMark className="h-9 w-9" />
      <span className="text-base font-semibold tracking-[-0.02em] text-docket">
        SentinelChain
      </span>
    </div>
  );
}

function EvidenceReceipt() {
  return (
    <div className="login-receipt-wrap hidden sm:block" aria-hidden="true">
      <div className="login-receipt login-receipt-back" />
      <div className="login-receipt login-receipt-front">
        <span className="login-scanline" />
        <div className="flex items-start justify-between gap-3 border-b border-rule/80 pb-3">
          <div>
            <p className="font-mono text-[9px] font-medium tracking-[0.16em] text-muted">
              EVIDENCE RECEIPT
            </p>
            <p className="mt-1.5 font-mono text-[11px] font-semibold text-ink">
              scan_01JQ8K7M
            </p>
          </div>
          <span className="login-seal">VERIFIED</span>
        </div>
        <dl className="mt-4 space-y-2.5 font-mono text-[10px]">
          <div className="flex items-center justify-between gap-2">
            <dt className="text-muted">Decision</dt>
            <dd className="flex items-center gap-1.5 font-semibold text-seal">
              <span className="h-1.5 w-1.5 rounded-full bg-seal" />
              BLOCK
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-muted">Digest</dt>
            <dd className="text-ink">sha256:9f2a…c41e</dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-muted">Policy</dt>
            <dd className="text-mintink">3 / 3 checked</dd>
          </div>
        </dl>
        <div className="login-barcode mt-4" />
        <div className="mt-2 flex items-center justify-between font-mono text-[8px] tracking-[0.12em] text-muted/75">
          <span>RE-VERIFIED ON LOAD</span>
          <span>SC-01</span>
        </div>
      </div>
    </div>
  );
}

export function LoginPage() {
  const { status, login, bootstrapError, retryBootstrap } = useAuth();
  const [searchParams] = useSearchParams();
  const oidcError = searchParams.get('error');
  const oidcMessage = oidcError
    ? (oidcErrorMessages[oidcError] ?? oidcErrorMessages.oidc_unavailable)
    : null;
  const configQuery = useQuery({
    queryKey: ['auth-config'],
    queryFn: () => api.get<AuthConfig>('/api/v1/auth/config', { skipAuthEvent: true }),
    retry: false,
    staleTime: 5 * 60_000,
  });
  const [token, setToken] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [retrying, setRetrying] = useState(false);

  useEffect(() => {
    document.title = 'Sign in · SentinelChain';
  }, []);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = token.trim();
    if (trimmed.length < 10) {
      setError('Enter a valid service token.');
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await login(trimmed);
    } catch (cause) {
      setError(loginErrorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleRetryBootstrap() {
    setRetrying(true);
    setError(null);
    try {
      await retryBootstrap();
    } finally {
      setRetrying(false);
    }
  }

  if (status === 'loading') {
    return (
      <main className="flex min-h-screen items-center justify-center bg-docket px-4">
        <div className="flex flex-col items-center gap-4 text-sm text-muted" role="status">
          <BrandMark className="h-11 w-11" />
          <span className="flex items-center gap-2.5">
            <Spinner className="h-4 w-4 text-pine" />
            Restoring your session…
          </span>
        </div>
      </main>
    );
  }

  if (status === 'authenticated') {
    return <Navigate to="/" replace />;
  }

  const config = configQuery.data;
  const showLocalLogin = config?.dev_login_enabled !== false;
  const showOidcLogin = config?.oidc_enabled === true;

  return (
    <main className="min-h-screen bg-docket lg:grid lg:grid-cols-[minmax(0,1.08fr)_minmax(0,0.92fr)]">
      <section className="login-stage relative isolate overflow-hidden px-5 pb-20 pt-6 text-paper sm:px-8 sm:pb-24 sm:pt-8 lg:flex lg:min-h-screen lg:flex-col lg:justify-between lg:px-12 lg:py-10 xl:px-16">
        <div className="relative z-10">
          <BrandLockup />
        </div>

        <div className="pointer-events-none absolute -bottom-24 -right-20 hidden opacity-[0.07] lg:block">
          <BrandMark className="h-[27rem] w-[27rem]" />
        </div>

        <div className="relative z-10 mt-12 grid items-center gap-10 sm:mt-16 lg:my-auto lg:grid-cols-[minmax(0,1fr)_minmax(15.5rem,17rem)] lg:gap-8 xl:gap-12">
          <div>
            <p className="login-kicker">Evidence Docket</p>
            <p className="mt-4 max-w-[12ch] font-display text-[2.7rem] font-medium leading-[0.98] tracking-[-0.03em] text-paper sm:max-w-none sm:text-5xl lg:text-[3.2rem] xl:text-[3.8rem]">
              Security posture, <span className="text-mint-300">with receipts.</span>
            </p>
            <p className="mt-5 font-mono text-[10px] font-medium tracking-[0.22em] text-docket/60 sm:text-[11px]">
              SCAN · SIGN · VERIFY
            </p>
          </div>
          <EvidenceReceipt />
        </div>

        <div className="relative z-10 mt-10 flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-white/10 pt-5 text-[11px] font-medium text-docket/60 lg:mt-0">
          <span className="inline-flex items-center gap-2">
            <FingerprintIcon className="h-3.5 w-3.5 text-mint-300" />
            Digest-backed
          </span>
          <span className="inline-flex items-center gap-2">
            <ShieldIcon className="h-3.5 w-3.5 text-mint-300" />
            Tenant-isolated
          </span>
          <span className="inline-flex items-center gap-2">
            <LockIcon className="h-3.5 w-3.5 text-mint-300" />
            CSRF-protected
          </span>
        </div>
      </section>

      <section className="relative z-20 -mt-10 flex items-center justify-center px-5 pb-12 sm:px-8 lg:mt-0 lg:min-h-screen lg:px-12 lg:py-12">
        <div className="w-full max-w-[25rem]">
          <div className="login-card rounded-md border border-rule bg-paper p-7 sm:p-8">
            <h1 className="font-display text-[1.9rem] font-medium leading-[1.08] tracking-tight text-ink">
              Sign in to your workspace
            </h1>
            <p className="mt-2.5 text-sm leading-6 text-muted">
              {showOidcLogin
                ? 'Use your organization account or a service token.'
                : 'Use your service token to continue.'}
            </p>

            <div className="mt-7 space-y-5">
              {oidcMessage ? (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded border border-seal/25 bg-seal/[0.07] px-4 py-3 text-sm leading-5 text-seal"
                >
                  <span className="mt-0.5 h-1.5 w-1.5 shrink-0 rounded-full bg-seal" />
                  {oidcMessage}
                </div>
              ) : null}

              {bootstrapError ? (
                <div
                  role="alert"
                  className="flex flex-col gap-3 rounded border border-brass/35 bg-brass/[0.12] p-4 text-sm text-brass-ink sm:flex-row sm:items-center sm:justify-between"
                >
                  <span>{bootstrapError}</span>
                  <button
                    type="button"
                    onClick={() => void handleRetryBootstrap()}
                    disabled={retrying}
                    className="btn-secondary shrink-0 border-brass/35 text-brass-ink hover:border-brass/60"
                  >
                    {retrying ? <Spinner /> : null}
                    Retry
                  </button>
                </div>
              ) : null}

              {configQuery.isPending ? (
                <div
                  className="flex items-center gap-3 rounded border border-rule bg-docket px-4 py-3.5 text-sm text-muted"
                  role="status"
                >
                  <Spinner className="h-4 w-4 text-pine" />
                  Loading sign-in options…
                </div>
              ) : null}

              {configQuery.isError ? (
                <div
                  role="alert"
                  className="flex flex-col gap-3 rounded border border-brass/35 bg-brass/[0.12] p-4 text-sm text-brass-ink sm:flex-row sm:items-center sm:justify-between"
                >
                  <span>Sign-in options could not be loaded.</span>
                  <button
                    type="button"
                    onClick={() => void configQuery.refetch()}
                    disabled={configQuery.isFetching}
                    className="btn-secondary shrink-0 border-brass/35 text-brass-ink hover:border-brass/60"
                  >
                    {configQuery.isFetching ? <Spinner /> : null}
                    Retry
                  </button>
                </div>
              ) : null}

              {config ? (
                <div className="space-y-5">
                  {showOidcLogin ? (
                    <a
                      href="/api/v1/auth/oidc/login"
                      className="btn-primary w-full justify-center py-2.5"
                    >
                      Continue with single sign-on
                    </a>
                  ) : null}

                  {showOidcLogin && showLocalLogin ? (
                    <div className="flex items-center gap-3 text-[11px] text-muted">
                      <span className="h-px flex-1 bg-rule" />
                      or
                      <span className="h-px flex-1 bg-rule" />
                    </div>
                  ) : null}

                  {showLocalLogin ? (
                    <form
                      onSubmit={(event) => void handleSubmit(event)}
                      className="space-y-4"
                      noValidate
                    >
                      <div>
                        <label
                          htmlFor="token"
                          className="mb-1.5 block text-xs font-medium text-ink"
                        >
                          Service token
                        </label>
                        <div className="relative">
                          <input
                            id="token"
                            name="token"
                            type={showToken ? 'text' : 'password'}
                            value={token}
                            onChange={(event) => setToken(event.target.value)}
                            className="input-field py-2.5 pr-11 font-mono text-sm"
                            placeholder="Paste your token"
                            autoComplete="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            minLength={10}
                            required
                            aria-invalid={error ? true : undefined}
                            aria-describedby={error ? 'sign-in-error' : undefined}
                          />
                          <button
                            type="button"
                            onClick={() => setShowToken((visible) => !visible)}
                            className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r text-muted transition-colors hover:text-ink"
                            aria-label={showToken ? 'Hide token' : 'Show token'}
                            aria-pressed={showToken}
                          >
                            {showToken ? (
                              <EyeOffIcon className="h-4 w-4" />
                            ) : (
                              <EyeIcon className="h-4 w-4" />
                            )}
                          </button>
                        </div>
                      </div>

                      {error ? (
                        <div
                          id="sign-in-error"
                          role="alert"
                          className="rounded border border-seal/25 bg-seal/[0.07] px-4 py-3 text-sm text-seal"
                        >
                          {error}
                        </div>
                      ) : null}

                      <button
                        type="submit"
                        disabled={submitting}
                        className="btn-primary group w-full justify-center py-2.5"
                      >
                        {submitting ? <Spinner className="h-4 w-4" /> : null}
                        {submitting ? 'Signing in…' : 'Sign in securely'}
                        {!submitting ? (
                          <ArrowRightIcon className="h-4 w-4 transition-transform duration-150 group-hover:translate-x-0.5" />
                        ) : null}
                      </button>
                    </form>
                  ) : null}

                  {!showOidcLogin && !showLocalLogin ? (
                    <div
                      role="alert"
                      className="rounded border border-brass/35 bg-brass/[0.12] px-4 py-3 text-sm leading-5 text-brass-ink"
                    >
                      No browser sign-in method is enabled on this server. Ask an administrator to
                      configure OIDC or local sign-in.
                    </div>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>
        </div>
      </section>
    </main>
  );
}
