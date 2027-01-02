import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from './App';
import { AuthProvider } from './auth/AuthProvider';
import type {
  AuditEvent,
  AuthConfig,
  DashboardResponse,
  FindingRecord,
  OverrideRecord,
  Page,
  PolicyReportSummary,
  RepositoryRecord,
  ScanJob,
} from './api/types';
import { createQueryClient } from './lib/queryClient';

const dashboardFixture: DashboardResponse = {
  tenant: 'demo',
  generated_at: '2026-12-29T12:00:00Z',
  repositories: [
    {
      repository: 'payments-api',
      total_findings: 3,
      blocking_findings: 1,
      suppressed_findings: 1,
      last_scan_commit: 'abcdef1234567890abcdef1234567890abcdef12',
      last_scan_decision: 'BLOCK',
      evidence_verified: true,
    },
  ],
  blocking_findings: [
    {
      id: 'finding-1',
      repository: 'payments-api',
      rule_id: 'SEC001',
      severity: 'HIGH',
      title: 'Hard-coded credential',
      file: 'src/config.py',
      line: 42,
      commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
      receipt_id: 'receipt-12345678',
      remediation_status: 'open',
    },
  ],
  expiring_overrides: [
    {
      id: 'override-1',
      repository: 'payments-api',
      rule_id: 'SEC002',
      owner: 'security-team',
      expires_at: '2027-01-02T00:00:00Z',
    },
  ],
  llm_invocations: 2,
  models: [
    {
      name: 'deepseek-r1:14b',
      digest: 'sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
      policy_version: '2026.1',
      scans: 2,
    },
  ],
  model_drift: false,
  evidence: { verified: 2, invalid: 0 },
  policy_reports: {
    total_reports: 2,
    compliant_reports: 1,
    failing_reports: 1,
    error_reports: 0,
    failed_checks: 1,
    warned_checks: 0,
    errored_checks: 0,
    violations: [
      {
        report: 'pol-rpt-1',
        namespace: 'payments',
        policy: 'aida-pod-security-audit',
        rule: 'privileged-containers',
        result: 'fail',
        severity: 'high',
        message: 'Privileged containers are not allowed',
        scope_kind: 'Pod',
        scope_name: 'payments-api',
        scope_namespace: 'payments',
      },
    ],
    namespaces: [
      {
        namespace: 'payments',
        reports: 2,
        failing_reports: 1,
        failed_checks: 1,
        warned_checks: 0,
        errored_checks: 0,
      },
    ],
  },
};

const auditFixture: Page<AuditEvent> = {
  items: [
    {
      id: 'audit-1',
      actor: 'security-user',
      action: 'auth.sign_in',
      resource_type: 'session',
      resource_id: null,
      detail: { method: 'local' },
      created_at: '2026-12-29T12:00:00Z',
    },
  ],
  total: 1,
  limit: 20,
  offset: 0,
  has_more: false,
};

const repositoriesFixture: Page<RepositoryRecord> = {
  items: [
    {
      id: 'repo-1',
      slug: 'payments-api',
      default_branch: 'main',
      created_at: '2026-12-29T11:00:00Z',
    },
  ],
  total: 1,
  limit: 200,
  offset: 0,
  has_more: false,
};

const scansFixture: Page<ScanJob> = {
  items: [],
  total: 0,
  limit: 100,
  offset: 0,
  has_more: false,
};

const findingsFixture: Page<FindingRecord> = {
  items: [
    {
      id: 'finding-1',
      repository: 'payments-api',
      rule_id: 'SEC001',
      severity: 'HIGH',
      category: 'secret',
      title: 'Hard-coded credential',
      message: 'A credential is hard-coded in configuration.',
      file: 'src/config.py',
      line: 42,
      remediation: 'Move the credential to a secret store and rotate it.',
      fingerprint: 'fp-finding-1',
      status: 'open',
      remediation_status: 'open',
      scan_job_id: 'scan-1',
      commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
      receipt_id: 'receipt-12345678',
      created_at: '2026-12-29T12:00:00Z',
    },
  ],
  total: 1,
  limit: 100,
  offset: 0,
  has_more: false,
};

const overridesFixture: Page<OverrideRecord> = {
  items: [
    {
      id: 'override-1',
      repository: 'payments-api',
      rule_id: 'SEC002',
      file_pattern: 'src/*',
      owner: 'security-team',
      reason: 'Legacy component awaiting migration.',
      ticket: 'SEC-42',
      expires_at: '2030-01-02T00:00:00Z',
      created_by: 'security-user',
      created_at: '2026-12-29T11:00:00Z',
      revoked_at: null,
    },
  ],
  total: 1,
  limit: 100,
  offset: 0,
  has_more: false,
};

const policyReportsFixture: Page<PolicyReportSummary> = {
  items: [
    {
      id: 'report-1',
      api_version: 'wgpolicyk8s.io/v1alpha2',
      kind: 'PolicyReport',
      namespace: 'payments',
      name: 'pol-rpt-1',
      scope: {
        api_version: 'v1',
        kind: 'Pod',
        name: 'payments-api',
        namespace: 'payments',
      },
      counts: { passed: 1, failed: 1, warned: 0, errored: 0, skipped: 0, total: 2 },
      report_digest: 'sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
      received_by: 'policy-forwarder',
      received_at: '2026-12-29T11:30:00Z',
      updated_at: '2026-12-29T11:30:00Z',
    },
  ],
  total: 1,
  limit: 200,
  offset: 0,
  has_more: false,
};

const authConfig: AuthConfig = { oidc_enabled: true, dev_login_enabled: true };

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function renderApp(initialEntry: string) {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <MemoryRouter initialEntries={[initialEntry]}>
          <App />
        </MemoryRouter>
      </AuthProvider>
    </QueryClientProvider>,
  );
}

function installFetchMock() {
  let authenticated = false;
  let logoutCsrfHeader: string | null = null;
  let sessionRequestHeader: string | null = null;

  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input.toString(), 'http://localhost');
    const method = (init?.method ?? 'GET').toUpperCase();
    const headers = new Headers(init?.headers);

    if (url.pathname === '/api/v1/auth/config') {
      return json(authConfig);
    }
    if (url.pathname === '/api/v1/auth/session' && method === 'POST') {
      sessionRequestHeader = headers.get('X-CSRF-Token');
      const body = JSON.parse(String(init?.body)) as { token?: string };
      if (body.token !== 'valid-token-12345') {
        return json({ detail: 'Invalid token' }, 401);
      }
      authenticated = true;
      return json({ subject: 'security-user', email: 'security@example.test' });
    }
    if (url.pathname === '/api/v1/me') {
      return authenticated
        ? json({ subject: 'security-user', email: 'security@example.test' })
        : json({ detail: 'Authentication required' }, 401);
    }
    if (url.pathname === '/api/v1/me/tenants') {
      return authenticated
        ? json([{ slug: 'demo', name: 'Demo', role: 'security_engineer' }])
        : json({ detail: 'Authentication required' }, 401);
    }
    if (url.pathname === '/api/v1/auth/csrf') {
      return authenticated
        ? json({ csrf_token: 'csrf-test-token' })
        : json({ detail: 'Authentication required' }, 401);
    }
    if (url.pathname === '/api/v1/tenants/demo/dashboard' && authenticated) {
      return json(dashboardFixture);
    }
    if (url.pathname === '/api/v1/tenants/demo/audit' && authenticated) {
      return json(auditFixture);
    }
    if (url.pathname === '/api/v1/tenants/demo/repositories' && authenticated) {
      return json(repositoriesFixture);
    }
    if (url.pathname === '/api/v1/tenants/demo/scans' && authenticated) {
      return json(scansFixture);
    }
    if (url.pathname === '/api/v1/tenants/demo/findings' && authenticated) {
      return json(findingsFixture);
    }
    if (url.pathname === '/api/v1/tenants/demo/overrides' && authenticated) {
      return json(overridesFixture);
    }
    if (url.pathname === '/api/v1/tenants/demo/policy-reports' && authenticated) {
      return json(policyReportsFixture);
    }
    if (url.pathname === '/api/v1/auth/logout' && method === 'POST') {
      logoutCsrfHeader = headers.get('X-CSRF-Token');
      if (authenticated && logoutCsrfHeader !== 'csrf-test-token') {
        return json({ detail: 'Invalid CSRF token' }, 403);
      }
      authenticated = false;
      return new Response(null, { status: 204 });
    }
    return json({ detail: 'Not found' }, 404);
  });

  vi.stubGlobal('fetch', fetchMock);
  return {
    fetchMock,
    logoutCsrfHeader: () => logoutCsrfHeader,
    sessionRequestHeader: () => sessionRequestHeader,
  };
}

afterEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
});

describe('browser sign-in and dashboard shell', () => {
  it('shows local and OIDC sign-in without browser storage', async () => {
    installFetchMock();
    renderApp('/sign-in?error=invalid_state');

    expect(await screen.findByText(/login state was invalid or expired/i)).toBeInTheDocument();
    expect(screen.getAllByText('SentinelChain').length).toBeGreaterThan(0);
    expect(document.title).toBe('Sign in · SentinelChain');
    expect(
      await screen.findByRole('link', { name: /continue with single sign-on/i }),
    ).toHaveAttribute('href', '/api/v1/auth/oidc/login');
    expect(screen.getByLabelText(/service token/i)).toBeInTheDocument();
    await waitFor(() => {
      expect(window.localStorage.length).toBe(0);
      expect(window.sessionStorage.length).toBe(0);
    });
  });

  it('signs in with a local token, navigates workspace pages, and signs out with CSRF', async () => {
    const user = userEvent.setup();
    const mock = installFetchMock();
    renderApp('/sign-in');

    const tokenInput = await screen.findByLabelText(/service token/i);
    await user.type(tokenInput, 'valid-token-12345');
    await user.click(screen.getByRole('button', { name: /sign in securely/i }));

    expect(await screen.findByRole('heading', { level: 1, name: 'demo' })).toBeInTheDocument();
    expect(screen.getAllByText('SentinelChain').length).toBeGreaterThan(0);
    expect(document.title).toBe('Overview · Demo · SentinelChain');
    expect(screen.getByRole('heading', { name: /^blocking findings$/i })).toBeInTheDocument();
    expect(screen.getAllByText('payments-api').length).toBeGreaterThan(0);
    expect((await screen.findAllByText('Hard-coded credential')).length).toBeGreaterThan(0);
    expect(await screen.findByText('auth.sign_in')).toBeInTheDocument();

    const nav = screen.getByRole('navigation', { name: 'Dashboard sections' });
    expect(within(nav).queryByRole('link', { name: /^members$/i })).not.toBeInTheDocument();

    await user.click(within(nav).getByRole('link', { name: /^repositories$/i }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Repositories' }),
    ).toBeInTheDocument();
    expect(screen.getAllByText('payments-api').length).toBeGreaterThan(0);

    await user.click(within(nav).getByRole('link', { name: /^scans$/i }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Scans' })).toBeInTheDocument();
    expect(document.title).toBe('Scans · Demo · SentinelChain');

    await user.click(within(nav).getByRole('link', { name: /^findings/i }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Findings' }),
    ).toBeInTheDocument();
    expect((await screen.findAllByText('Hard-coded credential')).length).toBeGreaterThan(0);

    await user.click(within(nav).getByRole('link', { name: /^policy reports$/i }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Kyverno policy reports' }),
    ).toBeInTheDocument();
    expect(screen.getByText('aida-pod-security-audit')).toBeInTheDocument();
    expect((await screen.findAllByText('pol-rpt-1')).length).toBeGreaterThan(0);

    await user.click(within(nav).getByRole('link', { name: /^overrides/i }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Overrides' }),
    ).toBeInTheDocument();
    expect(await screen.findByText('SEC002')).toBeInTheDocument();

    await user.click(within(nav).getByRole('link', { name: /^model usage$/i }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Model usage & drift' }),
    ).toBeInTheDocument();
    expect(screen.getByText('deepseek-r1:14b')).toBeInTheDocument();

    await user.click(within(nav).getByRole('link', { name: /^audit trail$/i }));
    expect(
      await screen.findByRole('heading', { level: 1, name: /^audit trail$/i }),
    ).toBeInTheDocument();
    expect(document.title).toBe('Audit trail · Demo · SentinelChain');
    expect(screen.getByText('auth.sign_in')).toBeInTheDocument();

    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    expect(document.body.textContent).not.toContain('valid-token-12345');
    expect(mock.sessionRequestHeader()).toBeNull();

    await user.click(screen.getByRole('button', { name: /sign out/i }));

    expect(
      await screen.findByRole('heading', { name: /sign in to your workspace/i }),
    ).toBeInTheDocument();
    expect(mock.logoutCsrfHeader()).toBe('csrf-test-token');
  });

  it('reports an invalid local token without leaving the sign-in page', async () => {
    const user = userEvent.setup();
    installFetchMock();
    renderApp('/sign-in');

    await user.type(await screen.findByLabelText(/service token/i), 'invalid-token-12345');
    await user.click(screen.getByRole('button', { name: /sign in securely/i }));

    expect(await screen.findByText('That token is invalid or expired.')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /sign in to your workspace/i })).toBeInTheDocument();
  });
});
