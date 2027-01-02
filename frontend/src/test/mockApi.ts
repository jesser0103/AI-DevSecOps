import { vi } from 'vitest';
import type {
  ArtifactRecord,
  AuditEvent,
  AuthConfig,
  DashboardResponse,
  FindingRecord,
  MemberRecord,
  OverrideRecord,
  Page,
  PolicyReportDetail,
  PolicyReportSummary,
  ReceiptPayload,
  RepositoryRecord,
  ScanJob,
  TenantMembership,
  VerifyResponse,
} from '../api/types';

export const dashboardFixture: DashboardResponse = {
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
      expires_at: '2030-01-02T00:00:00Z',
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

export const auditFixture: Page<AuditEvent> = {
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

export const repositoriesFixture: Page<RepositoryRecord> = {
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

const submittedCommit = 'abcdef1234567890abcdef1234567890abcdef12';

export const completedScanFixture: ScanJob = {
  id: 'scan-1',
  repository: 'payments-api',
  commit_sha: submittedCommit,
  status: 'succeeded',
  attempts: 1,
  error: null,
  decision: 'BLOCK',
  evidence_id: 'evidence-1',
  evidence_verified: true,
  created_at: '2026-12-29T12:00:00Z',
  updated_at: '2026-12-29T12:00:30Z',
};

export const scansByIdFixture: Record<string, ScanJob> = {
  'scan-1': completedScanFixture,
  'scan-queued': {
    id: 'scan-queued',
    repository: 'payments-api',
    commit_sha: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    status: 'queued',
    attempts: 0,
    error: null,
    decision: null,
    evidence_id: null,
    evidence_verified: null,
    created_at: '2026-12-29T12:05:00Z',
    updated_at: '2026-12-29T12:05:00Z',
  },
  'scan-running': {
    id: 'scan-running',
    repository: 'payments-api',
    commit_sha: 'cccccccccccccccccccccccccccccccccccccccc',
    status: 'running',
    attempts: 1,
    error: null,
    decision: null,
    evidence_id: null,
    evidence_verified: null,
    created_at: '2026-12-29T12:06:00Z',
    updated_at: '2026-12-29T12:06:10Z',
  },
};

export const findingsFixture: Page<FindingRecord> = {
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
      commit_sha: submittedCommit,
      receipt_id: 'receipt-12345678',
      created_at: '2026-12-29T12:00:00Z',
    },
  ],
  total: 1,
  limit: 100,
  offset: 0,
  has_more: false,
};

export const overridesFixture: Page<OverrideRecord> = {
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

export const membersFixture: Page<MemberRecord> = {
  items: [
    {
      id: 'member-admin',
      subject: 'security-user',
      role: 'administrator',
      created_at: '2026-12-29T10:00:00Z',
    },
    {
      id: 'member-bob',
      subject: 'bob@example.test',
      role: 'developer',
      created_at: '2026-12-29T10:30:00Z',
    },
  ],
  total: 2,
  limit: 200,
  offset: 0,
  has_more: false,
};

export const policyReportSummaryFixture: PolicyReportSummary = {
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
};

export const policyReportsFixture: Page<PolicyReportSummary> = {
  items: [policyReportSummaryFixture],
  total: 1,
  limit: 200,
  offset: 0,
  has_more: false,
};

export const policyReportDetailFixture: PolicyReportDetail = {
  ...policyReportSummaryFixture,
  results: [
    {
      policy: 'aida-pod-security-audit',
      rule: 'privileged-containers',
      result: 'fail',
      severity: 'high',
      message: 'Privileged containers are not allowed',
    },
    {
      policy: 'aida-pod-security-audit',
      rule: 'run-as-non-root',
      result: 'pass',
      severity: 'medium',
      message: 'Pod runs as non-root',
    },
  ],
};

export const artifactsFixture: Page<ArtifactRecord> = {
  items: [
    {
      id: 'artifact-1',
      scan_job_id: 'scan-1',
      repository: 'payments-api',
      commit_sha: submittedCommit,
      kind: 'sarif',
      media_type: 'application/sarif+json',
      digest: 'sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
      size_bytes: 1099,
      created_at: '2026-12-29T12:00:30Z',
      download_url: '/api/v1/tenants/demo/artifacts/artifact-1',
    },
  ],
  total: 1,
  limit: 200,
  offset: 0,
  has_more: false,
};

export const receiptDigest =
  'sha256:fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321';

export const receiptFixture: ReceiptPayload = {
  schema_version: '1.0',
  decision: 'BLOCK',
  receipt_digest: receiptDigest,
  created_at: '2026-12-29T12:00:30Z',
  findings: [],
};

export const verifyFixture: VerifyResponse = {
  valid: true,
  decision: 'BLOCK',
  errors: [],
};

export const authConfigFixture: AuthConfig = { oidc_enabled: true, dev_login_enabled: true };

const ROLE_PERMISSIONS: Record<string, readonly string[]> = {
  developer: [
    'scan:create',
    'scan:read',
    'finding:read',
    'override:read',
    'policy_report:read',
    'receipt:read',
    'dashboard:read',
  ],
  reviewer: [
    'scan:create',
    'scan:read',
    'finding:read',
    'finding:update',
    'override:read',
    'override:manage',
    'policy_report:read',
    'receipt:read',
    'dashboard:read',
  ],
  security_engineer: [
    'scan:create',
    'scan:read',
    'finding:read',
    'finding:update',
    'override:read',
    'override:manage',
    'policy_report:read',
    'policy_report:write',
    'receipt:read',
    'repository:manage',
    'dashboard:read',
  ],
  administrator: [
    'scan:create',
    'scan:read',
    'finding:read',
    'finding:update',
    'override:read',
    'override:manage',
    'policy_report:read',
    'policy_report:write',
    'receipt:read',
    'repository:manage',
    'member:manage',
    'dashboard:read',
  ],
};

export interface RecordedRequest {
  method: string;
  path: string;
  search: string;
  headers: Headers;
  body: unknown;
}

export interface MockApiOptions {
  authenticated?: boolean;
  role?: string;
  scans?: ScanJob[];
  findings?: FindingRecord[];
  overrides?: OverrideRecord[];
  members?: MemberRecord[];
  policyReports?: PolicyReportSummary[];
  tenants?: TenantMembership[];
}

export function installMockApi(options: MockApiOptions = {}) {
  let authenticated = options.authenticated ?? false;
  const defaultRole = options.role ?? 'security_engineer';
  const tenants: TenantMembership[] = options.tenants ?? [
    { slug: 'demo', name: 'Demo', role: defaultRole },
  ];
  const role = tenants.find((tenant) => tenant.slug === 'demo')?.role ?? defaultRole;
  const permissions = new Set(ROLE_PERMISSIONS[role] ?? []);

  const repositories = repositoriesFixture.items.map((item) => ({ ...item }));
  const scans = (options.scans ?? []).map((item) => ({ ...item }));
  const scanJobsById: Record<string, ScanJob> = {};
  for (const [id, job] of Object.entries(scansByIdFixture)) {
    scanJobsById[id] = { ...job };
  }
  for (const job of scans) {
    scanJobsById[job.id] = job;
  }
  const findings = (options.findings ?? findingsFixture.items).map((item) => ({ ...item }));
  const overrides = (options.overrides ?? overridesFixture.items).map((item) => ({ ...item }));
  const members = (options.members ?? membersFixture.items).map((item) => ({ ...item }));
  const policyReports = (options.policyReports ?? policyReportsFixture.items).map((item) => ({
    ...item,
  }));
  const policyReportDetails = new Map<string, PolicyReportDetail>([
    ['report-1', policyReportDetailFixture],
  ]);

  const requests: RecordedRequest[] = [];
  let nextId = 100;
  let logoutCsrfHeader: string | null = null;
  let sessionRequestHeader: string | null = null;

  function json(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  function page<T>(items: T[], url: URL): Page<T> {
    const limit = Number(url.searchParams.get('limit') ?? 50);
    const offset = Number(url.searchParams.get('offset') ?? 0);
    const sliced = items.slice(offset, offset + limit);
    return {
      items: sliced,
      total: items.length,
      limit,
      offset,
      has_more: offset + sliced.length < items.length,
    };
  }

  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input.toString(), 'http://localhost');
    const method = (init?.method ?? 'GET').toUpperCase();
    const headers = new Headers(init?.headers);
    let body: unknown = undefined;
    if (typeof init?.body === 'string') {
      try {
        body = JSON.parse(init.body);
      } catch {
        body = init.body;
      }
    }
    requests.push({
      method,
      path: url.pathname,
      search: url.search,
      headers,
      body,
    });

    if (url.pathname === '/api/v1/auth/config') {
      return json(authConfigFixture);
    }
    if (url.pathname === '/api/v1/auth/session' && method === 'POST') {
      sessionRequestHeader = headers.get('X-CSRF-Token');
      const payload = (body ?? {}) as { token?: string };
      if (payload.token !== 'valid-token-12345') {
        return json({ detail: 'Invalid token' }, 401);
      }
      authenticated = true;
      return json({ subject: 'security-user', email: 'security@example.test' });
    }
    if (!authenticated) {
      return json({ detail: 'Authentication required' }, 401);
    }
    if (url.pathname === '/api/v1/me') {
      return json({ subject: 'security-user', email: 'security@example.test' });
    }
    if (url.pathname === '/api/v1/me/tenants') {
      return json(tenants);
    }
    if (url.pathname === '/api/v1/auth/csrf') {
      return json({ csrf_token: 'csrf-test-token' });
    }
    if (url.pathname === '/api/v1/auth/logout' && method === 'POST') {
      logoutCsrfHeader = headers.get('X-CSRF-Token');
      if (logoutCsrfHeader !== 'csrf-test-token') {
        return json({ detail: 'Invalid CSRF token' }, 403);
      }
      authenticated = false;
      return new Response(null, { status: 204 });
    }

    if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && headers.get('X-CSRF-Token') !== 'csrf-test-token') {
      return json({ detail: 'Invalid CSRF token' }, 403);
    }
    if (!permissions.has('dashboard:read')) {
      return json({ detail: 'Permission denied' }, 403);
    }

    const tenantMatch = /^\/api\/v1\/tenants\/demo(\/.*)?$/.exec(url.pathname);
    if (!tenantMatch) {
      return json({ detail: 'Not found' }, 404);
    }
    const suffix = tenantMatch[1] ?? '';

    if (suffix === '/dashboard' && method === 'GET') {
      return json(dashboardFixture);
    }
    if (suffix === '/audit' && method === 'GET') {
      return json(auditFixture);
    }

    if (suffix === '/repositories' && method === 'GET') {
      if (!permissions.has('dashboard:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      return json(page(repositories, url));
    }
    if (suffix === '/repositories' && method === 'POST') {
      if (!permissions.has('repository:manage')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const payload = (body ?? {}) as Record<string, string>;
      const record: RepositoryRecord = {
        id: `repo-${nextId++}`,
        slug: payload.slug ?? '',
        default_branch: payload.default_branch ?? 'main',
        created_at: '2026-12-29T13:00:00Z',
      };
      repositories.push(record);
      return json(record, 201);
    }

    const scanSubmitMatch = /^\/repositories\/([^/]+)\/scans$/.exec(suffix);
    if (scanSubmitMatch && method === 'POST') {
      if (!permissions.has('scan:create')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const slug = decodeURIComponent(scanSubmitMatch[1] ?? '');
      if (!repositories.some((repository) => repository.slug === slug)) {
        return json({ detail: 'Repository not found' }, 404);
      }
      const payload = (body ?? {}) as { commit_sha?: string };
      const job: ScanJob = {
        ...completedScanFixture,
        commit_sha: (payload.commit_sha ?? completedScanFixture.commit_sha).toLowerCase(),
      };
      scanJobsById['scan-1'] = job;
      if (!scans.some((scan) => scan.id === job.id)) scans.push(job);
      return json(job, 202);
    }

    if (suffix === '/scans' && method === 'GET') {
      if (!permissions.has('scan:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const repository = url.searchParams.get('repository');
      const filtered = repository
        ? scans.filter((scan) => scan.repository === repository)
        : scans;
      return json(page(filtered, url));
    }

    const scanArtifactsMatch = /^\/scans\/([^/]+)\/artifacts$/.exec(suffix);
    if (scanArtifactsMatch && method === 'GET') {
      if (!permissions.has('receipt:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const jobId = decodeURIComponent(scanArtifactsMatch[1] ?? '');
      const artifacts = jobId === 'scan-1' ? artifactsFixture.items : [];
      return json(page(artifacts, url));
    }

    const scanCancelMatch = /^\/scans\/([^/]+)\/cancel$/.exec(suffix);
    if (scanCancelMatch && method === 'POST') {
      if (!permissions.has('scan:create')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const jobId = decodeURIComponent(scanCancelMatch[1] ?? '');
      const existing = scanJobsById[jobId];
      if (!existing) {
        return json({ detail: 'Scan not found' }, 404);
      }
      if (existing.status === 'queued') {
        const updated: ScanJob = {
          ...existing,
          status: 'cancelled',
          updated_at: '2026-12-29T12:07:00Z',
        };
        scanJobsById[jobId] = updated;
        const index = scans.findIndex((scan) => scan.id === jobId);
        if (index >= 0) scans[index] = updated;
        return json(updated);
      }
      if (existing.status === 'running') {
        return json(existing);
      }
      return json({ detail: 'Scan cannot be cancelled in its current state' }, 409);
    }

    const scanMatch = /^\/scans\/([^/]+)$/.exec(suffix);
    if (scanMatch && method === 'GET') {
      if (!permissions.has('scan:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const jobId = decodeURIComponent(scanMatch[1] ?? '');
      const job = scanJobsById[jobId] ?? scans.find((scan) => scan.id === jobId);
      if (!job) {
        return json({ detail: 'Scan not found' }, 404);
      }
      return json(job);
    }

    if (suffix === '/findings' && method === 'GET') {
      if (!permissions.has('finding:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const repository = url.searchParams.get('repository');
      const severity = url.searchParams.get('severity');
      const remediation = url.searchParams.get('remediation_status');
      const scanJobId = url.searchParams.get('scan_job_id');
      const filtered = findings.filter((finding) => {
        if (repository && finding.repository !== repository) return false;
        if (severity && finding.severity !== severity.toUpperCase()) return false;
        if (remediation && finding.remediation_status !== remediation) return false;
        if (scanJobId && finding.scan_job_id !== scanJobId) return false;
        return true;
      });
      return json(page(filtered, url));
    }

    const findingMatch = /^\/findings\/([^/]+)$/.exec(suffix);
    if (findingMatch && method === 'PATCH') {
      if (!permissions.has('finding:update')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const findingId = decodeURIComponent(findingMatch[1] ?? '');
      const existing = findings.find((finding) => finding.id === findingId);
      if (!existing) {
        return json({ detail: 'Finding not found' }, 404);
      }
      const payload = (body ?? {}) as { remediation_status?: string };
      if (payload.remediation_status) {
        existing.remediation_status = payload.remediation_status;
      }
      return json(existing);
    }

    if (suffix === '/overrides' && method === 'GET') {
      if (!permissions.has('override:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      return json(page(overrides, url));
    }
    if (suffix === '/overrides' && method === 'POST') {
      if (!permissions.has('override:manage')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const payload = (body ?? {}) as Record<string, string | undefined>;
      const record: OverrideRecord = {
        id: `override-${nextId++}`,
        repository: payload.repository ?? null,
        rule_id: payload.rule_id ?? '',
        file_pattern: payload.file_pattern ?? '*',
        owner: payload.owner ?? '',
        reason: payload.reason ?? '',
        ticket: payload.ticket ?? '',
        expires_at: payload.expires_at ?? '2030-01-01T00:00:00Z',
        created_by: 'security-user',
        created_at: '2026-12-29T13:00:00Z',
        revoked_at: null,
      };
      overrides.push(record);
      return json(record, 201);
    }

    const overrideRevokeMatch = /^\/overrides\/([^/]+)\/revoke$/.exec(suffix);
    if (overrideRevokeMatch && method === 'POST') {
      if (!permissions.has('override:manage')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const overrideId = decodeURIComponent(overrideRevokeMatch[1] ?? '');
      const existing = overrides.find((override) => override.id === overrideId);
      if (!existing) {
        return json({ detail: 'Override not found' }, 404);
      }
      if (!existing.revoked_at) {
        existing.revoked_at = '2026-12-29T13:05:00Z';
      }
      return json(existing);
    }

    if (suffix === '/members' || suffix.startsWith('/members/')) {
      if (!permissions.has('member:manage')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      if (suffix === '/members' && method === 'GET') {
        return json(page(members, url));
      }
      if (suffix === '/members' && method === 'POST') {
        const payload = (body ?? {}) as { subject?: string; role?: string };
        const existing = members.find((member) => member.subject === payload.subject);
        if (existing) {
          existing.role = payload.role ?? existing.role;
          return json(existing);
        }
        const record: MemberRecord = {
          id: `member-${nextId++}`,
          subject: payload.subject ?? '',
          role: payload.role ?? 'developer',
          created_at: '2026-12-29T13:00:00Z',
        };
        members.push(record);
        return json(record, 201);
      }
      const memberMatch = /^\/members\/([^/]+)$/.exec(suffix);
      if (memberMatch && method === 'PATCH') {
        const memberId = decodeURIComponent(memberMatch[1] ?? '');
        const existing = members.find((member) => member.id === memberId);
        if (!existing) {
          return json({ detail: 'Member not found' }, 404);
        }
        const payload = (body ?? {}) as { role?: string };
        const admins = members.filter((member) => member.role === 'administrator');
        if (
          existing.role === 'administrator' &&
          payload.role !== 'administrator' &&
          admins.length <= 1
        ) {
          return json({ detail: 'Tenant must keep at least one administrator' }, 409);
        }
        existing.role = payload.role ?? existing.role;
        return json(existing);
      }
      if (memberMatch && method === 'DELETE') {
        const memberId = decodeURIComponent(memberMatch[1] ?? '');
        const index = members.findIndex((member) => member.id === memberId);
        const member = index >= 0 ? members[index] : undefined;
        if (!member) {
          return json({ detail: 'Member not found' }, 404);
        }
        const admins = members.filter((entry) => entry.role === 'administrator');
        if (member.role === 'administrator' && admins.length <= 1) {
          return json({ detail: 'Tenant must keep at least one administrator' }, 409);
        }
        members.splice(index, 1);
        return new Response(null, { status: 204 });
      }
    }

    const verifyMatch = /^\/receipts\/([^/]+)\/verify$/.exec(suffix);
    if (verifyMatch && method === 'GET') {
      if (!permissions.has('receipt:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const jobId = decodeURIComponent(verifyMatch[1] ?? '');
      if (jobId === 'scan-1') return json(verifyFixture);
      return json({ valid: false, decision: null, errors: ['Evidence not found'] });
    }
    const receiptMatch = /^\/receipts\/([^/]+)$/.exec(suffix);
    if (receiptMatch && method === 'GET') {
      if (!permissions.has('receipt:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const jobId = decodeURIComponent(receiptMatch[1] ?? '');
      if (jobId === 'scan-1') return json(receiptFixture);
      return json({ detail: 'Evidence not found' }, 404);
    }

    if (suffix === '/policy-reports' && method === 'GET') {
      if (!permissions.has('policy_report:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      return json(page(policyReports, url));
    }
    const policyReportMatch = /^\/policy-reports\/([^/]+)$/.exec(suffix);
    if (policyReportMatch && method === 'GET') {
      if (!permissions.has('policy_report:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      const reportId = decodeURIComponent(policyReportMatch[1] ?? '');
      const detail = policyReportDetails.get(reportId);
      if (!detail) {
        return json({ detail: 'Policy report not found' }, 404);
      }
      return json(detail);
    }

    const artifactMatch = /^\/artifacts\/([^/]+)$/.exec(suffix);
    if (artifactMatch && method === 'GET') {
      if (!permissions.has('receipt:read')) {
        return json({ detail: 'Permission denied' }, 403);
      }
      return json({ ok: true });
    }

    return json({ detail: 'Not found' }, 404);
  });

  vi.stubGlobal('fetch', fetchMock);
  return {
    fetchMock,
    requests,
    state: { repositories, scans, findings, overrides, members, policyReports },
    logoutCsrfHeader: () => logoutCsrfHeader,
    sessionRequestHeader: () => sessionRequestHeader,
  };
}
