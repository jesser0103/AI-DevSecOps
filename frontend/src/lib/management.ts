import { useQuery } from '@tanstack/react-query';
import { api, ApiError } from '../api/client';
import type {
  ArtifactRecord,
  FindingRecord,
  MemberRecord,
  OverrideRecord,
  Page,
  PolicyReportDetail,
  PolicyReportSummary,
  ReceiptPayload,
  RepositoryRecord,
  ScanJob,
} from '../api/types';

const ACTIVE_SCAN_STATUSES = new Set(['queued', 'running']);

export function isScanActive(status: string): boolean {
  return ACTIVE_SCAN_STATUSES.has(status);
}

export function tenantApiPath(tenant: string, suffix: string): string {
  return `/api/v1/tenants/${encodeURIComponent(tenant)}${suffix}`;
}

export const managementKeys = {
  repositories: (tenant: string) => ['repositories', tenant] as const,
  members: (tenant: string) => ['members', tenant] as const,
  scans: (tenant: string, repository: string) => ['scans', tenant, repository] as const,
  scan: (tenant: string, jobId: string) => ['scan', tenant, jobId] as const,
  scanFindings: (tenant: string, jobId: string) => ['findings', tenant, { scan_job_id: jobId }] as const,
  scanArtifacts: (tenant: string, jobId: string) => ['artifacts', tenant, jobId] as const,
  receipt: (tenant: string, jobId: string) => ['receipt', tenant, jobId] as const,
  findings: (tenant: string, filters: FindingFilters) => ['findings', tenant, filters] as const,
  overrides: (tenant: string) => ['overrides', tenant] as const,
  policyReports: (tenant: string) => ['policy-reports', tenant] as const,
  policyReport: (tenant: string, reportId: string) => ['policy-report', tenant, reportId] as const,
};

export interface FindingFilters {
  repository?: string;
  severity?: string;
  remediation_status?: string;
  scan_job_id?: string;
  limit?: number;
}

function withQuery(path: string, params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') {
      search.set(key, String(value));
    }
  }
  const query = search.toString();
  return query ? `${path}?${query}` : path;
}

export function apiErrorMessage(error: unknown, fallback: string): string {
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return 'Your session is no longer valid. Redirecting to sign in…';
    }
    if (error.detail && !/^Request failed \(HTTP \d+\)$/.test(error.detail)) {
      return error.detail;
    }
    if (error.status === 403) {
      return 'Your role does not include permission for this action.';
    }
    if (error.status === 404) {
      return fallback;
    }
  }
  return fallback;
}

export function useRepositories(tenant: string) {
  return useQuery({
    queryKey: managementKeys.repositories(tenant),
    queryFn: () =>
      api.get<Page<RepositoryRecord>>(
        withQuery(tenantApiPath(tenant, '/repositories'), { limit: 200 }),
      ),
    staleTime: 15_000,
    enabled: tenant.length > 0,
  });
}

export function useMembers(tenant: string, enabled = true) {
  return useQuery({
    queryKey: managementKeys.members(tenant),
    queryFn: () =>
      api.get<Page<MemberRecord>>(withQuery(tenantApiPath(tenant, '/members'), { limit: 200 })),
    staleTime: 10_000,
    enabled: tenant.length > 0 && enabled,
  });
}

export function useScans(tenant: string, repository = '') {
  return useQuery({
    queryKey: managementKeys.scans(tenant, repository),
    queryFn: () =>
      api.get<Page<ScanJob>>(
        withQuery(tenantApiPath(tenant, '/scans'), {
          limit: 100,
          repository: repository || undefined,
        }),
      ),
    staleTime: 5_000,
    enabled: tenant.length > 0,
    refetchInterval: (query) =>
      query.state.data?.items.some((job) => isScanActive(job.status)) ? 3_000 : false,
  });
}

export function useScan(tenant: string, jobId: string) {
  return useQuery({
    queryKey: managementKeys.scan(tenant, jobId),
    queryFn: () => api.get<ScanJob>(tenantApiPath(tenant, `/scans/${encodeURIComponent(jobId)}`)),
    staleTime: 2_000,
    enabled: tenant.length > 0 && jobId.length > 0,
    refetchInterval: (query) =>
      query.state.data && isScanActive(query.state.data.status) ? 2_500 : false,
  });
}

export function useScanFindings(tenant: string, jobId: string, enabled = true) {
  return useQuery({
    queryKey: managementKeys.scanFindings(tenant, jobId),
    queryFn: () =>
      api.get<Page<FindingRecord>>(
        withQuery(tenantApiPath(tenant, '/findings'), { scan_job_id: jobId, limit: 200 }),
      ),
    staleTime: 5_000,
    enabled: tenant.length > 0 && jobId.length > 0 && enabled,
  });
}

export function useScanArtifacts(tenant: string, jobId: string, enabled = true) {
  return useQuery({
    queryKey: managementKeys.scanArtifacts(tenant, jobId),
    queryFn: () =>
      api.get<Page<ArtifactRecord>>(
        withQuery(tenantApiPath(tenant, `/scans/${encodeURIComponent(jobId)}/artifacts`), {
          limit: 200,
        }),
      ),
    staleTime: 10_000,
    enabled: tenant.length > 0 && jobId.length > 0 && enabled,
  });
}

export function useReceipt(tenant: string, jobId: string, enabled: boolean) {
  return useQuery({
    queryKey: managementKeys.receipt(tenant, jobId),
    queryFn: () =>
      api.get<ReceiptPayload>(tenantApiPath(tenant, `/receipts/${encodeURIComponent(jobId)}`)),
    staleTime: 30_000,
    enabled: tenant.length > 0 && jobId.length > 0 && enabled,
  });
}

export function useFindings(tenant: string, filters: FindingFilters) {
  return useQuery({
    queryKey: managementKeys.findings(tenant, filters),
    queryFn: () =>
      api.get<Page<FindingRecord>>(
        withQuery(tenantApiPath(tenant, '/findings'), {
          repository: filters.repository,
          severity: filters.severity,
          remediation_status: filters.remediation_status,
          scan_job_id: filters.scan_job_id,
          limit: filters.limit ?? 100,
        }),
      ),
    staleTime: 10_000,
    enabled: tenant.length > 0,
  });
}

export function useOverrides(tenant: string) {
  return useQuery({
    queryKey: managementKeys.overrides(tenant),
    queryFn: () =>
      api.get<Page<OverrideRecord>>(withQuery(tenantApiPath(tenant, '/overrides'), { limit: 100 })),
    staleTime: 10_000,
    enabled: tenant.length > 0,
  });
}

export function usePolicyReports(tenant: string) {
  return useQuery({
    queryKey: managementKeys.policyReports(tenant),
    queryFn: () =>
      api.get<Page<PolicyReportSummary>>(
        withQuery(tenantApiPath(tenant, '/policy-reports'), { limit: 200 }),
      ),
    staleTime: 15_000,
    enabled: tenant.length > 0,
  });
}

export function usePolicyReport(tenant: string, reportId: string) {
  return useQuery({
    queryKey: managementKeys.policyReport(tenant, reportId),
    queryFn: () =>
      api.get<PolicyReportDetail>(
        tenantApiPath(tenant, `/policy-reports/${encodeURIComponent(reportId)}`),
      ),
    staleTime: 15_000,
    enabled: tenant.length > 0 && reportId.length > 0,
  });
}
