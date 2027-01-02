import { useQuery } from '@tanstack/react-query';
import { api, ApiError } from '../api/client';
import type { AuditEvent, DashboardResponse, Page } from '../api/types';

export function useDashboard(tenant: string) {
  return useQuery({
    queryKey: ['dashboard', tenant],
    queryFn: () =>
      api.get<DashboardResponse>(`/api/v1/tenants/${encodeURIComponent(tenant)}/dashboard`),
    staleTime: 15_000,
    enabled: tenant.length > 0,
  });
}

export function useAuditEvents(tenant: string) {
  return useQuery({
    queryKey: ['audit', tenant],
    queryFn: () =>
      api.get<Page<AuditEvent>>(`/api/v1/tenants/${encodeURIComponent(tenant)}/audit?limit=20`),
    staleTime: 15_000,
    enabled: tenant.length > 0,
  });
}

export function dashboardErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 404) {
      return 'This tenant was not found or your account is not a member.';
    }
    if (error.status === 403) {
      return 'Your role does not include access to this tenant.';
    }
    if (error.status === 401) {
      return 'Your session is no longer valid. Redirecting to sign in…';
    }
  }
  return 'The tenant data could not be loaded. Check the API and try again.';
}
