import type { CsrfResponse } from './types';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE']);
const UNAUTHORIZED_EVENT = 'aida:unauthorized';

let csrfToken: string | null = null;

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
  }
}

export interface ApiRequestInit extends Omit<RequestInit, 'body' | 'method'> {
  method?: string;
  json?: unknown;
  skipAuthEvent?: boolean;
}

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

function errorDetail(payload: unknown, status: number): string {
  if (payload !== null && typeof payload === 'object' && 'detail' in payload) {
    const detail = (payload as { detail?: unknown }).detail;
    if (typeof detail === 'string' && detail.trim()) {
      return detail;
    }
    if (Array.isArray(detail)) {
      // Pydantic validation errors can contain the submitted input. Only the
      // human-readable message is surfaced, never the input value.
      const messages = detail
        .map((item) => {
          if (item !== null && typeof item === 'object' && 'msg' in item) {
            const message = (item as { msg?: unknown }).msg;
            return typeof message === 'string' ? message : '';
          }
          return '';
        })
        .filter((message) => message.length > 0);
      if (messages.length > 0) {
        return messages.join('; ');
      }
    }
  }
  if (status === 401) return 'Authentication required';
  if (status === 403) return 'Permission denied';
  if (status === 404) return 'Not found';
  return `Request failed (HTTP ${status})`;
}

export async function apiFetch<T>(path: string, init: ApiRequestInit = {}): Promise<T> {
  const { json, skipAuthEvent = false, headers: initialHeaders, method: rawMethod, ...rest } = init;
  const method = (rawMethod ?? 'GET').toUpperCase();
  const headers = new Headers(initialHeaders);
  headers.set('Accept', 'application/json');

  let body: BodyInit | undefined;
  if (json !== undefined) {
    headers.set('Content-Type', 'application/json');
    body = JSON.stringify(json);
  }
  if (!SAFE_METHODS.has(method) && csrfToken !== null) {
    headers.set('X-CSRF-Token', csrfToken);
  }

  const response = await fetch(path, {
    ...rest,
    method,
    headers,
    body,
    credentials: 'same-origin',
  });

  if (!response.ok) {
    const payload: unknown = await response.json().catch(() => null);
    if (response.status === 401 && !skipAuthEvent && typeof window !== 'undefined') {
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    }
    throw new ApiError(response.status, errorDetail(payload, response.status));
  }

  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

type RequestOptions = Omit<ApiRequestInit, 'method' | 'json'>;

export const api = {
  get<T>(path: string, init?: RequestOptions): Promise<T> {
    return apiFetch<T>(path, { ...init, method: 'GET' });
  },
  post<T>(path: string, json?: unknown, init?: RequestOptions): Promise<T> {
    return apiFetch<T>(path, { ...init, method: 'POST', json });
  },
  patch<T>(path: string, json?: unknown, init?: RequestOptions): Promise<T> {
    return apiFetch<T>(path, { ...init, method: 'PATCH', json });
  },
  delete<T>(path: string, init?: RequestOptions): Promise<T> {
    return apiFetch<T>(path, { ...init, method: 'DELETE' });
  },
};

export async function fetchCsrfToken(): Promise<string> {
  const result = await apiFetch<CsrfResponse>('/api/v1/auth/csrf', {
    method: 'GET',
    skipAuthEvent: true,
  });
  setCsrfToken(result.csrf_token);
  return result.csrf_token;
}
