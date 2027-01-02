import { describe, expect, it, vi } from 'vitest';
import { api, ApiError, apiFetch, setCsrfToken } from './client';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('apiFetch', () => {
  it('adds the CSRF header to mutations but not safe requests', async () => {
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(jsonResponse({ ok: true })));
    vi.stubGlobal('fetch', fetchMock);
    setCsrfToken('csrf-in-memory');

    await api.get('/api/v1/me');
    await api.post('/api/v1/example', { value: 1 });

    const getHeaders = fetchMock.mock.calls[0]?.[1]?.headers as Headers;
    const postHeaders = fetchMock.mock.calls[1]?.[1]?.headers as Headers;
    expect(getHeaders.has('X-CSRF-Token')).toBe(false);
    expect(postHeaders.get('X-CSRF-Token')).toBe('csrf-in-memory');
    expect(postHeaders.get('Content-Type')).toBe('application/json');
    expect(fetchMock.mock.calls[1]?.[1]?.credentials).toBe('same-origin');
  });

  it('returns undefined for 204 responses', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(new Response(null, { status: 204 })),
    );
    await expect(apiFetch<void>('/api/v1/auth/logout', { method: 'POST' })).resolves.toBeUndefined();
  });

  it('surfaces validation messages without echoing submitted input', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          {
            detail: [
              {
                loc: ['body', 'token'],
                msg: 'Field required',
                input: 'do-not-echo-this-secret',
              },
            ],
          },
          422,
        ),
      ),
    );

    const error = await apiFetch('/api/v1/auth/session', {
      method: 'POST',
      json: { token: 'do-not-echo-this-secret' },
    }).catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(422);
    expect((error as ApiError).detail).toBe('Field required');
    expect((error as ApiError).message).not.toContain('do-not-echo-this-secret');
  });

  it('emits an unauthorized event for session expiry except during bootstrap', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(() => Promise.resolve(jsonResponse({ detail: 'expired' }, 401))),
    );
    const listener = vi.fn();
    window.addEventListener('aida:unauthorized', listener);

    await expect(apiFetch('/api/v1/me', { skipAuthEvent: true })).rejects.toBeInstanceOf(ApiError);
    expect(listener).not.toHaveBeenCalled();

    await expect(apiFetch('/api/v1/me')).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener('aida:unauthorized', listener);
  });
});
