import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  request,
  ApiError,
  ApiConfigError,
  DEFAULT_API_TIMEOUT_MS,
  DEFAULT_IMPORT_TIMEOUT_MS,
  MIN_REQUEST_TIMEOUT_MS,
  MAX_REQUEST_TIMEOUT_MS,
  resolveFrontendTimeoutConfig,
  parseTimeoutMs,
  isAbortError,
} from '../api/client';
import { validateImportFiles, importWorkspaceData } from '../api/importData';

describe('HTTP API Client', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
    globalThis.fetch = originalFetch;
  });

  // --- Preserved baseline tests ---

  it('serializes query parameters correctly', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ data: 'ok' }),
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    await request('/api/v1/test', undefined, {
      limit: 50,
      offset: 0,
      protocol: 'TCP',
      empty: null,
      undef: undefined,
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const calledUrl = fetchMock.mock.calls[0][0];
    expect(calledUrl).toContain('/api/v1/test?limit=50&offset=0&protocol=TCP');
    expect(calledUrl).not.toContain('empty');
    expect(calledUrl).not.toContain('undef');
  });

  it('handles 404 error with string detail', async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 404,
      statusText: 'Not Found',
      json: () => Promise.resolve({ detail: "IP address '10.0.0.99' not found in graph" }),
    }) as unknown as typeof fetch;

    await expect(request('/api/v1/network/ips/10.0.0.99')).rejects.toThrow(ApiError);
    try {
      await request('/api/v1/network/ips/10.0.0.99');
    } catch (err) {
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(404);
      expect(apiErr.kind).toBe('HTTP');
      expect(apiErr.detail).toBe("IP address '10.0.0.99' not found in graph");
    }
  });

  it('handles 422 error with array of validation details', async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 422,
      statusText: 'Unprocessable Entity',
      json: () =>
        Promise.resolve({
          detail: [
            { msg: 'Invalid IP address format', loc: ['query', 'source_ip'] },
            { msg: 'Limit must be <= 200', loc: ['query', 'limit'] },
          ],
        }),
    }) as unknown as typeof fetch;

    try {
      await request('/api/v1/network/communications');
      expect.unreachable('Should have thrown ApiError');
    } catch (err) {
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(422);
      expect(apiErr.kind).toBe('HTTP');
      expect(apiErr.detail).toContain('Invalid IP address format');
      expect(apiErr.detail).toContain('Limit must be <= 200');
    }
  });

  it('handles 503 service unavailable error without crashing', async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 503,
      statusText: 'Service Unavailable',
      json: () => Promise.resolve({ detail: 'Database unavailable' }),
    }) as unknown as typeof fetch;

    try {
      await request('/ready');
      expect.unreachable('Should have thrown ApiError');
    } catch (err) {
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(503);
      expect(apiErr.kind).toBe('HTTP');
      expect(apiErr.detail).toBe('Database unavailable');
    }
  });

  it('handles network failure gracefully', async () => {
    globalThis.fetch = vi.fn().mockRejectedValue(new Error('Failed to fetch'));

    try {
      await request('/health');
      expect.unreachable('Should have thrown ApiError');
    } catch (err) {
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(0);
      expect(apiErr.kind).toBe('NETWORK');
      expect(apiErr.isNetworkError).toBe(true);
      expect(apiErr.message).toContain('Could not connect to server');
    }
  });

  // --- Section 15A: Timeout Configuration ---

  describe('Timeout configuration validation', () => {
    it('preserves defaults when environment variables are absent', () => {
      const cfg = resolveFrontendTimeoutConfig({});
      expect(cfg.apiTimeoutMs).toBe(DEFAULT_API_TIMEOUT_MS);
      expect(cfg.apiTimeoutMs).toBe(30000);
      expect(cfg.importTimeoutMs).toBe(DEFAULT_IMPORT_TIMEOUT_MS);
      expect(cfg.importTimeoutMs).toBe(120000);
    });

    it('accepts valid explicit integer timeout values within supported range', () => {
      const cfg = resolveFrontendTimeoutConfig({
        VITE_API_TIMEOUT_MS: '15000',
        VITE_IMPORT_TIMEOUT_MS: '180000',
      });
      expect(cfg.apiTimeoutMs).toBe(15000);
      expect(cfg.importTimeoutMs).toBe(180000);
      expect(parseTimeoutMs(String(MIN_REQUEST_TIMEOUT_MS), 'TEST', 30000)).toBe(
        MIN_REQUEST_TIMEOUT_MS
      );
      expect(parseTimeoutMs(String(MAX_REQUEST_TIMEOUT_MS), 'TEST', 30000)).toBe(
        MAX_REQUEST_TIMEOUT_MS
      );
    });

    it.each([
      ['empty string', ''],
      ['whitespace string', '   '],
      ['padded digits', ' 30000 '],
      ['zero string', '0'],
      ['negative string', '-1000'],
      ['leading zero', '030000'],
      ['decimal string', '30000.5'],
      ['scientific notation', '3e4'],
      ['non-numeric string', 'abc'],
      ['NaN string', 'NaN'],
      ['Infinity string', 'Infinity'],
      ['NaN number', Number.NaN],
      ['Infinity number', Number.POSITIVE_INFINITY],
      ['-Infinity number', Number.NEGATIVE_INFINITY],
      ['zero number', 0],
      ['negative number', -500],
      ['float number', 1500.5],
      ['below minimum range', MIN_REQUEST_TIMEOUT_MS - 1],
      ['above maximum range', MAX_REQUEST_TIMEOUT_MS + 1],
      ['32-bit timer overflow', 2147483648],
      ['huge numeric overflow string', '99999999999999999999999'],
      ['null value', null],
    ])('rejects invalid timeout configuration (%s)', (_label, invalidVal) => {
      expect(() =>
        resolveFrontendTimeoutConfig({ VITE_API_TIMEOUT_MS: invalidVal })
      ).toThrow(ApiConfigError);
    });

    it('rejects invalid per-request timeoutMs overrides before calling fetch', async () => {
      const fetchMock = vi.fn();
      globalThis.fetch = fetchMock as unknown as typeof fetch;

      await expect(request('/health', { timeoutMs: 0 })).rejects.toThrow(ApiConfigError);
      await expect(request('/health', { timeoutMs: -100 })).rejects.toThrow(ApiConfigError);
      await expect(request('/health', { timeoutMs: Number.NaN })).rejects.toThrow(ApiConfigError);
      await expect(request('/health', { timeoutMs: 2_147_483_648 })).rejects.toThrow(ApiConfigError);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  });

  // --- Section 15B: Request Success & Cleanup ---

  describe('Request success and cleanup', () => {
    it('parses real Response JSON, supports 204 empty responses, and cleans up timers and caller listeners', async () => {
      vi.useFakeTimers();

      const caller = new AbortController();
      const removeListenerSpy = vi.spyOn(caller.signal, 'removeEventListener');

      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response(JSON.stringify({ status: 'ok' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      ) as unknown as typeof fetch;

      const data = await request<{ status: string }>('/health', {
        signal: caller.signal,
        timeoutMs: 5000,
      });
      expect(data).toEqual({ status: 'ok' });
      expect(vi.getTimerCount()).toBe(0);
      expect(removeListenerSpy).toHaveBeenCalledWith('abort', expect.any(Function));

      // 204 No Content returns undefined cleanly
      globalThis.fetch = vi.fn().mockResolvedValueOnce({
        ok: true,
        status: 204,
      }) as unknown as typeof fetch;
      const emptyResult = await request<void>('/api/v1/empty');
      expect(emptyResult).toBeUndefined();
      expect(vi.getTimerCount()).toBe(0);
    });

    it('preserves existing HTTP method, custom headers, and credentials without losing Accept', async () => {
      const fetchMock = vi.fn().mockResolvedValue({
        ok: true,
        json: () => Promise.resolve({ ok: true }),
      });
      globalThis.fetch = fetchMock as unknown as typeof fetch;

      await request('/api/v1/example', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-Custom': 'yes' },
      });

      const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('POST');
      expect(init.credentials).toBe('same-origin');
      expect((init.headers as Record<string, string>)['Accept']).toBe('application/json');
      expect((init.headers as Record<string, string>)['X-Custom']).toBe('yes');
    });
  });

  // --- Section 15C: Timeout Behavior ---

  describe('Client-side request deadline (headers + response body)', () => {
    it('aborts request when deadline expires before response headers without mutating caller signal', async () => {
      vi.useFakeTimers();
      const caller = new AbortController();
      let seenSignal: AbortSignal | null | undefined;

      globalThis.fetch = vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
        seenSignal = init?.signal;
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }) as unknown as typeof fetch;

      const pending = request('/api/v1/slow', { signal: caller.signal, timeoutMs: 2500 });
      const assertion = expect(pending).rejects.toMatchObject({
        name: 'ApiError',
        status: 0,
        kind: 'TIMEOUT',
        isTimeout: true,
        isAborted: false,
        timeoutMs: 2500,
      });

      await vi.advanceTimersByTimeAsync(2500);
      await assertion;

      expect(seenSignal?.aborted).toBe(true);
      // Caller signal MUST remain untouched on internal timeout
      expect(caller.signal.aborted).toBe(false);
      expect(vi.getTimerCount()).toBe(0);
    });

    it('enforces deadline during stalled response body consumption (text/json)', async () => {
      vi.useFakeTimers();
      const caller = new AbortController();

      globalThis.fetch = vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        text: () => new Promise<string>(() => {}), // headers arrived, body stalls forever
      }) as unknown as typeof fetch;

      const pending = request('/api/v1/stalled-body', { signal: caller.signal, timeoutMs: 1000 });
      const assertion = expect(pending).rejects.toMatchObject({
        name: 'ApiError',
        status: 0,
        kind: 'TIMEOUT',
        isTimeout: true,
        timeoutMs: 1000,
      });

      // Advance halfway: still pending
      await vi.advanceTimersByTimeAsync(500);
      expect(caller.signal.aborted).toBe(false);

      // Advance past deadline: body read aborted and classified as TIMEOUT
      await vi.advanceTimersByTimeAsync(500);
      await assertion;
      expect(caller.signal.aborted).toBe(false);
      expect(vi.getTimerCount()).toBe(0);
    });

    it('does not fire a late timeout error after a request succeeds', async () => {
      vi.useFakeTimers();
      globalThis.fetch = vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        text: () => Promise.resolve(JSON.stringify({ ok: true })),
      }) as unknown as typeof fetch;

      const result = await request<{ ok: boolean }>('/health', { timeoutMs: 500 });
      expect(result).toEqual({ ok: true });
      expect(vi.getTimerCount()).toBe(0);

      // Advancing well past original deadline triggers nothing
      await vi.advanceTimersByTimeAsync(5000);
      expect(vi.getTimerCount()).toBe(0);
    });
  });

  // --- Section 15D: Caller Cancellation ---

  describe('Caller AbortSignal composition and cancellation', () => {
    it('short-circuits without calling fetch when caller signal is already aborted', async () => {
      vi.useFakeTimers();
      const caller = new AbortController();
      caller.abort();

      const fetchMock = vi.fn();
      globalThis.fetch = fetchMock as unknown as typeof fetch;

      try {
        await request('/api/v1/test', { signal: caller.signal, timeoutMs: 5000 });
        expect.unreachable('Should have thrown ApiError(ABORTED)');
      } catch (err) {
        const apiErr = err as ApiError;
        expect(apiErr).toBeInstanceOf(ApiError);
        expect(apiErr.kind).toBe('ABORTED');
        expect(apiErr.isAborted).toBe(true);
        expect(apiErr.isTimeout).toBe(false);
        expect(isAbortError(apiErr)).toBe(true);
      }

      expect(fetchMock).not.toHaveBeenCalled();
      expect(vi.getTimerCount()).toBe(0);
    });

    it('classifies caller abort during fetch as ABORTED (never TIMEOUT) and cleans up timers/listeners', async () => {
      vi.useFakeTimers();
      const caller = new AbortController();
      const removeListenerSpy = vi.spyOn(caller.signal, 'removeEventListener');
      let seenSignal: AbortSignal | null | undefined;

      globalThis.fetch = vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
        seenSignal = init?.signal;
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }) as unknown as typeof fetch;

      const pending = request('/api/v1/cancel-me', { signal: caller.signal, timeoutMs: 5000 });
      const assertion = expect(pending).rejects.toMatchObject({
        name: 'ApiError',
        kind: 'ABORTED',
        isAborted: true,
        isTimeout: false,
      });

      caller.abort();
      await assertion;
      expect(seenSignal?.aborted).toBe(true);
      expect(vi.getTimerCount()).toBe(0);
      expect(removeListenerSpy).toHaveBeenCalledWith('abort', expect.any(Function));
    });

    it('classifies caller abort during response body consumption as ABORTED', async () => {
      vi.useFakeTimers();
      const caller = new AbortController();

      globalThis.fetch = vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        text: () => new Promise<string>(() => {}),
      }) as unknown as typeof fetch;

      const pending = request('/api/v1/body-cancel', { signal: caller.signal, timeoutMs: 5000 });
      // Allow fetch promise microtask to enter response.text()
      await Promise.resolve();
      await Promise.resolve();

      caller.abort();
      await expect(pending).rejects.toMatchObject({
        name: 'ApiError',
        kind: 'ABORTED',
        isAborted: true,
        isTimeout: false,
      });
      expect(vi.getTimerCount()).toBe(0);
    });

    it('preserves deterministic first-cause semantics when caller abort and timeout occur close together', async () => {
      vi.useFakeTimers();

      // Case 1: Caller aborts BEFORE timer fires -> remains ABORTED even if timer advances
      const caller1 = new AbortController();
      globalThis.fetch = vi.fn().mockImplementation(() => new Promise(() => {})) as unknown as typeof fetch;

      const p1 = request('/api/v1/race-1', { signal: caller1.signal, timeoutMs: 1000 });
      const assert1 = expect(p1).rejects.toMatchObject({ kind: 'ABORTED', isTimeout: false });
      caller1.abort();
      await vi.advanceTimersByTimeAsync(2000);
      await assert1;

      // Case 2: Timeout fires BEFORE caller aborts -> remains TIMEOUT
      const caller2 = new AbortController();
      const p2 = request('/api/v1/race-2', { signal: caller2.signal, timeoutMs: 1000 });
      const assert2 = expect(p2).rejects.toMatchObject({ kind: 'TIMEOUT', isAborted: false });
      await vi.advanceTimersByTimeAsync(1000);
      caller2.abort();
      await assert2;
    });
  });

  // --- Section 15E: Error Classification & Sanitization ---

  describe('Error classification and payload sanitization', () => {
    it.each([
      [403, { detail: 'Cross-origin import request rejected by server origin policy.' }, 'Cross-origin import request rejected by server origin policy.'],
      [409, { detail: { code: 'AMBIGUOUS_ENDPOINT', message: "Multiple IP endpoints match '10.0.0.5' across domains: 'branch', 'corp'." } }, "Multiple IP endpoints match '10.0.0.5' across domains: 'branch', 'corp'."],
      [413, { detail: 'File size exceeds allowable limit.' }, 'File size exceeds allowable limit.'],
      [422, { detail: 'Invalid routing_domain_id' }, 'Invalid routing_domain_id'],
      [503, { detail: 'Database service temporarily busy or unavailable' }, 'Database service temporarily busy or unavailable'],
      [503, { detail: 'Database authentication failure' }, 'Database authentication failure'],
      [504, { detail: 'Database query timed out' }, 'Database query timed out'],
      [500, { detail: 'Internal server error' }, 'Internal server error'],
    ])('classifies HTTP %s JSON error responses accurately', async (status, body, expectedDetail) => {
      globalThis.fetch = vi.fn().mockResolvedValue(
        new Response(JSON.stringify(body), {
          status,
          headers: { 'Content-Type': 'application/json' },
        })
      ) as unknown as typeof fetch;

      await expect(request('/api/v1/test')).rejects.toMatchObject({
        name: 'ApiError',
        status,
        kind: 'HTTP',
        detail: expectedDetail,
        isJsonDetail: true,
      });
    });

    it('sanitizes HTML proxy errors, empty error bodies, plain-text errors, and sensitive leakage (Cypher, Bolt URIs, tracebacks, credentials)', async () => {
      // 504 HTML proxy error
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response('<html><body><h1>504 Gateway Time-out</h1><p>nginx/1.25</p></body></html>', {
          status: 504,
          headers: { 'Content-Type': 'text/html' },
        })
      ) as unknown as typeof fetch;
      try {
        await request('/api/v1/alert-events');
        expect.unreachable('Expected 504 ApiError');
      } catch (err) {
        const apiErr = err as ApiError;
        expect(apiErr.status).toBe(504);
        expect(apiErr.detail).not.toContain('<html>');
        expect(apiErr.detail).not.toContain('nginx');
        expect(apiErr.isJsonDetail).toBe(false);
      }

      // 503 empty proxy error body
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response('', { status: 503 })
      ) as unknown as typeof fetch;
      await expect(request('/api/v1/alert-events')).rejects.toMatchObject({
        status: 503,
        kind: 'HTTP',
        detail: 'Database or backend service is currently unavailable.',
        isJsonDetail: false,
      });

      // 503 leaking Bolt URI / password / Cypher in JSON detail -> stripped!
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            detail: 'Failed bolt://neo4j:supersecret@10.0.0.9:7687 MATCH (n) DETACH DELETE n',
          }),
          { status: 503, headers: { 'Content-Type': 'application/json' } }
        )
      ) as unknown as typeof fetch;
      try {
        await request('/api/v1/alert-events');
        expect.unreachable('Expected 503 ApiError');
      } catch (err) {
        const apiErr = err as ApiError;
        expect(apiErr.detail).not.toContain('bolt://');
        expect(apiErr.detail).not.toContain('supersecret');
        expect(apiErr.detail).not.toContain('MATCH');
        expect(apiErr.detail).toBe('Database or backend service is currently unavailable.');
      }

      // 500 leaking Python traceback -> stripped to generic Internal server error
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            detail: 'Traceback (most recent call last): File "app.py", line 42 RuntimeError: secret',
          }),
          { status: 500, headers: { 'Content-Type': 'application/json' } }
        )
      ) as unknown as typeof fetch;
      await expect(request('/api/v1/alert-events')).rejects.toMatchObject({
        status: 500,
        detail: 'Internal server error',
      });

      // 422 containing injected HTML/script tag -> sanitized to fallback
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: '<script>alert(1)</script>' }), {
          status: 422,
          headers: { 'Content-Type': 'application/json' },
        })
      ) as unknown as typeof fetch;
      try {
        await request('/api/v1/alert-events');
        expect.unreachable('Expected 422 ApiError');
      } catch (err) {
        const apiErr = err as ApiError;
        expect(apiErr.status).toBe(422);
        expect(apiErr.detail).not.toContain('<script>');
      }
    });

    it('classifies invalid JSON, HTML 200 responses, and empty 200 bodies as INVALID_RESPONSE', async () => {
      // Malformed JSON on HTTP 200
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response('{not-valid-json', { status: 200 })
      ) as unknown as typeof fetch;
      await expect(request('/api/v1/alert-events')).rejects.toMatchObject({
        kind: 'INVALID_RESPONSE',
        isInvalidResponse: true,
      });

      // Proxy HTML page returned with HTTP 200
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response('<!DOCTYPE html><html><body>Login</body></html>', {
          status: 200,
          headers: { 'Content-Type': 'text/html' },
        })
      ) as unknown as typeof fetch;
      try {
        await request('/api/v1/alert-events');
        expect.unreachable('Expected INVALID_RESPONSE');
      } catch (err) {
        const apiErr = err as ApiError;
        expect(apiErr.kind).toBe('INVALID_RESPONSE');
        expect(apiErr.message).not.toContain('<!DOCTYPE');
      }

      // Empty body on HTTP 200
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response('', { status: 200 })
      ) as unknown as typeof fetch;
      await expect(request('/api/v1/alert-events')).rejects.toMatchObject({
        kind: 'INVALID_RESPONSE',
      });
    });

    it('classifies response body stream failures as NETWORK and does not swallow programming errors', async () => {
      // Stream read failure -> NETWORK
      globalThis.fetch = vi.fn().mockResolvedValueOnce({
        ok: true,
        status: 200,
        text: () => Promise.reject(new TypeError('terminated')),
      }) as unknown as typeof fetch;
      await expect(request('/api/v1/stream')).rejects.toMatchObject({
        kind: 'NETWORK',
        isNetworkError: true,
      });

      // Programming error inside fetch/body (e.g. ReferenceError) is NOT swallowed into ApiError
      globalThis.fetch = vi.fn().mockRejectedValueOnce(
        new ReferenceError('internal bug')
      ) as unknown as typeof fetch;
      await expect(request('/api/v1/bug')).rejects.toBeInstanceOf(ReferenceError);
    });
  });

  // --- Section 15F: Upload Compatibility & Distinct Upload Timeout ---

  describe('Upload and import API timeout and FormData contract', () => {
    it('uses VITE_IMPORT_TIMEOUT_MS (120s default) for validate & import without breaking multipart boundary or auto-retrying', async () => {
      vi.useFakeTimers();
      const fetchMock = vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      });
      globalThis.fetch = fetchMock as unknown as typeof fetch;

      const trafficFile = new File(['mock tsv'], 'traffic.tsv');

      // Validate survives past standard 30s timeout and times out at 120s
      const valPromise = validateImportFiles({ trafficFile });
      const valAssertion = expect(valPromise).rejects.toMatchObject({
        kind: 'TIMEOUT',
        timeoutMs: DEFAULT_IMPORT_TIMEOUT_MS,
      });

      await vi.advanceTimersByTimeAsync(DEFAULT_API_TIMEOUT_MS + 5000);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [valUrl, valInit] = fetchMock.mock.calls[0] as [string, RequestInit];
      expect(valUrl).toBe('/api/v1/import/validate');
      expect(valInit.method).toBe('POST');
      expect(valInit.body).toBeInstanceOf(FormData);
      expect((valInit.headers as Record<string, string>)['Content-Type']).toBeUndefined();

      await vi.advanceTimersByTimeAsync(DEFAULT_IMPORT_TIMEOUT_MS - DEFAULT_API_TIMEOUT_MS);
      await valAssertion;
      // Strictly 1 call: zero automatic retries
      expect(fetchMock).toHaveBeenCalledTimes(1);

      // Destructive import also uses 120s deadline, preserves FormData, never auto-retries
      const impPromise = importWorkspaceData({ trafficFile });
      const impAssertion = expect(impPromise).rejects.toMatchObject({
        kind: 'TIMEOUT',
        timeoutMs: DEFAULT_IMPORT_TIMEOUT_MS,
      });

      await vi.advanceTimersByTimeAsync(DEFAULT_IMPORT_TIMEOUT_MS);
      await impAssertion;
      expect(fetchMock).toHaveBeenCalledTimes(2);
      const [impUrl, impInit] = fetchMock.mock.calls[1] as [string, RequestInit];
      expect(impUrl).toBe('/api/v1/import');
      expect(impInit.method).toBe('POST');
      expect(impInit.body).toBeInstanceOf(FormData);
      expect((impInit.headers as Record<string, string>)['Content-Type']).toBeUndefined();
    });
  });
});
