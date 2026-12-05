/**
 * Centralized HTTP client wrapper using native fetch with configurable
 * client-side request deadlines, safe AbortController composition,
 * typed error classification, and response error sanitization.
 */

export const DEFAULT_API_TIMEOUT_MS = 30_000;
export const DEFAULT_IMPORT_TIMEOUT_MS = 120_000;

/** Minimum supported request deadline (ms). Rejects 0/sub-100ms misconfigurations. */
export const MIN_REQUEST_TIMEOUT_MS = 100;

/**
 * Maximum supported request deadline (1 hour in ms).
 * Strictly below the signed 32-bit browser timer overflow limit (2,147,483,647 ms).
 */
export const MAX_REQUEST_TIMEOUT_MS = 3_600_000;
export const MAX_BROWSER_TIMER_DELAY_MS = 2_147_483_647;

const STRICT_POSITIVE_INT_RE = /^[1-9]\d*$/;
const MAX_SAFE_DETAIL_LENGTH = 300;

export type ApiErrorKind = 'TIMEOUT' | 'ABORTED' | 'NETWORK' | 'HTTP' | 'INVALID_RESPONSE';

export interface FrontendTimeoutConfig {
  readonly apiTimeoutMs: number;
  readonly importTimeoutMs: number;
}

export interface ApiErrorOptions {
  kind?: ApiErrorKind;
  timeoutMs?: number;
  isJsonDetail?: boolean;
  cause?: unknown;
}

export interface ApiRequestOptions extends RequestInit {
  /** Optional per-request client deadline override in positive integer milliseconds. */
  timeoutMs?: number;
}

export class ApiConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ApiConfigError';
  }
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly detail: string;
  public readonly kind: ApiErrorKind;
  public readonly timeoutMs?: number;
  public readonly isJsonDetail: boolean;

  constructor(
    status: number,
    detail: string,
    message?: string,
    options?: ApiErrorOptions
  ) {
    super(message || detail || `API Error: HTTP ${status}`, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
    this.kind = options?.kind ?? (status > 0 ? 'HTTP' : 'NETWORK');
    this.timeoutMs = options?.timeoutMs;
    this.isJsonDetail = options?.isJsonDetail ?? false;
  }

  public get isTimeout(): boolean {
    return this.kind === 'TIMEOUT';
  }

  public get isAborted(): boolean {
    return this.kind === 'ABORTED';
  }

  public get isNetworkError(): boolean {
    return this.kind === 'NETWORK';
  }

  public get isInvalidResponse(): boolean {
    return this.kind === 'INVALID_RESPONSE';
  }
}

export function isApiError(err: unknown): err is ApiError {
  return err instanceof ApiError;
}

/**
 * Returns true ONLY for caller-initiated cancellation (never for client timeout).
 */
export function isAbortError(err: unknown): boolean {
  if (err instanceof ApiError) {
    return err.kind === 'ABORTED';
  }
  return err instanceof Error && err.name === 'AbortError';
}

export function formatTimeoutDuration(timeoutMs: number): string {
  if (timeoutMs >= 1000 && timeoutMs % 1000 === 0) {
    return `${timeoutMs / 1000}s`;
  }
  if (timeoutMs >= 1000) {
    return `${(timeoutMs / 1000).toFixed(1)}s`;
  }
  return `${timeoutMs}ms`;
}

/**
 * Strictly validate a positive finite integer timeout value in milliseconds.
 * Rejects empty strings, whitespace, decimals, scientific notation, signs,
 * leading zeros, zero/negative values, NaN, Infinity, overflow, and values
 * outside [MIN_REQUEST_TIMEOUT_MS, MAX_REQUEST_TIMEOUT_MS].
 */
export function parseTimeoutMs(
  rawValue: unknown,
  configName: string,
  defaultMs: number
): number {
  if (rawValue === undefined) {
    return defaultMs;
  }

  let parsed: number;

  if (typeof rawValue === 'number') {
    if (!Number.isFinite(rawValue) || !Number.isInteger(rawValue) || !Number.isSafeInteger(rawValue)) {
      throw new ApiConfigError(
        `Invalid ${configName}: must be a positive finite integer in milliseconds (${MIN_REQUEST_TIMEOUT_MS}..${MAX_REQUEST_TIMEOUT_MS}).`
      );
    }
    parsed = rawValue;
  } else if (typeof rawValue === 'string') {
    if (!STRICT_POSITIVE_INT_RE.test(rawValue)) {
      throw new ApiConfigError(
        `Invalid ${configName}: must be a base-10 positive integer in milliseconds (${MIN_REQUEST_TIMEOUT_MS}..${MAX_REQUEST_TIMEOUT_MS}).`
      );
    }
    if (rawValue.length > 15) {
      throw new ApiConfigError(
        `Invalid ${configName}: value overflows supported timeout range (${MIN_REQUEST_TIMEOUT_MS}..${MAX_REQUEST_TIMEOUT_MS} ms).`
      );
    }
    parsed = Number(rawValue);
    if (!Number.isSafeInteger(parsed)) {
      throw new ApiConfigError(
        `Invalid ${configName}: value overflows supported timeout range (${MIN_REQUEST_TIMEOUT_MS}..${MAX_REQUEST_TIMEOUT_MS} ms).`
      );
    }
  } else {
    throw new ApiConfigError(
      `Invalid ${configName}: expected a positive integer in milliseconds (${MIN_REQUEST_TIMEOUT_MS}..${MAX_REQUEST_TIMEOUT_MS}).`
    );
  }

  if (
    parsed < MIN_REQUEST_TIMEOUT_MS ||
    parsed > MAX_REQUEST_TIMEOUT_MS ||
    parsed > MAX_BROWSER_TIMER_DELAY_MS
  ) {
    throw new ApiConfigError(
      `Invalid ${configName}: ${parsed}ms is outside the supported range (${MIN_REQUEST_TIMEOUT_MS}..${MAX_REQUEST_TIMEOUT_MS} ms).`
    );
  }

  return parsed;
}

export function validateRequestTimeoutOverride(timeoutMs: number): number {
  return parseTimeoutMs(timeoutMs, 'timeoutMs', DEFAULT_API_TIMEOUT_MS);
}

/**
 * Resolve and validate frontend timeout configuration from Vite build-time env values.
 * Fails fast on invalid values rather than silently disabling request deadlines.
 */
export function resolveFrontendTimeoutConfig(
  env: Partial<Record<'VITE_API_TIMEOUT_MS' | 'VITE_IMPORT_TIMEOUT_MS', unknown>> = {}
): FrontendTimeoutConfig {
  const apiTimeoutMs = parseTimeoutMs(
    env.VITE_API_TIMEOUT_MS,
    'VITE_API_TIMEOUT_MS',
    DEFAULT_API_TIMEOUT_MS
  );
  const importTimeoutMs = parseTimeoutMs(
    env.VITE_IMPORT_TIMEOUT_MS,
    'VITE_IMPORT_TIMEOUT_MS',
    DEFAULT_IMPORT_TIMEOUT_MS
  );
  return Object.freeze({ apiTimeoutMs, importTimeoutMs });
}

const RESOLVED_TIMEOUT_CONFIG: FrontendTimeoutConfig = resolveFrontendTimeoutConfig({
  VITE_API_TIMEOUT_MS: import.meta.env.VITE_API_TIMEOUT_MS,
  VITE_IMPORT_TIMEOUT_MS: import.meta.env.VITE_IMPORT_TIMEOUT_MS,
});

export function getFrontendTimeoutConfig(): FrontendTimeoutConfig {
  return RESOLVED_TIMEOUT_CONFIG;
}

const BASE_URL = import.meta.env.VITE_API_BASE_URL || '';

// Safe documented backend messages allowed verbatim for HTTP 503 and 504.
const SAFE_503_DETAILS = new Set<string>([
  'database service unavailable',
  'database unavailable',
  'database service temporarily busy or unavailable',
  'database authentication failure',
]);

const SAFE_504_DETAILS = new Set<string>([
  'database query timed out',
]);

// Patterns indicating sensitive internals, stack traces, Cypher, credentials, or proxy HTML.
const UNSAFE_PUBLIC_DETAIL_PATTERNS: readonly RegExp[] = [
  /<!doctype/i,
  /<\s*\/?\s*[a-z!][^>]*>/i,
  /traceback\s*\(most recent call last\)/i,
  /\bfile\s+"[^"]+",\s+line\s+\d+/i,
  /\n\s*at\s+\S+\s*\(/,
  /\b(?:RuntimeError|ValueError|TypeError|KeyError|AttributeError|Neo4jError|ClientError|TransientError|ServiceUnavailable|AuthError|IncompleteCommit)\b\s*:/,
  /(?:bolt|neo4j)(?:\+s|\+ssc)?:\/\//i,
  /(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]/i,
  /\bauthorization\s*:/i,
  /\bbearer\s+\S+/i,
  /\b(?:OPTIONAL\s+)?(?:MATCH|MERGE)\s*\(/i,
  /\b(?:DETACH\s+DELETE|CREATE\s+(?:CONSTRAINT|INDEX)|UNWIND\s+\$)/i,
];

function hasDisallowedControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if ((code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function isSafePublicDetail(candidate: string): boolean {
  const trimmed = candidate.trim();
  if (!trimmed || trimmed.length > MAX_SAFE_DETAIL_LENGTH) {
    return false;
  }
  // Reject multi-line server dumps or tracebacks.
  if (trimmed.includes('\n') || trimmed.includes('\r') || hasDisallowedControlChars(trimmed)) {
    return false;
  }
  return !UNSAFE_PUBLIC_DETAIL_PATTERNS.some((pattern) => pattern.test(trimmed));
}

function defaultDetailForStatus(status: number): string {
  switch (status) {
    case 403:
      return 'Request forbidden by server configuration or origin policy.';
    case 404:
      return 'The requested resource was not found.';
    case 409:
      return 'Request conflicted with current server state or matched multiple ambiguous resources.';
    case 413:
      return 'Uploaded payload exceeds the server size limit.';
    case 422:
      return 'The server rejected the submitted request parameters or payload.';
    case 500:
      return 'Internal server error';
    case 503:
      return 'Database or backend service is currently unavailable.';
    case 504:
      return 'The request timed out at the server or upstream gateway.';
    default:
      if (status >= 500) {
        return `Upstream server error (HTTP ${status}).`;
      }
      return `Request could not be completed (HTTP ${status}).`;
  }
}

function sanitizeHttpErrorDetail(
  status: number,
  extractedDetail: string | null,
  fromValidJson: boolean
): string {
  const fallback = defaultDetailForStatus(status);
  if (!fromValidJson || !extractedDetail) {
    return fallback;
  }

  const trimmed = extractedDetail.trim();
  if (!trimmed || !isSafePublicDetail(trimmed)) {
    return fallback;
  }

  if (status === 500) {
    return 'Internal server error';
  }

  if (status === 503) {
    return SAFE_503_DETAILS.has(trimmed.toLowerCase()) ? trimmed : fallback;
  }

  if (status === 504) {
    return SAFE_504_DETAILS.has(trimmed.toLowerCase()) ? trimmed : fallback;
  }

  if (status >= 500) {
    return fallback;
  }

  return trimmed;
}

function extractDetailFromErrorJson(errorJson: unknown): string | null {
  if (!errorJson || typeof errorJson !== 'object') {
    return null;
  }
  const detail = (errorJson as { detail?: unknown }).detail;
  if (typeof detail === 'string') {
    return detail;
  }
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (item && typeof item === 'object' && typeof (item as { msg?: unknown }).msg === 'string') {
          return (item as { msg: string }).msg.trim();
        }
        return 'Validation error';
      })
      .filter((m) => m.length > 0);
    return messages.length > 0 ? messages.join(', ') : null;
  }
  if (detail && typeof detail === 'object') {
    const structuredMsg = (detail as { message?: unknown }).message;
    if (typeof structuredMsg === 'string') {
      return structuredMsg;
    }
  }
  return null;
}

function isLikelyProgrammingError(err: unknown): boolean {
  if (
    err instanceof ReferenceError ||
    err instanceof RangeError ||
    err instanceof EvalError ||
    err instanceof URIError
  ) {
    return true;
  }
  if (err instanceof TypeError) {
    const msg = err.message || '';
    return (
      msg.includes('is not a function') ||
      msg.includes('Cannot read properties') ||
      msg.includes('Cannot set properties') ||
      msg.includes('is not iterable') ||
      msg.includes('is not a constructor') ||
      msg.includes('Assignment to constant variable')
    );
  }
  return false;
}

function sanitizeTransportErrorMessage(err: unknown): string {
  if (err instanceof Error && err.message && isSafePublicDetail(err.message)) {
    return err.message.trim();
  }
  return 'Network failure';
}

function createTimeoutError(timeoutMs: number, cause?: unknown): ApiError {
  const duration = formatTimeoutDuration(timeoutMs);
  return new ApiError(
    0,
    `Request timed out after ${duration}`,
    `Request timed out after ${duration}. The server did not finish responding within the client wait limit.`,
    {
      kind: 'TIMEOUT',
      timeoutMs,
      cause,
    }
  );
}

function createAbortedError(cause?: unknown): ApiError {
  return new ApiError(0, 'Request cancelled', 'Request was cancelled.', {
    kind: 'ABORTED',
    cause,
  });
}

/**
 * Race an async operation against an AbortSignal so stalled promises (including
 * stalled response body consumption) settle immediately when cancelled or timed out,
 * without leaking listeners or causing unhandled rejections.
 */
function awaitWithAbort<R>(promise: Promise<R>, signal: AbortSignal): Promise<R> {
  if (signal.aborted) {
    // Prevent unhandled rejection if the underlying promise later rejects.
    promise.catch(() => undefined);
    return Promise.reject(new DOMException('Aborted', 'AbortError'));
  }

  return new Promise<R>((resolve, reject) => {
    const onAbort = () => {
      reject(new DOMException('Aborted', 'AbortError'));
    };

    signal.addEventListener('abort', onAbort, { once: true });

    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      }
    );
  });
}

async function readErrorJsonSafe(
  response: Response,
  signal: AbortSignal
): Promise<{ detail: string | null; fromValidJson: boolean }> {
  if (typeof response.text === 'function') {
    const rawText = await awaitWithAbort(response.text(), signal);
    const trimmed = rawText.trim();
    if (!trimmed) {
      return { detail: null, fromValidJson: false };
    }
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return {
        detail: extractDetailFromErrorJson(parsed),
        fromValidJson: true,
      };
    } catch {
      return { detail: null, fromValidJson: false };
    }
  }

  if (typeof response.json === 'function') {
    try {
      const parsed: unknown = await awaitWithAbort(response.json(), signal);
      return {
        detail: extractDetailFromErrorJson(parsed),
        fromValidJson: true,
      };
    } catch (err: unknown) {
      if (signal.aborted) {
        throw err;
      }
      return { detail: null, fromValidJson: false };
    }
  }

  return { detail: null, fromValidJson: false };
}

/**
 * Execute a deadline-bounded HTTP request through native fetch.
 *
 * Deadline coverage:
 * - Covers waiting for HTTP response headers AND reading the response body.
 * - Composes caller AbortSignal with an internal timeout AbortController without
 *   mutating the caller's signal on internal timeout.
 * - Note: synchronous JSON.parse() of an already-buffered body string cannot be
 *   preempted mid-call by a JavaScript timer.
 */
export async function request<T>(
  path: string,
  options?: ApiRequestOptions,
  params?: Record<string, string | number | boolean | null | undefined>
): Promise<T> {
  const effectiveTimeoutMs =
    options?.timeoutMs !== undefined
      ? validateRequestTimeoutOverride(options.timeoutMs)
      : RESOLVED_TIMEOUT_CONFIG.apiTimeoutMs;

  let url = `${BASE_URL}${path}`;

  if (params) {
    const searchParams = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value !== undefined && value !== null && value !== '') {
        searchParams.append(key, String(value));
      }
    }
    const qs = searchParams.toString();
    if (qs) {
      url += `${url.includes('?') ? '&' : '?'}${qs}`;
    }
  }

  const {
    timeoutMs: _omittedTimeoutMs,
    signal: callerSignal,
    ...fetchOptions
  } = options ?? {};

  // Caller already aborted before dispatch: avoid starting an unnecessary fetch.
  if (callerSignal?.aborted) {
    throw createAbortedError(callerSignal.reason);
  }

  const internalController = new AbortController();
  let terminalCause: 'aborted' | 'timeout' | null = null;

  const onCallerAbort = () => {
    if (terminalCause === null) {
      terminalCause = 'aborted';
    }
    if (!internalController.signal.aborted) {
      internalController.abort(callerSignal?.reason);
    }
  };

  if (callerSignal) {
    callerSignal.addEventListener('abort', onCallerAbort, { once: true });
  }

  const timeoutId = setTimeout(() => {
    if (terminalCause === null) {
      terminalCause = 'timeout';
      if (!internalController.signal.aborted) {
        internalController.abort();
      }
    }
  }, effectiveTimeoutMs);

  try {
    let response: Response;
    try {
      response = await awaitWithAbort(
        fetch(url, {
          ...fetchOptions,
          signal: internalController.signal,
          headers: {
            Accept: 'application/json',
            ...fetchOptions.headers,
          },
        }),
        internalController.signal
      );
    } catch (err: unknown) {
      if (terminalCause === 'aborted') {
        throw createAbortedError(err);
      }
      if (terminalCause === 'timeout') {
        throw createTimeoutError(effectiveTimeoutMs, err);
      }
      if (isLikelyProgrammingError(err)) {
        throw err;
      }
      const errorMsg = sanitizeTransportErrorMessage(err);
      throw new ApiError(0, errorMsg, `Could not connect to server: ${errorMsg}`, {
        kind: 'NETWORK',
        cause: err,
      });
    }

    if (!response || typeof response !== 'object') {
      throw new ApiError(
        0,
        'Unexpected empty fetch response',
        'The server returned an unexpected response.',
        { kind: 'INVALID_RESPONSE' }
      );
    }

    if (!response.ok) {
      let extractedDetail: string | null = null;
      let fromValidJson = false;
      try {
        const parsedError = await readErrorJsonSafe(response, internalController.signal);
        extractedDetail = parsedError.detail;
        fromValidJson = parsedError.fromValidJson;
      } catch (err: unknown) {
        if (terminalCause === 'aborted') {
          throw createAbortedError(err);
        }
        if (terminalCause === 'timeout') {
          throw createTimeoutError(effectiveTimeoutMs, err);
        }
        if (isLikelyProgrammingError(err)) {
          throw err;
        }
        // Non-readable or interrupted error body still yields a sanitized HTTP error.
      }

      if (terminalCause === 'aborted') {
        throw createAbortedError();
      }
      if (terminalCause === 'timeout') {
        throw createTimeoutError(effectiveTimeoutMs);
      }

      const safeDetail = sanitizeHttpErrorDetail(response.status, extractedDetail, fromValidJson);
      throw new ApiError(response.status, safeDetail, safeDetail, {
        kind: 'HTTP',
        isJsonDetail: fromValidJson,
      });
    }

    // Preserve empty success response semantics for 204/205 responses.
    if (response.status === 204 || response.status === 205) {
      return undefined as T;
    }

    if (typeof response.text === 'function') {
      let rawText: string;
      try {
        rawText = await awaitWithAbort(response.text(), internalController.signal);
      } catch (err: unknown) {
        if (terminalCause === 'aborted') {
          throw createAbortedError(err);
        }
        if (terminalCause === 'timeout') {
          throw createTimeoutError(effectiveTimeoutMs, err);
        }
        if (isLikelyProgrammingError(err)) {
          throw err;
        }
        throw new ApiError(
          0,
          'Response body transfer failed',
          'Connection interrupted while reading the server response.',
          { kind: 'NETWORK', cause: err }
        );
      }

      if (terminalCause === 'aborted') {
        throw createAbortedError();
      }
      if (terminalCause === 'timeout') {
        throw createTimeoutError(effectiveTimeoutMs);
      }

      const trimmed = rawText.trim();
      if (!trimmed) {
        throw new ApiError(
          response.status || 0,
          'Empty response body',
          'The server returned an empty response where JSON was expected.',
          { kind: 'INVALID_RESPONSE' }
        );
      }

      try {
        return JSON.parse(trimmed) as T;
      } catch (err: unknown) {
        throw new ApiError(
          response.status || 0,
          'Malformed JSON response',
          'The server returned a malformed or unexpected non-JSON response.',
          { kind: 'INVALID_RESPONSE', cause: err }
        );
      }
    }

    if (typeof response.json === 'function') {
      try {
        const parsed = (await awaitWithAbort(response.json(), internalController.signal)) as T;
        if (terminalCause === 'aborted') {
          throw createAbortedError();
        }
        if (terminalCause === 'timeout') {
          throw createTimeoutError(effectiveTimeoutMs);
        }
        return parsed;
      } catch (err: unknown) {
        if (err instanceof ApiError) {
          throw err;
        }
        if (terminalCause === 'aborted') {
          throw createAbortedError(err);
        }
        if (terminalCause === 'timeout') {
          throw createTimeoutError(effectiveTimeoutMs, err);
        }
        if (isLikelyProgrammingError(err)) {
          throw err;
        }
        if (err instanceof SyntaxError) {
          throw new ApiError(
            response.status || 0,
            'Malformed JSON response',
            'The server returned a malformed or unexpected non-JSON response.',
            { kind: 'INVALID_RESPONSE', cause: err }
          );
        }
        throw new ApiError(
          0,
          'Response body transfer failed',
          'Connection interrupted while reading the server response.',
          { kind: 'NETWORK', cause: err }
        );
      }
    }

    throw new ApiError(
      response.status || 0,
      'Unsupported response body interface',
      'The server returned an unexpected response.',
      { kind: 'INVALID_RESPONSE' }
    );
  } finally {
    clearTimeout(timeoutId);
    if (callerSignal) {
      callerSignal.removeEventListener('abort', onCallerAbort);
    }
  }
}
