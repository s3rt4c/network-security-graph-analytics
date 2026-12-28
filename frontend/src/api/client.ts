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
  isValidationErrorArray?: boolean;
  dispatched?: boolean;
  cause?: unknown;
  ambiguousEndpoint?: AmbiguousEndpoint;
}

export interface AmbiguousEndpoint {
  readonly address: string;
  readonly domains: string[];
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
  public readonly isValidationErrorArray: boolean;
  public readonly dispatched: boolean;
  public readonly ambiguousEndpoint?: AmbiguousEndpoint;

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
    this.isValidationErrorArray = options?.isValidationErrorArray ?? false;
    this.dispatched = options?.dispatched ?? true;
    this.ambiguousEndpoint = options?.ambiguousEndpoint;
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

// Safe documented backend messages allowlisted for HTTP 403, 409, 503, and 504.
const SAFE_403_DETAILS = new Set<string>([
  'data import is disabled by server configuration.',
  'import request rejected by server origin policy.',
  'import request rejected by browser fetch metadata policy.',
  'import request rejected due to invalid or disallowed origin header.',
  'import request rejected due to contradictory origin metadata.',
  'cross-origin import request rejected by server origin policy.',
  'cross-origin import request rejected by browser fetch metadata policy.',
]);

const SAFE_404_PATTERNS: readonly RegExp[] = [
  /^IP address '[^']+' not found in graph$/,
  /^Source IP '[^']+' not found in graph$/,
  /^Target IP '[^']+' not found in graph$/,
  /^No communication path found between '[^']+' and '[^']+' within \d+ hops$/,
  /^Alert fact with key '[^']+' not found$/,
  /^Suricata AlertEvent '[^']+' not found(?: in RoutingDomain '[^']+')?$/,
  /^Zeek FlowObservation '[^']+' not found$/,
  /^(?:Not found|Flow not found)$/i,
];

const SAFE_409_STRING_DETAILS = new Set<string>([
  'another data import is already in progress.',
]);

const SAFE_409_AMBIGUITY_MESSAGE_RE = /^Multiple IP endpoints match\b/i;

const SAFE_413_PATTERNS: readonly RegExp[] = [
  /^Uploaded file '[^']+' exceeds the maximum allowed size of \d+ MiB\.$/,
  /^File size exceeds allowable limit\.$/,
];

const SAFE_422_STRING_PATTERNS: readonly RegExp[] = [
  /^IP address cannot be empty$/,
  /^Invalid (?:IP address|source_ip|target_ip|src_ip|dst_ip) format: '[^']+'$/,
  /^Invalid (?:routing domain|routing_domain_id|sensor_id|community_id|protocol|time range)\b/,
  /^Conflicting (?:query parameters|verification_status parameter)\b/,
  /^At least one file \('traffic_file' or 'alerts_file'\) must be provided\.$/,
  /^Uploaded data (?:failed validation and cannot be imported|could not be imported because validation failed)\b/,
  /^Validation failed$/,
];

const SAFE_503_DETAILS = new Set<string>([
  'database service unavailable',
  'database unavailable',
  'database service temporarily busy or unavailable',
  'database authentication failure',
]);

const SAFE_504_DETAILS = new Set<string>([
  'database query timed out',
]);

const SAFE_TRANSPORT_ERROR_MESSAGES = new Set<string>([
  'failed to fetch',
  'load failed',
  'networkerror when attempting to fetch resource.',
  'network error',
  'network failure',
  'network down',
  'the internet connection appears to be offline.',
]);

const MAX_VALIDATION_ARRAY_DISPLAY_ITEMS = 5;

// Defense-in-depth patterns rejecting sensitive internals, stack traces, URIs,
// Cypher syntax, credentials, authorization headers, filesystem paths, and markup.
const UNSAFE_PUBLIC_DETAIL_PATTERNS: readonly RegExp[] = [
  /<!doctype/i,
  /<\s*\/?\s*[a-z!][^>]*>/i,
  /&(?:#\d+|#x[0-9a-f]+|lt|gt);/i,
  /%3c(?:%2f)?[a-z]/i,
  /traceback\s*\(most recent call last\)/i,
  /\bfile\s+"[^"]+",\s+line\s+\d+/i,
  /\bat\s+[\w.$<>]+\s*\([^)]*:\d+(?::\d+)?\)/i,
  /\bcaused\s+by\s*:/i,
  /\b(?:RuntimeError|ValueError|TypeError|KeyError|AttributeError|OperationalError|OSError|IOError|FileNotFoundError|PermissionError|ConnectionRefusedError|TimeoutError|ImportError|SyntaxError|ValidationError|Neo4jError|ClientError|TransientError|ServiceUnavailable|AuthError|IncompleteCommit|DatabaseError|HTTPException)\b\s*:/i,
  /\b[a-z][a-z0-9+.-]*:\/\//i,
  /(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|session[_-]?id|cookie|set-cookie|token)\s*[:=]/i,
  /\b(?:proxy-)?authorization\s*:/i,
  /\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{4,}/i,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/,
  /-----BEGIN\s+[A-Z0-9 ]+KEY-----/i,
  /\b(?:OPTIONAL\s+)?(?:MATCH|MERGE)\s*(?:\(|[A-Za-z_]\w*\s*=)/i,
  /\b(?:DETACH\s+DELETE|CREATE\s+(?:CONSTRAINT|INDEX|\()|DROP\s+(?:CONSTRAINT|INDEX)|SHOW\s+(?:CONSTRAINTS|INDEXES)|UNWIND\s+\$|LOAD\s+CSV\b)/i,
  /\bCALL\s+(?:db|dbms|apoc)\./i,
  /\bYIELD\s+[A-Za-z_]\w*\s+RETURN\b/i,
  /(?:^|[\s'"])(?:\/(?:etc|var|usr|home|opt|app|proc|sys|tmp|root)\/|[A-Za-z]:\\)/,
  /\{"[^"]+"\s*:/,
];

function hasDisallowedControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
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
  // Reject multi-line server dumps, tracebacks, or C0/C1 control characters.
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

interface ExtractedErrorDetail {
  detail: string | null;
  kind: 'string' | 'validation_array' | 'ambiguous_endpoint' | 'none';
  ambiguousEndpoint?: AmbiguousEndpoint;
}

function extractAmbiguousEndpoint(detail: Record<string, unknown>): AmbiguousEndpoint | undefined {
  const { address, matching_domains: domains } = detail;
  const safe = (value: unknown): value is string =>
    typeof value === 'string' && isSafePublicDetail(value);
  if (!safe(address) || !Array.isArray(domains) || domains.length === 0 || !domains.every(safe)) {
    return undefined;
  }
  return { address, domains };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function sanitizeHttpErrorDetail(
  status: number,
  extracted: ExtractedErrorDetail,
  fromValidJson: boolean
): { detail: string; matchedJsonContract: boolean; isValidationErrorArray: boolean } {
  const fallback = defaultDetailForStatus(status);
  if (!fromValidJson || !extracted.detail || extracted.kind === 'none') {
    return { detail: fallback, matchedJsonContract: false, isValidationErrorArray: false };
  }

  const trimmed = extracted.detail.trim();
  if (!trimmed || !isSafePublicDetail(trimmed)) {
    return { detail: fallback, matchedJsonContract: false, isValidationErrorArray: false };
  }

  if (status === 500) {
    return {
      detail: 'Internal server error',
      matchedJsonContract: trimmed.toLowerCase() === 'internal server error',
      isValidationErrorArray: false,
    };
  }

  if (status === 503) {
    const allowed = extracted.kind === 'string' && SAFE_503_DETAILS.has(trimmed.toLowerCase());
    return {
      detail: allowed ? trimmed : fallback,
      matchedJsonContract: allowed,
      isValidationErrorArray: false,
    };
  }

  if (status === 504) {
    const allowed = extracted.kind === 'string' && SAFE_504_DETAILS.has(trimmed.toLowerCase());
    return {
      detail: allowed ? trimmed : fallback,
      matchedJsonContract: allowed,
      isValidationErrorArray: false,
    };
  }

  if (status >= 500) {
    return { detail: fallback, matchedJsonContract: false, isValidationErrorArray: false };
  }

  if (status === 403) {
    const allowed = extracted.kind === 'string' && SAFE_403_DETAILS.has(trimmed.toLowerCase());
    return {
      detail: allowed ? trimmed : fallback,
      matchedJsonContract: allowed,
      isValidationErrorArray: false,
    };
  }

  if (status === 404) {
    const allowed =
      extracted.kind === 'string' && SAFE_404_PATTERNS.some((pattern) => pattern.test(trimmed));
    return {
      detail: allowed ? trimmed : fallback,
      matchedJsonContract: allowed,
      isValidationErrorArray: false,
    };
  }

  if (status === 409) {
    if (extracted.kind === 'ambiguous_endpoint' && SAFE_409_AMBIGUITY_MESSAGE_RE.test(trimmed)) {
      return { detail: trimmed, matchedJsonContract: true, isValidationErrorArray: false };
    }
    if (extracted.kind === 'string' && SAFE_409_STRING_DETAILS.has(trimmed.toLowerCase())) {
      return { detail: trimmed, matchedJsonContract: true, isValidationErrorArray: false };
    }
    return { detail: fallback, matchedJsonContract: false, isValidationErrorArray: false };
  }

  if (status === 413) {
    const allowed =
      extracted.kind === 'string' && SAFE_413_PATTERNS.some((pattern) => pattern.test(trimmed));
    return {
      detail: allowed ? trimmed : fallback,
      matchedJsonContract: allowed,
      isValidationErrorArray: false,
    };
  }

  if (status === 422) {
    if (extracted.kind === 'validation_array') {
      return { detail: trimmed, matchedJsonContract: true, isValidationErrorArray: true };
    }
    const allowed =
      extracted.kind === 'string' && SAFE_422_STRING_PATTERNS.some((pattern) => pattern.test(trimmed));
    return {
      detail: allowed ? trimmed : fallback,
      matchedJsonContract: allowed,
      isValidationErrorArray: false,
    };
  }

  // Undocumented 4xx statuses (e.g. 400, 401, 405, 429 from proxies/gateways):
  // never display arbitrary upstream text verbatim.
  return { detail: fallback, matchedJsonContract: false, isValidationErrorArray: false };
}

function isSafeFastApiValidationMsg(msg: string): boolean {
  if (!isSafePublicDetail(msg)) {
    return false;
  }
  // Reject raw Pydantic custom-validator exception wrappers that echo arbitrary reprs/inputs.
  if (/^value\s+error,\s*/i.test(msg) && /\bgot\s+['"{[]/i.test(msg)) {
    return false;
  }
  return true;
}

function extractDetailFromErrorJson(errorJson: unknown): ExtractedErrorDetail {
  if (!isPlainRecord(errorJson)) {
    return { detail: null, kind: 'none' };
  }
  const detail = errorJson.detail;
  if (typeof detail === 'string') {
    return { detail, kind: 'string' };
  }
  if (Array.isArray(detail)) {
    if (detail.length === 0) {
      return { detail: null, kind: 'none' };
    }
    const safeMessages: string[] = [];
    for (const item of detail) {
      if (!isPlainRecord(item) || typeof item.msg !== 'string') {
        return { detail: null, kind: 'none' };
      }
      if (
        item.loc !== undefined &&
        (!Array.isArray(item.loc) ||
          !item.loc.every((part) => typeof part === 'string' || typeof part === 'number'))
      ) {
        return { detail: null, kind: 'none' };
      }
      const trimmedMsg = item.msg.trim();
      if (!trimmedMsg || !isSafeFastApiValidationMsg(trimmedMsg)) {
        return { detail: null, kind: 'none' };
      }
      if (safeMessages.length < MAX_VALIDATION_ARRAY_DISPLAY_ITEMS) {
        safeMessages.push(trimmedMsg);
      }
    }
    return safeMessages.length > 0
      ? { detail: safeMessages.join(', '), kind: 'validation_array' }
      : { detail: null, kind: 'none' };
  }
  if (isPlainRecord(detail)) {
    if (detail.code === 'AMBIGUOUS_ENDPOINT' && typeof detail.message === 'string') {
      return {
        detail: detail.message,
        kind: 'ambiguous_endpoint',
        ambiguousEndpoint: extractAmbiguousEndpoint(detail),
      };
    }
  }
  return { detail: null, kind: 'none' };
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
  if (err instanceof Error && err.message) {
    const trimmed = err.message.trim();
    if (SAFE_TRANSPORT_ERROR_MESSAGES.has(trimmed.toLowerCase())) {
      return trimmed;
    }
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
      dispatched: true,
      cause,
    }
  );
}

function createAbortedError(cause?: unknown, dispatched: boolean = true): ApiError {
  return new ApiError(0, 'Request cancelled', 'Request was cancelled.', {
    kind: 'ABORTED',
    dispatched,
    cause,
  });
}

function cancelUnlockedResponseBody(response: Response | undefined): void {
  try {
    const body = response?.body;
    if (body && !body.locked && typeof body.cancel === 'function') {
      body.cancel().catch(() => undefined);
    }
  } catch {
    // Ignore stream cancellation errors when already closed/locked.
  }
}

/**
 * Race an async operation against an AbortSignal so stalled promises (including
 * stalled response body consumption) settle immediately when cancelled or timed out,
 * without leaking listeners or causing unhandled rejections.
 * If the underlying promise resolves after abort already settled the race,
 * optional onLateResolve cleans up resources (e.g., cancels an unread Response body).
 */
function awaitWithAbort<R>(
  promise: Promise<R>,
  signal: AbortSignal,
  onLateResolve?: (value: R) => void
): Promise<R> {
  if (signal.aborted) {
    // Prevent unhandled rejection and release any late-resolved Response stream.
    promise.then(
      (value) => {
        onLateResolve?.(value);
      },
      () => undefined
    );
    return Promise.reject(new DOMException('Aborted', 'AbortError'));
  }

  return new Promise<R>((resolve, reject) => {
    let settled = false;

    const onAbort = () => {
      if (settled) {
        return;
      }
      settled = true;
      reject(new DOMException('Aborted', 'AbortError'));
    };

    signal.addEventListener('abort', onAbort, { once: true });

    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        if (settled) {
          onLateResolve?.(value);
          return;
        }
        settled = true;
        resolve(value);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        if (settled) {
          return;
        }
        settled = true;
        reject(err);
      }
    );
  });
}

async function readErrorJsonSafe(
  response: Response,
  signal: AbortSignal
): Promise<{ extracted: ExtractedErrorDetail; fromValidJson: boolean }> {
  const emptyExtracted: ExtractedErrorDetail = { detail: null, kind: 'none' };
  if (typeof response.text === 'function') {
    const rawText = await awaitWithAbort(response.text(), signal);
    const trimmed = rawText.trim();
    if (!trimmed) {
      return { extracted: emptyExtracted, fromValidJson: false };
    }
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return {
        extracted: extractDetailFromErrorJson(parsed),
        fromValidJson: true,
      };
    } catch {
      return { extracted: emptyExtracted, fromValidJson: false };
    }
  }

  if (typeof response.json === 'function') {
    try {
      const parsed: unknown = await awaitWithAbort(response.json(), signal);
      return {
        extracted: extractDetailFromErrorJson(parsed),
        fromValidJson: true,
      };
    } catch (err: unknown) {
      if (signal.aborted) {
        throw err;
      }
      return { extracted: emptyExtracted, fromValidJson: false };
    }
  }

  return { extracted: emptyExtracted, fromValidJson: false };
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
    throw createAbortedError(callerSignal.reason, false);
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
        internalController.signal,
        cancelUnlockedResponseBody
      );
    } catch (err: unknown) {
      if (terminalCause === 'aborted') {
        throw createAbortedError(err, true);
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
        dispatched: true,
        cause: err,
      });
    }

    // Re-check terminal cancellation immediately after headers arrive (covers 204/205
    // and avoids starting body reads on an already-aborted/timed-out request).
    if (terminalCause === 'aborted') {
      cancelUnlockedResponseBody(response);
      throw createAbortedError(callerSignal?.reason, true);
    }
    if (terminalCause === 'timeout') {
      cancelUnlockedResponseBody(response);
      throw createTimeoutError(effectiveTimeoutMs);
    }

    if (!response || typeof response !== 'object') {
      throw new ApiError(
        0,
        'Unexpected empty fetch response',
        'The server returned an unexpected response.',
        { kind: 'INVALID_RESPONSE', dispatched: true }
      );
    }

    if (!response.ok) {
      let extracted: ExtractedErrorDetail = { detail: null, kind: 'none' };
      let fromValidJson = false;
      try {
        const parsedError = await readErrorJsonSafe(response, internalController.signal);
        extracted = parsedError.extracted;
        fromValidJson = parsedError.fromValidJson;
      } catch (err: unknown) {
        if (terminalCause === 'aborted') {
          throw createAbortedError(err, true);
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
        throw createAbortedError(callerSignal?.reason, true);
      }
      if (terminalCause === 'timeout') {
        throw createTimeoutError(effectiveTimeoutMs);
      }

      const sanitized = sanitizeHttpErrorDetail(response.status, extracted, fromValidJson);
      throw new ApiError(response.status, sanitized.detail, sanitized.detail, {
        kind: 'HTTP',
        isJsonDetail: sanitized.matchedJsonContract,
        isValidationErrorArray: sanitized.isValidationErrorArray,
        ambiguousEndpoint: extracted.ambiguousEndpoint,
        dispatched: true,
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
          throw createAbortedError(err, true);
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
          { kind: 'NETWORK', dispatched: true, cause: err }
        );
      }

      if (terminalCause === 'aborted') {
        throw createAbortedError(callerSignal?.reason, true);
      }
      if (terminalCause === 'timeout') {
        throw createTimeoutError(effectiveTimeoutMs);
      }

      if (typeof rawText !== 'string') {
        throw new ApiError(
          response.status || 0,
          'Unexpected non-text response body',
          'The server returned an unexpected response.',
          { kind: 'INVALID_RESPONSE', dispatched: true }
        );
      }

      const trimmed = rawText.trim();
      if (!trimmed) {
        throw new ApiError(
          response.status || 0,
          'Empty response body',
          'The server returned an empty response where JSON was expected.',
          { kind: 'INVALID_RESPONSE', dispatched: true }
        );
      }

      try {
        return JSON.parse(trimmed) as T;
      } catch (err: unknown) {
        throw new ApiError(
          response.status || 0,
          'Malformed JSON response',
          'The server returned a malformed or unexpected non-JSON response.',
          { kind: 'INVALID_RESPONSE', dispatched: true, cause: err }
        );
      }
    }

    if (typeof response.json === 'function') {
      try {
        const parsed = (await awaitWithAbort(response.json(), internalController.signal)) as T;
        if (terminalCause === 'aborted') {
          throw createAbortedError(callerSignal?.reason, true);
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
          throw createAbortedError(err, true);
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
            { kind: 'INVALID_RESPONSE', dispatched: true, cause: err }
          );
        }
        throw new ApiError(
          0,
          'Response body transfer failed',
          'Connection interrupted while reading the server response.',
          { kind: 'NETWORK', dispatched: true, cause: err }
        );
      }
    }

    throw new ApiError(
      response.status || 0,
      'Unsupported response body interface',
      'The server returned an unexpected response.',
      { kind: 'INVALID_RESPONSE', dispatched: true }
    );
  } finally {
    clearTimeout(timeoutId);
    if (callerSignal) {
      callerSignal.removeEventListener('abort', onCallerAbort);
    }
  }
}
