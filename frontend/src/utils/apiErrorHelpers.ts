import { ApiError, formatTimeoutDuration, type ApiErrorKind } from '../api/client';
import type {
  FileValidationResult,
  ImportResultResponse,
  ImportStatusResponse,
  ImportValidationResponse,
} from '../api/types';

export interface StructuredApiErrorSummary {
  status: number | null;
  kind: ApiErrorKind | 'UNKNOWN';
  title: string;
  message: string;
  canRetry: boolean;
}

/**
 * Non-sensitive metadata tracked when a destructive POST /api/v1/import
 * fails ambiguously or is interrupted after dispatch.
 * Intentionally excludes raw uploaded files, filenames, credentials, and telemetry payloads.
 */
export interface UncertainImportRecord {
  operationId?: number;
  occurredAtIso: string;
  statusCode: number | null;
  errorKind: ApiErrorKind | 'UNKNOWN';
  technicalDetail: string;
  explanation: string;
  trafficSelected: boolean;
  alertsSelected: boolean;
  restoredFromReload?: boolean;
}

export type DestructiveImportFailureClassification =
  | {
      kind: 'not_dispatched';
      message: string;
    }
  | {
      kind: 'known_rejected';
      statusCode: number;
      detail: string;
      message: string;
    }
  | {
      kind: 'uncertain_outcome';
      record: UncertainImportRecord;
    };

export const UNCERTAIN_IMPORT_STORAGE_KEY = 'nsga.uncertainImport.v1';
const MAX_PERSISTED_MARKER_AGE_MS = 24 * 60 * 60 * 1000;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;

export interface PersistedUncertainImportMarker {
  readonly version: 1;
  readonly state: 'in_flight' | 'uncertain';
  readonly occurredAtIso: string;
  readonly statusCode: number | null;
  readonly errorKind: ApiErrorKind | 'UNKNOWN';
  readonly trafficSelected: boolean;
  readonly alertsSelected: boolean;
}

const ALLOWED_MARKER_ERROR_KINDS = new Set<string>([
  'TIMEOUT',
  'ABORTED',
  'NETWORK',
  'HTTP',
  'INVALID_RESPONSE',
  'UNKNOWN',
]);

// Narrow allowlist of documented pre-mutation rejection details returned by POST /api/v1/import
// (src/api/routes/import_data.py and src/services/import_service.py).
// Note: matching a backend JSON contract does not cryptographically prove response provenance;
// unexpected or ambiguous upstream JSON responses conservatively fall through to uncertain_outcome.
const KNOWN_IMPORT_403_DETAILS = new Set<string>([
  'data import is disabled by server configuration.',
  'import request rejected by server origin policy.',
  'import request rejected by browser fetch metadata policy.',
  'import request rejected due to invalid or disallowed origin header.',
  'import request rejected due to contradictory origin metadata.',
  'cross-origin import request rejected by server origin policy.',
  'cross-origin import request rejected by browser fetch metadata policy.',
]);

const KNOWN_IMPORT_409_DETAIL = 'another data import is already in progress.';

const KNOWN_IMPORT_413_PATTERNS: readonly RegExp[] = [
  /^Uploaded file '[^']+' exceeds the maximum allowed size of \d+ MiB\.$/,
  /^File size exceeds allowable limit\.$/,
];

const KNOWN_IMPORT_422_PATTERNS: readonly RegExp[] = [
  /^At least one file \('traffic_file' or 'alerts_file'\) must be provided\.$/,
  /^Uploaded data (?:failed validation and cannot be imported|could not be imported because validation failed)\b/,
];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function isBackendAuthFailure503(err: ApiError): boolean {
  return (
    err.status === 503 &&
    err.isJsonDetail &&
    err.detail.toLowerCase() === 'database authentication failure'
  );
}

export function isBackendQueryTimeout504(err: ApiError): boolean {
  return (
    err.status === 504 &&
    err.isJsonDetail &&
    err.detail.toLowerCase() === 'database query timed out'
  );
}

/**
 * Persist a minimal, non-sensitive same-tab reload marker to sessionStorage.
 * Stores ONLY schema version, enum state/errorKind, integer statusCode, ISO timestamp,
 * and boolean dataset selection flags — NEVER file contents, filenames, telemetry,
 * credentials, graph data, or raw error strings.
 * Degrades cleanly if sessionStorage is unavailable or blocked.
 */
export function writeUncertainImportMarker(marker: PersistedUncertainImportMarker): void {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) {
      return;
    }
    const payload: PersistedUncertainImportMarker = {
      version: 1,
      state: marker.state,
      occurredAtIso: marker.occurredAtIso,
      statusCode: marker.statusCode,
      errorKind: marker.errorKind,
      trafficSelected: Boolean(marker.trafficSelected),
      alertsSelected: Boolean(marker.alertsSelected),
    };
    window.sessionStorage.setItem(UNCERTAIN_IMPORT_STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // Storage unavailable, restricted, or full: continue safely in memory only.
  }
}

export function clearUncertainImportMarker(): void {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) {
      return;
    }
    window.sessionStorage.removeItem(UNCERTAIN_IMPORT_STORAGE_KEY);
  } catch {
    // Ignore storage access errors cleanly.
  }
}

/**
 * Reconstruct a conservative UncertainImportRecord from a validated same-tab
 * sessionStorage marker. Rejects and cleans up malformed or stale markers.
 * Absence of a marker NEVER proves server-side import completion or rollback.
 */
export function readUncertainImportMarker(nowMs: number = Date.now()): UncertainImportRecord | null {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) {
      return null;
    }
    const raw = window.sessionStorage.getItem(UNCERTAIN_IMPORT_STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed: unknown = JSON.parse(raw);
    if (!isPlainObject(parsed)) {
      clearUncertainImportMarker();
      return null;
    }

    const version = parsed.version;
    const state = parsed.state;
    const occurredAtIso = parsed.occurredAtIso;
    const statusCode = parsed.statusCode;
    const errorKind = parsed.errorKind;
    const trafficSelected = parsed.trafficSelected;
    const alertsSelected = parsed.alertsSelected;

    if (
      version !== 1 ||
      (state !== 'in_flight' && state !== 'uncertain') ||
      typeof occurredAtIso !== 'string' ||
      typeof trafficSelected !== 'boolean' ||
      typeof alertsSelected !== 'boolean' ||
      typeof errorKind !== 'string' ||
      !ALLOWED_MARKER_ERROR_KINDS.has(errorKind)
    ) {
      clearUncertainImportMarker();
      return null;
    }

    if (
      statusCode !== null &&
      (typeof statusCode !== 'number' ||
        !Number.isInteger(statusCode) ||
        statusCode < 100 ||
        statusCode > 599)
    ) {
      clearUncertainImportMarker();
      return null;
    }

    const parsedTs = Date.parse(occurredAtIso);
    if (
      Number.isNaN(parsedTs) ||
      nowMs - parsedTs > MAX_PERSISTED_MARKER_AGE_MS ||
      parsedTs - nowMs > MAX_CLOCK_SKEW_MS
    ) {
      clearUncertainImportMarker();
      return null;
    }

    const typedErrorKind = errorKind as ApiErrorKind | 'UNKNOWN';
    if (state === 'in_flight') {
      return {
        occurredAtIso,
        statusCode: null,
        errorKind: 'ABORTED',
        technicalDetail: 'Page was reloaded while a destructive workspace import was still in flight.',
        explanation:
          'Reloading this browser tab stopped client observation only and does not cancel or roll back an in-flight backend Neo4j transaction. Inspect current workspace state before attempting another import.',
        trafficSelected,
        alertsSelected,
        restoredFromReload: true,
      };
    }

    const statusDetail =
      statusCode !== null
        ? `Previous destructive import ended with an unresolved HTTP ${statusCode} response before page reload.`
        : typedErrorKind === 'TIMEOUT'
          ? 'Previous destructive import timed out before page reload.'
          : typedErrorKind === 'NETWORK'
            ? 'Previous destructive import lost network connectivity before page reload.'
            : typedErrorKind === 'INVALID_RESPONSE'
              ? 'Previous destructive import received an unexpected or incomplete response before page reload.'
              : 'Previous destructive import outcome remained unresolved before page reload.';

    return {
      occurredAtIso,
      statusCode,
      errorKind: typedErrorKind,
      technicalDetail: statusDetail,
      explanation:
        'A prior destructive workspace replacement in this browser tab did not complete with a confirmed response before reload. Verify current workspace state before attempting another import.',
      trafficSelected,
      alertsSelected,
      restoredFromReload: true,
    };
  } catch {
    clearUncertainImportMarker();
    return null;
  }
}

/**
 * Describe a read-only API error into a sanitized, non-leaky title, message, and retry flag.
 * Handles client TIMEOUT, HTTP 504, HTTP 503 (distinguishing auth vs DB/service unavailability
 * vs generic upstream proxy 503), HTTP 403/409/413/422/500, NETWORK, and INVALID_RESPONSE.
 */
export function describeReadApiError(
  err: unknown,
  resourceLabel: string,
  actionVerb: string
): StructuredApiErrorSummary {
  if (err instanceof ApiError) {
    if (err.kind === 'TIMEOUT') {
      const waitText = err.timeoutMs ? ` (${formatTimeoutDuration(err.timeoutMs)})` : '';
      return {
        status: 0,
        kind: 'TIMEOUT',
        title: 'Request Timed Out',
        message: `The client wait timeout${waitText} expired while ${actionVerb}. The server may still be busy; you can retry when ready.`,
        canRetry: true,
      };
    }

    if (err.kind === 'INVALID_RESPONSE') {
      return {
        status: err.status || null,
        kind: 'INVALID_RESPONSE',
        title: 'Unexpected Server Response',
        message: `The API returned a malformed or unexpected response while ${actionVerb}. Verify backend health or inspect server logs before retrying.`,
        canRetry: true,
      };
    }

    if (err.kind === 'NETWORK') {
      return {
        status: 0,
        kind: 'NETWORK',
        title: 'Network Connection Error',
        message: `Could not connect to the API server while loading ${resourceLabel}. Verify backend availability and network connectivity, then retry.`,
        canRetry: true,
      };
    }

    if (err.kind === 'ABORTED') {
      return {
        status: 0,
        kind: 'ABORTED',
        title: 'Request Cancelled',
        message: `The ${resourceLabel} request was cancelled.`,
        canRetry: true,
      };
    }

    if (err.status === 503) {
      if (isBackendAuthFailure503(err)) {
        return {
          status: 503,
          kind: 'HTTP',
          title: 'Database Authentication Failure (HTTP 503)',
          message:
            'The response reported a Neo4j authentication failure (HTTP 503). This typically indicates a server credential or configuration issue rather than a transient outage; verify backend database credentials before retrying.',
          canRetry: false,
        };
      }
      if (err.isJsonDetail) {
        return {
          status: 503,
          kind: 'HTTP',
          title: 'Database Service Temporarily Unavailable (HTTP 503)',
          message: `The Neo4j database or backend service could not complete the request while ${actionVerb}. This can indicate a connectivity, pool, lock, availability, or configuration issue and does not mean ${resourceLabel} are absent.`,
          canRetry: true,
        };
      }
      return {
        status: 503,
        kind: 'HTTP',
        title: 'Service Unavailable (HTTP 503)',
        message: `The backend service or an upstream proxy returned HTTP 503 while ${actionVerb}. This does not establish whether the condition is transient or mean ${resourceLabel} are absent.`,
        canRetry: true,
      };
    }

    if (err.status === 504) {
      if (isBackendQueryTimeout504(err)) {
        return {
          status: 504,
          kind: 'HTTP',
          title: 'Database Query Timed Out (HTTP 504)',
          message: `The response reported a server-side database query timeout while ${actionVerb}. Narrow your filters or retry when the database is less busy.`,
          canRetry: true,
        };
      }
      return {
        status: 504,
        kind: 'HTTP',
        title: 'Gateway Timeout (HTTP 504)',
        message: `The server or an upstream proxy timed out while ${actionVerb}. You can retry this read-only query when ready.`,
        canRetry: true,
      };
    }

    if (err.status === 403) {
      return {
        status: 403,
        kind: 'HTTP',
        title: 'Request Forbidden (HTTP 403)',
        message: err.detail || 'This request was rejected by server configuration or origin policy.',
        canRetry: false,
      };
    }

    if (err.status === 409) {
      return {
        status: 409,
        kind: 'HTTP',
        title: 'Resource Conflict or Ambiguity (HTTP 409)',
        message: err.detail || `The ${resourceLabel} request conflicted with current state or matched multiple domains.`,
        canRetry: false,
      };
    }

    if (err.status === 413) {
      return {
        status: 413,
        kind: 'HTTP',
        title: 'Payload Too Large (HTTP 413)',
        message: err.detail || 'The submitted payload exceeds the server size limit.',
        canRetry: false,
      };
    }

    if (err.status === 422) {
      return {
        status: 422,
        kind: 'HTTP',
        title: `Invalid Query Parameters (HTTP 422)`,
        message: err.detail || 'The backend rejected the submitted filter or pagination parameters.',
        canRetry: false,
      };
    }

    if (err.status >= 500) {
      return {
        status: err.status,
        kind: 'HTTP',
        title: `Internal Server Error (HTTP ${err.status})`,
        message: `The backend server encountered an unexpected error while ${actionVerb}. No raw internal details or stack traces are exposed; please retry or inspect backend logs.`,
        canRetry: true,
      };
    }

    return {
      status: err.status,
      kind: 'HTTP',
      title: `${resourceLabel} Request Failed (HTTP ${err.status})`,
      message: err.detail || `The ${resourceLabel} request could not be completed (HTTP ${err.status}).`,
      canRetry: true,
    };
  }

  return {
    status: null,
    kind: 'UNKNOWN',
    title: 'Unexpected Error',
    message: `An unexpected client error occurred while ${actionVerb}.`,
    canRetry: true,
  };
}

/**
 * Format a concise single-line sanitized error message for legacy V1 banners
 * while preserving exact safe backend details (e.g. 404 IP not found, 409 ambiguity,
 * 503 DB unavailable) and distinguishing timeouts, 504s, and malformed responses.
 */
export function formatCompactReadError(err: unknown, fallbackMessage: string): string {
  if (err instanceof ApiError) {
    if (err.kind === 'TIMEOUT') {
      const waitText = err.timeoutMs ? ` (${formatTimeoutDuration(err.timeoutMs)})` : '';
      return `Request timed out${waitText}. The server did not finish responding in time.`;
    }
    if (err.kind === 'INVALID_RESPONSE') {
      return 'Received an unexpected or malformed response from the server.';
    }
    if (err.kind === 'NETWORK') {
      return 'Could not connect to the API server. Verify backend availability and retry.';
    }
    if (err.status === 504) {
      return isBackendQueryTimeout504(err)
        ? 'Database query timed out (HTTP 504). Try narrowing the query or retrying.'
        : 'Gateway timeout (HTTP 504): the server or upstream proxy did not respond in time.';
    }
    if (err.status === 503) {
      if (isBackendAuthFailure503(err)) {
        return 'Database authentication failure (HTTP 503). Verify backend Neo4j credentials before retrying.';
      }
      return err.detail || 'Database or backend service is unavailable (HTTP 503).';
    }
    if (err.status === 500) {
      return 'Internal server error (HTTP 500). Please retry or inspect backend logs.';
    }
    if (err.detail) {
      return err.detail;
    }
  }
  return fallbackMessage;
}

/**
 * Describe a stateless POST /api/v1/import/validate failure.
 * Validation never modifies Neo4j, so timeouts and 5xx errors here are
 * clearly reported as non-mutating validation errors rather than destructive uncertainty.
 */
export function describeImportValidationError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.kind === 'TIMEOUT') {
      const waitText = err.timeoutMs ? ` (${formatTimeoutDuration(err.timeoutMs)})` : '';
      return `Validation timed out after ${waitText || 'the client wait limit'}. Validation is read-only and does not modify the workspace; you may retry validation.`;
    }
    if (err.kind === 'INVALID_RESPONSE') {
      return 'Validation received an unexpected or malformed response from the server. No workspace data was modified.';
    }
    if (err.kind === 'NETWORK') {
      return 'Could not connect to the API server during validation. No workspace data was modified; verify server connectivity and retry.';
    }
    if (err.status === 403) {
      return err.detail || 'Validation rejected by server import configuration or origin policy (HTTP 403).';
    }
    if (err.status === 413) {
      return err.detail || 'Uploaded file exceeds the server size limit (HTTP 413).';
    }
    if (err.status === 422) {
      return err.detail || 'Validation request rejected (HTTP 422). Provide at least one valid dataset file.';
    }
    if (err.status === 503) {
      return `Validation could not complete (${err.detail || 'HTTP 503 service unavailable'}). No workspace data was modified.`;
    }
    if (err.status === 504) {
      return 'Validation timed out at the server or upstream gateway (HTTP 504). No workspace data was modified; you may retry validation.';
    }
    if (err.status >= 500) {
      return `Validation failed with a server error (HTTP ${err.status}). No workspace data was modified.`;
    }
    return err.detail || `Validation failed (HTTP ${err.status}).`;
  }
  return 'Validation request failed unexpectedly. No workspace data was modified.';
}

/**
 * Runtime structural validators for Import API responses (fail-closed on malformed payloads).
 */
export function isValidImportStatusResponse(value: unknown): value is ImportStatusResponse {
  if (!isPlainObject(value)) return false;
  return (
    typeof value.enabled === 'boolean' &&
    typeof value.max_file_size_bytes === 'number' &&
    Number.isSafeInteger(value.max_file_size_bytes) &&
    value.max_file_size_bytes > 0 &&
    typeof value.max_file_size_mb === 'number' &&
    Number.isFinite(value.max_file_size_mb) &&
    value.max_file_size_mb > 0
  );
}

function isValidOptionalNonNegInt(value: unknown): boolean {
  return (
    value === null ||
    value === undefined ||
    (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0)
  );
}

function isValidFileValidationResult(value: unknown): value is FileValidationResult {
  if (!isPlainObject(value)) return false;
  if (typeof value.provided !== 'boolean') return false;
  if (value.filename !== null && value.filename !== undefined && typeof value.filename !== 'string') {
    return false;
  }
  if (
    !isValidOptionalNonNegInt(value.total_raw_records) ||
    !isValidOptionalNonNegInt(value.valid_records) ||
    !isValidOptionalNonNegInt(value.skipped_records) ||
    !isValidOptionalNonNegInt(value.duplicate_records)
  ) {
    return false;
  }
  if (!isPlainObject(value.warning_counts)) return false;
  for (const count of Object.values(value.warning_counts)) {
    if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 0) {
      return false;
    }
  }
  if (
    !Array.isArray(value.sample_errors) ||
    !value.sample_errors.every((entry) => typeof entry === 'string')
  ) {
    return false;
  }
  return true;
}

export function isValidImportValidationResponse(value: unknown): value is ImportValidationResponse {
  if (!isPlainObject(value)) return false;
  return (
    typeof value.valid === 'boolean' &&
    typeof value.can_import === 'boolean' &&
    typeof value.message === 'string' &&
    isValidFileValidationResult(value.traffic) &&
    isValidFileValidationResult(value.alerts)
  );
}

export function isValidImportResultResponse(value: unknown): value is ImportResultResponse {
  if (!isPlainObject(value)) return false;
  if (
    value.success !== true ||
    value.workspace_replaced !== true ||
    typeof value.traffic_records_persisted !== 'number' ||
    !Number.isSafeInteger(value.traffic_records_persisted) ||
    value.traffic_records_persisted < 0 ||
    typeof value.alert_facts_persisted !== 'number' ||
    !Number.isSafeInteger(value.alert_facts_persisted) ||
    value.alert_facts_persisted < 0 ||
    typeof value.message !== 'string' ||
    value.message.trim().length === 0 ||
    !isPlainObject(value.capabilities)
  ) {
    return false;
  }
  const caps = value.capabilities;
  return (
    typeof caps.network_topology === 'boolean' &&
    typeof caps.ip_investigation === 'boolean' &&
    typeof caps.communication_paths === 'boolean' &&
    typeof caps.alert_facts === 'boolean' &&
    typeof caps.traffic_alert_correlations === 'boolean'
  );
}

function matchesKnownPreMutationImportRejection(err: ApiError): boolean {
  if (err.kind !== 'HTTP' || !err.isJsonDetail) {
    return false;
  }
  const trimmed = err.detail.trim();
  const lower = trimmed.toLowerCase();

  if (err.status === 403) {
    return KNOWN_IMPORT_403_DETAILS.has(lower);
  }
  if (err.status === 409) {
    return lower === KNOWN_IMPORT_409_DETAIL;
  }
  if (err.status === 413) {
    return KNOWN_IMPORT_413_PATTERNS.some((pattern) => pattern.test(trimmed));
  }
  if (err.status === 422) {
    return (
      err.isValidationErrorArray ||
      KNOWN_IMPORT_422_PATTERNS.some((pattern) => pattern.test(trimmed))
    );
  }
  return false;
}

/**
 * Conservatively classify a POST /api/v1/import failure into:
 * - `not_dispatched`: Caller signal was already aborted before fetch() was ever invoked.
 * - `known_rejected`: Only when the response matches a verified pre-mutation backend JSON
 *   rejection contract for POST /api/v1/import (403 policy/disabled, 409 active lock,
 *   413 file size limit, or 422 validation error). Unknown/ambiguous proxy JSON responses
 *   with those status codes conservatively fall through to `uncertain_outcome`.
 * - `uncertain_outcome`: All ambiguous post-dispatch failures (TIMEOUT, NETWORK, post-dispatch
 *   ABORTED, INVALID_RESPONSE, HTTP 503, HTTP 504, any other 5xx, non-JSON/ambiguous status codes).
 */
export function classifyDestructiveImportFailure(
  err: unknown,
  context: { trafficSelected: boolean; alertsSelected: boolean }
): DestructiveImportFailureClassification {
  const nowIso = new Date().toISOString();

  if (err instanceof ApiError) {
    if (err.kind === 'ABORTED' && err.dispatched === false) {
      return {
        kind: 'not_dispatched',
        message: 'Import request was cancelled before network dispatch.',
      };
    }

    if (matchesKnownPreMutationImportRejection(err)) {
      return {
        kind: 'known_rejected',
        statusCode: err.status,
        detail: err.detail,
        message: err.detail,
      };
    }

    if (err.kind === 'TIMEOUT') {
      const waitText = err.timeoutMs ? formatTimeoutDuration(err.timeoutMs) : 'the configured limit';
      return {
        kind: 'uncertain_outcome',
        record: {
          occurredAtIso: nowIso,
          statusCode: null,
          errorKind: 'TIMEOUT',
          technicalDetail: `Client request timed out after ${waitText}.`,
          explanation:
            'The browser stopped waiting for a response after the import timeout expired. Client timeout does not cancel an in-flight backend transaction; the replacement may still be running, may have committed, or may have rolled back.',
          trafficSelected: context.trafficSelected,
          alertsSelected: context.alertsSelected,
        },
      };
    }

    if (err.kind === 'NETWORK') {
      return {
        kind: 'uncertain_outcome',
        record: {
          occurredAtIso: nowIso,
          statusCode: null,
          errorKind: 'NETWORK',
          technicalDetail: 'Network or response transfer error after import request dispatch.',
          explanation:
            'The connection was interrupted before a complete confirmation was received. The backend may have committed or rolled back the workspace replacement.',
          trafficSelected: context.trafficSelected,
          alertsSelected: context.alertsSelected,
        },
      };
    }

    if (err.kind === 'ABORTED') {
      return {
        kind: 'uncertain_outcome',
        record: {
          occurredAtIso: nowIso,
          statusCode: null,
          errorKind: 'ABORTED',
          technicalDetail: 'Client waiting was interrupted after import request dispatch.',
          explanation:
            'Client-side cancellation stops browser waiting only and does not guarantee backend transaction rollback. Verify current workspace state before attempting another import.',
          trafficSelected: context.trafficSelected,
          alertsSelected: context.alertsSelected,
        },
      };
    }

    if (err.kind === 'INVALID_RESPONSE') {
      return {
        kind: 'uncertain_outcome',
        record: {
          occurredAtIso: nowIso,
          statusCode: err.status || null,
          errorKind: 'INVALID_RESPONSE',
          technicalDetail: 'Received a malformed or incomplete import response from the server.',
          explanation:
            'The server returned an unexpected or incomplete response that cannot confirm whether workspace replacement committed or rolled back.',
          trafficSelected: context.trafficSelected,
          alertsSelected: context.alertsSelected,
        },
      };
    }

    if (err.status === 503) {
      const authNote = isBackendAuthFailure503(err)
        ? 'The response reported a database authentication failure (HTTP 503). Verify backend Neo4j credentials and inspect current workspace state before attempting another import.'
        : 'HTTP 503 can indicate database unavailability, lock/pool pressure, an upstream proxy outage, or an incomplete commit after submission and cannot prove whether the workspace replacement committed or rolled back.';
      return {
        kind: 'uncertain_outcome',
        record: {
          occurredAtIso: nowIso,
          statusCode: 503,
          errorKind: 'HTTP',
          technicalDetail: err.detail || 'Database service unavailable',
          explanation: authNote,
          trafficSelected: context.trafficSelected,
          alertsSelected: context.alertsSelected,
        },
      };
    }

    if (err.status === 504) {
      const detailNote = isBackendQueryTimeout504(err)
        ? 'The response reported a database timeout (HTTP 504), or an upstream gateway timed out before returning a final commit confirmation. Do not assume rollback without verifying workspace state.'
        : 'An upstream gateway or server timeout (HTTP 504) occurred before confirmation was received. A 504 response does not prove backend rollback.';
      return {
        kind: 'uncertain_outcome',
        record: {
          occurredAtIso: nowIso,
          statusCode: 504,
          errorKind: 'HTTP',
          technicalDetail: err.detail || 'Gateway timeout (HTTP 504)',
          explanation: detailNote,
          trafficSelected: context.trafficSelected,
          alertsSelected: context.alertsSelected,
        },
      };
    }

    return {
      kind: 'uncertain_outcome',
      record: {
        occurredAtIso: nowIso,
        statusCode: err.status || null,
        errorKind: err.kind,
        technicalDetail: err.detail || `HTTP ${err.status} response`,
        explanation:
          'An unexpected or ambiguous server/proxy response was received after dispatch. Verify current workspace state before attempting another import.',
        trafficSelected: context.trafficSelected,
        alertsSelected: context.alertsSelected,
      },
    };
  }

  return {
    kind: 'uncertain_outcome',
    record: {
      occurredAtIso: nowIso,
      statusCode: null,
      errorKind: 'UNKNOWN',
      technicalDetail: 'Unexpected client error after import dispatch.',
      explanation:
        'An unexpected error occurred while processing the import response. Verify current workspace state before attempting another import.',
      trafficSelected: context.trafficSelected,
      alertsSelected: context.alertsSelected,
    },
  };
}
