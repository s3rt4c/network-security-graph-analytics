import { ApiError, formatTimeoutDuration, type ApiErrorKind } from '../api/client';
import type {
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
 * Intentionally excludes raw uploaded files, credentials, and telemetry payloads.
 */
export interface UncertainImportRecord {
  occurredAtIso: string;
  statusCode: number | null;
  errorKind: ApiErrorKind | 'UNKNOWN';
  technicalDetail: string;
  explanation: string;
  trafficSelected: boolean;
  alertsSelected: boolean;
}

export type DestructiveImportFailureClassification =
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

export function isBackendAuthFailure503(err: ApiError): boolean {
  return err.status === 503 && err.detail.toLowerCase() === 'database authentication failure';
}

export function isBackendQueryTimeout504(err: ApiError): boolean {
  return err.status === 504 && err.detail.toLowerCase() === 'database query timed out';
}

/**
 * Describe a read-only API error into a sanitized, non-leaky title, message, and retry flag.
 * Handles client TIMEOUT, HTTP 504, HTTP 503 (distinguishing auth vs unavailability),
 * HTTP 403/409/413/422/500, NETWORK, and INVALID_RESPONSE consistently.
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
            'The backend could not authenticate with Neo4j (HTTP 503). This is a server configuration or credential error, not a transient outage; verify backend database credentials before retrying.',
          canRetry: false,
        };
      }
      return {
        status: 503,
        kind: 'HTTP',
        title: 'Database Service Temporarily Unavailable (HTTP 503)',
        message: `The Neo4j database or backend service could not complete the request while ${actionVerb}. This indicates a service availability, pool, lock, or connectivity issue and does not mean ${resourceLabel} are absent.`,
        canRetry: true,
      };
    }

    if (err.status === 504) {
      if (isBackendQueryTimeout504(err)) {
        return {
          status: 504,
          kind: 'HTTP',
          title: 'Database Query Timed Out (HTTP 504)',
          message: `The backend database query exceeded its server-side timeout while ${actionVerb}. Narrow your filters or retry when the database is less busy.`,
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
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.enabled === 'boolean' &&
    typeof v.max_file_size_bytes === 'number' &&
    Number.isFinite(v.max_file_size_bytes) &&
    typeof v.max_file_size_mb === 'number' &&
    Number.isFinite(v.max_file_size_mb)
  );
}

export function isValidImportValidationResponse(value: unknown): value is ImportValidationResponse {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.valid === 'boolean' &&
    typeof v.can_import === 'boolean' &&
    typeof v.message === 'string' &&
    Boolean(v.traffic && typeof v.traffic === 'object') &&
    Boolean(v.alerts && typeof v.alerts === 'object')
  );
}

export function isValidImportResultResponse(value: unknown): value is ImportResultResponse {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  if (
    v.success !== true ||
    typeof v.workspace_replaced !== 'boolean' ||
    typeof v.traffic_records_persisted !== 'number' ||
    !Number.isFinite(v.traffic_records_persisted) ||
    typeof v.alert_facts_persisted !== 'number' ||
    !Number.isFinite(v.alert_facts_persisted) ||
    typeof v.message !== 'string' ||
    !v.capabilities ||
    typeof v.capabilities !== 'object'
  ) {
    return false;
  }
  const caps = v.capabilities as Record<string, unknown>;
  return (
    typeof caps.network_topology === 'boolean' &&
    typeof caps.ip_investigation === 'boolean' &&
    typeof caps.communication_paths === 'boolean' &&
    typeof caps.alert_facts === 'boolean' &&
    typeof caps.traffic_alert_correlations === 'boolean'
  );
}

/**
 * Conservatively classify a POST /api/v1/import failure into either:
 * - `known_rejected`: Only when the verified backend contract establishes pre-mutation
 *   rejection (structured JSON HTTP 403, 409, 413, or 422).
 * - `uncertain_outcome`: All ambiguous post-dispatch failures (TIMEOUT, NETWORK, ABORTED,
 *   INVALID_RESPONSE, HTTP 503, HTTP 504, any other 5xx, non-JSON/ambiguous status codes).
 */
export function classifyDestructiveImportFailure(
  err: unknown,
  context: { trafficSelected: boolean; alertsSelected: boolean }
): DestructiveImportFailureClassification {
  const nowIso = new Date().toISOString();

  if (err instanceof ApiError) {
    // Only structured JSON pre-mutation rejections from the backend contract establish
    // that Neo4j workspace replacement was not started.
    if (
      err.kind === 'HTTP' &&
      err.isJsonDetail &&
      (err.status === 403 || err.status === 409 || err.status === 413 || err.status === 422)
    ) {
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
        ? 'The server reported a database authentication failure (HTTP 503).'
        : 'HTTP 503 can indicate database unavailability, lock/pool pressure, or an incomplete commit after submission and cannot prove whether the workspace replacement committed or rolled back.';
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
        ? 'The backend reported a database timeout (HTTP 504), or an upstream gateway timed out before returning a final commit confirmation. Do not assume rollback without verifying workspace state.'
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
