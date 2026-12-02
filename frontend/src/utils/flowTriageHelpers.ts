import { ApiError } from '../api/client';
import {
  formatSafeCount,
  normalizeRoutingDomainInput,
  normalizeSensorIdInput,
  validateRoutingDomainInput,
  validateSensorIdInput,
  validateUtcTimeRange,
} from './alertTriageHelpers';
import type { CorrelationErrorSummary } from './correlationHelpers';

export {
  formatSafeCount,
  normalizeRoutingDomainInput,
  normalizeSensorIdInput,
  validateRoutingDomainInput,
  validateSensorIdInput,
  validateUtcTimeRange,
};

const STRICT_IPV4_RE = /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/;
const HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;

function isStrictIPv4(value: string): boolean {
  if (!STRICT_IPV4_RE.test(value)) {
    return false;
  }
  const parts = value.split('.');
  return parts.every((part) => {
    const n = Number(part);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

function isStrictIPv6(value: string): boolean {
  if (!value.includes(':') || value.includes('%') || value.includes(':::')) {
    return false;
  }
  const doubleColonParts = value.split('::');
  if (doubleColonParts.length > 2) {
    return false;
  }
  const hasCompression = doubleColonParts.length === 2;

  const parseSegment = (segment: string, allowTrailingIpv4: boolean): number | null => {
    if (segment === '') {
      return hasCompression ? 0 : null;
    }
    const tokens = segment.split(':');
    let groupCount = 0;
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok === '') {
        return null;
      }
      if (i === tokens.length - 1 && allowTrailingIpv4 && tok.includes('.')) {
        if (!isStrictIPv4(tok)) {
          return null;
        }
        groupCount += 2;
      } else {
        if (!HEXTET_RE.test(tok)) {
          return null;
        }
        groupCount += 1;
      }
    }
    return groupCount;
  };

  if (!hasCompression) {
    const totalGroups = parseSegment(value, true);
    return totalGroups === 8;
  }

  const [left, right] = doubleColonParts;
  if (left.includes('.')) {
    return false;
  }
  const leftGroups = left === '' ? 0 : parseSegment(left, false);
  const rightGroups = right === '' ? 0 : parseSegment(right, true);
  if (leftGroups === null || rightGroups === null) {
    return false;
  }
  return leftGroups + rightGroups < 8;
}

/**
 * Validate an optional case-sensitive Community ID filter input (fail-closed on blank whitespace).
 */
export function validateCommunityIdInput(raw: string): string | null {
  if (raw === '') {
    return null;
  }
  if (raw.trim() === '') {
    return 'Community ID must not be blank whitespace. Clear the field to query all flows.';
  }
  return null;
}

/**
 * Normalize a validated optional Community ID input without altering Base64 case.
 */
export function normalizeCommunityIdInput(raw: string): string | undefined {
  const cleaned = raw.trim();
  return cleaned === '' ? undefined : cleaned;
}

/**
 * Validate an optional directional IPv4/IPv6 filter input (fail-closed on blank or invalid IP).
 */
export function validateOptionalIpInput(raw: string, fieldLabel: string): string | null {
  if (raw === '') {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed === '') {
    return `${fieldLabel} must not be blank whitespace. Clear the field to remove this filter.`;
  }
  if (!isStrictIPv4(trimmed) && !isStrictIPv6(trimmed)) {
    return `${fieldLabel} must be a valid IPv4 or IPv6 address.`;
  }
  return null;
}

/**
 * Normalize a validated optional IP string by trimming whitespace.
 */
export function normalizeOptionalIpInput(raw: string): string | undefined {
  const cleaned = raw.trim();
  return cleaned === '' ? undefined : cleaned;
}

/**
 * Validate an optional transport protocol filter input (fail-closed on blank whitespace).
 */
export function validateProtocolInput(raw: string): string | null {
  if (raw === '') {
    return null;
  }
  if (raw.trim() === '') {
    return 'Protocol must not be blank whitespace. Clear the field to query all protocols.';
  }
  return null;
}

/**
 * Normalize a validated optional protocol input to trimmed uppercase (`TCP`, `UDP`, `ICMP`, etc.).
 */
export function normalizeProtocolInput(raw: string): string | undefined {
  const normalized = raw.trim().toUpperCase();
  return normalized === '' ? undefined : normalized;
}

/**
 * Translate ApiError and unexpected fetch failures when loading V2 Zeek FlowObservations.
 */
export function describeFlowTriageListApiError(
  err: unknown,
  context: { routingDomainId?: string }
): CorrelationErrorSummary {
  if (err instanceof ApiError) {
    if (err.status === 422) {
      return {
        status: 422,
        title: 'Invalid FlowObservation Query Parameters (HTTP 422)',
        message: err.detail || 'The backend rejected the submitted filter or pagination parameters.',
        canRetry: false,
      };
    }

    if (err.status === 503) {
      return {
        status: 503,
        title: 'Database Service Temporarily Unavailable (HTTP 503)',
        message:
          'The Neo4j graph database is currently unreachable. This indicates a service availability issue and does not mean Zeek FlowObservations are absent.',
        canRetry: true,
      };
    }

    if (err.status >= 500) {
      return {
        status: err.status,
        title: `Internal Server Error (HTTP ${err.status})`,
        message:
          'The backend server encountered an unexpected or fail-closed integrity error while retrieving Zeek FlowObservations. No stack traces are exposed; please retry or inspect backend logs.',
        canRetry: true,
      };
    }

    if (err.status === 0) {
      return {
        status: 0,
        title: 'Network Connection Error',
        message:
          'Could not connect to the API server while loading Zeek FlowObservations. Verify backend availability and retry.',
        canRetry: true,
      };
    }

    return {
      status: err.status,
      title: `Zeek FlowObservations Request Failed (HTTP ${err.status})`,
      message: `The Zeek FlowObservations request could not be completed (HTTP ${err.status})${
        context.routingDomainId ? ` for RoutingDomain "${context.routingDomainId}"` : ''
      }.`,
      canRetry: true,
    };
  }

  return {
    status: null,
    title: 'Unexpected Error',
    message: 'An unexpected client error occurred while loading Zeek FlowObservations.',
    canRetry: true,
  };
}
