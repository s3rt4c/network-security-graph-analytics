import React, { useEffect, useRef, useState } from 'react';
import { Activity, Check, Copy, Eye, RefreshCw, Search } from 'lucide-react';
import { isAbortError } from '../../api/client';
import { listFlowObservations } from '../../api/observations';
import type { FlowObservationTriageItemResponse, SafeCount } from '../../api/types';
import {
  describeFlowTriageListApiError,
  formatSafeCount,
  normalizeCommunityIdInput,
  normalizeOptionalIpInput,
  normalizeProtocolInput,
  normalizeRoutingDomainInput,
  normalizeSensorIdInput,
  validateCommunityIdInput,
  validateOptionalIpInput,
  validateProtocolInput,
  validateRoutingDomainInput,
  validateSensorIdInput,
  validateUtcTimeRange,
} from '../../utils/flowTriageHelpers';
import { truncateIdentifier, type CorrelationErrorSummary } from '../../utils/correlationHelpers';
import { Tag } from '../common/Badge';
import { Pagination } from '../common/Pagination';
import { Skeleton } from '../common/Skeleton';
import { FlowObservationDetailModal } from './FlowObservationDetailModal';

const PAGE_LIMIT = 50;
const NON_NEG_INT_STR_RE = /^\d+$/;

function isValidSafeCount(value: unknown): value is SafeCount {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0;
  }
  return typeof value === 'string' && NON_NEG_INT_STR_RE.test(value);
}

export interface ZeekFlowSearchPrefill {
  routingDomainId: string;
  communityId?: string;
  srcIp?: string;
  dstIp?: string;
  sourceAlertEventId: string;
  usedCommunityId: boolean;
  nonce: number;
}

interface ZeekFlowsViewProps {
  initialPrefill?: ZeekFlowSearchPrefill | null;
  onClearPrefill?: () => void;
}

interface AppliedFlowTriageQuery {
  routingDomainId?: string;
  sensorId?: string;
  communityId?: string;
  srcIp?: string;
  dstIp?: string;
  protocol?: string;
  startEpochNs?: string;
  endEpochNs?: string;
  offset: number;
  nonce: number;
}

const DEFAULT_APPLIED_QUERY: AppliedFlowTriageQuery = {
  offset: 0,
  nonce: 0,
};

function buildInitialAppliedQuery(prefill?: ZeekFlowSearchPrefill | null): AppliedFlowTriageQuery {
  if (!prefill) {
    return DEFAULT_APPLIED_QUERY;
  }
  return {
    routingDomainId: normalizeRoutingDomainInput(prefill.routingDomainId),
    communityId: prefill.communityId ? normalizeCommunityIdInput(prefill.communityId) : undefined,
    srcIp: prefill.srcIp ? normalizeOptionalIpInput(prefill.srcIp) : undefined,
    dstIp: prefill.dstIp ? normalizeOptionalIpInput(prefill.dstIp) : undefined,
    offset: 0,
    nonce: prefill.nonce,
  };
}

function formatEndpointWithPort(ip: string, port: number | null): string {
  if (port === null) {
    return ip;
  }
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

/**
 * Read-only V2 Zeek FlowObservation Triage Explorer view.
 * Lists ingested Zeek FlowObservations regardless of whether a persisted CORRELATED_WITH edge exists.
 */
export const ZeekFlowsView: React.FC<ZeekFlowsViewProps> = ({
  initialPrefill = null,
  onClearPrefill,
}) => {
  // Draft filter inputs (initialized cleanly from optional factual pivot prefill on mount)
  const [routingDomainInput, setRoutingDomainInput] = useState<string>(
    () => initialPrefill?.routingDomainId ?? ''
  );
  const [sensorInput, setSensorInput] = useState<string>('');
  const [communityIdInput, setCommunityIdInput] = useState<string>(
    () => initialPrefill?.communityId ?? ''
  );
  const [srcIpInput, setSrcIpInput] = useState<string>(() => initialPrefill?.srcIp ?? '');
  const [dstIpInput, setDstIpInput] = useState<string>(() => initialPrefill?.dstIp ?? '');
  const [protocolInput, setProtocolInput] = useState<string>('');
  const [startTimeInput, setStartTimeInput] = useState<string>('');
  const [endTimeInput, setEndTimeInput] = useState<string>('');
  const [validationError, setValidationError] = useState<{
    field:
      | 'routingDomain'
      | 'sensorId'
      | 'communityId'
      | 'srcIp'
      | 'dstIp'
      | 'protocol'
      | 'startTime'
      | 'endTime';
    message: string;
  } | null>(null);

  // Applied backend query state
  const [appliedQuery, setAppliedQuery] = useState<AppliedFlowTriageQuery>(() =>
    buildInitialAppliedQuery(initialPrefill)
  );

  // Result & modal state
  const [items, setItems] = useState<FlowObservationTriageItemResponse[]>([]);
  const [total, setTotal] = useState<SafeCount>(0);
  const [responseOffset, setResponseOffset] = useState<SafeCount>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<CorrelationErrorSummary | null>(null);
  const [selectedFlow, setSelectedFlow] = useState<FlowObservationTriageItemResponse | null>(null);
  const [copiedObsId, setCopiedObsId] = useState<string | null>(null);

  const requestIdRef = useRef<number>(0);
  const isMountedRef = useRef<boolean>(true);
  const copyTimerRef = useRef<number | null>(null);
  const copyReqIdRef = useRef<number>(0);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      copyReqIdRef.current += 1;
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const requestId = ++requestIdRef.current;

    listFlowObservations(
      {
        routing_domain_id: appliedQuery.routingDomainId,
        sensor_id: appliedQuery.sensorId,
        community_id: appliedQuery.communityId,
        src_ip: appliedQuery.srcIp,
        dst_ip: appliedQuery.dstIp,
        protocol: appliedQuery.protocol,
        start_epoch_ns: appliedQuery.startEpochNs,
        end_epoch_ns: appliedQuery.endEpochNs,
        limit: PAGE_LIMIT,
        offset: appliedQuery.offset,
      },
      controller.signal
    )
      .then((res) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          requestId !== requestIdRef.current
        ) {
          return;
        }
        if (
          !res ||
          !Array.isArray(res.items) ||
          !isValidSafeCount(res.total) ||
          !isValidSafeCount(res.offset)
        ) {
          setItems([]);
          setTotal(0);
          setResponseOffset(0);
          setError({
            status: null,
            title: 'Malformed Zeek FlowObservations Response',
            message:
              'The API returned an unexpected payload structure while loading Zeek FlowObservations. Retry or inspect backend logs.',
            canRetry: true,
          });
          setLoading(false);
          return;
        }
        setItems(res.items);
        setTotal(res.total);
        setResponseOffset(res.offset);
        setError(null);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          requestId !== requestIdRef.current ||
          isAbortError(err)
        ) {
          return;
        }
        setItems([]);
        setTotal(0);
        setResponseOffset(0);
        setError(
          describeFlowTriageListApiError(err, {
            routingDomainId: appliedQuery.routingDomainId,
          })
        );
        setLoading(false);
      });

    return () => {
      controller.abort();
    };
  }, [appliedQuery]);

  const clearCopyTimer = () => {
    copyReqIdRef.current += 1;
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
  };

  const handleFilterSubmit = (e: React.FormEvent) => {
    e.preventDefault();

    const domainError = validateRoutingDomainInput(routingDomainInput);
    if (domainError) {
      setValidationError({ field: 'routingDomain', message: domainError });
      return;
    }

    const sensorError = validateSensorIdInput(sensorInput);
    if (sensorError) {
      setValidationError({ field: 'sensorId', message: sensorError });
      return;
    }

    const cidError = validateCommunityIdInput(communityIdInput);
    if (cidError) {
      setValidationError({ field: 'communityId', message: cidError });
      return;
    }

    const srcIpError = validateOptionalIpInput(srcIpInput, 'Source IP (Originator)');
    if (srcIpError) {
      setValidationError({ field: 'srcIp', message: srcIpError });
      return;
    }

    const dstIpError = validateOptionalIpInput(dstIpInput, 'Destination IP (Responder)');
    if (dstIpError) {
      setValidationError({ field: 'dstIp', message: dstIpError });
      return;
    }

    const protocolError = validateProtocolInput(protocolInput);
    if (protocolError) {
      setValidationError({ field: 'protocol', message: protocolError });
      return;
    }

    const timeRange = validateUtcTimeRange(startTimeInput, endTimeInput);
    if (timeRange.error) {
      setValidationError({
        field: timeRange.field ?? 'startTime',
        message: timeRange.error,
      });
      return;
    }

    setValidationError(null);
    setSelectedFlow(null);
    clearCopyTimer();
    setCopiedObsId(null);
    setError(null);
    setLoading(true);
    onClearPrefill?.();
    setAppliedQuery((prev) => ({
      routingDomainId: normalizeRoutingDomainInput(routingDomainInput),
      sensorId: normalizeSensorIdInput(sensorInput),
      communityId: normalizeCommunityIdInput(communityIdInput),
      srcIp: normalizeOptionalIpInput(srcIpInput),
      dstIp: normalizeOptionalIpInput(dstIpInput),
      protocol: normalizeProtocolInput(protocolInput),
      startEpochNs: timeRange.startNs,
      endEpochNs: timeRange.endNs,
      offset: 0,
      nonce: prev.nonce + 1,
    }));
  };

  const handleClearFilters = () => {
    setRoutingDomainInput('');
    setSensorInput('');
    setCommunityIdInput('');
    setSrcIpInput('');
    setDstIpInput('');
    setProtocolInput('');
    setStartTimeInput('');
    setEndTimeInput('');
    setValidationError(null);
    setSelectedFlow(null);
    clearCopyTimer();
    setCopiedObsId(null);
    setError(null);
    setLoading(true);
    onClearPrefill?.();
    setAppliedQuery((prev) => ({
      ...DEFAULT_APPLIED_QUERY,
      nonce: prev.nonce + 1,
    }));
  };

  const handlePageChange = (newOffset: number) => {
    setSelectedFlow(null);
    clearCopyTimer();
    setCopiedObsId(null);
    setError(null);
    setLoading(true);
    setAppliedQuery((prev) => ({
      ...prev,
      offset: newOffset,
      nonce: prev.nonce + 1,
    }));
  };

  const handleRetry = () => {
    setError(null);
    setLoading(true);
    setAppliedQuery((prev) => ({
      ...prev,
      nonce: prev.nonce + 1,
    }));
  };

  const handleCopyObservationId = (observationId: string) => {
    if (!navigator.clipboard?.writeText) {
      return;
    }
    const copyReqId = ++copyReqIdRef.current;
    navigator.clipboard
      .writeText(observationId)
      .then(() => {
        if (!isMountedRef.current || copyReqIdRef.current !== copyReqId) return;
        setCopiedObsId(observationId);
        if (copyTimerRef.current !== null) {
          window.clearTimeout(copyTimerRef.current);
        }
        copyTimerRef.current = window.setTimeout(() => {
          if (!isMountedRef.current || copyReqIdRef.current !== copyReqId) return;
          setCopiedObsId(null);
          copyTimerRef.current = null;
        }, 2000);
      })
      .catch(() => {
        // Ignore clipboard permission errors cleanly
      });
  };

  const hasAnyFilter = Boolean(
    appliedQuery.routingDomainId ||
      appliedQuery.sensorId ||
      appliedQuery.communityId ||
      appliedQuery.srcIp ||
      appliedQuery.dstIp ||
      appliedQuery.protocol ||
      appliedQuery.startEpochNs !== undefined ||
      appliedQuery.endEpochNs !== undefined
  );
  const totalBigInt = BigInt(String(total));
  const offsetBigInt = BigInt(String(responseOffset));
  const isOutOfRangePage =
    !loading && !error && items.length === 0 && totalBigInt > 0n && offsetBigInt >= totalBigInt;
  const canUseNumericPagination =
    typeof total === 'number' &&
    typeof responseOffset === 'number' &&
    Number.isSafeInteger(total) &&
    Number.isSafeInteger(responseOffset) &&
    total >= 0 &&
    responseOffset >= 0 &&
    Number.isSafeInteger(responseOffset + PAGE_LIMIT);
  const losslessRangeStart = items.length > 0 ? offsetBigInt + 1n : 0n;
  const losslessRangeEnd = items.length > 0 ? offsetBigInt + BigInt(items.length) : 0n;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      {/* Explanatory Read-Only Semantic Notice */}
      <div className="info-banner" style={{ alignItems: 'flex-start' }}>
        <Activity size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: '0.1rem' }} />
        <div>
          <strong>V2 Zeek FlowObservations (Read-Only Triage):</strong> Lists discrete persisted Zeek{' '}
          <code>conn.log</code> flow records whether or not a persisted Suricata correlation edge
          exists. A persisted link indicates stored graph edge presence only (including{' '}
          <code>unverified_incomplete</code> edges), not a currently verified match.{' '}
          <strong>
            The absence of a persisted relationship does not prove benign activity, rejection,
            ambiguity, or evaluation status.
          </strong>{' '}
          Originator/responder IP filters match exact observed Zeek flow direction without automatic
          bidirectional expansion, and querying never executes correlation recalculation.
        </div>
      </div>

      {/* Optional Factual Suricata-to-Zeek Pivot Notice */}
      {initialPrefill && (
        <div
          className="info-banner"
          role="note"
          data-testid="zeek-pivot-prefill-banner"
          style={{
            alignItems: 'flex-start',
            borderColor: 'var(--accent-cyan-border, #bae6fd)',
          }}
        >
          <div>
            <strong>Factual Suricata-to-Zeek Search Prefill:</strong> Search prefilled from Suricata
            AlertEvent <code className="font-mono">{truncateIdentifier(initialPrefill.sourceAlertEventId, 12, 6)}</code>{' '}
            using recorded {initialPrefill.usedCommunityId ? 'RoutingDomain and Community ID' : 'RoutingDomain and observed packet src/dst direction (Community ID was absent)'}.{' '}
            {!initialPrefill.usedCommunityId && (
              <>
                Directional IP filters match Zeek originator/responder order only; if the alert
                fired on a responder-to-originator (<code>to_client</code>) packet, swap Source and
                Destination IP filters to check reverse direction.{' '}
              </>
            )}
            Matching Zeek FlowObservations are search candidates only and do <strong>not</strong>{' '}
            prove a correlation or alert match.
          </div>
        </div>
      )}

      {/* Filter Toolbar */}
      <section className="card" aria-label="Filter Zeek FlowObservations">
        <form
          onSubmit={handleFilterSubmit}
          style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}
        >
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 190px), 1fr))',
              gap: '0.85rem',
            }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', minWidth: 0 }}>
              <label
                htmlFor="v2-flows-filter-domain"
                style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}
              >
                RoutingDomain
              </label>
              <input
                id="v2-flows-filter-domain"
                type="text"
                placeholder="e.g. demo-v2-corp"
                value={routingDomainInput}
                onChange={(e) => setRoutingDomainInput(e.target.value)}
                aria-invalid={validationError?.field === 'routingDomain'}
                aria-describedby={
                  validationError?.field === 'routingDomain'
                    ? 'v2-flows-validation-error'
                    : undefined
                }
                style={{ width: '100%' }}
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', minWidth: 0 }}>
              <label
                htmlFor="v2-flows-filter-sensor"
                style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}
              >
                Sensor ID
              </label>
              <input
                id="v2-flows-filter-sensor"
                type="text"
                className="font-mono"
                placeholder="e.g. zeek-demo-01"
                value={sensorInput}
                onChange={(e) => setSensorInput(e.target.value)}
                aria-invalid={validationError?.field === 'sensorId'}
                aria-describedby={
                  validationError?.field === 'sensorId' ? 'v2-flows-validation-error' : undefined
                }
                style={{ width: '100%' }}
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', minWidth: 0 }}>
              <label
                htmlFor="v2-flows-filter-community-id"
                style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}
              >
                Community ID
              </label>
              <input
                id="v2-flows-filter-community-id"
                type="text"
                className="font-mono"
                placeholder="e.g. 1:..."
                value={communityIdInput}
                onChange={(e) => setCommunityIdInput(e.target.value)}
                aria-invalid={validationError?.field === 'communityId'}
                aria-describedby={
                  validationError?.field === 'communityId'
                    ? 'v2-flows-validation-error'
                    : undefined
                }
                style={{ width: '100%' }}
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', minWidth: 0 }}>
              <label
                htmlFor="v2-flows-filter-src-ip"
                style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}
              >
                Source IP (Originator)
              </label>
              <input
                id="v2-flows-filter-src-ip"
                type="text"
                className="font-mono"
                placeholder="e.g. 192.0.2.10"
                value={srcIpInput}
                onChange={(e) => setSrcIpInput(e.target.value)}
                aria-invalid={validationError?.field === 'srcIp'}
                aria-describedby={
                  validationError?.field === 'srcIp' ? 'v2-flows-validation-error' : undefined
                }
                style={{ width: '100%' }}
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', minWidth: 0 }}>
              <label
                htmlFor="v2-flows-filter-dst-ip"
                style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}
              >
                Destination IP (Responder)
              </label>
              <input
                id="v2-flows-filter-dst-ip"
                type="text"
                className="font-mono"
                placeholder="e.g. 198.51.100.20"
                value={dstIpInput}
                onChange={(e) => setDstIpInput(e.target.value)}
                aria-invalid={validationError?.field === 'dstIp'}
                aria-describedby={
                  validationError?.field === 'dstIp' ? 'v2-flows-validation-error' : undefined
                }
                style={{ width: '100%' }}
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', minWidth: 0 }}>
              <label
                htmlFor="v2-flows-filter-protocol"
                style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}
              >
                Protocol
              </label>
              <input
                id="v2-flows-filter-protocol"
                type="text"
                className="font-mono"
                placeholder="e.g. TCP, UDP"
                value={protocolInput}
                onChange={(e) => setProtocolInput(e.target.value)}
                aria-invalid={validationError?.field === 'protocol'}
                aria-describedby={
                  validationError?.field === 'protocol' ? 'v2-flows-validation-error' : undefined
                }
                style={{ width: '100%' }}
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', minWidth: 0 }}>
              <label
                htmlFor="v2-flows-filter-start"
                style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}
              >
                Start Time (UTC)
              </label>
              <input
                id="v2-flows-filter-start"
                type="text"
                className="font-mono"
                placeholder="2026-11-23T10:00:00Z"
                value={startTimeInput}
                onChange={(e) => setStartTimeInput(e.target.value)}
                aria-invalid={validationError?.field === 'startTime'}
                aria-describedby={
                  validationError?.field === 'startTime'
                    ? 'v2-flows-validation-error v2-flows-filter-help'
                    : 'v2-flows-filter-help'
                }
                style={{ width: '100%' }}
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', minWidth: 0 }}>
              <label
                htmlFor="v2-flows-filter-end"
                style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}
              >
                End Time (UTC)
              </label>
              <input
                id="v2-flows-filter-end"
                type="text"
                className="font-mono"
                placeholder="2026-11-23T10:05:00Z"
                value={endTimeInput}
                onChange={(e) => setEndTimeInput(e.target.value)}
                aria-invalid={validationError?.field === 'endTime'}
                aria-describedby={
                  validationError?.field === 'endTime'
                    ? 'v2-flows-validation-error v2-flows-filter-help'
                    : 'v2-flows-filter-help'
                }
                style={{ width: '100%' }}
              />
            </div>
          </div>

          <div
            id="v2-flows-filter-help"
            style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}
          >
            UTC filters convert via exact BigInt nanoseconds to inclusive{' '}
            <code>start_epoch_ns</code> bounds (observations with null <code>start_epoch_ns</code>{' '}
            are excluded when a time bound is active). Originator/Responder IP filters match exact
            observed direction only.
          </div>

          {validationError && (
            <div
              id="v2-flows-validation-error"
              role="alert"
              style={{
                backgroundColor: 'var(--accent-rose-dim)',
                border: '1px solid var(--accent-rose-border)',
                color: 'var(--accent-rose-hover)',
                padding: '0.55rem 0.85rem',
                borderRadius: 'var(--radius-sm)',
                fontSize: '0.82rem',
                fontWeight: 500,
              }}
            >
              {validationError.message}
            </div>
          )}

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: '0.75rem',
            }}
          >
            <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              Ordered deterministically by <code>start_epoch_ns</code> ascending (NULL last),{' '}
              <code>observation_id</code> tie-breaker.
            </div>
            <div style={{ display: 'flex', gap: '0.55rem' }}>
              <button
                type="submit"
                className="btn-primary"
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.35rem',
                  fontSize: '0.82rem',
                }}
              >
                <Search size={14} aria-hidden="true" />
                <span>Apply Filters</span>
              </button>
              <button
                type="button"
                className="btn-secondary"
                onClick={handleClearFilters}
                style={{ fontSize: '0.82rem' }}
              >
                Clear Filters
              </button>
            </div>
          </div>
        </form>
      </section>

      {/* Active Filter Context Bar */}
      {!loading && !error && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '0.5rem',
            fontSize: '0.8rem',
            color: 'var(--text-secondary)',
          }}
        >
          <div>
            Matching Zeek FlowObservations:{' '}
            <strong className="font-mono" style={{ color: 'var(--text-primary)' }}>
              {formatSafeCount(total)}
            </strong>
          </div>
          {hasAnyFilter && (
            <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
              {appliedQuery.routingDomainId && (
                <Tag label={`domain=${appliedQuery.routingDomainId}`} variant="cyan" />
              )}
              {appliedQuery.sensorId && (
                <Tag label={`sensor=${appliedQuery.sensorId}`} variant="slate" />
              )}
              {appliedQuery.communityId && (
                <Tag label={`community_id=${appliedQuery.communityId}`} variant="indigo" />
              )}
              {appliedQuery.srcIp && (
                <Tag label={`src_ip=${appliedQuery.srcIp}`} variant="slate" />
              )}
              {appliedQuery.dstIp && (
                <Tag label={`dst_ip=${appliedQuery.dstIp}`} variant="slate" />
              )}
              {appliedQuery.protocol && (
                <Tag label={`protocol=${appliedQuery.protocol}`} variant="indigo" />
              )}
              {appliedQuery.startEpochNs !== undefined && (
                <Tag label={`start_ns>=${appliedQuery.startEpochNs}`} variant="slate" />
              )}
              {appliedQuery.endEpochNs !== undefined && (
                <Tag label={`end_ns<=${appliedQuery.endEpochNs}`} variant="slate" />
              )}
            </div>
          )}
        </div>
      )}

      {/* Explicit Non-Masked API Error Panel */}
      {error && (
        <div
          className={error.status === 503 ? 'warning-banner' : undefined}
          role="alert"
          style={
            error.status === 503
              ? {
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '1rem',
                  flexWrap: 'wrap',
                }
              : {
                  backgroundColor: 'var(--accent-rose-dim)',
                  border: '1px solid var(--accent-rose-border)',
                  color: 'var(--accent-rose-hover)',
                  padding: '0.85rem 1rem',
                  borderRadius: 'var(--radius-sm)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '1rem',
                  flexWrap: 'wrap',
                }
          }
        >
          <div>
            <div style={{ fontWeight: 700, fontSize: '0.88rem', marginBottom: '0.2rem' }}>
              {error.title}
            </div>
            <div style={{ fontSize: '0.82rem' }}>{error.message}</div>
          </div>
          {error.canRetry && (
            <button
              type="button"
              className="btn-secondary"
              onClick={handleRetry}
              aria-label="Retry loading Zeek FlowObservations"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.35rem',
                fontSize: '0.8rem',
                flexShrink: 0,
              }}
            >
              <RefreshCw size={14} aria-hidden="true" />
              <span>Retry</span>
            </button>
          )}
        </div>
      )}

      {/* Results Table */}
      <div className="table-container" role="region" aria-label="Zeek FlowObservations table">
        <div className="sr-only" aria-live="polite">
          {loading ? 'Loading Zeek FlowObservations' : ''}
        </div>
        <table aria-label="Zeek FlowObservations">
          <thead>
            <tr>
              <th>Recorded Time</th>
              <th>Zeek UID / Community ID</th>
              <th>Originator IP:Port</th>
              <th>Responder IP:Port</th>
              <th>Protocol / Service</th>
              <th>Conn State</th>
              <th>RoutingDomain</th>
              <th>Persisted Link</th>
              <th style={{ width: '175px' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              Array.from({ length: 4 }).map((_, i) => (
                <tr key={i}>
                  <td><Skeleton height="18px" width="145px" /></td>
                  <td><Skeleton height="18px" width="150px" /></td>
                  <td><Skeleton height="18px" width="125px" /></td>
                  <td><Skeleton height="18px" width="125px" /></td>
                  <td><Skeleton height="18px" width="85px" /></td>
                  <td><Skeleton height="18px" width="55px" /></td>
                  <td><Skeleton height="18px" width="105px" /></td>
                  <td><Skeleton height="18px" width="145px" /></td>
                  <td><Skeleton height="18px" width="130px" /></td>
                </tr>
              ))
            ) : error ? (
              <tr>
                <td colSpan={9} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-muted)' }}>
                  Zeek FlowObservations could not be loaded. See the error banner above.
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={9} style={{ textAlign: 'center', padding: '2.25rem 1.5rem' }}>
                  <div
                    style={{
                      fontWeight: 600,
                      fontSize: '0.92rem',
                      color: 'var(--text-primary)',
                      marginBottom: '0.35rem',
                    }}
                  >
                    {isOutOfRangePage
                      ? 'Requested page exceeds available FlowObservation results'
                      : 'No Zeek FlowObservations matched the current filters'}
                  </div>
                  <div
                    style={{
                      fontSize: '0.82rem',
                      color: 'var(--text-muted)',
                      maxWidth: '640px',
                      margin: '0 auto',
                      lineHeight: 1.5,
                    }}
                  >
                    {isOutOfRangePage
                      ? `Current page offset (${formatSafeCount(responseOffset)}) is past the total matching FlowObservation count (${formatSafeCount(total)}). Return to page 1 or clear filters.`
                      : 'No persisted Zeek FlowObservation records match these query parameters. Verify V2 Zeek ingestion has run or broaden filters.'}
                  </div>
                </td>
              </tr>
            ) : (
              items.map((item) => {
                const isCopied = copiedObsId === item.observation_id;
                const tsDisplay = item.start_epoch_decimal ?? item.start_ts;
                return (
                  <tr key={item.observation_id}>
                    <td style={{ verticalAlign: 'top' }}>
                      <div
                        className="font-mono"
                        style={{ fontSize: '0.78rem', color: 'var(--text-primary)' }}
                      >
                        {tsDisplay}
                      </div>
                      {item.start_epoch_decimal === null ? (
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                          Epoch not recorded (null)
                        </div>
                      ) : item.duration_decimal !== null ? (
                        <div
                          className="font-mono"
                          style={{ fontSize: '0.71rem', color: 'var(--text-muted)', marginTop: '0.12rem' }}
                        >
                          dur={item.duration_decimal}s
                        </div>
                      ) : null}
                    </td>
                    <td style={{ verticalAlign: 'top' }}>
                      <div
                        className="font-mono"
                        style={{ fontWeight: 600, fontSize: '0.8rem', color: 'var(--text-primary)' }}
                      >
                        {item.zeek_uid}
                      </div>
                      <div
                        className="font-mono"
                        style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '0.12rem' }}
                        title={item.community_id ?? undefined}
                      >
                        {item.community_id ?? 'No Community ID'}
                      </div>
                    </td>
                    <td
                      className="font-mono"
                      style={{ fontSize: '0.79rem', color: 'var(--text-primary)', verticalAlign: 'top' }}
                    >
                      {formatEndpointWithPort(item.src_ip, item.src_port)}
                    </td>
                    <td
                      className="font-mono"
                      style={{ fontSize: '0.79rem', color: 'var(--text-primary)', verticalAlign: 'top' }}
                    >
                      {formatEndpointWithPort(item.dst_ip, item.dst_port)}
                    </td>
                    <td style={{ verticalAlign: 'top' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
                        <Tag label={item.protocol} variant="slate" />
                        <span
                          className="font-mono"
                          style={{ fontSize: '0.76rem', color: item.service ? 'var(--text-primary)' : 'var(--text-muted)' }}
                        >
                          {item.service ?? 'Not recorded'}
                        </span>
                      </div>
                    </td>
                    <td style={{ verticalAlign: 'top' }}>
                      {item.conn_state ? (
                        <Tag label={item.conn_state} variant="indigo" />
                      ) : (
                        <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                          Not recorded
                        </span>
                      )}
                    </td>
                    <td style={{ verticalAlign: 'top' }}>
                      <div className="font-mono" style={{ fontSize: '0.78rem', color: 'var(--text-primary)' }}>
                        {item.routing_domain_id}
                      </div>
                      <div
                        className="font-mono"
                        style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '0.12rem' }}
                      >
                        {item.sensor_id}
                      </div>
                    </td>
                    <td style={{ verticalAlign: 'top' }}>
                      <Tag
                        label={
                          item.has_persisted_correlation
                            ? 'Persisted link present'
                            : 'No persisted link recorded'
                        }
                        variant={item.has_persisted_correlation ? 'emerald' : 'slate'}
                      />
                    </td>
                    <td style={{ verticalAlign: 'top' }}>
                      <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={() => setSelectedFlow(item)}
                          aria-label={`Inspect Zeek FlowObservation ${item.observation_id}`}
                          style={{
                            fontSize: '0.75rem',
                            padding: '0.24rem 0.55rem',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '0.3rem',
                          }}
                        >
                          <Eye size={13} aria-hidden="true" />
                          <span>Inspect</span>
                        </button>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={() => handleCopyObservationId(item.observation_id)}
                          aria-label={`Copy FlowObservation ID ${item.observation_id}`}
                          title={item.observation_id}
                          style={{
                            fontSize: '0.73rem',
                            padding: '0.24rem 0.5rem',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '0.25rem',
                          }}
                        >
                          {isCopied ? (
                            <Check size={12} aria-hidden="true" />
                          ) : (
                            <Copy size={12} aria-hidden="true" />
                          )}
                          <span>{isCopied ? 'Copied' : truncateIdentifier(item.observation_id, 6, 4)}</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {!loading && !error && totalBigInt > 0n && canUseNumericPagination && (
        <Pagination
          offset={responseOffset}
          limit={PAGE_LIMIT}
          total={total}
          onPageChange={handlePageChange}
          itemLabel="Zeek flow observations"
        />
      )}

      {!loading && !error && totalBigInt > 0n && !canUseNumericPagination && (
        <div
          className="card"
          style={{
            padding: '0.65rem 0.9rem',
            fontSize: '0.8rem',
            color: 'var(--text-secondary)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '0.75rem',
          }}
        >
          <div>
            {items.length > 0 ? (
              <>
                Showing <span className="font-mono">{losslessRangeStart.toString()}</span> to{' '}
                <span className="font-mono">{losslessRangeEnd.toString()}</span> of{' '}
                <span className="font-mono">{formatSafeCount(total)}</span> Zeek flow observations
                (offset <span className="font-mono">{formatSafeCount(responseOffset)}</span>;
                numeric page controls disabled above safe integer range)
              </>
            ) : (
              <>
                Offset <span className="font-mono">{formatSafeCount(responseOffset)}</span> of{' '}
                <span className="font-mono">{formatSafeCount(total)}</span> total Zeek flow
                observations (numeric page controls disabled above safe integer range)
              </>
            )}
          </div>
          {offsetBigInt > 0n && (
            <button
              type="button"
              className="btn-secondary"
              onClick={() => handlePageChange(0)}
              style={{ padding: '0.25rem 0.65rem', fontSize: '0.75rem' }}
            >
              Return to Page 1
            </button>
          )}
        </div>
      )}

      {/* Independent FlowObservation Forensic Inspector Modal */}
      <FlowObservationDetailModal target={selectedFlow} onClose={() => setSelectedFlow(null)} />
    </div>
  );
};
