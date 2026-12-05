import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  GitFork,
  Maximize2,
  Network,
  RotateCcw,
  ShieldAlert,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { isAbortError } from '../../api/client';
import { getV2AlertInvestigationGraph } from '../../api/graph';
import { getAlertEvent, getFlowObservation } from '../../api/observations';
import type {
  AlertEventDetailResponse,
  AlertEventTriageItemResponse,
  FlowObservationDetailResponse,
  V2AlertDefinitionGraphNode,
  V2AlertInvestigationGraphResponse,
  V2CorrelatedWithGraphEdge,
  V2InvestigationGraphEdge,
  V2InvestigationGraphNode,
  V2IPAddressGraphNode,
  V2StructuralGraphEdge,
} from '../../api/types';
import {
  describeV2InvestigationGraphApiError,
  formatSafeCount,
} from '../../utils/alertTriageHelpers';
import {
  describeObservationDetailApiError,
  truncateIdentifier,
  type CorrelationErrorSummary,
} from '../../utils/correlationHelpers';
import { Modal } from '../common/Modal';
import { Tag } from '../common/Badge';
import { AlertEventDetailPanel } from '../correlations/AlertEventDetailPanel';
import { EvidenceFieldRow, ObservationDetailAsyncState } from '../correlations/EvidenceFieldRow';
import { FlowObservationDetailPanel } from '../correlations/FlowObservationDetailPanel';
import { VerificationStatusBadge } from '../correlations/VerificationStatusBadge';
import {
  V2InvestigationGraphCanvas,
  type V2GraphLayoutName,
  type V2InvestigationGraphCanvasHandle,
} from '../graph/V2InvestigationGraphCanvas';
import {
  isValidV2InvestigationGraphResponse,
  parseSafeCountToBigInt,
} from '../graph/transformV2InvestigationGraph';

interface AlertInvestigationGraphModalProps {
  target: AlertEventTriageItemResponse | null;
  onClose: () => void;
}

interface AlertInvestigationGraphModalContentProps {
  target: AlertEventTriageItemResponse;
  onClose: () => void;
}

type GraphLoadSlot =
  | { status: 'loading'; data: null; error: null }
  | { status: 'success'; data: V2AlertInvestigationGraphResponse; error: null }
  | { status: 'error'; data: null; error: CorrelationErrorSummary };

type DetailCacheEntry<T> =
  | { status: 'success'; data: T }
  | { status: 'error'; error: CorrelationErrorSummary };

type SelectedGraphElement =
  | { kind: 'node'; node: V2InvestigationGraphNode }
  | { kind: 'edge'; edge: V2InvestigationGraphEdge };

const STRUCTURAL_RELATIONSHIP_NOTES: Record<V2StructuralGraphEdge['type'], string> = {
  HAS_SOURCE: 'Persisted Suricata AlertEvent packet source IP relationship (not attacker proof).',
  HAS_DESTINATION: 'Persisted Suricata AlertEvent packet destination IP relationship (not victim proof).',
  TRIGGERED_RULE: 'Persisted Suricata AlertEvent detection rule relationship.',
  HAS_ORIGINATOR: 'Persisted Zeek FlowObservation originator IP relationship.',
  HAS_RESPONDER: 'Persisted Zeek FlowObservation responder IP relationship.',
};

function describeSelectorNode(node: V2InvestigationGraphNode): { badge: string; label: string } {
  switch (node.type) {
    case 'AlertEvent':
      return {
        badge: 'AlertEvent (Center)',
        label: `Suricata SID ${formatSafeCount(node.sid)} · ${truncateIdentifier(node.event_id, 8, 6)}`,
      };
    case 'FlowObservation':
      return {
        badge: 'FlowObservation',
        label: `Zeek ${node.protocol}${node.dst_port !== null ? `:${node.dst_port}` : ''} · ${node.zeek_uid}`,
      };
    case 'IPAddress':
      return {
        badge: 'IPAddress',
        label: node.address,
      };
    case 'AlertDefinition':
      return {
        badge: 'AlertDefinition',
        label: `${node.engine ?? 'rule'}:${node.ruleset_namespace} · SID ${formatSafeCount(node.sid)}`,
      };
  }
}

function formatShortNodeRef(nodeId: string): string {
  const colonIdx = nodeId.indexOf(':');
  if (colonIdx < 0) {
    return truncateIdentifier(nodeId, 8, 4);
  }
  const prefix = nodeId.slice(0, colonIdx);
  const rest = nodeId.slice(colonIdx + 1);
  if (prefix === 'alert' || prefix === 'flow') {
    return `${prefix}:${truncateIdentifier(rest, 8, 4)}`;
  }
  return nodeId;
}

function describeSelectorEdge(edge: V2InvestigationGraphEdge): string {
  if (edge.type === 'CORRELATED_WITH') {
    const statusText =
      edge.verification_status === 'verified'
        ? 'verified'
        : edge.verification_status === 'unverified_incomplete'
          ? 'unverified_incomplete'
          : 'unknown';
    return `CORRELATED_WITH (${statusText}) -> flow:${truncateIdentifier(edge.observation_id, 8, 4)}`;
  }
  return `${edge.type} (${formatShortNodeRef(edge.source)} -> ${formatShortNodeRef(edge.target)})`;
}

function dropErrorCacheEntries<T>(
  cache: Record<string, DetailCacheEntry<T>>
): Record<string, DetailCacheEntry<T>> {
  const next: Record<string, DetailCacheEntry<T>> = {};
  for (const [key, entry] of Object.entries(cache)) {
    if (entry.status === 'success') {
      next[key] = entry;
    }
  }
  return next;
}

export const AlertInvestigationGraphModal: React.FC<AlertInvestigationGraphModalProps> = ({
  target,
  onClose,
}) => {
  if (!target) {
    return null;
  }

  return (
    <AlertInvestigationGraphModalContent
      key={`${target.routing_domain_id}|${target.event_id}`}
      target={target}
      onClose={onClose}
    />
  );
};

const AlertInvestigationGraphModalContent: React.FC<
  AlertInvestigationGraphModalContentProps
> = ({ target, onClose }) => {
  const layoutSelectId = useId();
  const includeUnverifiedId = useId();
  const canvasRef = useRef<V2InvestigationGraphCanvasHandle>(null);

  const [includeUnverified, setIncludeUnverified] = useState<boolean>(false);
  const [layoutName, setLayoutName] = useState<V2GraphLayoutName>('breadthfirst');
  const [graphSlot, setGraphSlot] = useState<GraphLoadSlot>({
    status: 'loading',
    data: null,
    error: null,
  });
  const [selection, setSelection] = useState<SelectedGraphElement | null>(null);
  const [alertCache, setAlertCache] = useState<Record<string, DetailCacheEntry<AlertEventDetailResponse>>>({});
  const [flowCache, setFlowCache] = useState<Record<string, DetailCacheEntry<FlowObservationDetailResponse>>>({});
  const [detailRetryNonce, setDetailRetryNonce] = useState<number>(0);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const isMountedRef = useRef<boolean>(true);
  const graphReqIdRef = useRef<number>(0);
  const alertReqIdRef = useRef<number>(0);
  const flowReqIdRef = useRef<number>(0);
  const graphControllerRef = useRef<AbortController | null>(null);
  const alertControllerRef = useRef<AbortController | null>(null);
  const flowControllerRef = useRef<AbortController | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  const abortDetailRequests = useCallback(() => {
    alertReqIdRef.current += 1;
    flowReqIdRef.current += 1;
    if (alertControllerRef.current) {
      alertControllerRef.current.abort();
      alertControllerRef.current = null;
    }
    if (flowControllerRef.current) {
      flowControllerRef.current.abort();
      flowControllerRef.current = null;
    }
  }, []);

  const abortAllRequests = useCallback(() => {
    graphReqIdRef.current += 1;
    if (graphControllerRef.current) {
      graphControllerRef.current.abort();
      graphControllerRef.current = null;
    }
    abortDetailRequests();
  }, [abortDetailRequests]);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      abortAllRequests();
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, [abortAllRequests]);

  // Fetch bounded V2 investigation graph whenever status transitions to loading
  useEffect(() => {
    if (graphSlot.status !== 'loading') {
      return;
    }

    if (graphControllerRef.current) {
      graphControllerRef.current.abort();
    }
    const controller = new AbortController();
    graphControllerRef.current = controller;
    const reqId = ++graphReqIdRef.current;
    const requestedUnverified = includeUnverified;

    getV2AlertInvestigationGraph(
      target.event_id,
      {
        routing_domain_id: target.routing_domain_id,
        include_unverified: requestedUnverified,
      },
      controller.signal
    )
      .then((data) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          graphReqIdRef.current !== reqId
        ) {
          return;
        }
        if (!isValidV2InvestigationGraphResponse(data)) {
          setGraphSlot({
            status: 'error',
            data: null,
            error: {
              status: null,
              title: 'Malformed Investigation Graph Payload',
              message:
                'The backend returned an unexpected or incomplete V2 investigation graph response that cannot be safely rendered.',
              canRetry: true,
            },
          });
          setSelection(null);
          return;
        }
        setGraphSlot({ status: 'success', data, error: null });
        setSelection((prev) => {
          if (prev?.kind === 'node') {
            const match = data.nodes.find((n) => n.id === prev.node.id);
            if (match) {
              return { kind: 'node', node: match };
            }
          } else if (prev?.kind === 'edge') {
            const match = data.edges.find((e) => e.id === prev.edge.id);
            if (match) {
              return { kind: 'edge', edge: match };
            }
          }
          const centerNode =
            data.nodes.find((n) => n.id === data.center_node_id) ?? data.nodes[0] ?? null;
          return centerNode ? { kind: 'node', node: centerNode } : null;
        });
      })
      .catch((err: unknown) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          graphReqIdRef.current !== reqId ||
          isAbortError(err)
        ) {
          return;
        }
        setGraphSlot({
          status: 'error',
          data: null,
          error: describeV2InvestigationGraphApiError(err, {
            eventId: target.event_id,
            routingDomainId: target.routing_domain_id,
          }),
        });
        setSelection(null);
      });

    return () => {
      graphReqIdRef.current += 1;
      controller.abort();
      if (graphControllerRef.current === controller) {
        graphControllerRef.current = null;
      }
    };
  }, [graphSlot.status, includeUnverified, target.event_id, target.routing_domain_id]);

  // Lazy forensic fetch for selected AlertEvent node (with AbortController + request ID guard)
  const selectedAlertNode =
    selection?.kind === 'node' && selection.node.type === 'AlertEvent'
      ? selection.node
      : null;
  const selectedAlertKey = selectedAlertNode
    ? `${selectedAlertNode.routing_domain_id}|${selectedAlertNode.event_id}`
    : null;
  const cachedAlertEntry = selectedAlertKey ? alertCache[selectedAlertKey] : undefined;

  useEffect(() => {
    if (!selectedAlertNode || !selectedAlertKey || cachedAlertEntry !== undefined) {
      return;
    }

    if (alertControllerRef.current) {
      alertControllerRef.current.abort();
    }
    const controller = new AbortController();
    alertControllerRef.current = controller;
    const reqId = ++alertReqIdRef.current;
    const entityId = selectedAlertNode.event_id;
    const domainId = selectedAlertNode.routing_domain_id;

    getAlertEvent(entityId, domainId, controller.signal)
      .then((data) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          alertReqIdRef.current !== reqId
        ) {
          return;
        }
        setAlertCache((prev) => ({
          ...prev,
          [selectedAlertKey]: { status: 'success', data },
        }));
      })
      .catch((err: unknown) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          alertReqIdRef.current !== reqId ||
          isAbortError(err)
        ) {
          return;
        }
        setAlertCache((prev) => ({
          ...prev,
          [selectedAlertKey]: {
            status: 'error',
            error: describeObservationDetailApiError(err, {
              entityKind: 'AlertEvent',
              entityId,
              routingDomainId: domainId,
            }),
          },
        }));
      });

    return () => {
      alertReqIdRef.current += 1;
      controller.abort();
      if (alertControllerRef.current === controller) {
        alertControllerRef.current = null;
      }
    };
  }, [selectedAlertNode, selectedAlertKey, cachedAlertEntry, detailRetryNonce]);

  // Lazy forensic fetch for selected FlowObservation node (with AbortController + request ID guard)
  const selectedFlowNode =
    selection?.kind === 'node' && selection.node.type === 'FlowObservation'
      ? selection.node
      : null;
  const selectedFlowKey = selectedFlowNode
    ? `${selectedFlowNode.routing_domain_id}|${selectedFlowNode.observation_id}`
    : null;
  const cachedFlowEntry = selectedFlowKey ? flowCache[selectedFlowKey] : undefined;

  useEffect(() => {
    if (!selectedFlowNode || !selectedFlowKey || cachedFlowEntry !== undefined) {
      return;
    }

    if (flowControllerRef.current) {
      flowControllerRef.current.abort();
    }
    const controller = new AbortController();
    flowControllerRef.current = controller;
    const reqId = ++flowReqIdRef.current;
    const entityId = selectedFlowNode.observation_id;
    const domainId = selectedFlowNode.routing_domain_id;

    getFlowObservation(entityId, domainId, controller.signal)
      .then((data) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          flowReqIdRef.current !== reqId
        ) {
          return;
        }
        setFlowCache((prev) => ({
          ...prev,
          [selectedFlowKey]: { status: 'success', data },
        }));
      })
      .catch((err: unknown) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          flowReqIdRef.current !== reqId ||
          isAbortError(err)
        ) {
          return;
        }
        setFlowCache((prev) => ({
          ...prev,
          [selectedFlowKey]: {
            status: 'error',
            error: describeObservationDetailApiError(err, {
              entityKind: 'FlowObservation',
              entityId,
              routingDomainId: domainId,
            }),
          },
        }));
      });

    return () => {
      flowReqIdRef.current += 1;
      controller.abort();
      if (flowControllerRef.current === controller) {
        flowControllerRef.current = null;
      }
    };
  }, [selectedFlowNode, selectedFlowKey, cachedFlowEntry, detailRetryNonce]);

  const handleClose = () => {
    abortAllRequests();
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    setCopiedField(null);
    onClose();
  };

  const handleToggleIncludeUnverified = (nextChecked: boolean) => {
    abortAllRequests();
    setAlertCache(dropErrorCacheEntries);
    setFlowCache(dropErrorCacheEntries);
    setIncludeUnverified(nextChecked);
    setGraphSlot({ status: 'loading', data: null, error: null });
  };

  const handleRetryGraph = () => {
    abortAllRequests();
    setAlertCache(dropErrorCacheEntries);
    setFlowCache(dropErrorCacheEntries);
    setGraphSlot({ status: 'loading', data: null, error: null });
  };

  const handleRetryAlertDetail = () => {
    if (!selectedAlertKey) return;
    setAlertCache((prev) => {
      const next = { ...prev };
      delete next[selectedAlertKey];
      return next;
    });
    setDetailRetryNonce((n) => n + 1);
  };

  const handleRetryFlowDetail = () => {
    if (!selectedFlowKey) return;
    setFlowCache((prev) => {
      const next = { ...prev };
      delete next[selectedFlowKey];
      return next;
    });
    setDetailRetryNonce((n) => n + 1);
  };

  const handleCanvasNodeSelect = useCallback((node: V2InvestigationGraphNode | null) => {
    if (node) {
      setSelection({ kind: 'node', node });
    } else {
      setSelection((prev) => (prev?.kind === 'node' ? null : prev));
    }
  }, []);

  const handleCanvasEdgeSelect = useCallback((edge: V2InvestigationGraphEdge | null) => {
    if (edge) {
      setSelection({ kind: 'edge', edge });
    } else {
      setSelection((prev) => (prev?.kind === 'edge' ? null : prev));
    }
  }, []);

  const handleCopyField = (fieldKey: string, value: string) => {
    if (!navigator.clipboard?.writeText) {
      return;
    }
    navigator.clipboard
      .writeText(value)
      .then(() => {
        if (!isMountedRef.current) return;
        setCopiedField(fieldKey);
        if (copyTimerRef.current !== null) {
          window.clearTimeout(copyTimerRef.current);
        }
        copyTimerRef.current = window.setTimeout(() => {
          if (!isMountedRef.current) return;
          setCopiedField(null);
          copyTimerRef.current = null;
        }, 2000);
      })
      .catch(() => {
        // Ignore clipboard permission errors cleanly
      });
  };

  const isFieldCopied = (fieldKey: string) => copiedField === fieldKey;

  const selectedNodeId = selection?.kind === 'node' ? selection.node.id : null;
  const selectedEdgeId = selection?.kind === 'edge' ? selection.edge.id : null;

  const graphData = graphSlot.status === 'success' ? graphSlot.data : null;

  const incidentStructuralEdges = useMemo(() => {
    if (!graphData || selection?.kind !== 'node' || selection.node.type !== 'IPAddress') {
      return [];
    }
    const targetNodeId = selection.node.id;
    return graphData.edges.filter(
      (edge): edge is V2StructuralGraphEdge =>
        edge.type !== 'CORRELATED_WITH' &&
        (edge.target === targetNodeId || edge.source === targetNodeId)
    );
  }, [graphData, selection]);

  const returnedCorrBigInt = graphData
    ? (parseSafeCountToBigInt(graphData.returned_correlations) ?? 0n)
    : 0n;
  const hiddenUnverifiedBigInt = graphData
    ? (parseSafeCountToBigInt(graphData.hidden_unverified_correlations) ?? 0n)
    : 0n;

  return (
    <Modal
      isOpen={true}
      onClose={handleClose}
      title="V2 Suricata AlertEvent Investigation Graph (Read-Only)"
      maxWidth="1280px"
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
        {/* Scope & Controls Bar */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '0.75rem',
            padding: '0.65rem 0.85rem',
            backgroundColor: 'var(--bg-surface-secondary)',
            border: '1px solid var(--border-subtle)',
            borderRadius: 'var(--radius-sm)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap' }}>
            <Tag label="Alert-Centered V2 Graph" variant="cyan" />
            <span
              className="font-mono"
              title={target.event_id}
              style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}
            >
              event_id: {truncateIdentifier(target.event_id, 10, 8)}
            </span>
            <span className="font-mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
              RoutingDomain: {target.routing_domain_id}
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
            <label
              htmlFor={includeUnverifiedId}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.4rem',
                fontSize: '0.8rem',
                color: 'var(--text-primary)',
                cursor: 'pointer',
              }}
            >
              <input
                id={includeUnverifiedId}
                type="checkbox"
                checked={includeUnverified}
                onChange={(e) => handleToggleIncludeUnverified(e.target.checked)}
              />
              <span>Include unverified correlations</span>
            </label>

            <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
              <label
                htmlFor={layoutSelectId}
                style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}
              >
                Layout:
              </label>
              <select
                id={layoutSelectId}
                value={layoutName}
                onChange={(e) => {
                  const val = e.target.value;
                  if (val === 'breadthfirst' || val === 'cose' || val === 'concentric') {
                    setLayoutName(val);
                  }
                }}
                style={{ fontSize: '0.76rem', padding: '0.26rem 0.5rem' }}
              >
                <option value="breadthfirst">Breadthfirst (Alert-Centered)</option>
                <option value="cose">COSE (Force Directed)</option>
                <option value="concentric">Concentric</option>
              </select>
            </div>

            <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => canvasRef.current?.zoomIn()}
                aria-label="Zoom in investigation graph"
                title="Zoom In"
                disabled={graphSlot.status !== 'success'}
                style={{ padding: '0.28rem 0.45rem' }}
              >
                <ZoomIn size={14} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => canvasRef.current?.zoomOut()}
                aria-label="Zoom out investigation graph"
                title="Zoom Out"
                disabled={graphSlot.status !== 'success'}
                style={{ padding: '0.28rem 0.45rem' }}
              >
                <ZoomOut size={14} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => canvasRef.current?.fit()}
                aria-label="Fit investigation graph to view"
                title="Fit Graph"
                disabled={graphSlot.status !== 'success'}
                style={{ padding: '0.28rem 0.45rem' }}
              >
                <Maximize2 size={14} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => canvasRef.current?.reset()}
                aria-label="Reset investigation graph view"
                title="Reset View"
                disabled={graphSlot.status !== 'success'}
                style={{ padding: '0.28rem 0.45rem' }}
              >
                <RotateCcw size={14} aria-hidden="true" />
              </button>
            </div>
          </div>
        </div>

        {/* Truthful Unlinked / Truncation / Boundary Notices */}
        <div className="info-banner" style={{ alignItems: 'flex-start', fontSize: '0.8rem' }}>
          <Network size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: '0.1rem' }} />
          <div>
            <strong>Bounded Single-Alert V2 Boundary:</strong> Displays only persisted endpoints,
            optional rule context, and stored within-domain <code>CORRELATED_WITH</code> links to
            Zeek FlowObservations for this AlertEvent. Shared IP addresses do not auto-expand into
            unrelated alerts, and no correlations are synthesized at view time.
          </div>
        </div>

        {graphData && graphData.has_more_correlations && (
          <div className="warning-banner" role="status" style={{ fontSize: '0.8rem' }}>
            <AlertTriangle size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
            <div>
              <strong>Bounded Correlation Truncation:</strong> Showing{' '}
              <span className="font-mono">{formatSafeCount(graphData.returned_correlations)}</span> of{' '}
              <span className="font-mono">
                {formatSafeCount(graphData.total_matching_correlations)}
              </span>{' '}
              matching persisted <code>CORRELATED_WITH</code> relationships (cap:{' '}
              <span className="font-mono">{graphData.max_correlations}</span>). Additional persisted
              FlowObservations exist outside this cap.
            </div>
          </div>
        )}

        {graphData && !includeUnverified && hiddenUnverifiedBigInt > 0n && (
          <div className="warning-banner" role="status" style={{ fontSize: '0.8rem' }}>
            <AlertTriangle size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
            <div>
              <strong>Unverified Links Hidden:</strong>{' '}
              <span className="font-mono">
                {formatSafeCount(graphData.hidden_unverified_correlations)}
              </span>{' '}
              persisted <code>unverified_incomplete</code> relationship(s) exist for this AlertEvent
              and are omitted because &ldquo;Include unverified correlations&rdquo; is unchecked.
            </div>
          </div>
        )}

        {graphData && returnedCorrBigInt === 0n && (
          <div
            role="status"
            data-testid="v2-graph-unlinked-banner"
            style={{
              backgroundColor: 'var(--bg-surface-secondary)',
              border: '1px solid var(--border-card)',
              borderRadius: 'var(--radius-sm)',
              padding: '0.7rem 0.9rem',
              fontSize: '0.82rem',
              color: 'var(--text-primary)',
            }}
          >
            {hiddenUnverifiedBigInt > 0n ? (
              <div>
                <strong>No verified correlation link is displayed.</strong> Persisted{' '}
                <code>unverified_incomplete</code> link(s) are currently hidden; enable
                &ldquo;Include unverified correlations&rdquo; to inspect them truthfully.
              </div>
            ) : (
              <div>
                <strong>No persisted correlation link is recorded.</strong> Showing only the actual
                Suricata AlertEvent, its stored endpoint IPAddresses, and rule definition context.
                Absence of a stored relationship means only that no <code>CORRELATED_WITH</code>{' '}
                edge is persisted in the graph.
              </div>
            )}
          </div>
        )}

        {/* Loading / Error / Graph Split Workspace */}
        {graphSlot.status === 'loading' && (
          <ObservationDetailAsyncState
            loadingLabel="Loading V2 AlertEvent investigation graph"
            loading={true}
            error={null}
            onRetry={handleRetryGraph}
          />
        )}

        {graphSlot.status === 'error' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            <ObservationDetailAsyncState
              loadingLabel="Loading V2 AlertEvent investigation graph"
              loading={false}
              error={graphSlot.error}
              onRetry={handleRetryGraph}
            />
          </div>
        )}

        {graphData && (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 420px), 1fr))',
              gap: '1rem',
              alignItems: 'start',
            }}
          >
            {/* Left Column: Canvas + Legend + Keyboard-Accessible Element Selector */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', minWidth: 0 }}>
              <div
                style={{
                  position: 'relative',
                  height: '380px',
                  border: '1px solid var(--border-card)',
                  borderRadius: 'var(--radius-md)',
                  overflow: 'hidden',
                }}
              >
                <V2InvestigationGraphCanvas
                  ref={canvasRef}
                  data={graphData}
                  layoutName={layoutName}
                  onNodeSelect={handleCanvasNodeSelect}
                  onEdgeSelect={handleCanvasEdgeSelect}
                  selectedNodeId={selectedNodeId}
                  selectedEdgeId={selectedEdgeId}
                />
              </div>

              {/* Compact Visual Legend */}
              <div
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  gap: '0.5rem 0.9rem',
                  fontSize: '0.73rem',
                  color: 'var(--text-secondary)',
                  padding: '0.5rem 0.75rem',
                  backgroundColor: 'var(--bg-surface-secondary)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-sm)',
                }}
              >
                <span>
                  <strong style={{ color: '#be123c' }}>◆ AlertEvent</strong> (center)
                </span>
                <span>
                  <strong style={{ color: '#0369a1' }}>▬ FlowObservation</strong> (Zeek)
                </span>
                <span>
                  <strong style={{ color: '#475569' }}>● IPAddress</strong> (domain-scoped)
                </span>
                <span>
                  <strong style={{ color: '#6d28d9' }}>⬡ AlertDefinition</strong>
                </span>
                <span>
                  <strong style={{ color: '#059669' }}>━━ CORRELATED_WITH (verified)</strong>
                </span>
                <span>
                  <strong style={{ color: '#d97706' }}>╍╍ CORRELATED_WITH (unverified_incomplete)</strong>
                </span>
              </div>

              {/* Keyboard-Accessible Element List for Node & Edge Inspection */}
              <div
                className="card"
                role="region"
                aria-label="Graph nodes and persisted relationships"
                style={{
                  padding: '0.75rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.65rem',
                }}
              >
                <div
                  style={{
                    fontSize: '0.74rem',
                    fontWeight: 700,
                    textTransform: 'uppercase',
                    letterSpacing: '0.04em',
                    color: 'var(--text-secondary)',
                  }}
                >
                  Graph Elements (Keyboard Selection)
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                    Nodes ({graphData.nodes.length})
                  </div>
                  <div
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      gap: '0.35rem',
                      maxHeight: '180px',
                      overflowY: 'auto',
                      paddingRight: '0.15rem',
                    }}
                  >
                    {graphData.nodes.map((node) => {
                      const desc = describeSelectorNode(node);
                      const isSelected = selectedNodeId === node.id;
                      return (
                        <button
                          key={node.id}
                          type="button"
                          data-testid={`v2-graph-select-node-${node.id}`}
                          aria-pressed={isSelected}
                          className={isSelected ? 'btn-primary' : 'btn-secondary'}
                          onClick={() => setSelection({ kind: 'node', node })}
                          style={{
                            fontSize: '0.73rem',
                            padding: '0.26rem 0.55rem',
                            textAlign: 'left',
                            maxWidth: '100%',
                            overflowWrap: 'anywhere',
                          }}
                        >
                          <span style={{ fontWeight: 700 }}>{desc.badge}:</span>{' '}
                          <span className="font-mono">{desc.label}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                    Persisted Relationships ({graphData.edges.length})
                  </div>
                  <div
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      gap: '0.35rem',
                      maxHeight: '180px',
                      overflowY: 'auto',
                      paddingRight: '0.15rem',
                    }}
                  >
                    {graphData.edges.map((edge) => {
                      const isSelected = selectedEdgeId === edge.id;
                      const edgeLabel = describeSelectorEdge(edge);
                      return (
                        <button
                          key={edge.id}
                          type="button"
                          data-testid={`v2-graph-select-edge-${edge.id}`}
                          aria-pressed={isSelected}
                          className={isSelected ? 'btn-primary' : 'btn-secondary'}
                          onClick={() => setSelection({ kind: 'edge', edge })}
                          style={{
                            fontSize: '0.72rem',
                            padding: '0.24rem 0.5rem',
                            textAlign: 'left',
                            maxWidth: '100%',
                            overflowWrap: 'anywhere',
                          }}
                        >
                          <span className="font-mono">{edgeLabel}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>
            </div>

            {/* Right Column: Visible Selection Inspector */}
            <div
              className="card"
              role="region"
              aria-label="Selected graph element inspector"
              style={{
                padding: '0.9rem',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.8rem',
                minWidth: 0,
              }}
            >
              {!selection && (
                <div style={{ fontSize: '0.84rem', color: 'var(--text-muted)', padding: '0.5rem 0' }}>
                  Select any node or persisted relationship in the graph or keyboard list to inspect
                  its factual properties.
                </div>
              )}

              {selection?.kind === 'node' && selection.node.type === 'AlertEvent' && (
                <>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: '0.5rem',
                    }}
                  >
                    <h3 style={{ fontSize: '0.95rem', margin: 0 }}>
                      Selected Suricata AlertEvent
                    </h3>
                    <Tag label="Center Node" variant="cyan" />
                  </div>
                  <AlertEventDetailPanel
                    data={cachedAlertEntry?.status === 'success' ? cachedAlertEntry.data : null}
                    loading={cachedAlertEntry === undefined}
                    error={cachedAlertEntry?.status === 'error' ? cachedAlertEntry.error : null}
                    onRetry={handleRetryAlertDetail}
                    isFieldCopied={isFieldCopied}
                    onCopyField={handleCopyField}
                  />
                </>
              )}

              {selection?.kind === 'node' && selection.node.type === 'FlowObservation' && (
                <>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: '0.5rem',
                    }}
                  >
                    <h3 style={{ fontSize: '0.95rem', margin: 0 }}>
                      Selected Zeek FlowObservation
                    </h3>
                    <Tag label="Correlated Flow" variant="indigo" />
                  </div>
                  <FlowObservationDetailPanel
                    data={cachedFlowEntry?.status === 'success' ? cachedFlowEntry.data : null}
                    loading={cachedFlowEntry === undefined}
                    error={cachedFlowEntry?.status === 'error' ? cachedFlowEntry.error : null}
                    onRetry={handleRetryFlowDetail}
                    isFieldCopied={isFieldCopied}
                    onCopyField={handleCopyField}
                  />
                </>
              )}

              {selection?.kind === 'node' && selection.node.type === 'IPAddress' && (
                <IPAddressNodeInspector
                  node={selection.node}
                  structuralEdges={incidentStructuralEdges}
                  isFieldCopied={isFieldCopied}
                  onCopyField={handleCopyField}
                />
              )}

              {selection?.kind === 'node' && selection.node.type === 'AlertDefinition' && (
                <AlertDefinitionNodeInspector
                  node={selection.node}
                  isFieldCopied={isFieldCopied}
                  onCopyField={handleCopyField}
                />
              )}

              {selection?.kind === 'edge' && selection.edge.type === 'CORRELATED_WITH' && (
                <CorrelatedWithEdgeInspector
                  edge={selection.edge}
                  isFieldCopied={isFieldCopied}
                  onCopyField={handleCopyField}
                />
              )}

              {selection?.kind === 'edge' && selection.edge.type !== 'CORRELATED_WITH' && (
                <StructuralEdgeInspector
                  edge={selection.edge}
                />
              )}
            </div>
          </div>
        )}

        <div style={{ display: 'flex', justifyContent: 'flex-end', paddingTop: '0.2rem' }}>
          <button
            type="button"
            className="btn-secondary"
            onClick={handleClose}
          >
            <span>Close</span>
          </button>
        </div>
      </div>
    </Modal>
  );
};

interface CorrelatedWithEdgeInspectorProps {
  edge: V2CorrelatedWithGraphEdge;
  isFieldCopied: (fieldKey: string) => boolean;
  onCopyField: (fieldKey: string, value: string) => void;
}

const CorrelatedWithEdgeInspector: React.FC<CorrelatedWithEdgeInspectorProps> = ({
  edge,
  isFieldCopied,
  onCopyField,
}) => {
  const isKnownStatus =
    edge.verification_status === 'verified' ||
    edge.verification_status === 'unverified_incomplete';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '0.5rem',
        }}
      >
        <h3 style={{ fontSize: '0.95rem', margin: 0 }}>
          Persisted CORRELATED_WITH Relationship
        </h3>
        <VerificationStatusBadge status={edge.verification_status} />
      </div>

      {edge.verification_status === 'unverified_incomplete' && (
        <div className="warning-banner" role="note" style={{ fontSize: '0.8rem' }}>
          <strong>Unverified Incomplete Status:</strong> The previous correlation evidence was
          preserved, but the latest stored reevaluation could not establish completeness. This does
          not prove current live validity.
        </div>
      )}

      {!isKnownStatus && (
        <div
          role="note"
          style={{
            backgroundColor: 'var(--accent-rose-dim)',
            border: '1px solid var(--accent-rose-border)',
            color: 'var(--accent-rose-hover)',
            padding: '0.55rem 0.8rem',
            borderRadius: 'var(--radius-sm)',
            fontSize: '0.8rem',
          }}
        >
          <strong>Unrecognized Verification Status:</strong> This edge carries an unexpected
          verification status value and must not be treated as verified.
        </div>
      )}

      <div className="info-banner" style={{ alignItems: 'flex-start', fontSize: '0.79rem' }}>
        <ShieldAlert size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: '0.1rem' }} />
        <div>
          <strong>Persisted Observational Evidence:</strong> Reflects the last stored evaluation
          between this AlertEvent and FlowObservation. Not a confidence score, not proof of
          causation, and not real-time revalidation.
        </div>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 210px), 1fr))',
          gap: '0.6rem',
        }}
      >
        <EvidenceFieldRow
          label="AlertEvent ID"
          value={edge.event_id}
          mono
          copyAriaLabel="Copy edge AlertEvent ID"
          copied={isFieldCopied(`edge-event-${edge.id}`)}
          onCopy={(val) => onCopyField(`edge-event-${edge.id}`, val)}
        />
        <EvidenceFieldRow
          label="FlowObservation ID"
          value={edge.observation_id}
          mono
          copyAriaLabel="Copy edge FlowObservation ID"
          copied={isFieldCopied(`edge-obs-${edge.id}`)}
          onCopy={(val) => onCopyField(`edge-obs-${edge.id}`, val)}
        />
        <EvidenceFieldRow label="Zeek UID" value={edge.zeek_uid} mono />
        <EvidenceFieldRow label="RoutingDomain" value={edge.routing_domain_id} mono />
        <EvidenceFieldRow label="Verification Status" value={edge.verification_status} mono />
        <EvidenceFieldRow label="Correlation Method" value={edge.correlation_method} mono />
        <EvidenceFieldRow label="Tuple Orientation" value={edge.tuple_orientation} mono />
        <EvidenceFieldRow label="Community ID Agreement" value={edge.community_id_agreement} mono />
        <EvidenceFieldRow label="Temporal Relation" value={edge.temporal_relation} mono />
        <EvidenceFieldRow
          label="Exact Temporal Delta (seconds)"
          value={edge.temporal_delta_decimal}
          mono
          helperText="Verbatim fixed-point Decimal string."
        />
        <EvidenceFieldRow label="Decimal Fallback Used" value={edge.used_decimal_fallback} mono />
        <EvidenceFieldRow label="Sensor Context" value={edge.sensor_context} mono />
        <EvidenceFieldRow label="Evidence Version" value={edge.evidence_version} mono />
        <EvidenceFieldRow
          label="Policy Fingerprint"
          value={edge.policy_fingerprint}
          mono
          copyAriaLabel="Copy edge Policy Fingerprint"
          copied={isFieldCopied(`edge-policy-${edge.id}`)}
          onCopy={(val) => onCopyField(`edge-policy-${edge.id}`, val)}
        />
        <EvidenceFieldRow
          label="Evidence Digest"
          value={edge.evidence_digest}
          mono
          copyAriaLabel="Copy edge Evidence Digest"
          copied={isFieldCopied(`edge-digest-${edge.id}`)}
          onCopy={(val) => onCopyField(`edge-digest-${edge.id}`, val)}
        />
        <EvidenceFieldRow label="Decision Timestamp" value={edge.decided_at_utc} mono />
        <EvidenceFieldRow label="Last Incomplete Reason" value={edge.last_incomplete_reason} mono />
        <EvidenceFieldRow
          label="Last Incomplete Timestamp"
          value={edge.last_incomplete_at_utc}
          mono
        />
      </div>
    </div>
  );
};

interface IPAddressNodeInspectorProps {
  node: V2IPAddressGraphNode;
  structuralEdges: V2StructuralGraphEdge[];
  isFieldCopied: (fieldKey: string) => boolean;
  onCopyField: (fieldKey: string, value: string) => void;
}

const IPAddressNodeInspector: React.FC<IPAddressNodeInspectorProps> = ({
  node,
  structuralEdges,
  isFieldCopied,
  onCopyField,
}) => (
  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '0.5rem',
      }}
    >
      <h3 style={{ fontSize: '0.95rem', margin: 0 }}>Scoped IPAddress Endpoint</h3>
      <Tag label={node.routing_domain_id} variant="cyan" />
    </div>

    <div className="info-banner" style={{ alignItems: 'flex-start', fontSize: '0.79rem' }}>
      <GitFork size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: '0.1rem' }} />
      <div>
        <strong>Scoped Endpoint Boundary:</strong> Packet source/originator and
        destination/responder roles reflect recorded observations within this single AlertEvent
        investigation only. Unrelated alerts sharing this IP are intentionally excluded.
      </div>
    </div>

    <div
      style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 210px), 1fr))',
        gap: '0.6rem',
      }}
    >
      <EvidenceFieldRow
        label="IP Address"
        value={node.address}
        mono
        copyAriaLabel="Copy IP address"
        copied={isFieldCopied(`ip-addr-${node.id}`)}
        onCopy={(val) => onCopyField(`ip-addr-${node.id}`, val)}
      />
      <EvidenceFieldRow
        label="Scoped ID"
        value={node.scoped_id}
        mono
        copyAriaLabel="Copy scoped IP ID"
        copied={isFieldCopied(`ip-scoped-${node.id}`)}
        onCopy={(val) => onCopyField(`ip-scoped-${node.id}`, val)}
      />
      <EvidenceFieldRow label="RoutingDomain" value={node.routing_domain_id} mono />
    </div>

    <div>
      <div
        style={{
          fontSize: '0.74rem',
          fontWeight: 700,
          textTransform: 'uppercase',
          letterSpacing: '0.04em',
          color: 'var(--text-secondary)',
          marginBottom: '0.4rem',
        }}
      >
        Observed Roles in This Investigation Graph ({structuralEdges.length})
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
        {structuralEdges.map((edge) => (
          <div
            key={edge.id}
            style={{
              fontSize: '0.78rem',
              padding: '0.45rem 0.65rem',
              backgroundColor: 'var(--bg-surface-secondary)',
              border: '1px solid var(--border-subtle)',
              borderRadius: 'var(--radius-sm)',
              overflowWrap: 'anywhere',
            }}
          >
            <span className="font-mono" style={{ fontWeight: 700 }}>
              {edge.type}
            </span>{' '}
            from <span className="font-mono">{edge.source}</span>
          </div>
        ))}
      </div>
    </div>
  </div>
);

interface AlertDefinitionNodeInspectorProps {
  node: V2AlertDefinitionGraphNode;
  isFieldCopied: (fieldKey: string) => boolean;
  onCopyField: (fieldKey: string, value: string) => void;
}

const AlertDefinitionNodeInspector: React.FC<AlertDefinitionNodeInspectorProps> = ({
  node,
  isFieldCopied,
  onCopyField,
}) => (
  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '0.5rem',
      }}
    >
      <h3 style={{ fontSize: '0.95rem', margin: 0 }}>Persisted AlertDefinition Context</h3>
      <Tag label="TRIGGERED_RULE" variant="slate" />
    </div>

    <div
      style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 210px), 1fr))',
        gap: '0.6rem',
      }}
    >
      <EvidenceFieldRow
        label="Definition ID"
        value={node.definition_id}
        mono
        copyAriaLabel="Copy AlertDefinition ID"
        copied={isFieldCopied(`def-id-${node.id}`)}
        onCopy={(val) => onCopyField(`def-id-${node.id}`, val)}
      />
      <EvidenceFieldRow label="Engine" value={node.engine} mono />
      <EvidenceFieldRow label="Ruleset Namespace" value={node.ruleset_namespace} mono />
      <EvidenceFieldRow
        label="GID"
        value={node.gid !== null ? formatSafeCount(node.gid) : null}
        mono
      />
      <EvidenceFieldRow label="SID" value={formatSafeCount(node.sid)} mono />
    </div>
  </div>
);

interface StructuralEdgeInspectorProps {
  edge: V2StructuralGraphEdge;
}

const StructuralEdgeInspector: React.FC<StructuralEdgeInspectorProps> = ({ edge }) => (
  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '0.5rem',
      }}
    >
      <h3 style={{ fontSize: '0.95rem', margin: 0 }}>Persisted Structural Relationship</h3>
      <Tag label={edge.type} variant="slate" />
    </div>

    <div className="info-banner" style={{ alignItems: 'flex-start', fontSize: '0.8rem' }}>
      <GitFork size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: '0.1rem' }} />
      <div>{STRUCTURAL_RELATIONSHIP_NOTES[edge.type]}</div>
    </div>

    <div
      style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 210px), 1fr))',
        gap: '0.6rem',
      }}
    >
      <EvidenceFieldRow label="Relationship Type" value={edge.type} mono />
      <EvidenceFieldRow label="Source Node ID" value={edge.source} mono />
      <EvidenceFieldRow label="Target Node ID" value={edge.target} mono />
      <EvidenceFieldRow label="Edge ID" value={edge.id} mono />
    </div>
  </div>
);
