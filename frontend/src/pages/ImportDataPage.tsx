import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Upload,
  FileText,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  RefreshCw,
  Trash2,
  Network,
  Activity,
  AlertCircle,
  Info,
  ShieldAlert,
  Search,
} from 'lucide-react';
import { ApiError, isAbortError } from '../api/client';
import {
  getImportStatus,
  validateImportFiles,
  importWorkspaceData,
  type ImportFilesPayload,
} from '../api/importData';
import { getTrafficAnalyticsSummary } from '../api/network';
import { listAlertFacts } from '../api/alerts';
import { listAlertEvents, listFlowObservations } from '../api/observations';
import type {
  ImportStatusResponse,
  ImportValidationResponse,
  ImportResultResponse,
  FileValidationResult,
  SafeCount,
  TrafficMetricsMode,
} from '../api/types';
import type { ActiveView } from '../components/layout/Header';
import type {
  ActiveImportOperation,
  DestructiveImportDispatchOutcome,
  NavigationContext,
} from '../App';
import { Skeleton } from '../components/common/Skeleton';
import {
  classifyDestructiveImportFailure,
  describeImportValidationError,
  formatCompactReadError,
  isValidImportResultResponse,
  isValidImportStatusResponse,
  isValidImportValidationResponse,
  type UncertainImportRecord,
} from '../utils/apiErrorHelpers';

interface ImportDataPageProps {
  onNavigate?: (view: ActiveView, context?: NavigationContext) => void;
  onImportSuccess?: () => void;
  uncertainImport?: UncertainImportRecord | null;
  onUncertainImportChange?: (record: UncertainImportRecord | null) => void;
  activeImportOperation?: ActiveImportOperation | null;
  onExecuteImport?: (payload: ImportFilesPayload) => Promise<DestructiveImportDispatchOutcome>;
  onAcknowledgeUncertainImport?: () => void;
}

interface WorkspaceInspectionSnapshot {
  checkedAtIso: string;
  trafficMetricsMode: TrafficMetricsMode | null;
  communicationAggregates: number | null;
  alertFactsTotal: number | null;
  v2AlertEventsTotal: SafeCount | null;
  v2FlowObservationsTotal: SafeCount | null;
  readErrors: string[];
}

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KiB', 'MiB', 'GiB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`;
}

export const ImportDataPage: React.FC<ImportDataPageProps> = ({
  onNavigate,
  onImportSuccess,
  uncertainImport: controlledUncertainImport,
  onUncertainImportChange,
  activeImportOperation = null,
  onExecuteImport,
  onAcknowledgeUncertainImport,
}) => {
  // Status state
  const [statusLoading, setStatusLoading] = useState<boolean>(true);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [statusConfig, setStatusConfig] = useState<ImportStatusResponse | null>(null);

  // File selection state
  const [trafficFile, setTrafficFile] = useState<File | null>(null);
  const [alertsFile, setAlertsFile] = useState<File | null>(null);
  const [trafficSizeError, setTrafficSizeError] = useState<string | null>(null);
  const [alertsSizeError, setAlertsSizeError] = useState<string | null>(null);

  // Validation state (stateless, non-mutating) and exact validated File object binding
  const [validating, setValidating] = useState<boolean>(false);
  const [validationResult, setValidationResult] = useState<ImportValidationResponse | null>(null);
  const [validatedFiles, setValidatedFiles] = useState<{
    trafficFile: File | null;
    alertsFile: File | null;
  } | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);

  // Replacement & Import state (destructive mutation)
  const [acknowledged, setAcknowledged] = useState<boolean>(false);
  const [importing, setImporting] = useState<boolean>(false);
  const [importResult, setImportResult] = useState<ImportResultResponse | null>(null);
  const [importError, setImportError] = useState<string | null>(null);

  const isControlledUncertain =
    onExecuteImport !== undefined ||
    onAcknowledgeUncertainImport !== undefined ||
    onUncertainImportChange !== undefined;

  // Uncertain outcome state (controlled by App when mounted inside App, local fallback standalone)
  const [localUncertainImport, setLocalUncertainImport] = useState<UncertainImportRecord | null>(
    null
  );
  const activeUncertainImport = isControlledUncertain
    ? (controlledUncertainImport ?? null)
    : localUncertainImport;
  const isImportInFlight = importing || Boolean(activeImportOperation);

  const updateUncertainImport = useCallback(
    (record: UncertainImportRecord | null) => {
      if (onUncertainImportChange) {
        onUncertainImportChange(record);
      } else if (!isControlledUncertain) {
        setLocalUncertainImport(record);
      }
    },
    [isControlledUncertain, onUncertainImportChange]
  );

  // Post-uncertainty read-only workspace inspection state
  const [inspectingWorkspace, setInspectingWorkspace] = useState<boolean>(false);
  const [workspaceSnapshot, setWorkspaceSnapshot] = useState<WorkspaceInspectionSnapshot | null>(
    null
  );

  // Hidden file inputs
  const trafficInputRef = useRef<HTMLInputElement>(null);
  const alertsInputRef = useRef<HTMLInputElement>(null);

  // Race, unmount, and synchronous duplicate-submission guards
  const isMountedRef = useRef<boolean>(true);
  const statusReqIdRef = useRef<number>(0);
  const statusControllerRef = useRef<AbortController | null>(null);
  const validateReqIdRef = useRef<number>(0);
  const validateControllerRef = useRef<AbortController | null>(null);
  const validatingRef = useRef<boolean>(false);
  const importingRef = useRef<boolean>(false);
  const localImportOpIdRef = useRef<number>(0);
  const inspectionReqIdRef = useRef<number>(0);
  const inspectionControllerRef = useRef<AbortController | null>(null);
  const filesSelectionRef = useRef<{ trafficSelected: boolean; alertsSelected: boolean }>({
    trafficSelected: false,
    alertsSelected: false,
  });

  useEffect(() => {
    filesSelectionRef.current = {
      trafficSelected: Boolean(trafficFile),
      alertsSelected: Boolean(alertsFile),
    };
  }, [trafficFile, alertsFile]);

  const onUncertainImportChangeRef = useRef(onUncertainImportChange);
  useEffect(() => {
    onUncertainImportChangeRef.current = onUncertainImportChange;
  }, [onUncertainImportChange]);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      statusReqIdRef.current += 1;
      validateReqIdRef.current += 1;
      inspectionReqIdRef.current += 1;
      statusControllerRef.current?.abort();
      statusControllerRef.current = null;
      validateControllerRef.current?.abort();
      validateControllerRef.current = null;
      inspectionControllerRef.current?.abort();
      inspectionControllerRef.current = null;

      // Legacy fallback if mounted with onUncertainImportChange without App-owned onExecuteImport.
      if (importingRef.current && onUncertainImportChangeRef.current && !onExecuteImport) {
        onUncertainImportChangeRef.current({
          occurredAtIso: new Date().toISOString(),
          statusCode: null,
          errorKind: 'ABORTED',
          technicalDetail: 'Navigated away while destructive workspace import was in flight.',
          explanation:
            'Navigation interrupted client waiting only and does not cancel an in-flight backend workspace replacement. Verify current workspace state before attempting another import.',
          trafficSelected: filesSelectionRef.current.trafficSelected,
          alertsSelected: filesSelectionRef.current.alertsSelected,
        });
      }
    };
  }, [onExecuteImport]);

  // Fetch status on mount or retry (AbortController + request-ID guarded)
  const fetchStatus = useCallback(() => {
    statusControllerRef.current?.abort();
    const controller = new AbortController();
    statusControllerRef.current = controller;
    const reqId = ++statusReqIdRef.current;

    setStatusLoading(true);
    setStatusError(null);

    getImportStatus(controller.signal)
      .then((res) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          reqId !== statusReqIdRef.current
        ) {
          return;
        }
        if (!isValidImportStatusResponse(res)) {
          setStatusConfig(null);
          setStatusError('Received an unexpected or malformed import status response from the server.');
          setStatusLoading(false);
          return;
        }
        setStatusConfig(res);
        setStatusLoading(false);
      })
      .catch((err: unknown) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          reqId !== statusReqIdRef.current ||
          isAbortError(err)
        ) {
          return;
        }
        setStatusError(formatCompactReadError(err, 'Failed to check import status'));
        setStatusLoading(false);
      });
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    statusControllerRef.current = controller;
    const reqId = ++statusReqIdRef.current;

    getImportStatus(controller.signal)
      .then((res) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          reqId !== statusReqIdRef.current
        ) {
          return;
        }
        if (!isValidImportStatusResponse(res)) {
          setStatusConfig(null);
          setStatusError('Received an unexpected or malformed import status response from the server.');
          setStatusLoading(false);
          return;
        }
        setStatusConfig(res);
        setStatusLoading(false);
      })
      .catch((err: unknown) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          reqId !== statusReqIdRef.current ||
          isAbortError(err)
        ) {
          return;
        }
        setStatusError(formatCompactReadError(err, 'Failed to check import status'));
        setStatusLoading(false);
      });

    return () => {
      controller.abort();
      if (statusControllerRef.current === controller) {
        statusControllerRef.current = null;
      }
    };
  }, []);

  // Invalidate downstream validation and import state (preserves unresolved uncertain-outcome warning)
  const invalidateStaleState = () => {
    validateReqIdRef.current += 1;
    validateControllerRef.current?.abort();
    validateControllerRef.current = null;
    validatingRef.current = false;
    setValidating(false);
    setValidationResult(null);
    setValidatedFiles(null);
    setValidationError(null);
    setAcknowledged(false);
    setImportResult(null);
    setImportError(null);
  };

  // Handle Traffic file change
  const handleTrafficChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (importingRef.current || Boolean(activeImportOperation)) return;
    const file = e.target.files?.[0] || null;
    invalidateStaleState();

    if (file) {
      setTrafficFile(file);
      if (statusConfig && file.size > statusConfig.max_file_size_bytes) {
        setTrafficSizeError(
          `File size (${formatBytes(file.size)}) exceeds maximum allowable limit of ${statusConfig.max_file_size_mb} MiB`
        );
      } else {
        setTrafficSizeError(null);
      }
    } else {
      setTrafficFile(null);
      setTrafficSizeError(null);
    }
  };

  const handleClearTraffic = () => {
    if (importingRef.current || Boolean(activeImportOperation)) return;
    setTrafficFile(null);
    setTrafficSizeError(null);
    if (trafficInputRef.current) trafficInputRef.current.value = '';
    invalidateStaleState();
  };

  // Handle Alerts file change
  const handleAlertsChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (importingRef.current || Boolean(activeImportOperation)) return;
    const file = e.target.files?.[0] || null;
    invalidateStaleState();

    if (file) {
      setAlertsFile(file);
      if (statusConfig && file.size > statusConfig.max_file_size_bytes) {
        setAlertsSizeError(
          `File size (${formatBytes(file.size)}) exceeds maximum allowable limit of ${statusConfig.max_file_size_mb} MiB`
        );
      } else {
        setAlertsSizeError(null);
      }
    } else {
      setAlertsFile(null);
      setAlertsSizeError(null);
    }
  };

  const handleClearAlerts = () => {
    if (importingRef.current || Boolean(activeImportOperation)) return;
    setAlertsFile(null);
    setAlertsSizeError(null);
    if (alertsInputRef.current) alertsInputRef.current.value = '';
    invalidateStaleState();
  };

  // Execute stateless validation (read-only on Neo4j, separate from destructive import uncertainty)
  const handleValidate = async () => {
    if (!trafficFile && !alertsFile) return;
    if (trafficSizeError || alertsSizeError) return;
    if (validatingRef.current || importingRef.current || Boolean(activeImportOperation)) return;

    validateControllerRef.current?.abort();
    const controller = new AbortController();
    validateControllerRef.current = controller;
    const reqId = ++validateReqIdRef.current;
    const filesSnapshot = {
      trafficFile,
      alertsFile,
    };

    validatingRef.current = true;
    setValidating(true);
    setValidationError(null);
    setValidationResult(null);
    setValidatedFiles(null);
    setAcknowledged(false);
    setImportResult(null);
    setImportError(null);

    try {
      const res = await validateImportFiles(filesSnapshot, controller.signal);
      if (
        controller.signal.aborted ||
        !isMountedRef.current ||
        reqId !== validateReqIdRef.current
      ) {
        return;
      }
      if (!isValidImportValidationResponse(res)) {
        setValidationError(
          'Validation received an unexpected or malformed response from the server. No workspace data was modified.'
        );
        return;
      }
      setValidationResult(res);
      setValidatedFiles(filesSnapshot);
    } catch (err: unknown) {
      if (
        controller.signal.aborted ||
        !isMountedRef.current ||
        reqId !== validateReqIdRef.current ||
        isAbortError(err)
      ) {
        return;
      }
      setValidationError(describeImportValidationError(err));
    } finally {
      if (reqId === validateReqIdRef.current) {
        validatingRef.current = false;
        if (validateControllerRef.current === controller) {
          validateControllerRef.current = null;
        }
        if (isMountedRef.current) {
          setValidating(false);
        }
      }
    }
  };

  // Execute destructive workspace replacement (never automatically retried, duplicate-submit locked,
  // and strictly bound to the exact File references that passed validation).
  const handleImport = async () => {
    if (!validationResult?.can_import || !acknowledged) return;
    if (
      !validatedFiles ||
      validatedFiles.trafficFile !== trafficFile ||
      validatedFiles.alertsFile !== alertsFile
    ) {
      return;
    }
    if (importingRef.current || validatingRef.current || Boolean(activeImportOperation)) return;
    if (activeUncertainImport !== null) return;

    const boundPayload: ImportFilesPayload = {
      trafficFile: validatedFiles.trafficFile,
      alertsFile: validatedFiles.alertsFile,
    };

    importingRef.current = true;
    setImporting(true);
    setImportError(null);

    if (onExecuteImport) {
      try {
        const outcome = await onExecuteImport(boundPayload);
        if (!isMountedRef.current) {
          return;
        }
        if (outcome.status === 'succeeded') {
          setImportResult(outcome.result);
          setImportError(null);
          setWorkspaceSnapshot(null);
        } else if (outcome.status === 'known_rejected' || outcome.status === 'not_dispatched') {
          setImportError(outcome.message);
        } else if (outcome.status === 'uncertain') {
          setAcknowledged(false);
          setImportResult(null);
          setImportError(null);
          setWorkspaceSnapshot(null);
        }
      } finally {
        importingRef.current = false;
        if (isMountedRef.current) {
          setImporting(false);
        }
      }
      return;
    }

    // Standalone fallback path (when mounted without App-level operation ownership)
    const opId = ++localImportOpIdRef.current;
    const selectionContext = {
      trafficSelected: Boolean(boundPayload.trafficFile),
      alertsSelected: Boolean(boundPayload.alertsFile),
    };

    try {
      const res = await importWorkspaceData(boundPayload);

      if (!isMountedRef.current || opId !== localImportOpIdRef.current) {
        return;
      }

      if (!isValidImportResultResponse(res)) {
        const malformedErr = new ApiError(
          200,
          'Incomplete or malformed import success payload',
          'The server returned an incomplete import response.',
          { kind: 'INVALID_RESPONSE', dispatched: true }
        );
        const classified = classifyDestructiveImportFailure(malformedErr, selectionContext);
        if (classified.kind === 'uncertain_outcome') {
          setAcknowledged(false);
          setImportResult(null);
          setImportError(null);
          setWorkspaceSnapshot(null);
          updateUncertainImport({ ...classified.record, operationId: opId });
        }
        return;
      }

      setImportResult(res);
      setImportError(null);
      updateUncertainImport(null);
      setWorkspaceSnapshot(null);
      // Reset cross-view investigation context in App.tsx
      onImportSuccess?.();
    } catch (err: unknown) {
      if (opId !== localImportOpIdRef.current) {
        return;
      }
      const classified = classifyDestructiveImportFailure(err, selectionContext);
      if (!isMountedRef.current) {
        if (classified.kind === 'uncertain_outcome' && onUncertainImportChangeRef.current) {
          onUncertainImportChangeRef.current({ ...classified.record, operationId: opId });
        }
        return;
      }

      if (classified.kind === 'known_rejected' || classified.kind === 'not_dispatched') {
        setImportError(classified.message);
      } else {
        // Ambiguous post-dispatch outcome: clear confirmation checkbox and require verification.
        setAcknowledged(false);
        setImportResult(null);
        setImportError(null);
        setWorkspaceSnapshot(null);
        updateUncertainImport({ ...classified.record, operationId: opId });
      }
    } finally {
      if (opId === localImportOpIdRef.current) {
        importingRef.current = false;
        if (isMountedRef.current) {
          setImporting(false);
        }
      }
    }
  };

  // Post-uncertainty read-only workspace inspection using existing GET endpoints only.
  // Never clears uncertain outcome automatically and never fabricates commit/rollback status.
  const handleInspectWorkspaceState = useCallback(() => {
    inspectionControllerRef.current?.abort();
    const controller = new AbortController();
    inspectionControllerRef.current = controller;
    const reqId = ++inspectionReqIdRef.current;

    setInspectingWorkspace(true);

    Promise.allSettled([
      getTrafficAnalyticsSummary(controller.signal),
      listAlertFacts({ limit: 1, offset: 0 }, controller.signal),
      listAlertEvents({ limit: 1, offset: 0 }, controller.signal),
      listFlowObservations({ limit: 1, offset: 0 }, controller.signal),
    ]).then(([summaryRes, alertsRes, v2AlertsRes, v2FlowsRes]) => {
      if (
        controller.signal.aborted ||
        !isMountedRef.current ||
        reqId !== inspectionReqIdRef.current
      ) {
        return;
      }
      if (inspectionControllerRef.current === controller) {
        inspectionControllerRef.current = null;
      }

      const readErrors: string[] = [];

      let trafficMetricsMode: TrafficMetricsMode | null = null;
      let communicationAggregates: number | null = null;
      if (summaryRes.status === 'fulfilled') {
        if (
          summaryRes.value &&
          typeof summaryRes.value === 'object' &&
          typeof summaryRes.value.total_communication_aggregates === 'number' &&
          Number.isFinite(summaryRes.value.total_communication_aggregates) &&
          typeof summaryRes.value.traffic_metrics_mode === 'string'
        ) {
          trafficMetricsMode = summaryRes.value.traffic_metrics_mode;
          communicationAggregates = summaryRes.value.total_communication_aggregates;
        } else {
          readErrors.push('Traffic analytics summary: Received an unexpected or malformed response.');
        }
      } else if (!isAbortError(summaryRes.reason)) {
        readErrors.push(
          `Traffic analytics summary: ${formatCompactReadError(summaryRes.reason, 'Unavailable')}`
        );
      }

      let alertFactsTotal: number | null = null;
      if (alertsRes.status === 'fulfilled') {
        if (
          alertsRes.value &&
          typeof alertsRes.value === 'object' &&
          typeof alertsRes.value.total === 'number' &&
          Number.isFinite(alertsRes.value.total)
        ) {
          alertFactsTotal = alertsRes.value.total;
        } else {
          readErrors.push('Legacy AlertFacts: Received an unexpected or malformed response.');
        }
      } else if (!isAbortError(alertsRes.reason)) {
        readErrors.push(
          `Legacy AlertFacts: ${formatCompactReadError(alertsRes.reason, 'Unavailable')}`
        );
      }

      let v2AlertEventsTotal: SafeCount | null = null;
      if (v2AlertsRes.status === 'fulfilled') {
        if (
          v2AlertsRes.value &&
          typeof v2AlertsRes.value === 'object' &&
          (typeof v2AlertsRes.value.total === 'number' ||
            typeof v2AlertsRes.value.total === 'string')
        ) {
          v2AlertEventsTotal = v2AlertsRes.value.total;
        } else {
          readErrors.push('V2 Suricata AlertEvents: Received an unexpected or malformed response.');
        }
      } else if (!isAbortError(v2AlertsRes.reason)) {
        readErrors.push(
          `V2 Suricata AlertEvents: ${formatCompactReadError(v2AlertsRes.reason, 'Unavailable')}`
        );
      }

      let v2FlowObservationsTotal: SafeCount | null = null;
      if (v2FlowsRes.status === 'fulfilled') {
        if (
          v2FlowsRes.value &&
          typeof v2FlowsRes.value === 'object' &&
          (typeof v2FlowsRes.value.total === 'number' ||
            typeof v2FlowsRes.value.total === 'string')
        ) {
          v2FlowObservationsTotal = v2FlowsRes.value.total;
        } else {
          readErrors.push(
            'V2 Zeek FlowObservations: Received an unexpected or malformed response.'
          );
        }
      } else if (!isAbortError(v2FlowsRes.reason)) {
        readErrors.push(
          `V2 Zeek FlowObservations: ${formatCompactReadError(v2FlowsRes.reason, 'Unavailable')}`
        );
      }

      setWorkspaceSnapshot({
        checkedAtIso: new Date().toISOString(),
        trafficMetricsMode,
        communicationAggregates,
        alertFactsTotal,
        v2AlertEventsTotal,
        v2FlowObservationsTotal,
        readErrors,
      });
      setInspectingWorkspace(false);
    });
  }, []);

  // Explicit operator decision after inspecting workspace state:
  // Unlocks a fresh import attempt while keeping the destructive confirmation checkbox UNCHECKED.
  // Blocked while an import request from this browser tab is still observably in flight.
  const handleAcknowledgeUncertainty = () => {
    if (importingRef.current || Boolean(activeImportOperation)) {
      return;
    }
    inspectionControllerRef.current?.abort();
    inspectionControllerRef.current = null;
    setInspectingWorkspace(false);
    setWorkspaceSnapshot(null);
    setAcknowledged(false);
    setImportError(null);
    if (onAcknowledgeUncertainImport) {
      onAcknowledgeUncertainImport();
    } else {
      updateUncertainImport(null);
    }
  };

  // 1. Loading State
  if (statusLoading) {
    return (
      <div style={{ maxWidth: '1200px', margin: '0 auto', padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
        <div>
          <h2 style={{ fontSize: '1.4rem', fontWeight: 600 }}>Import Data</h2>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem', marginTop: '0.2rem' }}>
            Checking server configuration and import status...
          </p>
        </div>
        <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <Skeleton height="24px" width="40%" />
          <Skeleton height="60px" width="100%" />
        </div>
      </div>
    );
  }

  // 2. Status Error State
  if (statusError || !statusConfig) {
    return (
      <div style={{ maxWidth: '1200px', margin: '0 auto', padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
        <div>
          <h2 style={{ fontSize: '1.4rem', fontWeight: 600 }}>Import Data</h2>
        </div>
        <div
          className="card"
          role="alert"
          style={{
            borderLeft: '4px solid var(--accent-rose)',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: '1rem',
          }}
        >
          <div style={{ display: 'flex', gap: '0.75rem' }}>
            <AlertCircle size={20} color="var(--accent-rose)" style={{ flexShrink: 0, marginTop: '2px' }} />
            <div>
              <div style={{ fontWeight: 600, color: 'var(--accent-rose)' }}>Unable to verify import status</div>
              <div style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
                {statusError || 'The backend could not be reached to determine import configuration.'}
              </div>
            </div>
          </div>
          <button type="button" className="btn-secondary" onClick={fetchStatus} style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
            <RefreshCw size={14} /> Retry
          </button>
        </div>
      </div>
    );
  }

  // 3. Disabled State
  if (!statusConfig.enabled) {
    return (
      <div style={{ maxWidth: '1200px', margin: '0 auto', padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
        <div>
          <h2 style={{ fontSize: '1.4rem', fontWeight: 600 }}>Import Data</h2>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem', marginTop: '0.2rem' }}>
            Load network traffic and security alert data into the analysis workspace.
          </p>
        </div>

        <div
          className="card"
          style={{
            borderLeft: '4px solid var(--accent-amber)',
            backgroundColor: 'var(--bg-card)',
            padding: '1.5rem',
          }}
        >
          <div style={{ display: 'flex', gap: '0.85rem' }}>
            <Info size={22} color="var(--accent-amber)" style={{ flexShrink: 0, marginTop: '2px' }} />
            <div>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 600, color: 'var(--text-primary)' }}>Data Import Disabled</h3>
              <p style={{ fontSize: '0.9rem', color: 'var(--text-secondary)', marginTop: '0.4rem', lineHeight: 1.5 }}>
                Browser data import and workspace replacement are disabled by server configuration.
              </p>
              <div
                style={{
                  marginTop: '0.75rem',
                  padding: '0.6rem 0.8rem',
                  backgroundColor: 'var(--bg-input)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.85rem',
                  color: 'var(--text-muted)',
                  fontFamily: 'var(--font-family-mono)',
                  display: 'inline-block',
                }}
              >
                DATA_IMPORT_ENABLED=true
              </div>
              <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '0.5rem' }}>
                To enable dataset uploads for a trusted local deployment, enable the setting above in your server environment.
              </p>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // 4. Enabled State — Full Workflow
  const hasSelectedFiles = Boolean(trafficFile || alertsFile);
  const hasClientErrors = Boolean(trafficSizeError || alertsSizeError);
  const canValidate = hasSelectedFiles && !hasClientErrors && !validating && !isImportInFlight;

  const renderFileResultSummary = (title: string, result: FileValidationResult) => {
    if (!result.provided) return null;

    const isFatal = (result.valid_records || 0) === 0 || result.sample_errors.length > 0;
    const hasWarnings = Object.keys(result.warning_counts).length > 0 || (result.skipped_records || 0) > 0;

    let badgeText = 'VALID';
    let badgeBg = 'var(--accent-emerald-dim)';
    let badgeColor = 'var(--accent-emerald)';
    let badgeBorder = 'rgba(16, 185, 129, 0.3)';

    if (isFatal) {
      badgeText = 'INVALID';
      badgeBg = 'var(--accent-rose-dim)';
      badgeColor = 'var(--accent-rose)';
      badgeBorder = 'rgba(244, 63, 94, 0.3)';
    } else if (hasWarnings) {
      badgeText = 'VALID WITH WARNINGS';
      badgeBg = 'var(--accent-amber-dim)';
      badgeColor = 'var(--accent-amber)';
      badgeBorder = 'rgba(245, 158, 11, 0.3)';
    }

    return (
      <div
        className="card"
        style={{
          flex: 1,
          minWidth: '280px',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.75rem',
          backgroundColor: 'var(--bg-sidebar)',
          border: '1px solid var(--border-card)',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div>
            <span style={{ fontWeight: 600, fontSize: '0.95rem', color: 'var(--text-primary)' }}>{title}</span>
            {result.filename && (
              <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginLeft: '0.5rem' }}>
                ({result.filename})
              </span>
            )}
          </div>
          <span
            style={{
              fontSize: '0.7rem',
              fontWeight: 600,
              padding: '0.2rem 0.55rem',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: badgeBg,
              color: badgeColor,
              border: `1px solid ${badgeBorder}`,
            }}
          >
            {badgeText}
          </span>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem', fontSize: '0.85rem' }}>
          <div style={{ color: 'var(--text-secondary)' }}>
            Raw records: <strong style={{ color: 'var(--text-primary)' }}>{result.total_raw_records ?? 0}</strong>
          </div>
          <div style={{ color: 'var(--text-secondary)' }}>
            Valid records: <strong style={{ color: 'var(--text-primary)' }}>{result.valid_records ?? 0}</strong>
          </div>
          <div style={{ color: 'var(--text-secondary)' }}>
            Skipped records: <strong style={{ color: 'var(--text-primary)' }}>{result.skipped_records ?? 0}</strong>
          </div>
          {result.duplicate_records !== null && (
            <div style={{ color: 'var(--text-secondary)' }}>
              Duplicates removed: <strong style={{ color: 'var(--text-primary)' }}>{result.duplicate_records}</strong>
            </div>
          )}
        </div>

        {/* Categorized Warnings */}
        {Object.keys(result.warning_counts).length > 0 && (
          <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '0.5rem', marginTop: '0.25rem' }}>
            <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--accent-amber)', marginBottom: '0.25rem' }}>
              Warnings ({Object.values(result.warning_counts).reduce((a, b) => a + b, 0)}):
            </div>
            <ul style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', paddingLeft: '1.2rem', margin: 0 }}>
              {Object.entries(result.warning_counts).map(([type, count]) => (
                <li key={type}>
                  <code>{type}</code>: {count} occurrence(s)
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Sample Errors */}
        {result.sample_errors.length > 0 && (
          <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '0.5rem', marginTop: '0.25rem' }}>
            <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--accent-rose)', marginBottom: '0.25rem' }}>
              Sample Issues:
            </div>
            <ul style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', paddingLeft: '1.2rem', margin: 0 }}>
              {result.sample_errors.map((err, idx) => (
                <li key={idx} style={{ color: 'var(--accent-rose)' }}>{err}</li>
              ))}
            </ul>
          </div>
        )}
      </div>
    );
  };

  return (
    <div style={{ maxWidth: '1440px', width: '100%', margin: '0 auto', padding: '2rem 2.5rem', display: 'flex', flexDirection: 'column', gap: '1.75rem' }}>
      {/* Header */}
      <div>
        <h2 style={{ fontSize: '1.45rem', fontWeight: 600, letterSpacing: '-0.02em', color: 'var(--text-primary)' }}>
          Import Data
        </h2>
        <p style={{ color: 'var(--text-secondary)', fontSize: '0.88rem', marginTop: '0.25rem' }}>
          Load network traffic and/or IDS security alert data directly into the active analysis workspace.
        </p>
      </div>

      {/* Uncertain Import Outcome & Post-Uncertainty Verification Panel */}
      {activeUncertainImport && (
        <div
          className="card"
          role="alert"
          data-testid="import-uncertain-outcome-panel"
          style={{
            borderLeft: '4px solid var(--accent-amber)',
            backgroundColor: 'var(--bg-card)',
            display: 'flex',
            flexDirection: 'column',
            gap: '1rem',
          }}
        >
          <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'flex-start' }}>
            <ShieldAlert size={22} color="var(--accent-amber)" style={{ flexShrink: 0, marginTop: '2px' }} />
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 600, color: 'var(--accent-amber)' }}>
                Import outcome unknown.
              </h3>
              <p style={{ fontSize: '0.88rem', color: 'var(--text-primary)', lineHeight: 1.5 }}>
                The workspace may have changed even though the request did not complete
                successfully. Verify the current workspace state before attempting another import.
              </p>
              <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                {activeUncertainImport.explanation}
              </p>
              <div
                style={{
                  padding: '0.5rem 0.75rem',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'var(--accent-rose-dim)',
                  border: '1px solid rgba(244, 63, 94, 0.3)',
                  color: 'var(--accent-rose)',
                  fontSize: '0.82rem',
                }}
              >
                <strong>Import Failed:</strong> {activeUncertainImport.technicalDetail}
              </div>
              {activeImportOperation && (
                <div
                  data-testid="import-still-in-flight-notice"
                  style={{
                    padding: '0.5rem 0.75rem',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'var(--accent-amber-dim)',
                    border: '1px solid rgba(245, 158, 11, 0.35)',
                    color: 'var(--accent-amber)',
                    fontSize: '0.82rem',
                  }}
                >
                  <strong>Client Request Still Pending:</strong> An import request dispatched from
                  this browser tab is still in flight. Wait for it to finish or time out before
                  unlocking a new destructive import.
                </div>
              )}
            </div>
          </div>

          {/* Read-only Workspace Inspection Controls */}
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: '0.65rem',
              alignItems: 'center',
              paddingTop: '0.25rem',
              borderTop: '1px solid var(--border-subtle)',
            }}
          >
            <button
              type="button"
              className="btn-secondary"
              data-testid="inspect-workspace-state-btn"
              onClick={handleInspectWorkspaceState}
              disabled={inspectingWorkspace}
              style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.82rem' }}
            >
              <Search size={14} aria-hidden="true" />
              <span>
                {inspectingWorkspace ? 'Inspecting Workspace...' : 'Inspect Current Workspace State'}
              </span>
            </button>

            {onNavigate && (
              <>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => onNavigate('overview')}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.82rem' }}
                >
                  <Activity size={14} aria-hidden="true" />
                  <span>Open Overview</span>
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => onNavigate('alerts')}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.82rem' }}
                >
                  <AlertTriangle size={14} aria-hidden="true" />
                  <span>Open Alert Explorer</span>
                </button>
              </>
            )}

            <button
              type="button"
              className="btn-primary"
              data-testid="acknowledge-uncertainty-btn"
              onClick={handleAcknowledgeUncertainty}
              disabled={isImportInFlight}
              style={{ marginLeft: 'auto', fontSize: '0.82rem' }}
            >
              I Have Verified Workspace State — Unlock New Import
            </button>
          </div>

          {/* Read-Only Workspace Inspection Snapshot */}
          {workspaceSnapshot && (
            <div
              data-testid="workspace-inspection-snapshot"
              style={{
                padding: '0.9rem 1rem',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--bg-sidebar)',
                border: '1px solid var(--border-subtle)',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.65rem',
              }}
            >
              <div style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                Current Read-Only Workspace Snapshot
              </div>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
                  gap: '0.75rem',
                  fontSize: '0.82rem',
                }}
              >
                <div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>L3 Communication Aggregates</div>
                  <div className="font-mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                    {workspaceSnapshot.communicationAggregates !== null
                      ? workspaceSnapshot.communicationAggregates
                      : 'Unavailable'}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>Traffic Metric Mode</div>
                  <div className="font-mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                    {workspaceSnapshot.trafficMetricsMode ?? 'Unavailable'}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>Legacy Alert Facts (V1)</div>
                  <div className="font-mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                    {workspaceSnapshot.alertFactsTotal !== null
                      ? workspaceSnapshot.alertFactsTotal
                      : 'Unavailable'}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>Suricata AlertEvents (V2)</div>
                  <div className="font-mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                    {workspaceSnapshot.v2AlertEventsTotal !== null
                      ? String(workspaceSnapshot.v2AlertEventsTotal)
                      : 'Unavailable'}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>Zeek FlowObservations (V2)</div>
                  <div className="font-mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                    {workspaceSnapshot.v2FlowObservationsTotal !== null
                      ? String(workspaceSnapshot.v2FlowObservationsTotal)
                      : 'Unavailable'}
                  </div>
                </div>
              </div>

              {workspaceSnapshot.readErrors.length > 0 && (
                <div style={{ fontSize: '0.78rem', color: 'var(--accent-rose)' }}>
                  {workspaceSnapshot.readErrors.join(' | ')}
                </div>
              )}

              <div className="info-banner" role="note" style={{ fontSize: '0.78rem' }}>
                <Info size={14} style={{ flexShrink: 0 }} />
                <span>
                  Read-only snapshot only: refreshing these counts does <strong>not</strong> prove
                  whether the interrupted import committed, rolled back, matches your uploaded
                  files, or has finished executing on the server.
                </span>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Info notice */}
      <div className="info-banner" style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
        <Info size={16} style={{ flexShrink: 0 }} />
        <div>
          Provide at least one supported data file. Supported formats: tshark tab-separated TSV traffic exports and IDS/Snort JSON alert arrays. Max file size: <strong>{statusConfig.max_file_size_mb} MiB</strong> per file.
        </div>
      </div>

      {/* Source Selection Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '1.25rem' }}>
        {/* Traffic Source Card */}
        <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '1rem' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.4rem' }}>
              <Network size={18} color="var(--accent-primary)" />
              <h3 style={{ fontSize: '1.05rem', fontWeight: 600 }}>Network Traffic</h3>
            </div>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
              Supported format: legacy 7-column TSV or project-defined enriched tshark TSV export profile (ports, packet counts, frame bytes).
            </p>
          </div>

          <div>
            <input
              type="file"
              ref={trafficInputRef}
              onChange={handleTrafficChange}
              accept=".tsv,.txt,.csv"
              disabled={isImportInFlight}
              style={{ display: 'none' }}
              data-testid="traffic-file-input"
            />

            {trafficFile ? (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '0.6rem 0.8rem',
                  backgroundColor: 'var(--bg-input)',
                  borderRadius: 'var(--radius-sm)',
                  border: trafficSizeError ? '1px solid var(--accent-rose)' : '1px solid var(--border-subtle)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', overflow: 'hidden' }}>
                  <FileText size={16} color="var(--accent-cyan)" style={{ flexShrink: 0 }} />
                  <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    <div style={{ fontSize: '0.85rem', fontWeight: 500, color: 'var(--text-primary)' }}>
                      {trafficFile.name}
                    </div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                      {formatBytes(trafficFile.size)}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleClearTraffic}
                  disabled={isImportInFlight}
                  className="btn-secondary"
                  title="Remove traffic file"
                  style={{ padding: '0.3rem 0.5rem', color: 'var(--accent-rose)' }}
                >
                  <Trash2 size={14} />
                </button>
              </div>
            ) : (
              <button
                type="button"
                className="btn-secondary"
                disabled={isImportInFlight}
                onClick={() => trafficInputRef.current?.click()}
                style={{ width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.5rem' }}
              >
                <Upload size={14} /> Select TSV File
              </button>
            )}

            {trafficSizeError && (
              <div style={{ fontSize: '0.75rem', color: 'var(--accent-rose)', marginTop: '0.4rem' }}>
                {trafficSizeError}
              </div>
            )}
          </div>
        </div>

        {/* Alerts Source Card */}
        <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '1rem' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.4rem' }}>
              <AlertTriangle size={18} color="var(--accent-amber)" />
              <h3 style={{ fontSize: '1.05rem', fontWeight: 600 }}>Security Alerts</h3>
            </div>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
              Supported format: IDS/Snort-compatible JSON array containing alert facts, signatures, and IPs.
            </p>
          </div>

          <div>
            <input
              type="file"
              ref={alertsInputRef}
              onChange={handleAlertsChange}
              accept=".json"
              disabled={isImportInFlight}
              style={{ display: 'none' }}
              data-testid="alerts-file-input"
            />

            {alertsFile ? (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '0.6rem 0.8rem',
                  backgroundColor: 'var(--bg-input)',
                  borderRadius: 'var(--radius-sm)',
                  border: alertsSizeError ? '1px solid var(--accent-rose)' : '1px solid var(--border-subtle)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', overflow: 'hidden' }}>
                  <FileText size={16} color="var(--accent-amber)" style={{ flexShrink: 0 }} />
                  <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    <div style={{ fontSize: '0.85rem', fontWeight: 500, color: 'var(--text-primary)' }}>
                      {alertsFile.name}
                    </div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                      {formatBytes(alertsFile.size)}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleClearAlerts}
                  disabled={isImportInFlight}
                  className="btn-secondary"
                  title="Remove alerts file"
                  style={{ padding: '0.3rem 0.5rem', color: 'var(--accent-rose)' }}
                >
                  <Trash2 size={14} />
                </button>
              </div>
            ) : (
              <button
                type="button"
                className="btn-secondary"
                disabled={isImportInFlight}
                onClick={() => alertsInputRef.current?.click()}
                style={{ width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.5rem' }}
              >
                <Upload size={14} /> Select JSON File
              </button>
            )}

            {alertsSizeError && (
              <div style={{ fontSize: '0.75rem', color: 'var(--accent-rose)', marginTop: '0.4rem' }}>
                {alertsSizeError}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Validation Action */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
        <button
          type="button"
          className="btn-primary"
          onClick={handleValidate}
          disabled={!canValidate}
          style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.6rem 1.25rem' }}
        >
          {validating ? (
            <>
              <RefreshCw size={15} className="spin-icon" /> Validating Files...
            </>
          ) : (
            <>
              <CheckCircle2 size={15} /> Validate Files
            </>
          )}
        </button>

        {!hasSelectedFiles && (
          <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
            Select at least one traffic TSV or alert JSON file to validate.
          </span>
        )}
      </div>

      {/* Validation Transport / Server Error (stateless; distinct from destructive import uncertainty) */}
      {validationError && (
        <div
          className="card"
          role="alert"
          style={{
            borderLeft: '4px solid var(--accent-rose)',
            backgroundColor: 'var(--bg-card)',
            color: 'var(--accent-rose)',
            fontSize: '0.875rem',
          }}
        >
          <strong>Validation Error:</strong> {validationError}
        </div>
      )}

      {/* Validation Results Display */}
      {validationResult && (
        <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>Validation Diagnostics</h3>
            <span
              style={{
                fontSize: '0.8rem',
                fontWeight: 600,
                color: validationResult.can_import ? 'var(--accent-emerald)' : 'var(--accent-rose)',
              }}
            >
              {validationResult.message}
            </span>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1rem' }}>
            {renderFileResultSummary('Network Traffic', validationResult.traffic)}
            {renderFileResultSummary('Security Alerts', validationResult.alerts)}
          </div>

          {!validationResult.can_import && (
            <div
              style={{
                padding: '0.75rem',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--accent-rose-dim)',
                border: '1px solid rgba(244, 63, 94, 0.3)',
                color: 'var(--accent-rose)',
                fontSize: '0.85rem',
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
              }}
            >
              <XCircle size={16} style={{ flexShrink: 0 }} />
              <span>
                One or more files failed validation. Resolve the errors above and validate again before importing.
              </span>
            </div>
          )}
        </div>
      )}

      {/* Replace Confirmation & Import Action */}
      {validationResult?.valid && validationResult?.can_import && !importResult && (
        <div
          className="card"
          style={{
            borderLeft: '4px solid var(--accent-cyan)',
            display: 'flex',
            flexDirection: 'column',
            gap: '1rem',
            backgroundColor: 'var(--bg-card)',
          }}
        >
          <div>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600, color: 'var(--text-primary)' }}>
              Replace Current Analysis
            </h3>
            <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', marginTop: '0.25rem', lineHeight: 1.5 }}>
              Importing these files replaces the active analysis workspace. Previous data in the workspace will be removed only if the new dataset is successfully written.
            </p>
          </div>

          <div
            className="warning-banner"
            role="note"
            data-testid="v1-import-v2-wipe-warning"
          >
            <strong>Cross-Mode Destructive Warning (Deletes V1 + V2 Data):</strong> This legacy V1
            browser import executes a workspace-wide cleanup across the active Neo4j database.
            Proceeding will also permanently delete any ingested V2 telemetry and correlation
            evidence, including{' '}
            <strong>
              Zeek <code>FlowObservation</code>, Suricata <code>AlertEvent</code>,{' '}
              <code>AlertDefinition</code>, and persisted <code>CORRELATED_WITH</code> relationships
            </strong>
            .
          </div>

          <label
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.6rem',
              cursor: activeUncertainImport || isImportInFlight ? 'not-allowed' : 'pointer',
              fontSize: '0.875rem',
              color: 'var(--text-primary)',
              opacity: activeUncertainImport || isImportInFlight ? 0.65 : 1,
            }}
          >
            <input
              type="checkbox"
              checked={acknowledged}
              disabled={isImportInFlight || activeUncertainImport !== null}
              onChange={(e) => setAcknowledged(e.target.checked)}
              style={{ cursor: activeUncertainImport || isImportInFlight ? 'not-allowed' : 'pointer', width: '16px', height: '16px' }}
              data-testid="replace-acknowledge-checkbox"
            />
            <span>
              I understand that this import replaces the current workspace and deletes existing V1
              and V2 telemetry (including FlowObservation, AlertEvent, AlertDefinition, and
              CORRELATED_WITH relationships).
            </span>
          </label>

          {activeUncertainImport && (
            <div style={{ fontSize: '0.8rem', color: 'var(--accent-amber)' }}>
              Destructive import is locked while a prior import outcome is unknown. Inspect current
              workspace state above and acknowledge verification before confirming a new import.
            </div>
          )}

          {importError && (
            <div
              role="alert"
              style={{
                padding: '0.6rem 0.8rem',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--accent-rose-dim)',
                border: '1px solid rgba(244, 63, 94, 0.3)',
                color: 'var(--accent-rose)',
                fontSize: '0.85rem',
              }}
            >
              <strong>Import Failed:</strong> {importError}
            </div>
          )}

          <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', marginTop: '0.25rem' }}>
            <button
              type="button"
              className="btn-primary"
              onClick={handleImport}
              disabled={!acknowledged || isImportInFlight || activeUncertainImport !== null}
              style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.65rem 1.4rem' }}
            >
              {isImportInFlight ? (
                <>
                  <RefreshCw size={15} className="spin-icon" /> Importing & Replacing Workspace...
                </>
              ) : (
                <>
                  <Upload size={15} /> Import & Analyze
                </>
              )}
            </button>
          </div>
        </div>
      )}

      {/* Import Success Panel */}
      {importResult && (
        <div
          className="card"
          style={{
            borderLeft: '4px solid var(--accent-emerald)',
            display: 'flex',
            flexDirection: 'column',
            gap: '1.25rem',
            backgroundColor: 'var(--bg-card)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <CheckCircle2 size={24} color="var(--accent-emerald)" />
            <div>
              <h3 style={{ fontSize: '1.2rem', fontWeight: 600, color: 'var(--accent-emerald)' }}>
                Analysis Imported Successfully
              </h3>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginTop: '0.15rem' }}>
                {importResult.message}
              </p>
            </div>
          </div>

          {/* Persisted Metrics */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
              gap: '1rem',
              padding: '1rem',
              backgroundColor: 'var(--bg-sidebar)',
              borderRadius: 'var(--radius-sm)',
            }}
          >
            <div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Traffic Records Persisted
              </div>
              <div style={{ fontSize: '1.4rem', fontWeight: 700, color: 'var(--accent-cyan)', marginTop: '0.2rem' }}>
                {importResult.traffic_records_persisted}
              </div>
            </div>
            <div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Alert Facts Persisted
              </div>
              <div style={{ fontSize: '1.4rem', fontWeight: 700, color: 'var(--accent-amber)', marginTop: '0.2rem' }}>
                {importResult.alert_facts_persisted}
              </div>
            </div>
          </div>

          {/* Capabilities Breakdown */}
          <div>
            <h4 style={{ fontSize: '0.9rem', fontWeight: 600, color: 'var(--text-primary)', marginBottom: '0.5rem' }}>
              Active Analysis Capabilities
            </h4>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem', fontSize: '0.85rem' }}>
              {importResult.capabilities.network_topology ? (
                <div style={{ color: 'var(--accent-emerald)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  ✓ Network topology
                </div>
              ) : (
                <div style={{ color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  — Network topology not available for this dataset
                </div>
              )}

              {importResult.capabilities.ip_investigation ? (
                <div style={{ color: 'var(--accent-emerald)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  ✓ IP investigation
                </div>
              ) : (
                <div style={{ color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  — IP investigation not available for this dataset
                </div>
              )}

              {importResult.capabilities.communication_paths ? (
                <div style={{ color: 'var(--accent-emerald)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  ✓ Communication path analysis
                </div>
              ) : (
                <div style={{ color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  — Communication path analysis not applicable
                </div>
              )}

              {importResult.capabilities.alert_facts ? (
                <div style={{ color: 'var(--accent-emerald)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  ✓ Alert analysis
                </div>
              ) : (
                <div style={{ color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  — Alert analysis not available for this dataset
                </div>
              )}

              {importResult.capabilities.traffic_alert_correlations ? (
                <div style={{ color: 'var(--accent-emerald)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  ✓ Traffic / alert correlation analysis
                </div>
              ) : (
                <div style={{ color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  — Traffic / alert correlation analysis not applicable
                </div>
              )}
            </div>
          </div>

          {/* Navigation Actions */}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.75rem', marginTop: '0.5rem' }}>
            <button
              type="button"
              className="btn-primary"
              onClick={() => onNavigate?.('overview')}
              style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}
            >
              <Activity size={15} /> Open Overview
            </button>

            {importResult.capabilities.network_topology && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => onNavigate?.('network')}
                style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}
              >
                <Network size={15} /> Explore Network
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
