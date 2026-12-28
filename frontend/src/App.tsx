import React, { useState, useEffect, useCallback, useRef } from 'react';
import { ApiError } from './api/client';
import { importWorkspaceData, type ImportFilesPayload } from './api/importData';
import { getHealth, getReady } from './api/system';
import type { ImportResultResponse } from './api/types';
import { Header } from './components/layout/Header';
import type { ActiveView } from './components/layout/Header';
import { OverviewPage } from './pages/OverviewPage';
import { NetworkExplorerPage } from './pages/NetworkExplorerPage';
import { AlertExplorerPage } from './pages/AlertExplorerPage';
import { CorrelationsPage } from './pages/CorrelationsPage';
import { PathFinderPage } from './pages/PathFinderPage';
import { ImportDataPage } from './pages/ImportDataPage';
import {
  classifyDestructiveImportFailure,
  clearUncertainImportMarker,
  isValidImportResultResponse,
  readUncertainImportMarker,
  writeUncertainImportMarker,
  type UncertainImportRecord,
} from './utils/apiErrorHelpers';
import type { IPIdentity } from './utils/ipIdentity';

export interface NavigationContext {
  centerIp?: string;
  sourceIp?: string;
  targetIp?: string;
  /** Routing-domain identity of the matching *Ip field, when known. */
  centerIdentity?: IPIdentity;
  sourceIdentity?: IPIdentity;
  targetIdentity?: IPIdentity;
  alertTab?: 'legacy' | 'suricata' | 'zeek';
  correlationTab?: 'legacy' | 'v2';
}

export interface ActiveImportOperation {
  readonly operationId: number;
  readonly startedAtIso: string;
  readonly trafficSelected: boolean;
  readonly alertsSelected: boolean;
}

export type DestructiveImportDispatchOutcome =
  | { status: 'succeeded'; operationId: number; result: ImportResultResponse }
  | { status: 'known_rejected'; operationId: number; statusCode: number; message: string }
  | { status: 'not_dispatched'; operationId: number; message: string }
  | { status: 'uncertain'; operationId: number; record: UncertainImportRecord }
  | { status: 'blocked'; reason: 'in_flight' | 'uncertain_active' };

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<ActiveView>('overview');

  // System status
  const [apiStatus, setApiStatus] = useState<'ok' | 'error' | 'loading'>('loading');
  const [dbStatus, setDbStatus] = useState<'ready' | 'error' | 'loading'>('loading');
  const [isCheckingHealth, setIsCheckingHealth] = useState<boolean>(false);
  const healthRequestIdRef = useRef<number>(0);
  const healthControllerRef = useRef<AbortController | null>(null);
  const healthInFlightRef = useRef<boolean>(false);
  const isMountedRef = useRef<boolean>(true);

  // Narrowly scoped application-level destructive import operation ownership.
  // Tracks active in-flight import promise and unresolved uncertainty across view
  // unmounts/remounts, plus a minimal non-sensitive same-tab sessionStorage marker.
  const [uncertainImport, setUncertainImport] = useState<UncertainImportRecord | null>(() =>
    readUncertainImportMarker()
  );
  const [activeImportOperation, setActiveImportOperation] = useState<ActiveImportOperation | null>(
    null
  );
  const importOpIdRef = useRef<number>(0);
  const activeImportOpRef = useRef<ActiveImportOperation | null>(null);
  const uncertainImportRef = useRef<UncertainImportRecord | null>(uncertainImport);
  const activeViewRef = useRef<ActiveView>(activeView);
  const navigatedAwayDuringOpIdRef = useRef<number | null>(null);

  useEffect(() => {
    uncertainImportRef.current = uncertainImport;
  }, [uncertainImport]);

  useEffect(() => {
    activeViewRef.current = activeView;
  }, [activeView]);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      healthRequestIdRef.current += 1;
      healthInFlightRef.current = false;
      if (healthControllerRef.current) {
        healthControllerRef.current.abort();
        healthControllerRef.current = null;
      }
    };
  }, []);

  // Cross-view investigation context
  // Remounts the views that hold endpoint identities locally when the workspace is reset.
  const [workspaceNonce, setWorkspaceNonce] = useState<number>(0);
  const [center, setCenter] = useState<IPIdentity | null>(null);
  const [pathSource, setPathSource] = useState<IPIdentity | null>(null);
  const [pathTarget, setPathTarget] = useState<IPIdentity | null>(null);
  const [alertTabIntent, setAlertTabIntent] = useState<{
    tab: 'legacy' | 'suricata' | 'zeek';
    nonce: number;
  }>({ tab: 'legacy', nonce: 0 });
  const [correlationTabIntent, setCorrelationTabIntent] = useState<{
    tab: 'legacy' | 'v2';
    nonce: number;
  }>({ tab: 'legacy', nonce: 0 });

  // Check system health and readiness (request-ID + AbortController guarded; avoids overlapping polls)
  const checkHealth = useCallback((source: 'init' | 'poll' | 'manual' = 'poll') => {
    if (source === 'poll' && healthInFlightRef.current) {
      return;
    }

    if (healthControllerRef.current) {
      healthControllerRef.current.abort();
      healthControllerRef.current = null;
    }

    const controller = new AbortController();
    healthControllerRef.current = controller;
    healthInFlightRef.current = true;
    const requestId = ++healthRequestIdRef.current;

    Promise.allSettled([getHealth(controller.signal), getReady(controller.signal)]).then(
      ([healthRes, readyRes]) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          requestId !== healthRequestIdRef.current
        ) {
          return;
        }

        if (healthControllerRef.current === controller) {
          healthControllerRef.current = null;
        }
        healthInFlightRef.current = false;

        if (
          healthRes.status === 'fulfilled' &&
          healthRes.value &&
          typeof healthRes.value === 'object'
        ) {
          setApiStatus(healthRes.value.status === 'ok' ? 'ok' : 'error');
        } else {
          setApiStatus('error');
        }

        if (
          readyRes.status === 'fulfilled' &&
          readyRes.value &&
          typeof readyRes.value === 'object'
        ) {
          setDbStatus(
            readyRes.value.status === 'ready' && readyRes.value.database === 'connected'
              ? 'ready'
              : 'error'
          );
        } else {
          setDbStatus('error');
        }

        setIsCheckingHealth(false);
      }
    );
  }, []);

  const handleManualHealthRetry = useCallback(() => {
    setIsCheckingHealth(true);
    checkHealth('manual');
  }, [checkHealth]);

  useEffect(() => {
    checkHealth('init');
    // Conservative check every 60 seconds (never overlaps an in-flight health check)
    const interval = setInterval(() => checkHealth('poll'), 60000);
    return () => {
      clearInterval(interval);
      if (healthControllerRef.current) {
        healthControllerRef.current.abort();
        healthControllerRef.current = null;
      }
      healthInFlightRef.current = false;
    };
  }, [checkHealth]);

  const resetCrossViewInvestigationContext = useCallback(() => {
    setCenter(null);
    setPathSource(null);
    setPathTarget(null);
    setWorkspaceNonce((prev) => prev + 1);
    setAlertTabIntent((prev) => ({ tab: 'legacy', nonce: prev.nonce + 1 }));
    setCorrelationTabIntent((prev) => ({ tab: 'legacy', nonce: prev.nonce + 1 }));
  }, []);

  const setUncertainState = useCallback((record: UncertainImportRecord | null) => {
    uncertainImportRef.current = record;
    if (isMountedRef.current) {
      setUncertainImport(record);
    }
  }, []);

  const transitionToView = useCallback(
    (nextView: ActiveView) => {
      const prevView = activeViewRef.current;
      if (prevView === 'import' && nextView !== 'import' && activeImportOpRef.current !== null) {
        const activeOp = activeImportOpRef.current;
        navigatedAwayDuringOpIdRef.current = activeOp.operationId;
        const navRecord: UncertainImportRecord = {
          operationId: activeOp.operationId,
          occurredAtIso: new Date().toISOString(),
          statusCode: null,
          errorKind: 'ABORTED',
          technicalDetail: 'Navigated away while destructive workspace import was still in flight.',
          explanation:
            'Navigation does not cancel an in-flight backend workspace replacement. The browser request is still pending; wait for it to settle and verify current workspace state before attempting another import.',
          trafficSelected: activeOp.trafficSelected,
          alertsSelected: activeOp.alertsSelected,
        };
        setUncertainState(navRecord);
      }
      activeViewRef.current = nextView;
      setActiveView(nextView);
    },
    [setUncertainState]
  );

  // Application-owned destructive workspace replacement executor.
  // Guarantees single in-flight operation across ImportDataPage unmounts/remounts
  // and prevents late settlement of stale operations from corrupting newer state.
  const handleExecuteDestructiveImport = useCallback(
    async (payload: ImportFilesPayload): Promise<DestructiveImportDispatchOutcome> => {
      if (activeImportOpRef.current !== null) {
        return { status: 'blocked', reason: 'in_flight' };
      }
      if (uncertainImportRef.current !== null) {
        return { status: 'blocked', reason: 'uncertain_active' };
      }

      const opId = ++importOpIdRef.current;
      const startedAtIso = new Date().toISOString();
      const selectionContext = {
        trafficSelected: Boolean(payload.trafficFile),
        alertsSelected: Boolean(payload.alertsFile),
      };
      const operation: ActiveImportOperation = {
        operationId: opId,
        startedAtIso,
        trafficSelected: selectionContext.trafficSelected,
        alertsSelected: selectionContext.alertsSelected,
      };

      activeImportOpRef.current = operation;
      if (isMountedRef.current) {
        setActiveImportOperation(operation);
      }
      writeUncertainImportMarker({
        version: 1,
        state: 'in_flight',
        occurredAtIso: startedAtIso,
        statusCode: null,
        errorKind: 'UNKNOWN',
        trafficSelected: selectionContext.trafficSelected,
        alertsSelected: selectionContext.alertsSelected,
      });

      const releaseActiveIfCurrent = () => {
        if (activeImportOpRef.current?.operationId === opId) {
          activeImportOpRef.current = null;
          if (isMountedRef.current) {
            setActiveImportOperation(null);
          }
        }
      };

      try {
        const res = await importWorkspaceData(payload);
        releaseActiveIfCurrent();

        // Ignore stale settlement if a newer operation superseded this ID.
        if (opId !== importOpIdRef.current) {
          return { status: 'blocked', reason: 'uncertain_active' };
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
            const record: UncertainImportRecord = { ...classified.record, operationId: opId };
            setUncertainState(record);
            writeUncertainImportMarker({
              version: 1,
              state: 'uncertain',
              occurredAtIso: record.occurredAtIso,
              statusCode: record.statusCode,
              errorKind: record.errorKind,
              trafficSelected: record.trafficSelected,
              alertsSelected: record.alertsSelected,
            });
            return { status: 'uncertain', operationId: opId, record };
          }
        }

        const wasInterruptedByNav =
          navigatedAwayDuringOpIdRef.current === opId || activeViewRef.current !== 'import';
        if (wasInterruptedByNav) {
          // A late valid response arrived after the operator left ImportDataPage.
          // Reset stale cross-view investigation context, but keep explicit uncertainty
          // visible so navigation never silently clears an interrupted destructive import.
          if (isMountedRef.current) {
            resetCrossViewInvestigationContext();
          }
          const lateRecord: UncertainImportRecord = {
            operationId: opId,
            occurredAtIso: new Date().toISOString(),
            statusCode: 200,
            errorKind: 'ABORTED',
            technicalDetail:
              'The interrupted import request received a late HTTP 200 response after navigation.',
            explanation:
              'The request settled after you navigated away from Import Data. Verify the current workspace state explicitly and acknowledge before attempting another import.',
            trafficSelected: selectionContext.trafficSelected,
            alertsSelected: selectionContext.alertsSelected,
          };
          setUncertainState(lateRecord);
          writeUncertainImportMarker({
            version: 1,
            state: 'uncertain',
            occurredAtIso: lateRecord.occurredAtIso,
            statusCode: 200,
            errorKind: 'ABORTED',
            trafficSelected: lateRecord.trafficSelected,
            alertsSelected: lateRecord.alertsSelected,
          });
          return { status: 'uncertain', operationId: opId, record: lateRecord };
        }

        clearUncertainImportMarker();
        setUncertainState(null);
        if (isMountedRef.current) {
          resetCrossViewInvestigationContext();
        }
        return { status: 'succeeded', operationId: opId, result: res };
      } catch (err: unknown) {
        releaseActiveIfCurrent();

        // Stale operation failure must NEVER corrupt newer operation state or uncertainty.
        if (opId !== importOpIdRef.current) {
          return { status: 'blocked', reason: 'uncertain_active' };
        }

        const classified = classifyDestructiveImportFailure(err, selectionContext);
        const wasInterruptedByNav =
          navigatedAwayDuringOpIdRef.current === opId || activeViewRef.current !== 'import';

        if (classified.kind === 'not_dispatched' && !wasInterruptedByNav) {
          clearUncertainImportMarker();
          return {
            status: 'not_dispatched',
            operationId: opId,
            message: classified.message,
          };
        }

        if (classified.kind === 'known_rejected' && !wasInterruptedByNav) {
          clearUncertainImportMarker();
          return {
            status: 'known_rejected',
            operationId: opId,
            statusCode: classified.statusCode,
            message: classified.message,
          };
        }

        const record: UncertainImportRecord =
          classified.kind === 'uncertain_outcome'
            ? { ...classified.record, operationId: opId }
            : {
                operationId: opId,
                occurredAtIso: new Date().toISOString(),
                statusCode: classified.kind === 'known_rejected' ? classified.statusCode : null,
                errorKind: classified.kind === 'known_rejected' ? 'HTTP' : 'ABORTED',
                technicalDetail:
                  classified.kind === 'known_rejected'
                    ? `Late HTTP ${classified.statusCode} response received after navigation: ${classified.detail}`
                    : 'Interrupted import request settled after navigation.',
                explanation:
                  'This response arrived after navigation interrupted import observation. Verify current workspace state before attempting another import.',
                trafficSelected: selectionContext.trafficSelected,
                alertsSelected: selectionContext.alertsSelected,
              };

        setUncertainState(record);
        writeUncertainImportMarker({
          version: 1,
          state: 'uncertain',
          occurredAtIso: record.occurredAtIso,
          statusCode: record.statusCode,
          errorKind: record.errorKind,
          trafficSelected: record.trafficSelected,
          alertsSelected: record.alertsSelected,
        });
        return { status: 'uncertain', operationId: opId, record };
      }
    },
    [resetCrossViewInvestigationContext, setUncertainState]
  );

  // Explicit operator acknowledgement after workspace inspection.
  // Cannot bypass a still-pending client operation while it remains observable in this tab.
  const handleAcknowledgeUncertainImport = useCallback(() => {
    if (activeImportOpRef.current !== null) {
      return;
    }
    clearUncertainImportMarker();
    setUncertainState(null);
  }, [setUncertainState]);

  // Clear cross-view investigation context upon successful workspace replacement
  const handleImportSuccess = useCallback(() => {
    clearUncertainImportMarker();
    setUncertainState(null);
    resetCrossViewInvestigationContext();
  }, [resetCrossViewInvestigationContext, setUncertainState]);

  // Top-level Header navigation preserves legacy V1 default sub-tabs
  const handleHeaderViewChange = (view: ActiveView) => {
    if (view === 'alerts') {
      setAlertTabIntent((prev) => ({ tab: 'legacy', nonce: prev.nonce + 1 }));
    }
    if (view === 'correlations') {
      setCorrelationTabIntent((prev) => ({ tab: 'legacy', nonce: prev.nonce + 1 }));
    }
    transitionToView(view);
  };

  // Unified navigation handler supporting explicit V2 tab launch intents
  const handleNavigate = (view: ActiveView, context?: NavigationContext) => {
    if (context?.centerIp) setCenter(context.centerIdentity ?? { address: context.centerIp });
    if (context?.sourceIp) setPathSource(context.sourceIdentity ?? { address: context.sourceIp });
    if (context?.targetIp) setPathTarget(context.targetIdentity ?? { address: context.targetIp });
    if (view === 'alerts') {
      setAlertTabIntent((prev) => ({ tab: context?.alertTab ?? 'legacy', nonce: prev.nonce + 1 }));
    }
    if (view === 'correlations') {
      setCorrelationTabIntent((prev) => ({
        tab: context?.correlationTab ?? 'legacy',
        nonce: prev.nonce + 1,
      }));
    }
    transitionToView(view);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', minHeight: '100vh', backgroundColor: 'var(--bg-app)' }}>
      <Header
        activeView={activeView}
        onViewChange={handleHeaderViewChange}
        apiStatus={apiStatus}
        dbStatus={dbStatus}
        isCheckingHealth={isCheckingHealth}
        onRetryHealth={handleManualHealthRetry}
      />

      {/* Database Offline Warning Banner */}
      {dbStatus === 'error' && (
        <div
          className="warning-banner"
          style={{
            margin: '0.85rem 1.5rem 0',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '1rem',
          }}
        >
          <div>
            <strong>Neo4j Database Unavailable (HTTP 503):</strong> The FastAPI backend is running, but the Neo4j instance is unreachable or unconfigured. Queries will fail until Neo4j is available.
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={handleManualHealthRetry}
            disabled={isCheckingHealth}
            style={{ fontSize: '0.75rem', padding: '0.25rem 0.6rem', flexShrink: 0 }}
          >
            Retry Connection
          </button>
        </div>
      )}

      {/* Cross-view reminder while an uncertain or in-flight destructive import remains unresolved */}
      {(uncertainImport || activeImportOperation) && activeView !== 'import' && (
        <div
          className="warning-banner"
          role="alert"
          data-testid="app-uncertain-import-banner"
          style={{
            margin: '0.85rem 1.5rem 0',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '1rem',
            flexWrap: 'wrap',
          }}
        >
          <div>
            <strong>
              {activeImportOperation
                ? 'Import in progress — outcome unknown:'
                : 'Import outcome unknown:'}
            </strong>{' '}
            {activeImportOperation
              ? 'A destructive workspace replacement dispatched from this tab is still pending. Wait for completion and verify workspace data before attempting another import.'
              : 'A recent workspace replacement did not finish with a confirmed response. Verify current workspace data before attempting another import.'}
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => transitionToView('import')}
            style={{ fontSize: '0.75rem', padding: '0.25rem 0.6rem', flexShrink: 0 }}
          >
            Return to Import Data
          </button>
        </div>
      )}

      {/* Main Content Area */}
      <main style={{ flex: 1, display: 'flex', flexDirection: 'column' }}>
        {activeView === 'overview' && <OverviewPage onNavigate={handleNavigate} />}
        {activeView === 'network' && (
          <NetworkExplorerPage
            key={workspaceNonce}
            initialCenterIdentity={center}
            onNavigate={handleNavigate}
          />
        )}
        {activeView === 'alerts' && (
          <AlertExplorerPage
            key={alertTabIntent.nonce}
            initialTab={alertTabIntent.tab}
            onNavigate={handleNavigate}
          />
        )}
        {activeView === 'correlations' && (
          <CorrelationsPage
            key={correlationTabIntent.nonce}
            initialTab={correlationTabIntent.tab}
            onNavigate={handleNavigate}
          />
        )}
        {activeView === 'path' && (
          <PathFinderPage
            key={workspaceNonce}
            initialSourceIdentity={pathSource}
            initialTargetIdentity={pathTarget}
            onNavigate={handleNavigate}
          />
        )}
        {activeView === 'import' && (
          <ImportDataPage
            onNavigate={handleNavigate}
            onImportSuccess={handleImportSuccess}
            uncertainImport={uncertainImport}
            activeImportOperation={activeImportOperation}
            onExecuteImport={handleExecuteDestructiveImport}
            onAcknowledgeUncertainImport={handleAcknowledgeUncertainImport}
          />
        )}
      </main>
    </div>
  );
};

export default App;
