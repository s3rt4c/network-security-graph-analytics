import React, { useState, useEffect, useCallback, useRef } from 'react';
import { getHealth, getReady } from './api/system';
import { Header } from './components/layout/Header';
import type { ActiveView } from './components/layout/Header';
import { OverviewPage } from './pages/OverviewPage';
import { NetworkExplorerPage } from './pages/NetworkExplorerPage';
import { AlertExplorerPage } from './pages/AlertExplorerPage';
import { CorrelationsPage } from './pages/CorrelationsPage';
import { PathFinderPage } from './pages/PathFinderPage';
import { ImportDataPage } from './pages/ImportDataPage';

export interface NavigationContext {
  centerIp?: string;
  sourceIp?: string;
  targetIp?: string;
  alertTab?: 'legacy' | 'suricata' | 'zeek';
  correlationTab?: 'legacy' | 'v2';
}

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<ActiveView>('overview');

  // System status
  const [apiStatus, setApiStatus] = useState<'ok' | 'error' | 'loading'>('loading');
  const [dbStatus, setDbStatus] = useState<'ready' | 'error' | 'loading'>('loading');
  const [isCheckingHealth, setIsCheckingHealth] = useState<boolean>(false);
  const healthRequestIdRef = useRef<number>(0);
  const isMountedRef = useRef<boolean>(true);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      healthRequestIdRef.current += 1;
    };
  }, []);

  // Cross-view investigation context
  const [centerIp, setCenterIp] = useState<string | null>(null);
  const [pathSourceIp, setPathSourceIp] = useState<string | null>(null);
  const [pathTargetIp, setPathTargetIp] = useState<string | null>(null);
  const [alertTabIntent, setAlertTabIntent] = useState<{
    tab: 'legacy' | 'suricata' | 'zeek';
    nonce: number;
  }>({ tab: 'legacy', nonce: 0 });
  const [correlationTabIntent, setCorrelationTabIntent] = useState<{
    tab: 'legacy' | 'v2';
    nonce: number;
  }>({ tab: 'legacy', nonce: 0 });

  // Check system health and readiness (request-ID guarded against stale out-of-order responses)
  const checkHealth = useCallback(() => {
    const requestId = ++healthRequestIdRef.current;

    Promise.allSettled([getHealth(), getReady()]).then(([healthRes, readyRes]) => {
      if (!isMountedRef.current || requestId !== healthRequestIdRef.current) {
        return;
      }

      if (healthRes.status === 'fulfilled') {
        setApiStatus(healthRes.value.status === 'ok' ? 'ok' : 'error');
      } else {
        setApiStatus('error');
      }

      if (readyRes.status === 'fulfilled') {
        setDbStatus(
          readyRes.value.status === 'ready' && readyRes.value.database === 'connected'
            ? 'ready'
            : 'error'
        );
      } else {
        setDbStatus('error');
      }

      setIsCheckingHealth(false);
    });
  }, []);

  const handleManualHealthRetry = useCallback(() => {
    setIsCheckingHealth(true);
    checkHealth();
  }, [checkHealth]);

  useEffect(() => {
    checkHealth();
    // Conservative check every 60 seconds
    const interval = setInterval(checkHealth, 60000);
    return () => clearInterval(interval);
  }, [checkHealth]);

  // Clear cross-view investigation context upon successful workspace replacement
  const handleImportSuccess = () => {
    setCenterIp(null);
    setPathSourceIp(null);
    setPathTargetIp(null);
    setAlertTabIntent((prev) => ({ tab: 'legacy', nonce: prev.nonce + 1 }));
    setCorrelationTabIntent((prev) => ({ tab: 'legacy', nonce: prev.nonce + 1 }));
  };

  // Top-level Header navigation preserves legacy V1 default sub-tabs
  const handleHeaderViewChange = (view: ActiveView) => {
    if (view === 'alerts') {
      setAlertTabIntent((prev) => ({ tab: 'legacy', nonce: prev.nonce + 1 }));
    }
    if (view === 'correlations') {
      setCorrelationTabIntent((prev) => ({ tab: 'legacy', nonce: prev.nonce + 1 }));
    }
    setActiveView(view);
  };

  // Unified navigation handler supporting explicit V2 tab launch intents
  const handleNavigate = (view: ActiveView, context?: NavigationContext) => {
    if (context?.centerIp) setCenterIp(context.centerIp);
    if (context?.sourceIp) setPathSourceIp(context.sourceIp);
    if (context?.targetIp) setPathTargetIp(context.targetIp);
    if (view === 'alerts') {
      setAlertTabIntent((prev) => ({ tab: context?.alertTab ?? 'legacy', nonce: prev.nonce + 1 }));
    }
    if (view === 'correlations') {
      setCorrelationTabIntent((prev) => ({
        tab: context?.correlationTab ?? 'legacy',
        nonce: prev.nonce + 1,
      }));
    }
    setActiveView(view);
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

      {/* Main Content Area */}
      <main style={{ flex: 1, display: 'flex', flexDirection: 'column' }}>
        {activeView === 'overview' && <OverviewPage onNavigate={handleNavigate} />}
        {activeView === 'network' && (
          <NetworkExplorerPage
            initialCenterIp={centerIp}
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
            initialSourceIp={pathSourceIp}
            initialTargetIp={pathTargetIp}
            onNavigate={handleNavigate}
          />
        )}
        {activeView === 'import' && (
          <ImportDataPage
            onNavigate={handleNavigate}
            onImportSuccess={handleImportSuccess}
          />
        )}
      </main>
    </div>
  );
};

export default App;
