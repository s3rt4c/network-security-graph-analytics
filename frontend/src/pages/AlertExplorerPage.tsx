import React, { useId, useRef, useState } from 'react';
import { LegacyAlertFactsView } from '../components/alerts/LegacyAlertFactsView';
import { SuricataEventsView } from '../components/alerts/SuricataEventsView';
import { ZeekFlowsView, type ZeekFlowSearchPrefill } from '../components/alerts/ZeekFlowsView';
import type { AlertEventDetailResponse } from '../api/types';
import type { NavigationContext } from '../App';
import type { ActiveView } from '../components/layout/Header';

export type AlertExplorerTab = 'legacy' | 'suricata' | 'zeek';

interface AlertExplorerPageProps {
  initialTab?: AlertExplorerTab;
  onNavigate?: (view: ActiveView, context?: NavigationContext) => void;
}

const TAB_ORDER: readonly AlertExplorerTab[] = ['legacy', 'suricata', 'zeek'];

/**
 * Top-level Alert Explorer wrapper cleanly separating Legacy V1 AlertFacts (default),
 * V2 discrete Suricata AlertEvent triage, and V2 Zeek FlowObservation triage.
 */
export const AlertExplorerPage: React.FC<AlertExplorerPageProps> = ({
  initialTab = 'legacy',
  onNavigate,
}) => {
  const [activeTab, setActiveTab] = useState<AlertExplorerTab>(initialTab);
  const [zeekLaunch, setZeekLaunch] = useState<{
    mountId: number;
    prefill: ZeekFlowSearchPrefill | null;
  }>({ mountId: 0, prefill: null });
  const idPrefix = useId();
  const legacyTabRef = useRef<HTMLButtonElement>(null);
  const suricataTabRef = useRef<HTMLButtonElement>(null);
  const zeekTabRef = useRef<HTMLButtonElement>(null);

  const selectTab = (targetTab: AlertExplorerTab) => {
    if (targetTab === 'zeek' && activeTab !== 'zeek') {
      setZeekLaunch((prev) => ({ mountId: prev.mountId + 1, prefill: null }));
    }
    setActiveTab(targetTab);
  };

  const handleSearchRelatedZeekFlows = (detail: AlertEventDetailResponse) => {
    const usedCommunityId = Boolean(detail.community_id);
    setZeekLaunch((prev) => {
      const nextId = prev.mountId + 1;
      return {
        mountId: nextId,
        prefill: usedCommunityId
          ? {
              routingDomainId: detail.routing_domain_id,
              communityId: detail.community_id ?? undefined,
              sourceAlertEventId: detail.event_id,
              usedCommunityId: true,
              nonce: nextId,
            }
          : {
              routingDomainId: detail.routing_domain_id,
              srcIp: detail.src_ip,
              dstIp: detail.dst_ip,
              sourceAlertEventId: detail.event_id,
              usedCommunityId: false,
              nonce: nextId,
            },
      };
    });
    setActiveTab('zeek');
  };

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      const idx = TAB_ORDER.indexOf(activeTab);
      const targetTab: AlertExplorerTab =
        e.key === 'Home'
          ? 'legacy'
          : e.key === 'End'
            ? 'zeek'
            : e.key === 'ArrowRight'
              ? TAB_ORDER[(idx + 1) % TAB_ORDER.length]
              : TAB_ORDER[(idx - 1 + TAB_ORDER.length) % TAB_ORDER.length];
      selectTab(targetTab);
      if (targetTab === 'legacy') {
        legacyTabRef.current?.focus();
      } else if (targetTab === 'suricata') {
        suricataTabRef.current?.focus();
      } else {
        zeekTabRef.current?.focus();
      }
    }
  };

  return (
    <div
      style={{
        maxWidth: '1440px',
        width: '100%',
        margin: '0 auto',
        padding: 'clamp(1rem, 2.5vw, 2rem) clamp(0.85rem, 3vw, 2.5rem)',
        display: 'flex',
        flexDirection: 'column',
        gap: '1.75rem',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'flex-end',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '1rem',
        }}
      >
        <div>
          <h2
            style={{
              fontSize: '1.45rem',
              fontWeight: 600,
              letterSpacing: '-0.02em',
              color: 'var(--text-primary)',
            }}
          >
            {activeTab === 'legacy'
              ? 'Security Alert Fact Explorer'
              : activeTab === 'suricata'
                ? 'Suricata AlertEvent Triage Explorer'
                : 'Zeek FlowObservation Triage Explorer'}
          </h2>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.88rem', marginTop: '0.25rem' }}>
            {activeTab === 'legacy'
              ? 'Filter and inspect unique normalized security alert facts.'
              : activeTab === 'suricata'
                ? 'Read-only V2 discrete Suricata AlertEvent occurrences and forensic details.'
                : 'Read-only V2 discrete Zeek FlowObservation records (correlated and uncorrelated) with forensic details.'}
          </p>
        </div>

        {/* Accessible Sub-View Switcher (Legacy V1 Alert Facts vs V2 Suricata Events vs V2 Zeek Flows) */}
        <div
          role="tablist"
          aria-label="Alert explorer views"
          style={{
            display: 'inline-flex',
            flexWrap: 'wrap',
            maxWidth: '100%',
            gap: '0.25rem',
            padding: '0.25rem',
            backgroundColor: 'var(--bg-surface)',
            border: '1px solid var(--border-card)',
            borderRadius: 'var(--radius-md)',
            boxShadow: 'var(--shadow-sm)',
          }}
        >
          <button
            ref={legacyTabRef}
            id={`${idPrefix}-tab-legacy`}
            type="button"
            role="tab"
            aria-selected={activeTab === 'legacy'}
            aria-controls={`${idPrefix}-panel-legacy`}
            tabIndex={activeTab === 'legacy' ? 0 : -1}
            onClick={() => selectTab('legacy')}
            onKeyDown={handleTabKeyDown}
            style={{
              padding: '0.42rem 0.85rem',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.84rem',
              fontWeight: 600,
              backgroundColor: activeTab === 'legacy' ? 'var(--accent-primary)' : 'transparent',
              color: activeTab === 'legacy' ? '#ffffff' : 'var(--text-secondary)',
            }}
          >
            Legacy Alert Facts
          </button>
          <button
            ref={suricataTabRef}
            id={`${idPrefix}-tab-suricata`}
            type="button"
            role="tab"
            aria-selected={activeTab === 'suricata'}
            aria-controls={`${idPrefix}-panel-suricata`}
            tabIndex={activeTab === 'suricata' ? 0 : -1}
            onClick={() => selectTab('suricata')}
            onKeyDown={handleTabKeyDown}
            style={{
              padding: '0.42rem 0.85rem',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.84rem',
              fontWeight: 600,
              backgroundColor: activeTab === 'suricata' ? 'var(--accent-primary)' : 'transparent',
              color: activeTab === 'suricata' ? '#ffffff' : 'var(--text-secondary)',
            }}
          >
            Suricata Events
          </button>
          <button
            ref={zeekTabRef}
            id={`${idPrefix}-tab-zeek`}
            type="button"
            role="tab"
            aria-selected={activeTab === 'zeek'}
            aria-controls={`${idPrefix}-panel-zeek`}
            tabIndex={activeTab === 'zeek' ? 0 : -1}
            onClick={() => selectTab('zeek')}
            onKeyDown={handleTabKeyDown}
            style={{
              padding: '0.42rem 0.85rem',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.84rem',
              fontWeight: 600,
              backgroundColor: activeTab === 'zeek' ? 'var(--accent-primary)' : 'transparent',
              color: activeTab === 'zeek' ? '#ffffff' : 'var(--text-secondary)',
            }}
          >
            Zeek Flows
          </button>
        </div>
      </div>

      {/* Persistent Tabpanel Containers (valid aria-controls targets; unmounts inactive inner view) */}
      <div
        id={`${idPrefix}-panel-legacy`}
        role="tabpanel"
        aria-labelledby={`${idPrefix}-tab-legacy`}
        hidden={activeTab !== 'legacy'}
        tabIndex={activeTab === 'legacy' ? 0 : undefined}
      >
        {activeTab === 'legacy' && <LegacyAlertFactsView onNavigate={onNavigate} />}
      </div>

      <div
        id={`${idPrefix}-panel-suricata`}
        role="tabpanel"
        aria-labelledby={`${idPrefix}-tab-suricata`}
        hidden={activeTab !== 'suricata'}
        tabIndex={activeTab === 'suricata' ? 0 : undefined}
      >
        {activeTab === 'suricata' && (
          <SuricataEventsView onSearchRelatedZeekFlows={handleSearchRelatedZeekFlows} />
        )}
      </div>

      <div
        id={`${idPrefix}-panel-zeek`}
        role="tabpanel"
        aria-labelledby={`${idPrefix}-tab-zeek`}
        hidden={activeTab !== 'zeek'}
        tabIndex={activeTab === 'zeek' ? 0 : undefined}
      >
        {activeTab === 'zeek' && (
          <ZeekFlowsView
            key={zeekLaunch.mountId}
            initialPrefill={zeekLaunch.prefill}
            onClearPrefill={() => setZeekLaunch((prev) => ({ ...prev, prefill: null }))}
          />
        )}
      </div>
    </div>
  );
};
