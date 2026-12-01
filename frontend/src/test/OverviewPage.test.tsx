import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { OverviewPage } from '../pages/OverviewPage';
import { Header } from '../components/layout/Header';
import { App } from '../App';

describe('OverviewPage Component', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('renders entity metric cards with correct totals and semantic labels', async () => {
    const mockSummary = {
      traffic_metrics_mode: 'enriched',
      total_communication_aggregates: 16,
      enriched_communication_aggregates: 16,
      basic_communication_aggregates: 0,
      total_observed_packets: 4500,
      total_observed_bytes: 524288,
      first_observed: 1718000000.0,
      last_observed: 1718000500.0,
      protocol_distribution: [
        { protocol: 'TCP', communication_aggregate_count: 10, observed_packet_count: 3000, observed_bytes: 400000 },
      ],
      destination_port_distribution: [
        { dst_port: 443, communication_aggregate_count: 8, observed_packet_count: 2500, observed_bytes: 350000 },
      ],
      top_fan_out: [
        { address: '192.168.1.100', distinct_destination_ips: 5 },
      ],
      top_fan_in: [
        { address: '192.168.1.1', distinct_source_ips: 8 },
      ],
    };

    const mockEndpoints = {
      items: [
        {
          address: '192.168.1.100',
          outbound_communication_aggregates: 10,
          inbound_communication_aggregates: 2,
          distinct_outbound_peers: 5,
          distinct_inbound_peers: 2,
          distinct_destination_ports: 3,
          observed_packets_sent: 3000,
          observed_packets_received: 500,
          observed_bytes_sent: 400000,
          observed_bytes_received: 50000,
          first_observed: 1718000000.0,
          last_observed: 1718000500.0,
          traffic_metrics_mode: 'enriched',
        },
      ],
      total: 1,
      limit: 10,
      offset: 0,
    };

    globalThis.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.includes('/api/v1/network/analytics/summary')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve(mockSummary) });
      }
      if (url.includes('/api/v1/network/analytics/endpoints')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve(mockEndpoints) });
      }
      if (url.includes('/api/v1/network/ips')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 14, limit: 1, offset: 0 }) });
      }
      if (url.includes('/api/v1/network/layer2')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 12, limit: 1, offset: 0 }) });
      }
      if (url.includes('/api/v1/alerts')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 11, limit: 1, offset: 0 }) });
      }
      if (url.includes('/api/v1/network/communications')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 16, limit: 1, offset: 0 }) });
      }
      if (url.includes('/api/v1/correlations/traffic-alerts')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 6, limit: 1, offset: 0 }) });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({ total: 0 }) });
    }) as unknown as typeof fetch;

    const onNavigateMock = vi.fn();
    render(<OverviewPage onNavigate={onNavigateMock} />);

    await waitFor(() => {
      expect(screen.getByText('14')).toBeInTheDocument();
      expect(screen.getByText('12')).toBeInTheDocument();
      expect(screen.getByText('11')).toBeInTheDocument();
      expect(screen.getAllByText('16').length).toBeGreaterThan(0);
      expect(screen.getByText('6')).toBeInTheDocument();
    });

    // Check titles
    expect(screen.getByText('Observed IP Addresses')).toBeInTheDocument();
    expect(screen.getByText('Layer 2 Identifiers')).toBeInTheDocument();
    expect(screen.getByText('Security Alert Facts')).toBeInTheDocument();
    expect(screen.getByText('L3 Communications')).toBeInTheDocument();
    expect(screen.getByText('Traffic / Alert Correlations')).toBeInTheDocument();
    expect(screen.getByText('V2 Zeek–Suricata Investigation')).toBeInTheDocument();

    // Check Traffic Analytics section
    expect(screen.getByText('Traffic Analytics & Volume Metrics')).toBeInTheDocument();
    expect(screen.getByText('512.00 KiB')).toBeInTheDocument();
    expect(screen.getByText('4,500')).toBeInTheDocument();
    expect(screen.getByText('Port 443')).toBeInTheDocument();
    expect(screen.getByText('Endpoint Rankings')).toBeInTheDocument();

    // Confirm that "Correlated Pairs" is NOT used
    expect(screen.queryByText(/Correlated Pairs/i)).not.toBeInTheDocument();
  });

  it('displays V2 counts losslessly on V2-only workspaces, queries exact verification_status, handles V1/V2 503 independently, and navigates directly to V2 tabs', async () => {
    let failV2 = false;
    let failV1 = false;
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url.includes('/api/v1/alert-events')) {
        if (failV2) {
          return Promise.resolve({
            ok: false,
            status: 503,
            statusText: 'Service Unavailable',
            json: () => Promise.resolve({ detail: 'Database service unavailable' }),
          });
        }
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [], total: '9007199254740999', limit: 1, offset: 0 }),
        });
      }
      if (url.includes('/api/v1/correlations/alert-flows')) {
        if (failV2) {
          return Promise.resolve({
            ok: false,
            status: 503,
            statusText: 'Service Unavailable',
            json: () => Promise.resolve({ detail: 'Database service unavailable' }),
          });
        }
        if (url.includes('verification_status=unverified_incomplete')) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ items: [], total: '9007199254740993', limit: 1, offset: 0 }),
          });
        }
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [], total: '9007199254740992', limit: 1, offset: 0 }),
        });
      }
      if (failV1) {
        return Promise.resolve({
          ok: false,
          status: 503,
          statusText: 'Service Unavailable',
          json: () => Promise.resolve({ detail: 'Legacy V1 unavailable' }),
        });
      }
      if (url.includes('/api/v1/network/analytics/summary')) {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              traffic_metrics_mode: 'none',
              total_communication_aggregates: 0,
              enriched_communication_aggregates: 0,
              basic_communication_aggregates: 0,
              total_observed_packets: null,
              total_observed_bytes: null,
              first_observed: null,
              last_observed: null,
              protocol_distribution: [],
              destination_port_distribution: [],
              top_fan_out: [],
              top_fan_in: [],
            }),
        });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 0, limit: 1, offset: 0 }) });
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const onNavigateMock = vi.fn();
    const { unmount: unmountFirst } = render(<OverviewPage onNavigate={onNavigateMock} />);

    // Exact large SafeCount values (above Number.MAX_SAFE_INTEGER) rendered verbatim via direct exact status queries
    await waitFor(() => {
      expect(screen.getByTestId('v2-overview-alert-events-count')).toHaveTextContent(
        '9007199254740999'
      );
      expect(screen.getByTestId('v2-overview-verified-correlations-count')).toHaveTextContent(
        '9007199254740992'
      );
      expect(screen.getByTestId('v2-overview-unverified-correlations-count')).toHaveTextContent(
        '9007199254740993'
      );
    });

    // Verify exact bounded read-only API queries (limit=1, offset=0, exact verification_status=unverified_incomplete)
    const calledUrls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(
      calledUrls.some(
        (u) =>
          u.includes('/api/v1/alert-events') && u.includes('limit=1') && u.includes('offset=0')
      )
    ).toBe(true);
    expect(
      calledUrls.some(
        (u) =>
          u.includes('/api/v1/correlations/alert-flows') &&
          u.includes('limit=1') &&
          u.includes('offset=0') &&
          u.includes('include_unverified=false')
      )
    ).toBe(true);
    expect(
      calledUrls.some(
        (u) =>
          u.includes('/api/v1/correlations/alert-flows') &&
          u.includes('limit=1') &&
          u.includes('offset=0') &&
          u.includes('include_unverified=true') &&
          u.includes('verification_status=unverified_incomplete')
      )
    ).toBe(true);

    // Direct V2 navigation actions
    fireEvent.click(screen.getByRole('button', { name: /Open Suricata Events/i }));
    expect(onNavigateMock).toHaveBeenCalledWith('alerts', { alertTab: 'suricata' });

    fireEvent.click(screen.getByRole('button', { name: /Open Alert–Flow Correlations/i }));
    expect(onNavigateMock).toHaveBeenCalledWith('correlations', { correlationTab: 'v2' });

    // Confirm V1 503 failure does NOT conceal V2 Overview counts
    unmountFirst();
    failV1 = true;
    const { unmount: unmountV1Fail } = render(<OverviewPage onNavigate={onNavigateMock} />);
    await waitFor(() => {
      expect(screen.getByTestId('v2-overview-alert-events-count')).toHaveTextContent(
        '9007199254740999'
      );
      expect(screen.getByTestId('v2-overview-unverified-correlations-count')).toHaveTextContent(
        '9007199254740993'
      );
      expect(screen.getByText(/Traffic analytics unavailable/i)).toBeInTheDocument();
    });
    unmountV1Fail();
    failV1 = false;

    // Confirm V2 503 error degrades independently without breaking V1 Overview rendering
    failV2 = true;
    const { unmount } = render(<OverviewPage onNavigate={onNavigateMock} />);
    await waitFor(() => {
      expect(screen.getByText(/V2 telemetry summary unavailable/i)).toBeInTheDocument();
      expect(screen.getByText('Traffic Analytics & Volume Metrics')).toBeInTheDocument();
    });

    // Retry V2 Summary recovers cleanly
    failV2 = false;
    fireEvent.click(screen.getByRole('button', { name: /Retry V2 Summary/i }));
    await waitFor(() => {
      expect(screen.queryByText(/V2 telemetry summary unavailable/i)).not.toBeInTheDocument();
    });
    unmount();
  });

  it('prevents stale async V2 Overview responses from overwriting newer retry state', async () => {
    let callBatch = 0;
    let resolveSlowFirstAlerts!: (value: unknown) => void;

    globalThis.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.includes('/api/v1/alert-events')) {
        callBatch += 1;
        if (callBatch === 1) {
          return new Promise((resolve) => {
            resolveSlowFirstAlerts = resolve;
          });
        }
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [], total: 42, limit: 1, offset: 0 }),
        });
      }
      if (url.includes('/api/v1/correlations/alert-flows')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [], total: callBatch === 1 ? 999 : 5, limit: 1, offset: 0 }),
        });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 0 }) });
    }) as unknown as typeof fetch;

    const { unmount } = render(<OverviewPage onNavigate={vi.fn()} />);

    // Unmount before slow first call resolves -> late resolution must be ignored cleanly
    unmount();
    resolveSlowFirstAlerts({
      ok: true,
      json: () => Promise.resolve({ items: [], total: 999, limit: 1, offset: 0 }),
    });

    render(<OverviewPage onNavigate={vi.fn()} />);
    await waitFor(() => {
      expect(screen.getByTestId('v2-overview-alert-events-count')).toHaveTextContent('42');
    });
  });

  it('provides accessible Header status retry button with live status, disabled/loading state, valid phrasing HTML, and preserves V1 defaults across repeated App navigation', async () => {
    const onRetryHealth = vi.fn();
    const { rerender, unmount } = render(
      <Header
        activeView="overview"
        onViewChange={vi.fn()}
        apiStatus="ok"
        dbStatus="ready"
        onRetryHealth={onRetryHealth}
      />
    );

    expect(screen.queryByText('v1.2.1')).not.toBeInTheDocument();
    expect(screen.getByText('V1 + V2')).toBeInTheDocument();
    const statusBtn = screen.getByRole('button', {
      name: /API Liveness, Neo4j Connected\. Re-verify API and Neo4j connectivity/i,
    });
    expect(statusBtn.tagName).toBe('BUTTON');
    expect(statusBtn).not.toBeDisabled();
    expect(statusBtn).toHaveAttribute('aria-busy', 'false');
    // Valid HTML5 button phrasing content: zero <div> descendants inside <button>
    expect(statusBtn.querySelectorAll('div')).toHaveLength(0);
    fireEvent.click(statusBtn);
    expect(onRetryHealth).toHaveBeenCalledTimes(1);

    // Loading/checking state disables button and exposes aria-busy="true"
    rerender(
      <Header
        activeView="overview"
        onViewChange={vi.fn()}
        apiStatus="ok"
        dbStatus="error"
        isCheckingHealth={true}
        onRetryHealth={onRetryHealth}
      />
    );
    const checkingBtn = screen.getByRole('button', {
      name: /API Liveness, Neo4j 503\. Re-verify API and Neo4j connectivity/i,
    });
    expect(checkingBtn).toBeDisabled();
    expect(checkingBtn).toHaveAttribute('aria-busy', 'true');
    unmount();

    // Full App navigation test: Overview V2 buttons -> V2 tabs; Header -> Legacy V1 defaults
    const originalScrollTo = window.scrollTo;
    window.scrollTo = vi.fn();
    try {
      const fetchSpy = vi.fn().mockImplementation((url: string) => {
        if (url.includes('/health')) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ status: 'ok', app: 'Network Traffic Analysis' }) });
        }
        if (url.includes('/ready')) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ status: 'ready', database: 'connected' }) });
        }
        if (url.includes('/api/v1/alert-events')) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 7, limit: 1, offset: 0 }) });
        }
        if (url.includes('/api/v1/correlations/alert-flows')) {
          if (url.includes('verification_status=unverified_incomplete')) {
            return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 1, limit: 1, offset: 0 }) });
          }
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 3, limit: 1, offset: 0 }) });
        }
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }) });
      });
      globalThis.fetch = fetchSpy as unknown as typeof fetch;

      render(<App />);
      await waitFor(() => {
        expect(screen.getByTestId('v2-overview-alert-events-count')).toHaveTextContent('7');
        expect(screen.getByTestId('v2-overview-verified-correlations-count')).toHaveTextContent('3');
        expect(screen.getByTestId('v2-overview-unverified-correlations-count')).toHaveTextContent('1');
      });

      // Click Open Suricata Events -> lands on V2 Suricata Events tab
      fireEvent.click(screen.getByRole('button', { name: /Open Suricata Events/i }));
      await waitFor(() => {
        expect(screen.getByRole('tab', { name: 'Suricata Events' })).toHaveAttribute(
          'aria-selected',
          'true'
        );
      });

      // Click Header Alert Explorer -> resets to Legacy Alert Facts default!
      fireEvent.click(screen.getByRole('button', { name: 'Alert Explorer' }));
      await waitFor(() => {
        expect(screen.getByRole('tab', { name: 'Legacy Alert Facts' })).toHaveAttribute(
          'aria-selected',
          'true'
        );
      });

      // Return to Overview, then click Open Alert-Flow Correlations -> lands on V2 tab
      fireEvent.click(screen.getByRole('button', { name: 'Overview' }));
      await waitFor(() => {
        expect(screen.getByRole('button', { name: /Open Alert–Flow Correlations/i })).toBeInTheDocument();
      });
      fireEvent.click(screen.getByRole('button', { name: /Open Alert–Flow Correlations/i }));
      await waitFor(() => {
        expect(screen.getByRole('tab', { name: 'Alert–Flow Correlations' })).toHaveAttribute(
          'aria-selected',
          'true'
        );
      });

      // Click Header Correlations -> resets to Legacy Correlations default!
      fireEvent.click(screen.getByRole('button', { name: 'Correlations' }));
      await waitFor(() => {
        expect(screen.getByRole('tab', { name: 'Legacy Correlations' })).toHaveAttribute(
          'aria-selected',
          'true'
        );
      });

      // Verify zero non-GET requests were issued across all navigation
      const methods = fetchSpy.mock.calls.map(([, opts]) =>
        ((opts as RequestInit | undefined)?.method ?? 'GET').toUpperCase()
      );
      expect(methods.every((m) => m === 'GET')).toBe(true);
    } finally {
      window.scrollTo = originalScrollTo;
    }
  });
});
