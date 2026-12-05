import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { App, type NavigationContext } from '../App';
import type { ActiveView } from '../components/layout/Header';
import { AlertExplorerPage } from '../pages/AlertExplorerPage';
import { ImportDataPage } from '../pages/ImportDataPage';
import { NetworkExplorerPage } from '../pages/NetworkExplorerPage';
import {
  DEFAULT_API_TIMEOUT_MS,
  DEFAULT_IMPORT_TIMEOUT_MS,
} from '../api/client';
import type {
  ImportStatusResponse,
  ImportValidationResponse,
  ImportResultResponse,
} from '../api/types';

const MOCK_STATUS_ENABLED: ImportStatusResponse = {
  enabled: true,
  max_file_size_bytes: 10485760,
  max_file_size_mb: 10,
};

const MOCK_VALIDATION_VALID: ImportValidationResponse = {
  valid: true,
  can_import: true,
  traffic: {
    provided: true,
    filename: 'traffic.tsv',
    total_raw_records: 4,
    valid_records: 4,
    skipped_records: 0,
    duplicate_records: 0,
    warning_counts: {},
    sample_errors: [],
  },
  alerts: {
    provided: false,
    filename: null,
    total_raw_records: null,
    valid_records: null,
    skipped_records: null,
    duplicate_records: null,
    warning_counts: {},
    sample_errors: [],
  },
  message: 'Validation succeeded: 1 dataset(s) ready for analysis.',
};

const MOCK_RESULT_VALID: ImportResultResponse = {
  success: true,
  workspace_replaced: true,
  traffic_records_persisted: 4,
  alert_facts_persisted: 0,
  capabilities: {
    network_topology: true,
    ip_investigation: true,
    communication_paths: true,
    alert_facts: false,
    traffic_alert_correlations: false,
  },
  message: 'Analysis workspace replaced successfully: 4 traffic records persisted.',
};

const SAMPLE_EVENT_ID = 'a'.repeat(64);

describe('Phase 5D.1B Component Request Hardening & Uncertainty Regression Tests', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
    globalThis.fetch = originalFetch;
  });

  // --- Read Timeout, HTTP 503/504, Retry, Cancellation, Stale Race & Malformed Guards ---

  it('renders client read timeout error, clears loading state, and recovers on user-initiated Retry in SuricataEventsView', async () => {
    vi.useFakeTimers();
    let attempt = 0;

    globalThis.fetch = vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
      attempt += 1;
      if (attempt === 1) {
        // Stall until client timeout aborts internal signal
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            items: [
              {
                event_id: SAMPLE_EVENT_ID,
                routing_domain_id: 'demo-v2-corp',
                source_type: 'suricata',
                sensor_id: 'suricata-demo-01',
                sid: 9100001,
                signature: 'Recovered Timeout Alert',
                severity: 2,
                category: 'Test',
                src_ip: '192.0.2.10',
                dst_ip: '198.51.100.20',
                src_port: 50000,
                dst_port: 443,
                protocol: 'TCP',
                timestamp_source: '2026-11-23T10:00:00Z',
                timestamp_epoch_decimal: '1795428000',
                has_persisted_correlation: false,
              },
            ],
            total: 1,
            limit: 50,
            offset: 0,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage initialTab="suricata" />);

    // Advance past standard 30s API deadline
    await act(async () => {
      await vi.advanceTimersByTimeAsync(DEFAULT_API_TIMEOUT_MS);
    });

    expect(screen.getByText('Request Timed Out')).toBeInTheDocument();
    expect(screen.queryByText('Loading Suricata AlertEvents')).not.toBeInTheDocument();
    // Strictly 1 request so far (zero automatic retries!)
    expect(attempt).toBe(1);

    // User clicks Retry -> recovers cleanly
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Retry loading Suricata AlertEvents/i }));
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(screen.getByText('Recovered Timeout Alert')).toBeInTheDocument();
    expect(screen.queryByText('Request Timed Out')).not.toBeInTheDocument();
    expect(attempt).toBe(2);
  });

  it('distinguishes HTTP 504 database timeout, proxy 504 HTML, HTTP 503 auth failure, and malformed responses on ZeekFlowsView', async () => {
    let scenario: 'db504' | 'proxy504' | 'auth503' | 'malformed' = 'db504';

    globalThis.fetch = vi.fn().mockImplementation(() => {
      if (scenario === 'db504') {
        return Promise.resolve(
          new Response(JSON.stringify({ detail: 'Database query timed out' }), {
            status: 504,
            headers: { 'Content-Type': 'application/json' },
          })
        );
      }
      if (scenario === 'proxy504') {
        return Promise.resolve(
          new Response('<html><body><h1>504 Gateway Time-out</h1>nginx</body></html>', {
            status: 504,
            headers: { 'Content-Type': 'text/html' },
          })
        );
      }
      if (scenario === 'auth503') {
        return Promise.resolve(
          new Response(JSON.stringify({ detail: 'Database authentication failure' }), {
            status: 503,
            headers: { 'Content-Type': 'application/json' },
          })
        );
      }
      return Promise.resolve(
        new Response('<html><body>Unexpected proxy 200</body></html>', {
          status: 200,
          headers: { 'Content-Type': 'text/html' },
        })
      );
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage initialTab="zeek" />);

    // 1. Backend 504 Database query timed out
    expect(await screen.findByText('Database Query Timed Out (HTTP 504)')).toBeInTheDocument();

    // 2. Proxy HTML 504 -> sanitized Gateway Timeout without leaking HTML/nginx
    scenario = 'proxy504';
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));
    expect(await screen.findByText('Gateway Timeout (HTTP 504)')).toBeInTheDocument();
    expect(screen.queryByText(/nginx/i)).not.toBeInTheDocument();

    // 3. Backend 503 auth failure -> explicitly distinguished and non-retryable
    scenario = 'auth503';
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));
    expect(
      await screen.findByText('Database Authentication Failure (HTTP 503)')
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Retry/i })).not.toBeInTheDocument();

    // 4. Malformed non-JSON 200 response -> rejected explicitly (never shown as empty results)
    scenario = 'malformed';
    fireEvent.click(screen.getByRole('button', { name: /Apply Filters/i }));
    expect(await screen.findByText('Unexpected Server Response')).toBeInTheDocument();
    expect(screen.queryByText(/No Zeek FlowObservations matched/i)).not.toBeInTheDocument();
  });

  it('prevents stale timeout and late response from overwriting newer NetworkExplorerPage query or clearing active loading', async () => {
    vi.useFakeTimers();

    let rejectFirst: ((err: unknown) => void) | null = null;
    let resolveSecond: ((res: unknown) => void) | null = null;

    globalThis.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.includes('/api/v1/network/ips?')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }),
        });
      }
      if (url.includes('/neighborhood/192.168.1.100')) {
        return new Promise((_resolve, reject) => {
          rejectFirst = reject;
        });
      }
      if (url.includes('/neighborhood/10.0.0.5')) {
        return new Promise((resolve) => {
          resolveSecond = resolve;
        });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
    }) as unknown as typeof fetch;

    render(<NetworkExplorerPage initialCenterIp="192.168.1.100" />);

    // Immediately trigger newer search for 10.0.0.5 while first is still loading
    const input = screen.getByLabelText(/center ip:/i);
    fireEvent.change(input, { target: { value: '10.0.0.5' } });
    fireEvent.submit(input.closest('form')!);

    // First request rejects late -> MUST NOT clear loading of second or show error!
    await act(async () => {
      rejectFirst?.(new Error('Stale network failure'));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByText(/Querying graph neighborhood for 10.0.0.5/i)).toBeInTheDocument();
    expect(screen.queryByText(/Neighborhood Query Error/i)).not.toBeInTheDocument();

    // Second request resolves -> renders clean state
    await act(async () => {
      resolveSecond?.({
        ok: true,
        json: () =>
          Promise.resolve({
            center: '10.0.0.5',
            depth: 1,
            nodes: [],
            edges: [],
          }),
      });
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.queryByText(/Querying graph neighborhood/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Neighborhood Query Error/i)).not.toBeInTheDocument();
  });

  it('prevents overlapping periodic health checks in App.tsx while a check is still in flight', async () => {
    vi.useFakeTimers();
    let healthCalls = 0;

    globalThis.fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url.includes('/health')) {
        healthCalls += 1;
        // Keep initial health request pending until aborted
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }
      if (url.includes('/ready')) {
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }
      return Promise.resolve({
        ok: true,
        json: () => Promise.resolve({ items: [], total: 0, limit: 1, offset: 0 }),
      });
    }) as unknown as typeof fetch;

    const { unmount } = render(<App />);
    expect(healthCalls).toBe(1);

    // Advance 15s (still in flight, before 30s timeout) -> no second call
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15000);
    });
    expect(healthCalls).toBe(1);

    // Advance to 30s -> initial check times out and settles; then at 60s next poll runs cleanly
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15000);
    });
    expect(healthCalls).toBe(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(30000);
    });
    expect(healthCalls).toBe(2);

    unmount();
  });

  // --- ImportDataPage Validation, Uncertainty, Duplicate Submit, Inspection & Fresh Confirmation ---

  async function renderValidatedImportPage(
    importHandler: (url: string, init?: RequestInit) => Promise<unknown>,
    props?: {
      onNavigate?: (view: ActiveView, context?: NavigationContext) => void;
      onImportSuccess?: () => void;
    }
  ) {
    const fetchMock = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url.endsWith('/api/v1/import/status')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve(MOCK_STATUS_ENABLED) });
      }
      if (url.endsWith('/api/v1/import/validate')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve(MOCK_VALIDATION_VALID) });
      }
      return importHandler(url, init);
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const view = render(
      <ImportDataPage
        onNavigate={props?.onNavigate}
        onImportSuccess={props?.onImportSuccess}
      />
    );

    await waitFor(() => {
      expect(screen.getByText('Network Traffic')).toBeInTheDocument();
    });

    fireEvent.change(screen.getByTestId('traffic-file-input'), {
      target: { files: [new File(['tsv'], 'traffic.tsv')] },
    });
    fireEvent.click(screen.getByRole('button', { name: /validate files/i }));

    await waitFor(() => {
      expect(screen.getByTestId('replace-acknowledge-checkbox')).toBeInTheDocument();
    });

    return { fetchMock, ...view };
  }

  it('keeps stateless validation timeout separate from destructive import uncertainty', async () => {
    vi.useFakeTimers();

    globalThis.fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url.endsWith('/api/v1/import/status')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve(MOCK_STATUS_ENABLED) });
      }
      if (url.endsWith('/api/v1/import/validate')) {
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }
      return Promise.reject(new Error('Unexpected URL'));
    }) as unknown as typeof fetch;

    render(<ImportDataPage />);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    fireEvent.change(screen.getByTestId('traffic-file-input'), {
      target: { files: [new File(['tsv'], 'traffic.tsv')] },
    });
    fireEvent.click(screen.getByRole('button', { name: /validate files/i }));

    await act(async () => {
      await vi.advanceTimersByTimeAsync(DEFAULT_IMPORT_TIMEOUT_MS);
    });

    expect(screen.getByText(/Validation Error:/i)).toBeInTheDocument();
    expect(screen.getByText(/does not modify the workspace/i)).toBeInTheDocument();
    // Must NEVER display destructive import uncertainty for a stateless validation timeout
    expect(screen.queryByTestId('import-uncertain-outcome-panel')).not.toBeInTheDocument();
  });

  it.each([
    [
      'HTTP 503',
      () =>
        Promise.resolve(
          new Response(JSON.stringify({ detail: 'Database service unavailable' }), {
            status: 503,
            headers: { 'Content-Type': 'application/json' },
          })
        ),
    ],
    [
      'HTTP 504',
      () =>
        Promise.resolve(
          new Response(JSON.stringify({ detail: 'Database query timed out' }), {
            status: 504,
            headers: { 'Content-Type': 'application/json' },
          })
        ),
    ],
    ['transport failure', () => Promise.reject(new TypeError('Failed to fetch'))],
    [
      'malformed HTTP 200 payload',
      () =>
        Promise.resolve(
          new Response(JSON.stringify({ success: true, partial: true }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
        ),
    ],
  ])(
    'handles uncertain destructive import outcome (%s) with zero auto-retry, locked resubmission, and fresh confirmation requirement',
    async (_label, importResponseFactory) => {
      let importPostCount = 0;
      const onImportSuccess = vi.fn();

      const { fetchMock, unmount } = await renderValidatedImportPage(
        (url) => {
          if (url.endsWith('/api/v1/import')) {
            importPostCount += 1;
            if (importPostCount === 1) {
              return importResponseFactory();
            }
            return Promise.resolve({
              ok: true,
              json: () => Promise.resolve(MOCK_RESULT_VALID),
            });
          }
          if (url.includes('/api/v1/network/analytics/summary')) {
            return Promise.resolve({
              ok: true,
              json: () =>
                Promise.resolve({
                  traffic_metrics_mode: 'enriched',
                  total_communication_aggregates: 12,
                  enriched_communication_aggregates: 12,
                  basic_communication_aggregates: 0,
                  total_observed_packets: 100,
                  total_observed_bytes: 5000,
                  first_observed: null,
                  last_observed: null,
                  protocol_distribution: [],
                  destination_port_distribution: [],
                  top_fan_out: [],
                  top_fan_in: [],
                }),
            });
          }
          if (
            url.includes('/api/v1/alerts') ||
            url.includes('/api/v1/alert-events') ||
            url.includes('/api/v1/flow-observations')
          ) {
            return Promise.resolve({
              ok: true,
              json: () => Promise.resolve({ items: [], total: 3, limit: 1, offset: 0 }),
            });
          }
          return Promise.reject(new Error(`Unexpected url ${url}`));
        },
        { onImportSuccess }
      );

      fireEvent.click(screen.getByTestId('replace-acknowledge-checkbox'));
      fireEvent.click(screen.getByRole('button', { name: /import & analyze/i }));

      const panel = await screen.findByTestId('import-uncertain-outcome-panel');
      expect(within(panel).getByText('Import outcome unknown.')).toBeInTheDocument();
      expect(
        within(panel).getByText(/Verify the current workspace state before attempting another import/i)
      ).toBeInTheDocument();

      // Strictly 1 POST /api/v1/import: NO automatic retries
      expect(importPostCount).toBe(1);
      expect(onImportSuccess).not.toHaveBeenCalled();

      // Destructive button and checkbox are locked and unchecked while uncertainty is active
      const checkbox = screen.getByTestId('replace-acknowledge-checkbox') as HTMLInputElement;
      const importBtn = screen.getByRole('button', { name: /import & analyze/i });
      expect(checkbox.checked).toBe(false);
      expect(checkbox).toBeDisabled();
      expect(importBtn).toBeDisabled();

      // Inspect Current Workspace State runs read-only GETs and does NOT falsely establish commit/rollback
      fireEvent.click(screen.getByTestId('inspect-workspace-state-btn'));
      const snapshot = await screen.findByTestId('workspace-inspection-snapshot');
      expect(within(snapshot).getByText('12')).toBeInTheDocument();
      expect(within(snapshot).getByText('enriched')).toBeInTheDocument();
      expect(
        within(snapshot).getByText(/does/i)
      ).toHaveTextContent(/not prove whether the interrupted import committed, rolled back/i);

      // Uncertainty panel STILL active (GET never marks import successful or unlocks automatically)
      expect(screen.getByTestId('import-uncertain-outcome-panel')).toBeInTheDocument();
      expect(screen.queryByText('Analysis Imported Successfully')).not.toBeInTheDocument();
      expect(importBtn).toBeDisabled();

      // Explicit operator acknowledgement unlocks form, but fresh destructive checkbox is STILL required!
      fireEvent.click(screen.getByTestId('acknowledge-uncertainty-btn'));
      expect(screen.queryByTestId('import-uncertain-outcome-panel')).not.toBeInTheDocument();
      expect(checkbox.checked).toBe(false);
      expect(checkbox).not.toBeDisabled();
      expect(importBtn).toBeDisabled();

      // Fresh explicit confirmation enables subsequent import
      fireEvent.click(checkbox);
      expect(importBtn).not.toBeDisabled();
      fireEvent.click(importBtn);

      await waitFor(() => {
        expect(screen.getByText('Analysis Imported Successfully')).toBeInTheDocument();
      });
      expect(importPostCount).toBe(2);
      expect(onImportSuccess).toHaveBeenCalledTimes(1);

      // Confirm no extra POST calls occurred during workspace inspection
      const postCalls = fetchMock.mock.calls.filter(
        ([u, init]) =>
          String(u).endsWith('/api/v1/import') &&
          ((init as RequestInit | undefined)?.method ?? 'GET').toUpperCase() === 'POST'
      );
      expect(postCalls).toHaveLength(2);

      unmount();
    }
  );

  it('treats client-side 120s import timeout as uncertain outcome and prevents duplicate submits during active import', async () => {
    vi.useFakeTimers();
    let importPostCount = 0;

    globalThis.fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url.endsWith('/api/v1/import/status')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve(MOCK_STATUS_ENABLED) });
      }
      if (url.endsWith('/api/v1/import/validate')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve(MOCK_VALIDATION_VALID) });
      }
      if (url.endsWith('/api/v1/import')) {
        importPostCount += 1;
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }
      return Promise.reject(new Error(`Unexpected URL ${url}`));
    }) as unknown as typeof fetch;

    render(<ImportDataPage />);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    fireEvent.change(screen.getByTestId('traffic-file-input'), {
      target: { files: [new File(['tsv'], 'traffic.tsv')] },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /validate files/i }));
      await Promise.resolve();
      await Promise.resolve();
    });

    fireEvent.click(screen.getByTestId('replace-acknowledge-checkbox'));
    const importBtn = screen.getByRole('button', { name: /import & analyze/i });

    // Rapid double-click within the same frame -> synchronous ref guard guarantees strictly 1 POST
    fireEvent.click(importBtn);
    fireEvent.click(importBtn);
    expect(importPostCount).toBe(1);

    // Advance past 120s import deadline
    await act(async () => {
      await vi.advanceTimersByTimeAsync(DEFAULT_IMPORT_TIMEOUT_MS);
    });

    expect(screen.getByTestId('import-uncertain-outcome-panel')).toBeInTheDocument();
    expect(screen.getByText('Import outcome unknown.')).toBeInTheDocument();
    expect(importPostCount).toBe(1);
  });

  it('preserves uncertain import visibility across App view navigation (including navigating away during in-flight import)', async () => {
    const originalScrollTo = window.scrollTo;
    window.scrollTo = vi.fn();

    try {
      globalThis.fetch = vi.fn().mockImplementation((url: string) => {
        if (url.includes('/health')) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ status: 'ok', app: 'neo4j_project' }) });
        }
        if (url.includes('/ready')) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ status: 'ready', database: 'connected' }) });
        }
        if (url.includes('/api/v1/import/status')) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve(MOCK_STATUS_ENABLED) });
        }
        if (url.includes('/api/v1/import/validate')) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve(MOCK_VALIDATION_VALID) });
        }
        if (url.endsWith('/api/v1/import')) {
          // Hang in-flight while user navigates away
          return new Promise(() => {});
        }
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }),
        });
      }) as unknown as typeof fetch;

      render(<App />);

      fireEvent.click(screen.getByRole('button', { name: /import data/i }));
      await waitFor(() => {
        expect(screen.getByText('Network Traffic')).toBeInTheDocument();
      });

      fireEvent.change(screen.getByTestId('traffic-file-input'), {
        target: { files: [new File(['tsv'], 'traffic.tsv')] },
      });
      fireEvent.click(screen.getByRole('button', { name: /validate files/i }));
      await waitFor(() => {
        expect(screen.getByTestId('replace-acknowledge-checkbox')).toBeInTheDocument();
      });

      fireEvent.click(screen.getByTestId('replace-acknowledge-checkbox'));
      fireEvent.click(screen.getByRole('button', { name: /import & analyze/i }));

      // Navigate away to Overview while destructive import is still in flight
      fireEvent.click(screen.getByRole('button', { name: 'Overview' }));

      // Cross-view banner warns operator that import outcome is unknown
      expect(await screen.findByTestId('app-uncertain-import-banner')).toBeInTheDocument();

      // Returning to Import Data still displays the uncertain outcome panel
      fireEvent.click(screen.getByRole('button', { name: /Return to Import Data/i }));
      expect(await screen.findByTestId('import-uncertain-outcome-panel')).toBeInTheDocument();
    } finally {
      window.scrollTo = originalScrollTo;
    }
  });
});
