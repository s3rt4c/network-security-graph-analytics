import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react';
import { AlertExplorerPage } from '../pages/AlertExplorerPage';
import { FlowObservationDetailModal } from '../components/alerts/FlowObservationDetailModal';
import type {
  AlertEventDetailResponse,
  AlertEventTriageItemResponse,
  FlowObservationDetailResponse,
  FlowObservationTriageItemResponse,
} from '../api/types';

const LINKED_EVENT_ID = '1'.repeat(64);
const UNLINKED_EVENT_ID = '2'.repeat(64);
const LINKED_OBS_ID = '3'.repeat(64);
const UNLINKED_OBS_ID = '4'.repeat(64);
const FLOW_KEY_1 = 'c'.repeat(64);

function makeFlowTriageItem(
  overrides: Partial<FlowObservationTriageItemResponse> = {}
): FlowObservationTriageItemResponse {
  return {
    observation_id: UNLINKED_OBS_ID,
    routing_domain_id: 'demo-v2-corp',
    source_type: 'zeek',
    sensor_id: 'zeek-demo-01',
    zeek_uid: 'CDemoCorpOnlyFlow01',
    community_id: null,
    src_ip: '203.0.113.70',
    dst_ip: '203.0.113.80',
    src_port: 57000,
    dst_port: 8443,
    protocol: 'TCP',
    start_ts: '1795428180',
    start_epoch_decimal: '1795428180.000000000',
    duration_decimal: '20',
    service: 'ssl',
    conn_state: 'SF',
    has_persisted_correlation: false,
    ...overrides,
  };
}

function makeFlowDetail(
  overrides: Partial<FlowObservationDetailResponse> = {}
): FlowObservationDetailResponse {
  return {
    observation_id: UNLINKED_OBS_ID,
    flow_key: FLOW_KEY_1,
    zeek_uid: 'CDemoCorpOnlyFlow01',
    routing_domain_id: 'demo-v2-corp',
    sensor_id: 'zeek-demo-01',
    source_type: 'zeek',
    source_provenance: 'phase4e-corp-zeek',
    community_id: null,
    src_ip: '203.0.113.70',
    dst_ip: '203.0.113.80',
    src_scoped_id: 'demo-v2-corp#203.0.113.70',
    dst_scoped_id: 'demo-v2-corp#203.0.113.80',
    protocol: 'TCP',
    src_port: 57000,
    dst_port: 8443,
    start_ts: '1795428180',
    end_ts: '1795428200',
    start_epoch_decimal: '1795428180.000000000',
    end_epoch_decimal: '1795428200.000000000',
    duration_decimal: '20',
    orig_bytes: 512,
    resp_bytes: 512,
    orig_ip_bytes: 712,
    resp_ip_bytes: 712,
    orig_pkts: 5,
    resp_pkts: 5,
    missed_bytes: 0,
    service: 'ssl',
    conn_state: 'SF',
    history: 'ShADadFf',
    local_orig: true,
    local_resp: false,
    ...overrides,
  };
}

function makeTriageItem(
  overrides: Partial<AlertEventTriageItemResponse> = {}
): AlertEventTriageItemResponse {
  return {
    event_id: UNLINKED_EVENT_ID,
    routing_domain_id: 'demo-v2-corp',
    source_type: 'suricata',
    sensor_id: 'suricata-demo-01',
    sid: 9100002,
    signature: 'SYNTHETIC Unlinked Dual Flow Probe',
    severity: 2,
    category: 'Potentially Bad Traffic',
    src_ip: '192.0.2.30',
    dst_ip: '198.51.100.40',
    src_port: 55000,
    dst_port: 8080,
    protocol: 'TCP',
    timestamp_source: '2026-11-23T10:01:05.123456789123+0000',
    timestamp_epoch_decimal: '1795428065.123456789123',
    has_persisted_correlation: false,
    ...overrides,
  };
}

function makeAlertDetail(
  overrides: Partial<AlertEventDetailResponse> = {}
): AlertEventDetailResponse {
  return {
    event_id: UNLINKED_EVENT_ID,
    alert_definition_id: 'suricata:demo-v2-rules:1:9100002',
    source_record_id: 'corp-eve-demo-01:line:3:abc',
    log_source_id: 'corp-eve-demo-01',
    sensor_id: 'suricata-demo-01',
    ruleset_namespace: 'demo-v2-rules',
    routing_domain_id: 'demo-v2-corp',
    source_type: 'suricata',
    source_provenance: 'phase4e-corp-eve',
    engine: 'suricata',
    gid: 1,
    sid: 9100002,
    rev: 1,
    signature: 'SYNTHETIC Unlinked Dual Flow Probe',
    category: 'Potentially Bad Traffic',
    severity: 0,
    action: 'allowed',
    app_proto: 'http',
    direction: 'to_server',
    tx_id: 0,
    pcap_cnt: '9007199254740992',
    flow_id: '8810002',
    src_ip: '192.0.2.30',
    dst_ip: '198.51.100.40',
    src_scoped_id: 'demo-v2-corp#192.0.2.30',
    dst_scoped_id: 'demo-v2-corp#198.51.100.40',
    protocol: 'TCP',
    src_port: 55000,
    dst_port: 8080,
    flow_key: FLOW_KEY_1,
    community_id: null,
    timestamp_source: '2026-11-23T10:01:05.123456789123+0000',
    timestamp_epoch_decimal: '1795428065.123456789123',
    ...overrides,
  };
}

describe('AlertExplorerPage Component', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('renders alert facts table with exact numeric priority and handles null fields', async () => {
    const mockAlerts = {
      items: [
        {
          fact_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
          source_ip: '192.168.1.100',
          target_ip: '192.168.1.1',
          sid: 2001219,
          gid: 1,
          rev: 1,
          message: 'ET SCAN Potential SSH Scan',
          priority: 1,
          protocol: 'TCP',
          src_port: 54321,
          dst_port: 22,
        },
        {
          fact_key: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
          source_ip: '10.0.0.5',
          target_ip: '192.168.1.100',
          sid: null,
          gid: null,
          rev: null,
          message: null,
          priority: null, // Null priority
          protocol: null,
          src_port: null,
          dst_port: null,
        },
      ],
      total: 2,
      limit: 50,
      offset: 0,
    };

    globalThis.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.includes('/api/v1/alerts/')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve(mockAlerts.items[0]) });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve(mockAlerts) });
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage />);

    await waitFor(() => {
      expect(screen.getByText('ET SCAN Potential SSH Scan')).toBeInTheDocument();
      expect(screen.getAllByText('Priority 1').length).toBeGreaterThan(0);
      expect(screen.getByText('Unknown')).toBeInTheDocument(); // Priority null -> Unknown
    });

    // Verify invented severity labels are NOT present
    expect(screen.queryByText('Critical')).not.toBeInTheDocument();
    expect(screen.queryByText('High')).not.toBeInTheDocument();

    // Test Inspect modal
    const inspectButtons = screen.getAllByText('Inspect');
    fireEvent.click(inspectButtons[0]);

    await waitFor(() => {
      expect(screen.getByText('Alert Fact Details')).toBeInTheDocument();
      expect(screen.getByText('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef')).toBeInTheDocument();
    });
  });

  it('defaults to Legacy Alert Facts, switches cleanly to Suricata Events, inspects unlinked alerts, and enforces accessibility/safety', async () => {
    const linkedRow = makeTriageItem({
      event_id: LINKED_EVENT_ID,
      sid: 9100001,
      severity: 3,
      signature: 'SYNTHETIC Linked TLS Alert',
      has_persisted_correlation: true,
    });
    const unlinkedRow = makeTriageItem({
      event_id: UNLINKED_EVENT_ID,
      sid: '9007199254740992',
      severity: 0,
      signature: 'SYNTHETIC Unlinked Dual Flow Probe',
      has_persisted_correlation: false,
      category: null,
      protocol: null,
    });

    const fetchMock = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      expect(init?.method).toBeUndefined();
      if (url.startsWith('/api/v1/alerts')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }),
        });
      }
      if (url.startsWith(`/api/v1/alert-events/${UNLINKED_EVENT_ID}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(makeAlertDetail({ sid: '9007199254740992' })),
        });
      }
      if (url.startsWith('/api/v1/alert-events')) {
        const parsed = new URL(url, 'http://localhost');
        if (parsed.searchParams.get('routing_domain_id') === 'empty-domain') {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }),
          });
        }
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              items: [linkedRow, unlinkedRow],
              total: 120,
              limit: 50,
              offset: Number(parsed.searchParams.get('offset') ?? '0'),
            }),
        });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    render(<AlertExplorerPage />);

    // Default V1 tab is active & all aria-controls panels exist in DOM
    const legacyTab = screen.getByRole('tab', { name: 'Legacy Alert Facts' });
    const suricataTab = screen.getByRole('tab', { name: 'Suricata Events' });
    expect(legacyTab).toHaveAttribute('aria-selected', 'true');
    expect(suricataTab).toHaveAttribute('aria-selected', 'false');
    for (const tab of [legacyTab, suricataTab]) {
      const panelId = tab.getAttribute('aria-controls');
      expect(panelId).toBeTruthy();
      expect(document.getElementById(panelId!)).toHaveAttribute('role', 'tabpanel');
    }

    // Keyboard navigation switches to Suricata Events
    fireEvent.keyDown(legacyTab, { key: 'ArrowRight' });
    expect(suricataTab).toHaveAttribute('aria-selected', 'true');

    await waitFor(() => {
      expect(screen.getByText('SYNTHETIC Linked TLS Alert')).toBeInTheDocument();
      expect(screen.getByText('SYNTHETIC Unlinked Dual Flow Probe')).toBeInTheDocument();
    });

    // Factual wording & neutral absence banner (no fabricated verdict wording)
    expect(screen.getByText('Persisted link present')).toBeInTheDocument();
    expect(screen.getByText('No persisted link recorded')).toBeInTheDocument();
    expect(
      screen.getByText(/The absence of a persisted relationship does not establish a correlation decision/i)
    ).toBeInTheDocument();
    expect(screen.getByText('Severity 0')).toBeInTheDocument();
    expect(screen.getByText(/SID: 9007199254740992/)).toBeInTheDocument();

    // Detail endpoint must NOT be prefetched for table rows
    expect(fetchMock.mock.calls.some(([u]) => String(u).includes(`/api/v1/alert-events/${UNLINKED_EVENT_ID}`))).toBe(false);

    // Pagination increments offset=50
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      const triageUrls = fetchMock.mock.calls
        .map(([u]) => String(u))
        .filter((u) => u.startsWith('/api/v1/alert-events?'));
      expect(triageUrls.some((u) => new URL(u, 'http://localhost').searchParams.get('offset') === '50')).toBe(true);
    });

    // Invalid inputs fail closed without firing backend request
    const callsBeforeInvalid = fetchMock.mock.calls.length;
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'corp#1' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('RoutingDomain cannot contain');
    expect(fetchMock.mock.calls.length).toBe(callsBeforeInvalid);

    // Reversed UTC range fails closed without firing request
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: ' DEMO-V2-CORP ' } });
    fireEvent.change(screen.getByLabelText('Start Time (UTC)'), {
      target: { value: '2026-11-23T10:10:00Z' },
    });
    fireEvent.change(screen.getByLabelText('End Time (UTC)'), {
      target: { value: '2026-11-23T10:00:00Z' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('must not be earlier');
    expect(fetchMock.mock.calls.length).toBe(callsBeforeInvalid);

    // Valid normalized filters + BigInt UTC ns reset offset=0
    fireEvent.change(screen.getByLabelText('Severity (integer)'), { target: { value: '2' } });
    fireEvent.change(screen.getByLabelText('Signature ID (SID)'), { target: { value: '9100002' } });
    fireEvent.change(screen.getByLabelText('Sensor ID'), { target: { value: ' Suricata-Demo-01 ' } });
    fireEvent.change(screen.getByLabelText('Start Time (UTC)'), {
      target: { value: '2026-11-23T10:00:00.123456789Z' },
    });
    fireEvent.change(screen.getByLabelText('End Time (UTC)'), {
      target: { value: '2026-11-23T10:05:00Z' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));

    await waitFor(() => {
      const lastUrl = String(fetchMock.mock.calls.at(-1)?.[0]);
      const parsed = new URL(lastUrl, 'http://localhost');
      expect(parsed.pathname).toBe('/api/v1/alert-events');
      expect(parsed.searchParams.get('routing_domain_id')).toBe('demo-v2-corp');
      expect(parsed.searchParams.get('severity')).toBe('2');
      expect(parsed.searchParams.get('sid')).toBe('9100002');
      expect(parsed.searchParams.get('sensor_id')).toBe('suricata-demo-01');
      expect(parsed.searchParams.get('start_epoch_ns')).toBe('1795428000123456789');
      expect(parsed.searchParams.get('end_epoch_ns')).toBe('1795428300000000000');
      expect(parsed.searchParams.get('offset')).toBe('0');
    });

    // Empty result renders neutral message
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'empty-domain' } });
    fireEvent.change(screen.getByLabelText('Start Time (UTC)'), { target: { value: '' } });
    fireEvent.change(screen.getByLabelText('End Time (UTC)'), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));
    expect(await screen.findByText('No Suricata AlertEvents matched the current filters')).toBeInTheDocument();

    // Reset back to populated rows and Inspect unlinked AlertEvent independently
    fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
    const inspectUnlinkedBtn = await screen.findByRole('button', {
      name: `Inspect Suricata AlertEvent ${UNLINKED_EVENT_ID}`,
    });
    inspectUnlinkedBtn.focus();
    fireEvent.click(inspectUnlinkedBtn);

    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('No Persisted Correlation Edge Recorded:')).toBeInTheDocument();
    expect(await within(dialog).findByText('1795428065.123456789123')).toBeInTheDocument();
    expect(within(dialog).getAllByText('9007199254740992').length).toBeGreaterThanOrEqual(1);
    expect(within(dialog).getAllByText('0').length).toBeGreaterThanOrEqual(1);
    expect(within(dialog).getAllByText('Not recorded').length).toBeGreaterThan(0);

    // Escape closes modal & restores focus to triggering Inspect button
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(document.activeElement).toBe(inspectUnlinkedBtn);

    // Switching back to Legacy Alert Facts keeps V1 isolated
    fireEvent.click(legacyTab);
    expect(await screen.findByText('AlertFact Semantic Note:')).toBeInTheDocument();
  });

  it('prevents stale out-of-order responses from overwriting newer filters and handles 503 + Retry cleanly', async () => {
    let resolveFirst: (val: unknown) => void = () => {};
    let firstAborted = false;
    let shouldReturn503 = true;

    globalThis.fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url.startsWith('/api/v1/alerts')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }),
        });
      }
      const parsed = new URL(url, 'http://localhost');
      const domain = parsed.searchParams.get('routing_domain_id');

      if (domain === 'backend-422') {
        return Promise.resolve({
          ok: false,
          status: 422,
          statusText: 'Unprocessable Content',
          json: () => Promise.resolve({ detail: 'Invalid routing_domain_id rejected by API' }),
        });
      }
      if (domain === 'domain-a') {
        init?.signal?.addEventListener('abort', () => {
          firstAborted = true;
        });
        return new Promise((resolve) => {
          resolveFirst = resolve;
        });
      }
      if (domain === 'domain-b') {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              items: [makeTriageItem({ event_id: LINKED_EVENT_ID, signature: 'SYNTHETIC Domain B Result' })],
              total: 1,
              limit: 50,
              offset: 0,
            }),
        });
      }
      if (shouldReturn503) {
        return Promise.resolve({
          ok: false,
          status: 503,
          statusText: 'Service Unavailable',
          json: () => Promise.resolve({ detail: 'Database service unavailable' }),
        });
      }
      return Promise.resolve({
        ok: true,
        json: () =>
          Promise.resolve({
            items: [makeTriageItem({ signature: 'SYNTHETIC Recovered After Retry' })],
            total: 1,
            limit: 50,
            offset: 0,
          }),
      });
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage />);
    fireEvent.click(screen.getByRole('tab', { name: 'Suricata Events' }));

    // Initial HTTP 503 error must remain explicit (never empty list) and recover on Retry
    expect(await screen.findByText('Database Service Temporarily Unavailable (HTTP 503)')).toBeInTheDocument();
    shouldReturn503 = false;
    fireEvent.click(screen.getByRole('button', { name: 'Retry loading Suricata AlertEvents' }));
    expect(await screen.findByText('SYNTHETIC Recovered After Retry')).toBeInTheDocument();

    // Backend 422 validation error renders structured alert banner clearly
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'backend-422' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));
    expect(await screen.findByText('Invalid AlertEvent Query Parameters (HTTP 422)')).toBeInTheDocument();
    expect(screen.getByText('Invalid routing_domain_id rejected by API')).toBeInTheDocument();

    // Start slow Query A (domain-a), then supersede immediately with fast Query B (domain-b)
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'domain-a' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));

    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'domain-b' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));

    expect(await screen.findByText('SYNTHETIC Domain B Result')).toBeInTheDocument();
    expect(firstAborted).toBe(true);

    // Late resolution of Query A must NOT overwrite Domain B result
    resolveFirst({
      ok: true,
      json: () =>
        Promise.resolve({
          items: [makeTriageItem({ signature: 'STALE Domain A Result' })],
          total: 1,
          limit: 50,
          offset: 0,
        }),
    });
    await waitFor(() => {
      expect(screen.getByText('SYNTHETIC Domain B Result')).toBeInTheDocument();
      expect(screen.queryByText('STALE Domain A Result')).not.toBeInTheDocument();
    });
  });

  it('recovers cleanly when Legacy Clear is clicked with empty filters and handles extreme safe-integer pagination without rounding', async () => {
    const mockLegacyFact = {
      fact_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      source_ip: '192.168.1.100',
      target_ip: '192.168.1.1',
      sid: 2001219,
      gid: 1,
      rev: 1,
      message: 'Legacy Stable Fact',
      priority: 1,
      protocol: 'TCP',
      src_port: 54321,
      dst_port: 22,
    };

    let triageMode: 'boundary-unsafe-add' | 'int64-oor' | 'normal' = 'boundary-unsafe-add';
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url.startsWith('/api/v1/alerts')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [mockLegacyFact], total: 1, limit: 50, offset: 0 }),
        });
      }
      if (url.startsWith('/api/v1/alert-events')) {
        const parsed = new URL(url, 'http://localhost');
        if (triageMode === 'boundary-unsafe-add') {
          // Both total and offset are safe JSON numbers, but offset + 50 > Number.MAX_SAFE_INTEGER
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                items: [
                  makeTriageItem({ event_id: LINKED_EVENT_ID, signature: 'Boundary Page Item 1' }),
                  makeTriageItem({ event_id: UNLINKED_EVENT_ID, signature: 'Boundary Page Item 2' }),
                ],
                total: 9007199254740991,
                limit: 50,
                offset: 9007199254740981,
              }),
          });
        }
        if (triageMode === 'int64-oor' && parsed.searchParams.get('offset') === '0') {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                items: [makeTriageItem({ signature: 'Recovered Page 1 Event' })],
                total: '9223372036854775807',
                limit: 50,
                offset: 0,
              }),
          });
        }
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              items: [],
              total: '9223372036854775807',
              limit: 50,
              offset: '9223372036854775807',
            }),
        });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    render(<AlertExplorerPage />);
    expect(await screen.findByText('Legacy Stable Fact')).toBeInTheDocument();

    // Clicking Clear when legacy filters are already empty must NOT leave table stuck loading
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
    expect(await screen.findByText('Legacy Stable Fact')).toBeInTheDocument();

    // Switch to Suricata Events -> boundary where offset + 50 > MAX_SAFE_INTEGER uses BigInt fallback
    fireEvent.click(screen.getByRole('tab', { name: 'Suricata Events' }));
    expect(await screen.findByText('Boundary Page Item 1')).toBeInTheDocument();
    expect(screen.getByText('Boundary Page Item 2')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Next' })).not.toBeInTheDocument();
    expect(screen.getByText('9007199254740982')).toBeInTheDocument();
    expect(screen.getByText('9007199254740983')).toBeInTheDocument();
    expect(screen.getAllByText('9007199254740991').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByRole('button', { name: 'Return to Page 1' })).toBeInTheDocument();

    // Clicking Return to Page 1 requests offset=0 and displays exact int64 total losslessly
    triageMode = 'int64-oor';
    fireEvent.click(screen.getByRole('button', { name: 'Return to Page 1' }));
    expect(await screen.findByText('Recovered Page 1 Event')).toBeInTheDocument();
    expect(screen.getAllByText('9223372036854775807').length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByRole('button', { name: 'Return to Page 1' })).not.toBeInTheDocument();
  });

  it('suppresses late 503/422 errors, aborted ApiError(0), tab-switch aborts, and modal detail races', async () => {
    let rejectStale503: (reason?: unknown) => void = () => {};
    let rejectStale422: (reason?: unknown) => void = () => {};
    let resolveSlowModalA: (val: unknown) => void = () => {};
    let slowModalAAborted = false;
    let tabSwitchAborted = false;
    let modalFailOnce = true;

    const eventA = makeTriageItem({
      event_id: LINKED_EVENT_ID,
      routing_domain_id: 'domain-a',
      signature: 'Event A Row',
    });
    const eventBSameIdOtherDomain = makeTriageItem({
      event_id: LINKED_EVENT_ID,
      routing_domain_id: 'domain-b',
      signature: 'Event A Domain B Row',
    });

    globalThis.fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url.startsWith('/api/v1/alerts')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }),
        });
      }
      const parsed = new URL(url, 'http://localhost');
      const domain = parsed.searchParams.get('routing_domain_id');

      if (parsed.pathname === `/api/v1/alert-events/${LINKED_EVENT_ID}`) {
        if (domain === 'domain-a') {
          init?.signal?.addEventListener('abort', () => {
            slowModalAAborted = true;
          });
          return new Promise((resolve) => {
            resolveSlowModalA = resolve;
          });
        }
        if (domain === 'domain-b') {
          if (modalFailOnce) {
            modalFailOnce = false;
            return Promise.resolve({
              ok: false,
              status: 503,
              statusText: 'Service Unavailable',
              json: () => Promise.resolve({ detail: 'Database service unavailable' }),
            });
          }
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve(
                makeAlertDetail({
                  event_id: LINKED_EVENT_ID,
                  routing_domain_id: 'domain-b',
                  src_scoped_id: 'domain-b#192.0.2.30',
                  dst_scoped_id: 'domain-b#198.51.100.40',
                  signature: 'Domain B Detail Loaded',
                })
              ),
          });
        }
      }

      if (domain === 'slow-503') {
        return new Promise((_resolve, reject) => {
          rejectStale503 = reject;
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }
      if (domain === 'slow-422') {
        return new Promise((_resolve, reject) => {
          rejectStale422 = reject;
        });
      }
      if (domain === 'pending-tab-switch') {
        init?.signal?.addEventListener('abort', () => {
          tabSwitchAborted = true;
        });
        return new Promise(() => {});
      }
      if (domain === 'domain-b') {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              items: [eventBSameIdOtherDomain],
              total: 1,
              limit: 50,
              offset: 0,
            }),
        });
      }
      return Promise.resolve({
        ok: true,
        json: () =>
          Promise.resolve({
            items: [eventA],
            total: 1,
            limit: 50,
            offset: 0,
          }),
      });
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage />);
    fireEvent.click(screen.getByRole('tab', { name: 'Suricata Events' }));
    expect(await screen.findByText('Event A Row')).toBeInTheDocument();

    // Trigger slow-503 (rejects as aborted ApiError(0)), then slow-422, then supersede with domain-b (200)
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'slow-503' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));

    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'slow-422' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));

    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'domain-b' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));

    expect(await screen.findByText('Event A Domain B Row')).toBeInTheDocument();
    expect(screen.queryByText('Network Connection Error')).not.toBeInTheDocument();

    // Late rejection of stale queries must not overwrite active domain-b result
    rejectStale503(new Error('late 503'));
    rejectStale422(new Error('late 422'));
    await waitFor(() => {
      expect(screen.getByText('Event A Domain B Row')).toBeInTheDocument();
      expect(screen.queryByText('Network Connection Error')).not.toBeInTheDocument();
    });

    // Open modal on domain-b -> initial 503 shows Retry -> Retry succeeds with Domain B detail
    fireEvent.click(
      screen.getByRole('button', { name: `Inspect Suricata AlertEvent ${LINKED_EVENT_ID}` })
    );
    const dialogB = await screen.findByRole('dialog');
    expect(
      await within(dialogB).findByText('Database Service Temporarily Unavailable (HTTP 503)')
    ).toBeInTheDocument();
    fireEvent.click(within(dialogB).getByRole('button', { name: 'Retry' }));
    expect(await within(dialogB).findByText('Domain B Detail Loaded')).toBeInTheDocument();
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    // Reset to domain-a, open slow modal A, close while pending -> aborts A cleanly
    fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
    expect(await screen.findByText('Event A Row')).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('button', { name: `Inspect Suricata AlertEvent ${LINKED_EVENT_ID}` })
    );
    await screen.findByRole('dialog');
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(slowModalAAborted).toBe(true);
    resolveSlowModalA({ ok: true, json: () => Promise.resolve(makeAlertDetail()) });

    // Switching back to Legacy Alert Facts while a Suricata fetch is pending aborts it
    fireEvent.change(screen.getByLabelText('RoutingDomain'), {
      target: { value: 'pending-tab-switch' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));
    fireEvent.click(screen.getByRole('tab', { name: 'Legacy Alert Facts' }));
    expect(tabSwitchAborted).toBe(true);
    expect(
      await screen.findByText('No alert facts found matching current filters.')
    ).toBeInTheDocument();
  });

  it('supports initialTab="suricata" without initial Legacy V1 fetches while preserving default Legacy V1 tab and keyboard navigation', async () => {
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url.startsWith('/api/v1/alert-events')) {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              items: [makeTriageItem({ signature: 'SYNTHETIC Direct Entry Probe' })],
              total: 1,
              limit: 50,
              offset: 0,
            }),
        });
      }
      return Promise.resolve({
        ok: true,
        json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }),
      });
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const { rerender } = render(<AlertExplorerPage initialTab="suricata" />);

    const suricataTab = screen.getByRole('tab', { name: 'Suricata Events' });
    const legacyTab = screen.getByRole('tab', { name: 'Legacy Alert Facts' });
    expect(suricataTab).toHaveAttribute('aria-selected', 'true');
    expect(legacyTab).toHaveAttribute('aria-selected', 'false');
    expect(await screen.findByText('SYNTHETIC Direct Entry Probe')).toBeInTheDocument();

    const calledUrlsWithSuricataTab = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(calledUrlsWithSuricataTab.some((u) => u.startsWith('/api/v1/alert-events'))).toBe(true);
    expect(calledUrlsWithSuricataTab.some((u) => /^\/api\/v1\/alerts(\?|$)/.test(u))).toBe(false);

    // Keyboard tablist navigation continues working from direct-entry Suricata tab
    fireEvent.keyDown(suricataTab, { key: 'ArrowLeft' });
    expect(legacyTab).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByText('No alert facts found matching current filters.')).toBeInTheDocument();

    fireEvent.keyDown(legacyTab, { key: 'End' });
    const zeekTab = screen.getByRole('tab', { name: 'Zeek Flows' });
    expect(zeekTab).toHaveAttribute('aria-selected', 'true');
    fireEvent.keyDown(zeekTab, { key: 'Home' });
    expect(legacyTab).toHaveAttribute('aria-selected', 'true');

    // Fresh default mount without initialTab stays on Legacy Alert Facts and skips V2 Suricata/Zeek fetches
    fetchMock.mockClear();
    rerender(<AlertExplorerPage key="default-mount" />);
    expect(screen.getByRole('tab', { name: 'Legacy Alert Facts' })).toHaveAttribute(
      'aria-selected',
      'true'
    );
    await waitFor(() => {
      const defaultUrls = fetchMock.mock.calls.map((c) => String(c[0]));
      expect(defaultUrls.some((u) => /^\/api\/v1\/alerts(\?|$)/.test(u))).toBe(true);
      expect(defaultUrls.some((u) => u.startsWith('/api/v1/alert-events'))).toBe(false);
      expect(defaultUrls.some((u) => u.startsWith('/api/v1/flow-observations'))).toBe(false);
    });
  });

  it('supports Zeek Flows tab, filters, Clear Filters, empty/503/Retry, BigInt pagination, unlinked inspection, and modal race safety', async () => {
    const linkedFlow = makeFlowTriageItem({
      observation_id: LINKED_OBS_ID,
      zeek_uid: 'CDemoCorpStrong01',
      community_id: '1:g8RTrAfW0W5D3mT1i4M4X+Atwmw=',
      src_ip: '192.0.2.10',
      dst_ip: '198.51.100.20',
      src_port: 54321,
      dst_port: 443,
      has_persisted_correlation: true,
    });
    const unlinkedFlow = makeFlowTriageItem({
      observation_id: UNLINKED_OBS_ID,
      zeek_uid: 'CDemoCorpOnlyFlow01',
      community_id: null,
      service: null,
      conn_state: null,
      has_persisted_correlation: false,
    });

    let mode: '503' | 'normal' | 'boundary' | 'int64-oor' = '503';
    let resolveSlowListA: (val: unknown) => void = () => {};
    let slowListAAborted = false;

    const fetchMock = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      expect(init?.method).toBeUndefined();
      if (url.startsWith('/api/v1/alerts')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }),
        });
      }
      if (url.startsWith(`/api/v1/flow-observations/${UNLINKED_OBS_ID}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(makeFlowDetail()),
        });
      }
      if (url.startsWith('/api/v1/flow-observations')) {
        const parsed = new URL(url, 'http://localhost');
        const domain = parsed.searchParams.get('routing_domain_id');

        if (domain === 'empty-domain') {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }),
          });
        }
        if (domain === 'slow-a') {
          init?.signal?.addEventListener('abort', () => {
            slowListAAborted = true;
          });
          return new Promise((resolve) => {
            resolveSlowListA = resolve;
          });
        }
        if (domain === 'fast-b') {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                items: [makeFlowTriageItem({ zeek_uid: 'CFastDomainB01' })],
                total: 1,
                limit: 50,
                offset: 0,
              }),
          });
        }
        if (mode === '503') {
          return Promise.resolve({
            ok: false,
            status: 503,
            statusText: 'Service Unavailable',
            json: () => Promise.resolve({ detail: 'Database service unavailable' }),
          });
        }
        if (mode === 'boundary') {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                items: [linkedFlow],
                total: 9007199254740991,
                limit: 50,
                offset: 9007199254740981,
              }),
          });
        }
        if (mode === 'int64-oor') {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                items: [unlinkedFlow],
                total: '9223372036854775807',
                limit: 50,
                offset: 0,
              }),
          });
        }
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              items: [linkedFlow, unlinkedFlow],
              total: 120,
              limit: 50,
              offset: Number(parsed.searchParams.get('offset') ?? '0'),
            }),
        });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const { unmount } = render(<AlertExplorerPage />);

    // Preserve V1 default before navigating via keyboard across all 3 tabs
    const legacyTab = screen.getByRole('tab', { name: 'Legacy Alert Facts' });
    const suricataTab = screen.getByRole('tab', { name: 'Suricata Events' });
    const zeekTab = screen.getByRole('tab', { name: 'Zeek Flows' });
    expect(legacyTab).toHaveAttribute('aria-selected', 'true');
    for (const tab of [legacyTab, suricataTab, zeekTab]) {
      const cid = tab.getAttribute('aria-controls');
      expect(cid).toBeTruthy();
      expect(document.getElementById(cid!)).toHaveAttribute('role', 'tabpanel');
    }

    fireEvent.keyDown(legacyTab, { key: 'End' });
    expect(zeekTab).toHaveAttribute('aria-selected', 'true');

    // Initial 503 renders explicitly and recovers via Retry
    expect(
      await screen.findByText('Database Service Temporarily Unavailable (HTTP 503)')
    ).toBeInTheDocument();
    mode = 'normal';
    fireEvent.click(screen.getByRole('button', { name: 'Retry loading Zeek FlowObservations' }));

    expect(await screen.findByText('CDemoCorpStrong01')).toBeInTheDocument();
    expect(screen.getByText('CDemoCorpOnlyFlow01')).toBeInTheDocument();
    expect(screen.getByText('Persisted link present')).toBeInTheDocument();
    expect(screen.getByText('No persisted link recorded')).toBeInTheDocument();

    // Detail endpoint must NOT be prefetched for rows
    expect(
      fetchMock.mock.calls.some(([u]) => String(u).includes(`/api/v1/flow-observations/${UNLINKED_OBS_ID}`))
    ).toBe(false);

    // Pagination Next updates offset=50
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(
        fetchMock.mock.calls.some(
          ([u]) =>
            String(u).startsWith('/api/v1/flow-observations?') &&
            new URL(String(u), 'http://localhost').searchParams.get('offset') === '50'
        )
      ).toBe(true);
    });

    // Invalid IP & reversed UTC fail closed without firing fetch
    const callsBeforeInvalid = fetchMock.mock.calls.length;
    fireEvent.change(screen.getByLabelText('Source IP (Originator)'), { target: { value: 'bad-ip' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('valid IPv4 or IPv6');
    expect(fetchMock.mock.calls.length).toBe(callsBeforeInvalid);

    // Valid normalized filters (case-sensitive Community ID, uppercase protocol, directional IP, UTC BigInt ns)
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: ' DEMO-V2-CORP ' } });
    fireEvent.change(screen.getByLabelText('Sensor ID'), { target: { value: ' Zeek-Demo-01 ' } });
    fireEvent.change(screen.getByLabelText('Community ID'), {
      target: { value: ' 1:AbCdEf+123== ' },
    });
    fireEvent.change(screen.getByLabelText('Source IP (Originator)'), {
      target: { value: ' 203.0.113.70 ' },
    });
    fireEvent.change(screen.getByLabelText('Destination IP (Responder)'), {
      target: { value: ' 203.0.113.80 ' },
    });
    fireEvent.change(screen.getByLabelText('Protocol'), { target: { value: ' tcp ' } });
    fireEvent.change(screen.getByLabelText('Start Time (UTC)'), {
      target: { value: '2026-11-23T10:00:00Z' },
    });
    fireEvent.change(screen.getByLabelText('End Time (UTC)'), {
      target: { value: '2026-11-23T10:05:00Z' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));

    await waitFor(() => {
      const parsed = new URL(String(fetchMock.mock.calls.at(-1)?.[0]), 'http://localhost');
      expect(parsed.pathname).toBe('/api/v1/flow-observations');
      expect(parsed.searchParams.get('routing_domain_id')).toBe('demo-v2-corp');
      expect(parsed.searchParams.get('sensor_id')).toBe('zeek-demo-01');
      expect(parsed.searchParams.get('community_id')).toBe('1:AbCdEf+123==');
      expect(parsed.searchParams.get('src_ip')).toBe('203.0.113.70');
      expect(parsed.searchParams.get('dst_ip')).toBe('203.0.113.80');
      expect(parsed.searchParams.get('protocol')).toBe('TCP');
      expect(parsed.searchParams.get('start_epoch_ns')).toBe('1795428000000000000');
      expect(parsed.searchParams.get('end_epoch_ns')).toBe('1795428300000000000');
      expect(parsed.searchParams.get('offset')).toBe('0');
    });

    // Empty state
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'empty-domain' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));
    expect(
      await screen.findByText('No Zeek FlowObservations matched the current filters')
    ).toBeInTheDocument();

    // Clear Filters resets form and reloads flows
    fireEvent.click(screen.getByRole('button', { name: 'Clear Filters' }));
    expect(await screen.findByText('CDemoCorpOnlyFlow01')).toBeInTheDocument();
    expect((screen.getByLabelText('RoutingDomain') as HTMLInputElement).value).toBe('');

    // Stale list response suppression + AbortSignal
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'slow-a' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'fast-b' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));
    expect(await screen.findByText('CFastDomainB01')).toBeInTheDocument();
    expect(slowListAAborted).toBe(true);
    resolveSlowListA({
      ok: true,
      json: () =>
        Promise.resolve({
          items: [makeFlowTriageItem({ zeek_uid: 'CStaleSlowA01' })],
          total: 1,
          limit: 50,
          offset: 0,
        }),
    });
    await waitFor(() => {
      expect(screen.queryByText('CStaleSlowA01')).not.toBeInTheDocument();
    });

    // Inspect unlinked flow independently & verify Escape focus restoration
    fireEvent.click(screen.getByRole('button', { name: 'Clear Filters' }));
    const inspectUnlinkedFlowBtn = await screen.findByRole('button', {
      name: `Inspect Zeek FlowObservation ${UNLINKED_OBS_ID}`,
    });
    inspectUnlinkedFlowBtn.focus();
    fireEvent.click(inspectUnlinkedFlowBtn);

    const flowDialog = await screen.findByRole('dialog', {
      name: 'Zeek FlowObservation Forensic Detail',
    });
    expect(within(flowDialog).getByText('No Persisted Correlation Edge Recorded:')).toBeInTheDocument();
    expect(await within(flowDialog).findAllByText('712')).toHaveLength(2);
    expect(within(flowDialog).getAllByText('512')).toHaveLength(2);
    expect(within(flowDialog).getByText('ShADadFf')).toBeInTheDocument();
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(document.activeElement).toBe(inspectUnlinkedFlowBtn);

    // BigInt safe-integer boundary pagination fallback
    mode = 'boundary';
    fireEvent.click(screen.getByRole('button', { name: 'Clear Filters' }));
    expect(await screen.findByRole('button', { name: 'Return to Page 1' })).toBeInTheDocument();
    expect(screen.getAllByText('9007199254740982').length).toBeGreaterThanOrEqual(1);
    mode = 'int64-oor';
    fireEvent.click(screen.getByRole('button', { name: 'Return to Page 1' }));
    expect((await screen.findAllByText('9223372036854775807')).length).toBeGreaterThanOrEqual(1);

    unmount();

    // Direct FlowObservationDetailModal rapid row switching aborts stale flow request
    let resolveSlowDetail1: (val: unknown) => void = () => {};
    let detail1Aborted = false;
    globalThis.fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url.includes(LINKED_OBS_ID)) {
        init?.signal?.addEventListener('abort', () => {
          detail1Aborted = true;
        });
        return new Promise((resolve) => {
          resolveSlowDetail1 = resolve;
        });
      }
      return Promise.resolve({
        ok: true,
        json: () =>
          Promise.resolve(
            makeFlowDetail({
              observation_id: UNLINKED_OBS_ID,
              zeek_uid: 'CSecondRapidFlow02',
            })
          ),
      });
    }) as unknown as typeof fetch;

    const { rerender: rerenderModal } = render(
      <FlowObservationDetailModal target={linkedFlow} onClose={vi.fn()} />
    );
    rerenderModal(<FlowObservationDetailModal target={unlinkedFlow} onClose={vi.fn()} />);

    expect(await screen.findByText('CSecondRapidFlow02')).toBeInTheDocument();
    expect(detail1Aborted).toBe(true);
    resolveSlowDetail1({
      ok: true,
      json: () =>
        Promise.resolve(
          makeFlowDetail({ observation_id: LINKED_OBS_ID, zeek_uid: 'CStaleRapidFlow01' })
        ),
    });
    await waitFor(() => {
      expect(screen.queryByText('CStaleRapidFlow01')).not.toBeInTheDocument();
    });
  });

  it('supports optional Suricata-to-Zeek factual pivot with community_id and directional IP fallback when absent', async () => {
    const alertWithCid = makeTriageItem({
      event_id: LINKED_EVENT_ID,
      signature: 'SYNTHETIC Alert With CID',
      has_persisted_correlation: false,
    });
    const alertWithoutCid = makeTriageItem({
      event_id: UNLINKED_EVENT_ID,
      signature: 'SYNTHETIC Alert Without CID',
      has_persisted_correlation: false,
    });

    const fetchMock = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      expect(init?.method).toBeUndefined();
      if (url.startsWith('/api/v1/alert-events?')) {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              items: [alertWithCid, alertWithoutCid],
              total: 2,
              limit: 50,
              offset: 0,
            }),
        });
      }
      if (url.startsWith(`/api/v1/alert-events/${LINKED_EVENT_ID}`)) {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve(
              makeAlertDetail({
                event_id: LINKED_EVENT_ID,
                community_id: '1:pivotCidValue==',
              })
            ),
        });
      }
      if (url.startsWith(`/api/v1/alert-events/${UNLINKED_EVENT_ID}`)) {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve(
              makeAlertDetail({
                event_id: UNLINKED_EVENT_ID,
                community_id: null,
                src_ip: '192.0.2.30',
                dst_ip: '198.51.100.40',
              })
            ),
        });
      }
      if (url.startsWith('/api/v1/flow-observations')) {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              items: [
                makeFlowTriageItem({
                  zeek_uid: 'CDemoCorpAmbig01',
                  community_id: '1:pivotCidValue==',
                }),
              ],
              total: 1,
              limit: 50,
              offset: 0,
            }),
        });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    render(<AlertExplorerPage initialTab="suricata" />);
    expect(await screen.findByText('SYNTHETIC Alert With CID')).toBeInTheDocument();

    // Case 1: Suricata AlertEvent WITH community_id pivots with routing_domain_id + community_id only
    fireEvent.click(
      screen.getByRole('button', { name: `Inspect Suricata AlertEvent ${LINKED_EVENT_ID}` })
    );
    const pivotBtn1 = await screen.findByRole('button', { name: 'Search Related Zeek Flows' });
    fireEvent.click(pivotBtn1);

    expect(screen.getByRole('tab', { name: 'Zeek Flows' })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByTestId('zeek-pivot-prefill-banner')).toHaveTextContent(
      'RoutingDomain and Community ID'
    );
    await waitFor(() => {
      const flowCalls = fetchMock.mock.calls
        .map(([u]) => String(u))
        .filter((u) => u.startsWith('/api/v1/flow-observations'));
      const parsed = new URL(flowCalls.at(-1)!, 'http://localhost');
      expect(parsed.searchParams.get('routing_domain_id')).toBe('demo-v2-corp');
      expect(parsed.searchParams.get('community_id')).toBe('1:pivotCidValue==');
      expect(parsed.searchParams.get('src_ip')).toBeNull();
      expect(parsed.searchParams.get('dst_ip')).toBeNull();
    });

    // Case 2: Return to Suricata Events -> inspect AlertEvent WITHOUT community_id -> directional IP fallback (never fabricated CID)
    fireEvent.click(screen.getByRole('tab', { name: 'Suricata Events' }));
    expect(await screen.findByText('SYNTHETIC Alert Without CID')).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('button', { name: `Inspect Suricata AlertEvent ${UNLINKED_EVENT_ID}` })
    );
    const pivotBtn2 = await screen.findByRole('button', { name: 'Search Related Zeek Flows' });
    fireEvent.click(pivotBtn2);

    expect(await screen.findByTestId('zeek-pivot-prefill-banner')).toHaveTextContent(
      'Community ID was absent'
    );
    expect(screen.getByTestId('zeek-pivot-prefill-banner')).toHaveTextContent(
      'swap Source and Destination IP filters'
    );
    await waitFor(() => {
      const flowCalls = fetchMock.mock.calls
        .map(([u]) => String(u))
        .filter((u) => u.startsWith('/api/v1/flow-observations'));
      const parsed = new URL(flowCalls.at(-1)!, 'http://localhost');
      expect(parsed.searchParams.get('routing_domain_id')).toBe('demo-v2-corp');
      expect(parsed.searchParams.get('community_id')).toBeNull();
      expect(parsed.searchParams.get('src_ip')).toBe('192.0.2.30');
      expect(parsed.searchParams.get('dst_ip')).toBe('198.51.100.40');
    });

    // Manual filter submit after pivot clears the stale pivot prefill banner
    fireEvent.change(screen.getByLabelText('RoutingDomain'), { target: { value: 'demo-v2-branch' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filters' }));
    await waitFor(() => {
      expect(screen.queryByTestId('zeek-pivot-prefill-banner')).not.toBeInTheDocument();
    });
  });

  it('handles malformed Zeek list payloads safely, close/reopen Flow A -> Flow B late arrival, and mismatched detail observation_id fail-closed', async () => {
    const flowA = makeFlowTriageItem({
      observation_id: LINKED_OBS_ID,
      zeek_uid: 'CFlowRaceA',
      has_persisted_correlation: true,
    });
    const flowB = makeFlowTriageItem({
      observation_id: UNLINKED_OBS_ID,
      zeek_uid: 'CFlowRaceB',
      has_persisted_correlation: false,
    });

    let malformedList = true;
    globalThis.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.startsWith('/api/v1/flow-observations?')) {
        if (malformedList) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ items: null, total: 'not-a-count', offset: 0 }),
          });
        }
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [flowA, flowB], total: 2, limit: 50, offset: 0 }),
        });
      }
      return Promise.resolve({
        ok: true,
        json: () => Promise.resolve({ items: [], total: 0, limit: 50, offset: 0 }),
      });
    }) as unknown as typeof fetch;

    const { unmount } = render(<AlertExplorerPage initialTab="zeek" />);
    expect(await screen.findByText('Malformed Zeek FlowObservations Response')).toBeInTheDocument();

    malformedList = false;
    fireEvent.click(screen.getByRole('button', { name: 'Retry loading Zeek FlowObservations' }));
    expect(await screen.findByText('CFlowRaceA')).toBeInTheDocument();
    unmount();

    // Select Flow A -> close modal (target=null) -> open Flow B -> Flow A resolves late -> Flow B never renders A
    let resolveLateFlowA: (val: unknown) => void = () => {};
    let flowAAborted = false;
    globalThis.fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url.includes(LINKED_OBS_ID)) {
        init?.signal?.addEventListener('abort', () => {
          flowAAborted = true;
        });
        return new Promise((resolve) => {
          resolveLateFlowA = resolve;
        });
      }
      if (url.includes(UNLINKED_OBS_ID)) {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve(makeFlowDetail({ observation_id: UNLINKED_OBS_ID, zeek_uid: 'CFlowFreshB' })),
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    }) as unknown as typeof fetch;

    const { rerender, unmount: unmountModal } = render(
      <FlowObservationDetailModal target={flowA} onClose={vi.fn()} />
    );
    rerender(<FlowObservationDetailModal target={null} onClose={vi.fn()} />);
    expect(flowAAborted).toBe(true);
    rerender(<FlowObservationDetailModal target={flowB} onClose={vi.fn()} />);
    expect(await screen.findByText('CFlowFreshB')).toBeInTheDocument();

    resolveLateFlowA({
      ok: true,
      json: () => Promise.resolve(makeFlowDetail({ observation_id: LINKED_OBS_ID, zeek_uid: 'CStaleLeakA' })),
    });
    await waitFor(() => {
      expect(screen.queryByText('CStaleLeakA')).not.toBeInTheDocument();
      expect(screen.getByText('CFlowFreshB')).toBeInTheDocument();
    });
    unmountModal();

    // Mismatched observation_id in detail response fails closed instead of showing wrong flow
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: () =>
        Promise.resolve(
          makeFlowDetail({ observation_id: LINKED_OBS_ID, zeek_uid: 'CWrongFlowReturned' })
        ),
    }) as unknown as typeof fetch;

    render(<FlowObservationDetailModal target={flowB} onClose={vi.fn()} />);
    expect(await screen.findByText('FlowObservation Detail Integrity Mismatch')).toBeInTheDocument();
    expect(screen.queryByText('CWrongFlowReturned')).not.toBeInTheDocument();
  });
});
