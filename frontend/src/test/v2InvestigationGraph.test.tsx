import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react';
import { AlertExplorerPage } from '../pages/AlertExplorerPage';
import {
  formatV2BreadthfirstRootSelector,
  transformV2InvestigationGraph,
} from '../components/graph/transformV2InvestigationGraph';
import type {
  AlertEventDetailResponse,
  AlertEventTriageItemResponse,
  FlowObservationDetailResponse,
  V2AlertInvestigationGraphResponse,
  V2InvestigationGraphEdge,
  V2InvestigationGraphNode,
} from '../api/types';

vi.mock('../components/graph/V2InvestigationGraphCanvas', async () => {
  const React = await import('react');

  interface MockCanvasProps {
    data: V2AlertInvestigationGraphResponse;
    layoutName: string;
    onNodeSelect: (node: V2InvestigationGraphNode | null) => void;
    onEdgeSelect: (edge: V2InvestigationGraphEdge | null) => void;
    selectedNodeId?: string | null;
    selectedEdgeId?: string | null;
  }

  const MockV2Canvas = React.forwardRef<unknown, MockCanvasProps>((props, ref) => {
    React.useImperativeHandle(ref, () => ({
      zoomIn: vi.fn(),
      zoomOut: vi.fn(),
      fit: vi.fn(),
      reset: vi.fn(),
    }));

    return (
      <div data-testid="mock-v2-investigation-canvas" data-layout={props.layoutName}>
        <span data-testid="v2-canvas-summary">
          {props.data.nodes.length} nodes / {props.data.edges.length} edges
        </span>
        {props.data.nodes.map((node) => (
          <button
            key={node.id}
            type="button"
            data-testid={`mock-canvas-node-${node.id}`}
            onClick={() => props.onNodeSelect(node)}
          >
            CanvasNode {node.type} {node.id}
          </button>
        ))}
        {props.data.edges.map((edge) => (
          <button
            key={edge.id}
            type="button"
            data-testid={`mock-canvas-edge-${edge.id}`}
            onClick={() => props.onEdgeSelect(edge)}
          >
            CanvasEdge {edge.type} {edge.id}
          </button>
        ))}
      </div>
    );
  });
  MockV2Canvas.displayName = 'MockV2InvestigationGraphCanvas';

  return { V2InvestigationGraphCanvas: MockV2Canvas };
});

const ALERT_ID_A = '1'.repeat(64);
const ALERT_ID_B = '2'.repeat(64);
const FLOW_ID_1 = 'a'.repeat(64);
const FLOW_ID_2 = 'b'.repeat(64);
const DIGEST_1 = 'c'.repeat(64);
const DIGEST_2 = 'd'.repeat(64);
const POLICY_FP = 'e'.repeat(64);

function makeTriageItem(
  overrides: Partial<AlertEventTriageItemResponse> = {}
): AlertEventTriageItemResponse {
  return {
    event_id: ALERT_ID_A,
    routing_domain_id: 'demo-v2-corp',
    source_type: 'suricata',
    sensor_id: 'suricata-demo-01',
    sid: 9100001,
    signature: 'SYNTHETIC Demo Strong Match TLS Observation',
    severity: 3,
    category: 'Not Suspicious Traffic',
    src_ip: '192.0.2.10',
    dst_ip: '198.51.100.20',
    src_port: 54321,
    dst_port: 443,
    protocol: 'TCP',
    timestamp_source: '2026-11-23T10:00:02.123456789123+0000',
    timestamp_epoch_decimal: '1795428002.123456789123',
    has_persisted_correlation: true,
    ...overrides,
  };
}

function makeAlertDetail(eventId: string, sid: number): AlertEventDetailResponse {
  return {
    event_id: eventId,
    alert_definition_id: `suricata:demo-v2-rules:1:${sid}`,
    source_record_id: `corp-eve-demo-01:${sid}`,
    log_source_id: 'corp-eve-demo-01',
    sensor_id: 'suricata-demo-01',
    ruleset_namespace: 'demo-v2-rules',
    routing_domain_id: 'demo-v2-corp',
    source_type: 'suricata',
    source_provenance: 'phase4e-corp-eve',
    engine: 'suricata',
    gid: 1,
    sid,
    rev: 1,
    signature: `Signature ${sid}`,
    category: 'Not Suspicious Traffic',
    severity: 3,
    action: 'allowed',
    app_proto: 'tls',
    direction: 'to_server',
    tx_id: 0,
    pcap_cnt: '9007199254740992',
    flow_id: '8810001',
    src_ip: '192.0.2.10',
    dst_ip: '198.51.100.20',
    src_scoped_id: 'demo-v2-corp#192.0.2.10',
    dst_scoped_id: 'demo-v2-corp#198.51.100.20',
    protocol: 'TCP',
    src_port: 54321,
    dst_port: 443,
    flow_key: 'f'.repeat(64),
    community_id: '1:L3DemoCommunityId=',
    timestamp_source: '2026-11-23T10:00:02.123456789123+0000',
    timestamp_epoch_decimal: '1795428002.123456789123',
  };
}

function makeFlowDetail(obsId: string, zeekUid: string): FlowObservationDetailResponse {
  return {
    observation_id: obsId,
    flow_key: 'f'.repeat(64),
    zeek_uid: zeekUid,
    routing_domain_id: 'demo-v2-corp',
    sensor_id: 'zeek-demo-01',
    source_type: 'zeek',
    source_provenance: 'phase4e-corp-zeek',
    community_id: '1:L3DemoCommunityId=',
    src_ip: '192.0.2.10',
    dst_ip: '198.51.100.20',
    src_scoped_id: 'demo-v2-corp#192.0.2.10',
    dst_scoped_id: 'demo-v2-corp#198.51.100.20',
    protocol: 'tcp',
    src_port: 54321,
    dst_port: 443,
    start_ts: '1795428000.123456789',
    end_ts: '1795428010.123456789',
    start_epoch_decimal: '1795428000.123456789',
    end_epoch_decimal: '1795428010.123456789',
    duration_decimal: '10',
    orig_bytes: 640,
    resp_bytes: 2400,
    orig_ip_bytes: 928,
    resp_ip_bytes: 2736,
    orig_pkts: 6,
    resp_pkts: 8,
    missed_bytes: 0,
    service: 'ssl',
    conn_state: 'SF',
    history: 'ShADadfF',
    local_orig: true,
    local_resp: false,
  };
}

function makeLinkedGraph(options?: {
  includeUnverified?: boolean;
  includeSecondFlow?: boolean;
  hasMore?: boolean;
}): V2AlertInvestigationGraphResponse {
  const includeUnverified = options?.includeUnverified ?? false;
  const includeSecondFlow = options?.includeSecondFlow ?? false;
  const nodes: V2InvestigationGraphNode[] = [
    {
      id: `alert:${ALERT_ID_A}`,
      type: 'AlertEvent',
      is_center: true,
      event_id: ALERT_ID_A,
      routing_domain_id: 'demo-v2-corp',
      source_type: 'suricata',
      sensor_id: 'suricata-demo-01',
      sid: 9100001,
      signature: 'SYNTHETIC Demo Strong Match TLS Observation',
      severity: 3,
      category: 'Not Suspicious Traffic',
      src_ip: '192.0.2.10',
      dst_ip: '198.51.100.20',
      src_port: 54321,
      dst_port: 443,
      protocol: 'TCP',
      timestamp_source: '2026-11-23T10:00:02.123456789123+0000',
      timestamp_epoch_decimal: '1795428002.123456789123',
    },
    {
      id: 'ip:demo-v2-corp#192.0.2.10',
      type: 'IPAddress',
      is_center: false,
      scoped_id: 'demo-v2-corp#192.0.2.10',
      address: '192.0.2.10',
      routing_domain_id: 'demo-v2-corp',
    },
    {
      id: 'ip:demo-v2-corp#198.51.100.20',
      type: 'IPAddress',
      is_center: false,
      scoped_id: 'demo-v2-corp#198.51.100.20',
      address: '198.51.100.20',
      routing_domain_id: 'demo-v2-corp',
    },
    {
      id: 'rule:suricata:demo-v2-rules:1:9100001',
      type: 'AlertDefinition',
      is_center: false,
      definition_id: 'suricata:demo-v2-rules:1:9100001',
      engine: 'suricata',
      ruleset_namespace: 'demo-v2-rules',
      gid: 1,
      sid: 9100001,
    },
    {
      id: `flow:${FLOW_ID_1}`,
      type: 'FlowObservation',
      is_center: false,
      observation_id: FLOW_ID_1,
      zeek_uid: 'CDemoCorpStrong01',
      routing_domain_id: 'demo-v2-corp',
      source_type: 'zeek',
      sensor_id: 'zeek-demo-01',
      src_ip: '192.0.2.10',
      dst_ip: '198.51.100.20',
      src_port: 54321,
      dst_port: 443,
      protocol: 'tcp',
      service: 'ssl',
      conn_state: 'SF',
      start_ts: '1795428000.123456789',
      start_epoch_decimal: '1795428000.123456789',
      duration_decimal: '10',
    },
  ];

  const edges: V2InvestigationGraphEdge[] = [
    {
      id: `has_source:${ALERT_ID_A}|demo-v2-corp#192.0.2.10`,
      source: `alert:${ALERT_ID_A}`,
      target: 'ip:demo-v2-corp#192.0.2.10',
      type: 'HAS_SOURCE',
    },
    {
      id: `has_destination:${ALERT_ID_A}|demo-v2-corp#198.51.100.20`,
      source: `alert:${ALERT_ID_A}`,
      target: 'ip:demo-v2-corp#198.51.100.20',
      type: 'HAS_DESTINATION',
    },
    {
      id: `triggered_rule:${ALERT_ID_A}|suricata:demo-v2-rules:1:9100001`,
      source: `alert:${ALERT_ID_A}`,
      target: 'rule:suricata:demo-v2-rules:1:9100001',
      type: 'TRIGGERED_RULE',
    },
    {
      id: `has_originator:${FLOW_ID_1}|demo-v2-corp#192.0.2.10`,
      source: `flow:${FLOW_ID_1}`,
      target: 'ip:demo-v2-corp#192.0.2.10',
      type: 'HAS_ORIGINATOR',
    },
    {
      id: `has_responder:${FLOW_ID_1}|demo-v2-corp#198.51.100.20`,
      source: `flow:${FLOW_ID_1}`,
      target: 'ip:demo-v2-corp#198.51.100.20',
      type: 'HAS_RESPONDER',
    },
    {
      id: `corr:${ALERT_ID_A}|${FLOW_ID_1}|${DIGEST_1}|1`,
      source: `alert:${ALERT_ID_A}`,
      target: `flow:${FLOW_ID_1}`,
      type: 'CORRELATED_WITH',
      event_id: ALERT_ID_A,
      observation_id: FLOW_ID_1,
      zeek_uid: 'CDemoCorpStrong01',
      routing_domain_id: 'demo-v2-corp',
      correlation_method: 'FIVE_TUPLE_AND_COMMUNITY_ID',
      evidence_version: '1.0',
      policy_fingerprint: POLICY_FP,
      evidence_digest: DIGEST_1,
      tuple_orientation: 'FORWARD',
      community_id_agreement: 'MATCH',
      temporal_relation: 'WITHIN_INTERVAL',
      temporal_delta_decimal: '0.000000000123',
      used_decimal_fallback: true,
      sensor_context: 'suricata-demo-01->zeek-demo-01',
      verification_status: 'verified',
      last_incomplete_reason: null,
      last_incomplete_at_utc: null,
      decided_at_utc: '2026-11-23T10:01:00Z',
    },
  ];

  if (includeUnverified || includeSecondFlow) {
    nodes.push({
      id: `flow:${FLOW_ID_2}`,
      type: 'FlowObservation',
      is_center: false,
      observation_id: FLOW_ID_2,
      zeek_uid: 'CDemoCorpLifecycle01',
      routing_domain_id: 'demo-v2-corp',
      source_type: 'zeek',
      sensor_id: 'zeek-demo-01',
      src_ip: '192.0.2.10',
      dst_ip: '198.51.100.20',
      src_port: 54322,
      dst_port: 443,
      protocol: 'tcp',
      service: 'ssl',
      conn_state: 'SF',
      start_ts: '1795428005.0',
      start_epoch_decimal: '1795428005',
      duration_decimal: '5',
    });
    edges.push({
      id: `corr:${ALERT_ID_A}|${FLOW_ID_2}|${DIGEST_2}|1`,
      source: `alert:${ALERT_ID_A}`,
      target: `flow:${FLOW_ID_2}`,
      type: 'CORRELATED_WITH',
      event_id: ALERT_ID_A,
      observation_id: FLOW_ID_2,
      zeek_uid: 'CDemoCorpLifecycle01',
      routing_domain_id: 'demo-v2-corp',
      correlation_method: 'FIVE_TUPLE_ONLY',
      evidence_version: '1.0',
      policy_fingerprint: POLICY_FP,
      evidence_digest: DIGEST_2,
      tuple_orientation: 'FORWARD',
      community_id_agreement: 'MISSING_ALERT',
      temporal_relation: 'WITHIN_INTERVAL',
      temporal_delta_decimal: '0',
      used_decimal_fallback: false,
      sensor_context: 'suricata-demo-01->zeek-demo-01',
      verification_status: 'unverified_incomplete',
      last_incomplete_reason: 'CANDIDATE_CAP_EXCEEDED',
      last_incomplete_at_utc: '2026-11-23T10:06:00Z',
      decided_at_utc: '2026-11-23T10:02:00Z',
    });
  }

  const corrCount = edges.filter((e) => e.type === 'CORRELATED_WITH').length;
  return {
    center_event_id: ALERT_ID_A,
    center_node_id: `alert:${ALERT_ID_A}`,
    routing_domain_id: 'demo-v2-corp',
    include_unverified: includeUnverified,
    max_correlations: 25,
    returned_correlations: corrCount,
    total_matching_correlations: options?.hasMore ? corrCount + 5 : corrCount,
    hidden_unverified_correlations: includeUnverified ? 0 : 1,
    has_more_correlations: Boolean(options?.hasMore),
    nodes,
    edges,
  };
}

function makeUnlinkedGraph(): V2AlertInvestigationGraphResponse {
  return {
    center_event_id: ALERT_ID_B,
    center_node_id: `alert:${ALERT_ID_B}`,
    routing_domain_id: 'demo-v2-corp',
    include_unverified: false,
    max_correlations: 25,
    returned_correlations: 0,
    total_matching_correlations: 0,
    hidden_unverified_correlations: 0,
    has_more_correlations: false,
    nodes: [
      {
        id: `alert:${ALERT_ID_B}`,
        type: 'AlertEvent',
        is_center: true,
        event_id: ALERT_ID_B,
        routing_domain_id: 'demo-v2-corp',
        source_type: 'suricata',
        sensor_id: 'suricata-demo-01',
        sid: 9100002,
        signature: 'SYNTHETIC Demo Ambiguous Dual Flow Probe',
        severity: 2,
        category: 'Potentially Bad Traffic',
        src_ip: '192.0.2.30',
        dst_ip: '198.51.100.40',
        src_port: 55000,
        dst_port: 8080,
        protocol: 'TCP',
        timestamp_source: '2026-11-23T10:01:05+0000',
        timestamp_epoch_decimal: '1795428065',
      },
      {
        id: 'ip:demo-v2-corp#192.0.2.30',
        type: 'IPAddress',
        is_center: false,
        scoped_id: 'demo-v2-corp#192.0.2.30',
        address: '192.0.2.30',
        routing_domain_id: 'demo-v2-corp',
      },
      {
        id: 'ip:demo-v2-corp#198.51.100.40',
        type: 'IPAddress',
        is_center: false,
        scoped_id: 'demo-v2-corp#198.51.100.40',
        address: '198.51.100.40',
        routing_domain_id: 'demo-v2-corp',
      },
    ],
    edges: [
      {
        id: `has_source:${ALERT_ID_B}|demo-v2-corp#192.0.2.30`,
        source: `alert:${ALERT_ID_B}`,
        target: 'ip:demo-v2-corp#192.0.2.30',
        type: 'HAS_SOURCE',
      },
      {
        id: `has_destination:${ALERT_ID_B}|demo-v2-corp#198.51.100.40`,
        source: `alert:${ALERT_ID_B}`,
        target: 'ip:demo-v2-corp#198.51.100.40',
        type: 'HAS_DESTINATION',
      },
    ],
  };
}

describe('Phase 4G.1 V2 Alert-Centered Investigation Graph', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('transforms nodes, verification statuses, and parallel CORRELATED_WITH edges cleanly without dropping duplicates', () => {
    const baseGraph = makeLinkedGraph({ includeUnverified: true });
    // Add duplicate node entry (must deduplicate) and duplicate parallel CORRELATED_WITH edge (must preserve)
    baseGraph.nodes.push({ ...baseGraph.nodes[0] });
    baseGraph.edges.push({
      ...baseGraph.edges[baseGraph.edges.length - 1],
      id: `corr:${ALERT_ID_A}|${FLOW_ID_2}|${DIGEST_2}|2`,
    });

    const transformed = transformV2InvestigationGraph(baseGraph);
    expect(transformed.nodesById.size).toBe(6);
    expect(transformed.edgesById.size).toBe(8);

    const corrElements = transformed.elements.filter(
      (el) => el.data.edgeType === 'CORRELATED_WITH'
    );
    expect(corrElements).toHaveLength(3);
    expect(corrElements.map((el) => el.data.label)).toEqual([
      'CORRELATED_WITH (verified)',
      'CORRELATED_WITH (incomplete)',
      'CORRELATED_WITH (incomplete)',
    ]);

    expect(formatV2BreadthfirstRootSelector('alert:abc"123')).toBe('[id = "alert:abc\\"123"]');
  });

  it('opens from Suricata Events, inspects AlertEvent, FlowObservation, CORRELATED_WITH, toggles include_unverified, handles truncation, and returns to V1', async () => {
    const alertA = makeTriageItem({ event_id: ALERT_ID_A, sid: 9100001 });
    const alertDetailA = makeAlertDetail(ALERT_ID_A, 9100001);
    const flowDetail1 = makeFlowDetail(FLOW_ID_1, 'CDemoCorpStrong01');

    globalThis.fetch = vi.fn().mockImplementation((input: string | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/alert-events?')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [alertA], total: 1, limit: 50, offset: 0 }),
        });
      }
      if (url.includes('/api/v1/alerts?')) {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              items: [
                {
                  fact_key: 'f'.repeat(64),
                  source_ip: '10.0.0.5',
                  target_ip: '10.0.0.6',
                  sid: 2001219,
                  gid: 1,
                  rev: 1,
                  message: 'Legacy V1 AlertFact Row',
                  priority: 1,
                  protocol: 'TCP',
                  src_port: 12345,
                  dst_port: 22,
                },
              ],
              total: 1,
              limit: 50,
              offset: 0,
            }),
        });
      }
      if (url.includes(`/api/v1/graph/v2/alert-events/${ALERT_ID_A}`)) {
        const includeUnverified = url.includes('include_unverified=true');
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve(
              makeLinkedGraph({ includeUnverified, hasMore: includeUnverified })
            ),
        });
      }
      if (url.includes(`/api/v1/alert-events/${ALERT_ID_A}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(alertDetailA),
        });
      }
      if (url.includes(`/api/v1/flow-observations/${FLOW_ID_1}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(flowDetail1),
        });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage />);

    // Switch to Suricata Events
    fireEvent.click(screen.getByRole('tab', { name: /Suricata Events/i }));

    await waitFor(() => {
      expect(screen.getByText('SYNTHETIC Demo Strong Match TLS Observation')).toBeInTheDocument();
    });

    // Click Investigate Graph
    fireEvent.click(screen.getByRole('button', { name: `Investigate graph for Suricata AlertEvent ${ALERT_ID_A}` }));

    const dialog = await screen.findByRole('dialog');
    expect(dialog).toBeInTheDocument();
    // Ensure no nested modals exist
    expect(screen.getAllByRole('dialog')).toHaveLength(1);

    // Center AlertEvent auto-selected and lazy AlertEvent details loaded
    await waitFor(() => {
      expect(within(dialog).getByText('Selected Suricata AlertEvent')).toBeInTheDocument();
      expect(within(dialog).getByText('8810001')).toBeInTheDocument();
      expect(within(dialog).getByText('1795428002.123456789123')).toBeInTheDocument();
    });

    // Unverified hidden banner visible while checkbox is off
    expect(within(dialog).getByText(/Unverified Links Hidden:/i)).toBeInTheDocument();

    // Select persisted CORRELATED_WITH edge via keyboard-accessible selector button
    const corrEdgeBtn = within(dialog).getByTestId(
      `v2-graph-select-edge-corr:${ALERT_ID_A}|${FLOW_ID_1}|${DIGEST_1}|1`
    );
    fireEvent.click(corrEdgeBtn);
    expect(corrEdgeBtn).toHaveAttribute('aria-pressed', 'true');

    await waitFor(() => {
      expect(within(dialog).getByText('Persisted CORRELATED_WITH Relationship')).toBeInTheDocument();
      expect(within(dialog).getByText('0.000000000123')).toBeInTheDocument();
      expect(within(dialog).getByText(DIGEST_1)).toBeInTheDocument();
      expect(within(dialog).getByText('Verified')).toBeInTheDocument();
    });

    // Select FlowObservation node -> lazy Zeek details loaded
    const flowNodeBtn = within(dialog).getByTestId(`v2-graph-select-node-flow:${FLOW_ID_1}`);
    fireEvent.click(flowNodeBtn);
    await waitFor(() => {
      expect(within(dialog).getByText('Selected Zeek FlowObservation')).toBeInTheDocument();
      expect(within(dialog).getByText('CDemoCorpStrong01')).toBeInTheDocument();
      expect(within(dialog).getByText('2400')).toBeInTheDocument();
    });

    // Toggle "Include unverified correlations" -> refetches with include_unverified=true and shows unverified_incomplete edge + truncation notice
    const checkbox = within(dialog).getByLabelText(/Include unverified correlations/i);
    fireEvent.click(checkbox);

    await waitFor(() => {
      expect(within(dialog).getByText(/Bounded Correlation Truncation:/i)).toBeInTheDocument();
    });

    const incompleteEdgeBtn = within(dialog).getByTestId(
      `v2-graph-select-edge-corr:${ALERT_ID_A}|${FLOW_ID_2}|${DIGEST_2}|1`
    );
    fireEvent.click(incompleteEdgeBtn);
    await waitFor(() => {
      expect(
        within(dialog).getByText('Previously Verified — Current Check Incomplete')
      ).toBeInTheDocument();
      expect(within(dialog).getByText('CANDIDATE_CAP_EXCEEDED')).toBeInTheDocument();
    });

    // Close modal via Escape key (keyboard accessibility) and return to V1 Legacy Alert Facts
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('tab', { name: /Legacy Alert Facts/i }));
    await waitFor(() => {
      expect(screen.getByText('Legacy V1 AlertFact Row')).toBeInTheDocument();
    });
  });

  it('handles unlinked AlertEvent truthfully without fabricating correlations, and supports error + retry recovery', async () => {
    const alertB = makeTriageItem({
      event_id: ALERT_ID_B,
      sid: 9100002,
      signature: 'SYNTHETIC Demo Ambiguous Dual Flow Probe',
      has_persisted_correlation: false,
    });
    const alertDetailB = makeAlertDetail(ALERT_ID_B, 9100002);
    let failFirstGraphCall = true;

    globalThis.fetch = vi.fn().mockImplementation((input: string | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/alert-events?')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [alertB], total: 1, limit: 50, offset: 0 }),
        });
      }
      if (url.includes(`/api/v1/graph/v2/alert-events/${ALERT_ID_B}`)) {
        if (failFirstGraphCall) {
          failFirstGraphCall = false;
          return Promise.resolve({
            ok: false,
            status: 503,
            statusText: 'Service Unavailable',
            json: () => Promise.resolve({ detail: 'Database service unavailable' }),
          });
        }
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(makeUnlinkedGraph()),
        });
      }
      if (url.includes(`/api/v1/alert-events/${ALERT_ID_B}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(alertDetailB),
        });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage />);
    fireEvent.click(screen.getByRole('tab', { name: /Suricata Events/i }));

    await waitFor(() => {
      expect(screen.getByText('SYNTHETIC Demo Ambiguous Dual Flow Probe')).toBeInTheDocument();
    });

    fireEvent.click(
      screen.getByRole('button', { name: `Investigate graph for Suricata AlertEvent ${ALERT_ID_B}` })
    );

    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(
        within(dialog).getByText('Database Service Temporarily Unavailable (HTTP 503)')
      ).toBeInTheDocument();
    });

    // Retry recovers cleanly and shows neutral unlinked message without forbidden words
    fireEvent.click(within(dialog).getByRole('button', { name: /Retry/i }));

    const unlinkedBanner = await within(dialog).findByTestId('v2-graph-unlinked-banner');
    expect(unlinkedBanner).toHaveTextContent('No persisted correlation link is recorded.');
    expect(within(dialog).getByTestId('v2-canvas-summary')).toHaveTextContent('3 nodes / 2 edges');
    const elementsRegion = within(dialog).getByRole('region', {
      name: /Graph nodes and persisted relationships/i,
    });
    expect(within(elementsRegion).queryByText(/FlowObservation/i)).not.toBeInTheDocument();
    expect(within(elementsRegion).queryByText(/CORRELATED_WITH/i)).not.toBeInTheDocument();
    const dialogText = dialog.textContent ?? '';
    for (const forbidden of ['REJECTED', 'AMBIGUOUS', 'INSUFFICIENT', 'UNEVALUATED', 'BENIGN']) {
      expect(dialogText).not.toContain(forbidden);
    }
  });

  it('prevents stale FlowObservation responses from overwriting newer node selection during rapid switching', async () => {
    const alertA = makeTriageItem({ event_id: ALERT_ID_A, sid: 9100001 });
    const alertDetailA = makeAlertDetail(ALERT_ID_A, 9100001);
    const flowDetail1 = makeFlowDetail(FLOW_ID_1, 'CDemoSlowFirst01');
    const flowDetail2 = makeFlowDetail(FLOW_ID_2, 'CDemoFastSecond02');

    let resolveSlowFlow!: (value: unknown) => void;
    const slowFlowPromise = new Promise((resolve) => {
      resolveSlowFlow = resolve;
    });

    globalThis.fetch = vi.fn().mockImplementation((input: string | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/alert-events?')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [alertA], total: 1, limit: 50, offset: 0 }),
        });
      }
      if (url.includes(`/api/v1/graph/v2/alert-events/${ALERT_ID_A}`)) {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve(
              makeLinkedGraph({ includeUnverified: true, includeSecondFlow: true })
            ),
        });
      }
      if (url.includes(`/api/v1/alert-events/${ALERT_ID_A}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(alertDetailA),
        });
      }
      if (url.includes(`/api/v1/flow-observations/${FLOW_ID_1}`)) {
        // Deliberately ignores AbortSignal to verify monotonic request ID guard too
        return slowFlowPromise;
      }
      if (url.includes(`/api/v1/flow-observations/${FLOW_ID_2}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(flowDetail2),
        });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage />);
    fireEvent.click(screen.getByRole('tab', { name: /Suricata Events/i }));
    await waitFor(() => {
      expect(screen.getByText('SYNTHETIC Demo Strong Match TLS Observation')).toBeInTheDocument();
    });

    fireEvent.click(
      screen.getByRole('button', { name: `Investigate graph for Suricata AlertEvent ${ALERT_ID_A}` })
    );

    const dialog = await screen.findByRole('dialog');
    const flow1Btn = await within(dialog).findByTestId(`v2-graph-select-node-flow:${FLOW_ID_1}`);
    const flow2Btn = await within(dialog).findByTestId(`v2-graph-select-node-flow:${FLOW_ID_2}`);

    // Rapidly click Flow 1 then Flow 2 before Flow 1 resolves
    fireEvent.click(flow1Btn);
    fireEvent.click(flow2Btn);

    await waitFor(() => {
      expect(within(dialog).getByText('CDemoFastSecond02')).toBeInTheDocument();
    });

    // Now resolve the delayed Flow 1 request — must NOT clobber Flow 2
    resolveSlowFlow({
      ok: true,
      json: () => Promise.resolve(flowDetail1),
    });

    await new Promise((r) => setTimeout(r, 20));
    expect(within(dialog).getByText('CDemoFastSecond02')).toBeInTheDocument();
    expect(within(dialog).queryByText('CDemoSlowFirst01')).not.toBeInTheDocument();
  });

  it('prevents stale Graph A response from appearing in Graph B after close/reopen, and ignores old graph error after newer toggle success', async () => {
    const alertA = makeTriageItem({ event_id: ALERT_ID_A, sid: 9100001 });
    const alertB = makeTriageItem({
      event_id: ALERT_ID_B,
      sid: 9100002,
      signature: 'SYNTHETIC Demo Ambiguous Dual Flow Probe',
      has_persisted_correlation: false,
    });
    const alertDetailB = makeAlertDetail(ALERT_ID_B, 9100002);

    let resolveSlowGraphA!: (value: unknown) => void;
    const slowGraphAPromise = new Promise((resolve) => {
      resolveSlowGraphA = resolve;
    });

    let rejectSlowUnverifiedFalse!: (reason?: unknown) => void;
    let graphBCallCount = 0;

    globalThis.fetch = vi.fn().mockImplementation((input: string | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/alert-events?')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [alertA, alertB], total: 2, limit: 50, offset: 0 }),
        });
      }
      if (url.includes(`/api/v1/graph/v2/alert-events/${ALERT_ID_A}`)) {
        // Deliberately ignores AbortSignal to verify unmount + request ID guard
        return slowGraphAPromise;
      }
      if (url.includes(`/api/v1/graph/v2/alert-events/${ALERT_ID_B}`)) {
        graphBCallCount += 1;
        if (url.includes('include_unverified=true')) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ ...makeUnlinkedGraph(), include_unverified: true }),
          });
        }
        if (graphBCallCount === 1) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve(makeUnlinkedGraph()),
          });
        }
        // Third call (toggled back to false) hangs and rejects late after a newer true call succeeds
        return new Promise((_, reject) => {
          rejectSlowUnverifiedFalse = reject;
        });
      }
      if (url.includes(`/api/v1/alert-events/${ALERT_ID_B}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(alertDetailB),
        });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage />);
    fireEvent.click(screen.getByRole('tab', { name: /Suricata Events/i }));
    await waitFor(() => {
      expect(screen.getByText('SYNTHETIC Demo Strong Match TLS Observation')).toBeInTheDocument();
    });

    // A -> start slow Graph A -> close -> open Graph B
    const graphBtnA = screen.getByRole('button', {
      name: `Investigate graph for Suricata AlertEvent ${ALERT_ID_A}`,
    });
    const graphBtnB = screen.getByRole('button', {
      name: `Investigate graph for Suricata AlertEvent ${ALERT_ID_B}`,
    });
    graphBtnA.focus();
    fireEvent.click(graphBtnA);
    await screen.findByRole('dialog');
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(document.activeElement).toBe(graphBtnA);

    fireEvent.click(graphBtnB);
    const dialogB = await screen.findByRole('dialog');
    await within(dialogB).findByTestId('v2-graph-unlinked-banner');

    // Late Graph A resolves while Graph B is open -> must NOT replace Graph B
    resolveSlowGraphA({
      ok: true,
      json: () => Promise.resolve(makeLinkedGraph()),
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(within(dialogB).getByTestId(`v2-graph-select-node-alert:${ALERT_ID_B}`)).toBeInTheDocument();
    expect(
      within(dialogB).queryByTestId(`v2-graph-select-node-alert:${ALERT_ID_A}`)
    ).not.toBeInTheDocument();

    // Rapid includeUnverified toggle: true -> false (slow/fails) -> true (fast/succeeds)
    const checkbox = within(dialogB).getByLabelText(/Include unverified correlations/i);
    fireEvent.click(checkbox);
    await within(dialogB).findByTestId('v2-graph-unlinked-banner');
    fireEvent.click(checkbox); // false (slow call that will reject late)
    fireEvent.click(checkbox); // true (fast success)
    await within(dialogB).findByTestId('v2-graph-unlinked-banner');

    rejectSlowUnverifiedFalse(new Error('stale network failure'));
    await new Promise((r) => setTimeout(r, 20));
    expect(within(dialogB).getByTestId('v2-graph-unlinked-banner')).toBeInTheDocument();
    expect(within(dialogB).queryByText(/Unexpected Error/i)).not.toBeInTheDocument();
  });

  it('handles malformed investigation graph API payload safely with retry recovery instead of crashing', async () => {
    const alertA = makeTriageItem({ event_id: ALERT_ID_A, sid: 9100001 });
    const alertDetailA = makeAlertDetail(ALERT_ID_A, 9100001);
    let returnMalformed = true;

    globalThis.fetch = vi.fn().mockImplementation((input: string | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/alert-events?')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [alertA], total: 1, limit: 50, offset: 0 }),
        });
      }
      if (url.includes(`/api/v1/graph/v2/alert-events/${ALERT_ID_A}`)) {
        if (returnMalformed) {
          returnMalformed = false;
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                center_event_id: ALERT_ID_A,
                nodes: null,
                returned_correlations: 'not-an-integer',
              }),
          });
        }
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(makeLinkedGraph()),
        });
      }
      if (url.includes(`/api/v1/alert-events/${ALERT_ID_A}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(alertDetailA),
        });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage />);
    fireEvent.click(screen.getByRole('tab', { name: /Suricata Events/i }));
    await waitFor(() => {
      expect(screen.getByText('SYNTHETIC Demo Strong Match TLS Observation')).toBeInTheDocument();
    });

    fireEvent.click(
      screen.getByRole('button', { name: `Investigate graph for Suricata AlertEvent ${ALERT_ID_A}` })
    );
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog).getByText('Malformed Investigation Graph Payload')).toBeInTheDocument();
    });

    fireEvent.click(within(dialog).getByRole('button', { name: /Retry/i }));
    await waitFor(() => {
      expect(within(dialog).getByText('Selected Suricata AlertEvent')).toBeInTheDocument();
    });
  });

  it('renders IPAddress, AlertDefinition, structural edges, unknown correlation status, 50-correlation transform, and lossless safe-int boundaries', async () => {
    // 1. Transform 50 correlated flows cleanly without dropping nodes or edges
    const fiftyGraph = makeLinkedGraph();
    fiftyGraph.max_correlations = 50;
    fiftyGraph.returned_correlations = 50;
    fiftyGraph.total_matching_correlations = 50;
    fiftyGraph.hidden_unverified_correlations = 0;
    fiftyGraph.has_more_correlations = false;
    fiftyGraph.nodes = fiftyGraph.nodes.slice(0, 4); // Alert + 2 IPs + Rule
    fiftyGraph.edges = fiftyGraph.edges.slice(0, 3); // HAS_SOURCE, HAS_DESTINATION, TRIGGERED_RULE
    for (let i = 1; i <= 50; i += 1) {
      const obsId = i.toString(16).padStart(64, '0');
      fiftyGraph.nodes.push({
        id: `flow:${obsId}`,
        type: 'FlowObservation',
        is_center: false,
        observation_id: obsId,
        zeek_uid: `CZ50_${i}`,
        routing_domain_id: 'demo-v2-corp',
        source_type: 'zeek',
        sensor_id: 'zeek-demo-01',
        src_ip: '192.0.2.10',
        dst_ip: '198.51.100.20',
        src_port: 40000 + i,
        dst_port: 443,
        protocol: 'tcp',
        service: 'ssl',
        conn_state: 'SF',
        start_ts: `${1795428000 + i}.0`,
        start_epoch_decimal: `${1795428000 + i}`,
        duration_decimal: '1',
      });
      fiftyGraph.edges.push({
        id: `has_originator:${obsId}|demo-v2-corp#192.0.2.10`,
        source: `flow:${obsId}`,
        target: 'ip:demo-v2-corp#192.0.2.10',
        type: 'HAS_ORIGINATOR',
      });
      fiftyGraph.edges.push({
        id: `has_responder:${obsId}|demo-v2-corp#198.51.100.20`,
        source: `flow:${obsId}`,
        target: 'ip:demo-v2-corp#198.51.100.20',
        type: 'HAS_RESPONDER',
      });
      fiftyGraph.edges.push({
        id: `corr:${ALERT_ID_A}|${obsId}|none|1`,
        source: `alert:${ALERT_ID_A}`,
        target: `flow:${obsId}`,
        type: 'CORRELATED_WITH',
        event_id: ALERT_ID_A,
        observation_id: obsId,
        zeek_uid: `CZ50_${i}`,
        routing_domain_id: 'demo-v2-corp',
        correlation_method: 'FIVE_TUPLE',
        evidence_version: '1.0',
        policy_fingerprint: POLICY_FP,
        evidence_digest: null,
        tuple_orientation: 'FORWARD',
        community_id_agreement: 'MATCH',
        temporal_relation: 'WITHIN_INTERVAL',
        temporal_delta_decimal: '0',
        used_decimal_fallback: false,
        sensor_context: 's->z',
        verification_status: 'verified',
        last_incomplete_reason: null,
        last_incomplete_at_utc: null,
        decided_at_utc: '2026-11-23T10:01:00Z',
      });
    }
    const transformed50 = transformV2InvestigationGraph(fiftyGraph);
    expect(transformed50.nodesById.size).toBe(54);
    expect(transformed50.edgesById.size).toBe(153);

    // 2. Render modal with safe-int boundary values and inspect IPAddress, AlertDefinition, structural edge, and unknown status edge
    const alertA = makeTriageItem({ event_id: ALERT_ID_A, sid: 9007199254740991 });
    const alertDetailA = makeAlertDetail(ALERT_ID_A, 9007199254740991);
    const boundaryGraph = makeLinkedGraph({ includeUnverified: false, hasMore: true });
    boundaryGraph.max_correlations = 1;
    boundaryGraph.returned_correlations = 1;
    boundaryGraph.total_matching_correlations = '9223372036854775807';
    boundaryGraph.hidden_unverified_correlations = '9007199254740993';
    if (boundaryGraph.nodes[0].type === 'AlertEvent') {
      boundaryGraph.nodes[0].sid = 9007199254740991;
      boundaryGraph.nodes[0].severity = '9007199254740992';
    }
    if (boundaryGraph.nodes[3].type === 'AlertDefinition') {
      boundaryGraph.nodes[3].sid = 9007199254740991;
      boundaryGraph.nodes[3].gid = '9007199254740992';
    }
    const unknownCorrEdge = boundaryGraph.edges[boundaryGraph.edges.length - 1];
    if (unknownCorrEdge.type === 'CORRELATED_WITH') {
      (unknownCorrEdge as { verification_status: string }).verification_status = 'corrupt_unknown';
    }

    globalThis.fetch = vi.fn().mockImplementation((input: string | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/alert-events?')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ items: [alertA], total: 1, limit: 50, offset: 0 }),
        });
      }
      if (url.includes(`/api/v1/graph/v2/alert-events/${ALERT_ID_A}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(boundaryGraph),
        });
      }
      if (url.includes(`/api/v1/alert-events/${ALERT_ID_A}`)) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve(alertDetailA),
        });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
    }) as unknown as typeof fetch;

    render(<AlertExplorerPage />);
    fireEvent.click(screen.getByRole('tab', { name: /Suricata Events/i }));
    await waitFor(() => {
      expect(screen.getByText('SYNTHETIC Demo Strong Match TLS Observation')).toBeInTheDocument();
    });

    fireEvent.click(
      screen.getByRole('button', { name: `Investigate graph for Suricata AlertEvent ${ALERT_ID_A}` })
    );
    const dialog = await screen.findByRole('dialog');

    // Exact boundary integers displayed verbatim (no float rounding)
    await waitFor(() => {
      expect(within(dialog).getByText('9223372036854775807')).toBeInTheDocument();
      expect(within(dialog).getByText('9007199254740993')).toBeInTheDocument();
    });

    // Inspect AlertDefinition node (shows exact 9007199254740991 SID and 9007199254740992 GID)
    fireEvent.click(
      within(dialog).getByTestId('v2-graph-select-node-rule:suricata:demo-v2-rules:1:9100001')
    );
    expect(within(dialog).getByText('Persisted AlertDefinition Context')).toBeInTheDocument();
    expect(within(dialog).getByText('9007199254740991')).toBeInTheDocument();
    expect(within(dialog).getByText('9007199254740992')).toBeInTheDocument();

    // Inspect IPAddress node (factual scoped endpoint, no attacker/victim claims)
    fireEvent.click(within(dialog).getByTestId('v2-graph-select-node-ip:demo-v2-corp#192.0.2.10'));
    expect(within(dialog).getByText('Scoped IPAddress Endpoint')).toBeInTheDocument();
    expect(within(dialog).getByText('demo-v2-corp#192.0.2.10')).toBeInTheDocument();

    // Inspect structural HAS_SOURCE edge (source -> target direction clearly labeled)
    const hasSourceBtn = within(dialog).getByTestId(
      `v2-graph-select-edge-has_source:${ALERT_ID_A}|demo-v2-corp#192.0.2.10`
    );
    expect(hasSourceBtn.textContent).toContain('HAS_SOURCE');
    expect(hasSourceBtn.textContent).toContain('alert:');
    fireEvent.click(hasSourceBtn);
    expect(within(dialog).getByText('Persisted Structural Relationship')).toBeInTheDocument();
    expect(within(dialog).getByText(`alert:${ALERT_ID_A}`)).toBeInTheDocument();

    // Inspect unknown-status CORRELATED_WITH edge (never presented as verified)
    fireEvent.click(
      within(dialog).getByTestId(`v2-graph-select-edge-corr:${ALERT_ID_A}|${FLOW_ID_1}|${DIGEST_1}|1`)
    );
    expect(within(dialog).getByText('Unknown Verification Status')).toBeInTheDocument();
    expect(within(dialog).getByText(/Unrecognized Verification Status:/i)).toBeInTheDocument();
  });
});
