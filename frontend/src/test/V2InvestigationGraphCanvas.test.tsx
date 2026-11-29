import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import type { V2AlertInvestigationGraphResponse } from '../api/types';

interface FakeCyElement {
  id: string;
  length: number;
  selected: boolean;
  classes: Set<string>;
  select: ReturnType<typeof vi.fn>;
  unselect: ReturnType<typeof vi.fn>;
  addClass: ReturnType<typeof vi.fn>;
  removeClass: ReturnType<typeof vi.fn>;
  neighborhood: ReturnType<typeof vi.fn>;
  connectedNodes: ReturnType<typeof vi.fn>;
  add: ReturnType<typeof vi.fn>;
  difference: ReturnType<typeof vi.fn>;
}

interface FakeCyInstance {
  layoutName: string;
  destroyed: boolean;
  selectedIds: string[];
  zoomLevel: number;
  zoom: ReturnType<typeof vi.fn>;
  fit: ReturnType<typeof vi.fn>;
  destroy: ReturnType<typeof vi.fn>;
  on: ReturnType<typeof vi.fn>;
  elements: ReturnType<typeof vi.fn>;
  getElementById: ReturnType<typeof vi.fn>;
}

const createdInstances: FakeCyInstance[] = [];

vi.mock('cytoscape', () => {
  const cytoscapeMock = vi.fn((options: { layout?: { name?: string }; elements?: Array<{ data: { id: string } }> }) => {
    const knownIds = new Set((options.elements ?? []).map((el) => el.data.id));
    const selectedIds: string[] = [];

    const makeCollection = (id: string, exists: boolean): FakeCyElement => {
      const classes = new Set<string>();
      const col: FakeCyElement = {
        id,
        length: exists ? 1 : 0,
        selected: false,
        classes,
        select: vi.fn(() => {
          col.selected = true;
          if (!selectedIds.includes(id)) {
            selectedIds.push(id);
          }
          return col;
        }),
        unselect: vi.fn(() => {
          col.selected = false;
          selectedIds.length = 0;
          return col;
        }),
        addClass: vi.fn((cls: string) => {
          cls.split(/\s+/).forEach((c) => classes.add(c));
          return col;
        }),
        removeClass: vi.fn((cls: string) => {
          cls.split(/\s+/).forEach((c) => classes.delete(c));
          return col;
        }),
        neighborhood: vi.fn(() => col),
        connectedNodes: vi.fn(() => col),
        add: vi.fn(() => col),
        difference: vi.fn(() => col),
      };
      return col;
    };

    const allElements = makeCollection('__all__', true);
    let currentZoom = 1;

    const instance: FakeCyInstance = {
      layoutName: options.layout?.name ?? 'unknown',
      destroyed: false,
      selectedIds,
      zoomLevel: currentZoom,
      zoom: vi.fn((next?: number) => {
        if (typeof next === 'number') {
          currentZoom = next;
          instance.zoomLevel = next;
        }
        return currentZoom;
      }),
      fit: vi.fn(),
      destroy: vi.fn(() => {
        instance.destroyed = true;
      }),
      on: vi.fn(),
      elements: vi.fn(() => allElements),
      getElementById: vi.fn((id: string) => makeCollection(id, knownIds.has(id))),
    };
    createdInstances.push(instance);
    return instance;
  });

  return { default: cytoscapeMock };
});

import {
  V2InvestigationGraphCanvas,
  type V2InvestigationGraphCanvasHandle,
} from '../components/graph/V2InvestigationGraphCanvas';
import { v2InvestigationGraphStylesheet } from '../components/graph/v2InvestigationGraphStyle';

const SAMPLE_EVENT_ID = '1'.repeat(64);
const SAMPLE_FLOW_ID = 'a'.repeat(64);

function makeSampleGraph(): V2AlertInvestigationGraphResponse {
  return {
    center_event_id: SAMPLE_EVENT_ID,
    center_node_id: `alert:${SAMPLE_EVENT_ID}`,
    routing_domain_id: 'demo-v2-corp',
    include_unverified: false,
    max_correlations: 25,
    returned_correlations: 1,
    total_matching_correlations: 1,
    hidden_unverified_correlations: 0,
    has_more_correlations: false,
    nodes: [
      {
        id: `alert:${SAMPLE_EVENT_ID}`,
        type: 'AlertEvent',
        is_center: true,
        event_id: SAMPLE_EVENT_ID,
        routing_domain_id: 'demo-v2-corp',
        source_type: 'suricata',
        sensor_id: 'suricata-demo-01',
        sid: 9100001,
        signature: 'Test Alert',
        severity: 3,
        category: null,
        src_ip: '192.0.2.10',
        dst_ip: '198.51.100.20',
        src_port: 54321,
        dst_port: 443,
        protocol: 'TCP',
        timestamp_source: '2026-11-23T10:00:02+0000',
        timestamp_epoch_decimal: '1795428002',
      },
      {
        id: `flow:${SAMPLE_FLOW_ID}`,
        type: 'FlowObservation',
        is_center: false,
        observation_id: SAMPLE_FLOW_ID,
        zeek_uid: 'CZ01',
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
        start_ts: '1795428000.0',
        start_epoch_decimal: '1795428000',
        duration_decimal: '10',
      },
    ],
    edges: [
      {
        id: `corr:${SAMPLE_EVENT_ID}|${SAMPLE_FLOW_ID}|none|1`,
        source: `alert:${SAMPLE_EVENT_ID}`,
        target: `flow:${SAMPLE_FLOW_ID}`,
        type: 'CORRELATED_WITH',
        event_id: SAMPLE_EVENT_ID,
        observation_id: SAMPLE_FLOW_ID,
        zeek_uid: 'CZ01',
        routing_domain_id: 'demo-v2-corp',
        correlation_method: 'FIVE_TUPLE',
        evidence_version: '1.0',
        policy_fingerprint: null,
        evidence_digest: null,
        tuple_orientation: 'FORWARD',
        community_id_agreement: 'MATCH',
        temporal_relation: 'WITHIN_INTERVAL',
        temporal_delta_decimal: '0',
        used_decimal_fallback: false,
        sensor_context: null,
        verification_status: 'verified',
        last_incomplete_reason: null,
        last_incomplete_at_utc: null,
        decided_at_utc: null,
      },
    ],
  };
}

describe('V2InvestigationGraphCanvas lifecycle, accessibility, and stylesheet', () => {
  beforeEach(() => {
    createdInstances.length = 0;
  });

  it('exposes accessible region role, preserves selection across layout changes, supports zoom/fit/reset, and destroys on unmount', () => {
    const graph = makeSampleGraph();
    const ref = React.createRef<V2InvestigationGraphCanvasHandle>();
    const onNodeSelect = vi.fn();
    const onEdgeSelect = vi.fn();

    const { rerender, unmount } = render(
      <V2InvestigationGraphCanvas
        ref={ref}
        data={graph}
        layoutName="breadthfirst"
        onNodeSelect={onNodeSelect}
        onEdgeSelect={onEdgeSelect}
        selectedNodeId={`flow:${SAMPLE_FLOW_ID}`}
        selectedEdgeId={null}
      />
    );

    const canvasRegion = screen.getByRole('region', {
      name: 'AlertEvent V2 investigation graph canvas',
    });
    expect(canvasRegion).toBeInTheDocument();
    expect(createdInstances).toHaveLength(1);
    expect(createdInstances[0].layoutName).toBe('breadthfirst');
    expect(createdInstances[0].selectedIds).toEqual([`flow:${SAMPLE_FLOW_ID}`]);

    // Imperative zoom / fit / reset controls operate cleanly on live instance
    ref.current?.zoomIn();
    expect(createdInstances[0].zoomLevel).toBeCloseTo(1.25);
    ref.current?.zoomOut();
    expect(createdInstances[0].zoomLevel).toBeCloseTo(1.0);
    ref.current?.fit();
    expect(createdInstances[0].fit).toHaveBeenCalledTimes(1);
    ref.current?.reset();
    expect(createdInstances[0].fit).toHaveBeenCalledTimes(2);

    // Switching layout destroys previous instance and re-applies selectedNodeId on new instance
    rerender(
      <V2InvestigationGraphCanvas
        ref={ref}
        data={graph}
        layoutName="concentric"
        onNodeSelect={onNodeSelect}
        onEdgeSelect={onEdgeSelect}
        selectedNodeId={`flow:${SAMPLE_FLOW_ID}`}
        selectedEdgeId={null}
      />
    );

    expect(createdInstances).toHaveLength(2);
    expect(createdInstances[0].destroyed).toBe(true);
    expect(createdInstances[1].layoutName).toBe('concentric');
    expect(createdInstances[1].selectedIds).toEqual([`flow:${SAMPLE_FLOW_ID}`]);

    // Unmounting destroys the active Cytoscape instance with zero leaks
    unmount();
    expect(createdInstances[1].destroyed).toBe(true);
  });

  it('includes explicit non-color-only dotted fallback styling and label for unknown CORRELATED_WITH verificationStatus', () => {
    const unknownRule = v2InvestigationGraphStylesheet.find(
      (entry) =>
        entry.selector.includes('CORRELATED_WITH') &&
        entry.selector.includes('!= "verified"') &&
        entry.selector.includes('!= "unverified_incomplete"')
    );
    expect(unknownRule).toBeDefined();
    expect(unknownRule?.style).toMatchObject({
      'line-style': 'dotted',
      'content': 'data(label)',
    });
  });
});
