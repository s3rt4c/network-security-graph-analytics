import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef } from 'react';
import cytoscape from 'cytoscape';
import type { Core, EventObject } from 'cytoscape';
import type {
  V2AlertInvestigationGraphResponse,
  V2InvestigationGraphEdge,
  V2InvestigationGraphNode,
} from '../../api/types';
import {
  formatV2BreadthfirstRootSelector,
  transformV2InvestigationGraph,
} from './transformV2InvestigationGraph';
import { v2InvestigationGraphStylesheet } from './v2InvestigationGraphStyle';

export type V2GraphLayoutName = 'breadthfirst' | 'cose' | 'concentric';

export interface V2InvestigationGraphCanvasHandle {
  zoomIn: () => void;
  zoomOut: () => void;
  fit: () => void;
  reset: () => void;
}

interface V2InvestigationGraphCanvasProps {
  data: V2AlertInvestigationGraphResponse;
  layoutName: V2GraphLayoutName;
  onNodeSelect: (node: V2InvestigationGraphNode | null) => void;
  onEdgeSelect: (edge: V2InvestigationGraphEdge | null) => void;
  selectedNodeId?: string | null;
  selectedEdgeId?: string | null;
}

export const V2InvestigationGraphCanvas = forwardRef<
  V2InvestigationGraphCanvasHandle,
  V2InvestigationGraphCanvasProps
>(({ data, layoutName, onNodeSelect, onEdgeSelect, selectedNodeId, selectedEdgeId }, ref) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const onNodeSelectRef = useRef(onNodeSelect);
  const onEdgeSelectRef = useRef(onEdgeSelect);

  useEffect(() => {
    onNodeSelectRef.current = onNodeSelect;
  }, [onNodeSelect]);

  useEffect(() => {
    onEdgeSelectRef.current = onEdgeSelect;
  }, [onEdgeSelect]);

  const transformed = useMemo(() => transformV2InvestigationGraph(data), [data]);

  useImperativeHandle(ref, () => ({
    zoomIn: () => {
      const cy = cyRef.current;
      if (cy) {
        cy.zoom(cy.zoom() * 1.25);
      }
    },
    zoomOut: () => {
      const cy = cyRef.current;
      if (cy) {
        cy.zoom(cy.zoom() * 0.8);
      }
    },
    fit: () => {
      const cy = cyRef.current;
      if (cy) {
        cy.fit(undefined, 28);
      }
    },
    reset: () => {
      const cy = cyRef.current;
      if (cy) {
        cy.elements().removeClass('dimmed highlighted');
        cy.fit(undefined, 28);
      }
    },
  }));

  useEffect(() => {
    const container = containerRef.current;
    if (!container) {
      return;
    }

    let layoutOptions: cytoscape.LayoutOptions;
    if (layoutName === 'cose') {
      layoutOptions = {
        name: 'cose',
        animate: false,
        nodeRepulsion: () => 11000,
        idealEdgeLength: () => 120,
        gravity: 0.25,
      };
    } else if (layoutName === 'concentric') {
      layoutOptions = {
        name: 'concentric',
        concentric: (node: cytoscape.NodeSingular) => {
          const nt = node.data('nodeType');
          if (node.id() === data.center_node_id) return 4;
          if (nt === 'FlowObservation') return 3;
          if (nt === 'IPAddress') return 2;
          return 1;
        },
        levelWidth: () => 1,
        minNodeSpacing: 44,
        animate: false,
      };
    } else {
      layoutOptions = {
        name: 'breadthfirst',
        directed: true,
        roots: [formatV2BreadthfirstRootSelector(data.center_node_id)],
        spacingFactor: 1.35,
        animate: false,
      };
    }

    const cy = cytoscape({
      container,
      elements: transformed.elements,
      style: v2InvestigationGraphStylesheet,
      layout: layoutOptions,
      minZoom: 0.25,
      maxZoom: 3.0,
      wheelSensitivity: 0.2,
    });
    cyRef.current = cy;

    cy.on('tap', 'node', (evt: EventObject) => {
      const nodeId = String(evt.target.id());
      const resolved = transformed.nodesById.get(nodeId) ?? null;
      onNodeSelectRef.current(resolved);
      if (resolved) {
        onEdgeSelectRef.current(null);
      }
    });

    cy.on('tap', 'edge', (evt: EventObject) => {
      const edgeId = String(evt.target.id());
      const resolved = transformed.edgesById.get(edgeId) ?? null;
      onEdgeSelectRef.current(resolved);
      if (resolved) {
        onNodeSelectRef.current(null);
      }
    });

    cy.on('tap', (evt: EventObject) => {
      if (evt.target === cy) {
        onNodeSelectRef.current(null);
        onEdgeSelectRef.current(null);
      }
    });

    return () => {
      cy.destroy();
      if (cyRef.current === cy) {
        cyRef.current = null;
      }
    };
  }, [data.center_node_id, layoutName, transformed]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) {
      return;
    }

    cy.elements().unselect().removeClass('dimmed highlighted');

    if (selectedNodeId) {
      const target = cy.getElementById(selectedNodeId);
      if (target.length > 0) {
        target.select();
        const neighborhood = target.neighborhood().add(target);
        cy.elements().difference(neighborhood).addClass('dimmed');
        neighborhood.addClass('highlighted');
      }
    } else if (selectedEdgeId) {
      const target = cy.getElementById(selectedEdgeId);
      if (target.length > 0) {
        target.select();
        const connected = target.connectedNodes().add(target);
        cy.elements().difference(connected).addClass('dimmed');
        connected.addClass('highlighted');
      }
    }
  }, [selectedNodeId, selectedEdgeId, layoutName, transformed]);

  return (
    <div
      ref={containerRef}
      role="region"
      data-testid="v2-investigation-cytoscape-canvas"
      aria-label="AlertEvent V2 investigation graph canvas"
      style={{
        width: '100%',
        height: '100%',
        minHeight: '340px',
        backgroundColor: 'var(--bg-canvas)',
        borderRadius: 'var(--radius-md)',
        overflow: 'hidden',
      }}
    />
  );
});

V2InvestigationGraphCanvas.displayName = 'V2InvestigationGraphCanvas';
