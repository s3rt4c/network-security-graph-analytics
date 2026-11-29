import type { StylesheetStyle } from 'cytoscape';

/**
 * Dedicated Cytoscape visual stylesheet for V2 alert-centered investigation graphs.
 * Keeps V1 topology stylesheet untouched and visually distinguishes AlertEvent,
 * FlowObservation, IPAddress, AlertDefinition, structural edges, verified CORRELATED_WITH,
 * and unverified_incomplete CORRELATED_WITH without color-only encoding.
 */
export const v2InvestigationGraphStylesheet: StylesheetStyle[] = [
  {
    selector: 'node',
    style: {
      'font-family': 'ui-monospace, SFMono-Regular, "JetBrains Mono", Menlo, Monaco, Consolas, monospace',
      'font-size': '10px',
      'text-valign': 'center',
      'text-halign': 'center',
      'text-wrap': 'wrap',
      'text-max-width': '135px',
      'color': '#0f172a',
      'transition-property': 'background-color, border-color, border-width, opacity',
      'transition-duration': 150,
    },
  },
  {
    selector: 'node[nodeType = "AlertEvent"]',
    style: {
      'shape': 'diamond',
      'background-color': '#ffe4e6',
      'border-color': '#be123c',
      'border-width': 2.5,
      'font-weight': 'bold',
      'width': 124,
      'height': 62,
      'padding': '8px',
      'content': 'data(label)',
      'color': '#881337',
    },
  },
  {
    selector: 'node[nodeType = "FlowObservation"]',
    style: {
      'shape': 'round-rectangle',
      'background-color': '#e0f2fe',
      'border-color': '#0369a1',
      'border-width': 2,
      'width': 132,
      'height': 48,
      'padding': '7px',
      'content': 'data(label)',
      'color': '#0c4a6e',
    },
  },
  {
    selector: 'node[nodeType = "IPAddress"]',
    style: {
      'shape': 'ellipse',
      'background-color': '#ffffff',
      'border-color': '#64748b',
      'border-width': 1.5,
      'width': 118,
      'height': 40,
      'padding': '6px',
      'content': 'data(label)',
      'color': '#1e293b',
    },
  },
  {
    selector: 'node[nodeType = "AlertDefinition"]',
    style: {
      'shape': 'hexagon',
      'background-color': '#ede9fe',
      'border-color': '#6d28d9',
      'border-width': 1.5,
      'width': 114,
      'height': 42,
      'padding': '6px',
      'content': 'data(label)',
      'color': '#4c1d95',
    },
  },
  {
    selector: 'edge',
    style: {
      'width': 1.6,
      'curve-style': 'bezier',
      'control-point-step-size': 44,
      'font-family': 'ui-monospace, SFMono-Regular, "JetBrains Mono", Menlo, Monaco, Consolas, monospace',
      'font-size': '8.5px',
      'color': '#334155',
      'text-background-color': '#ffffff',
      'text-background-opacity': 0.94,
      'text-background-padding': '2px',
      'text-background-shape': 'roundrectangle',
      'text-border-color': '#e2e8f0',
      'text-border-width': 1,
      'text-rotation': 'autorotate',
      'target-arrow-shape': 'triangle',
      'transition-property': 'line-color, target-arrow-color, opacity, width',
      'transition-duration': 150,
    },
  },
  {
    selector: 'edge[edgeType = "CORRELATED_WITH"][verificationStatus = "verified"]',
    style: {
      'width': 2.6,
      'line-color': '#059669',
      'target-arrow-color': '#059669',
      'line-style': 'solid',
      'color': '#065f46',
      'text-border-color': '#a7f3d0',
      'content': 'data(label)',
    },
  },
  {
    selector: 'edge[edgeType = "CORRELATED_WITH"][verificationStatus = "unverified_incomplete"]',
    style: {
      'width': 2.4,
      'line-color': '#d97706',
      'target-arrow-color': '#d97706',
      'line-style': 'dashed',
      'line-dash-pattern': [7, 4],
      'color': '#92400e',
      'text-border-color': '#fde68a',
      'content': 'data(label)',
    },
  },
  {
    selector:
      'edge[edgeType = "CORRELATED_WITH"][verificationStatus != "verified"][verificationStatus != "unverified_incomplete"]',
    style: {
      'width': 2.4,
      'line-color': '#be123c',
      'target-arrow-color': '#be123c',
      'line-style': 'dotted',
      'color': '#881337',
      'text-border-color': '#fecdd3',
      'content': 'data(label)',
    },
  },
  {
    selector: 'edge[edgeType != "CORRELATED_WITH"]',
    style: {
      'width': 1.4,
      'line-color': '#94a3b8',
      'target-arrow-color': '#64748b',
      'line-style': 'solid',
      'content': 'data(label)',
    },
  },
  {
    selector: 'node:selected',
    style: {
      'border-color': '#2563eb',
      'border-width': 3,
      'underlay-color': '#2563eb',
      'underlay-padding': '5px',
      'underlay-opacity': 0.16,
    },
  },
  {
    selector: 'edge:selected',
    style: {
      'line-color': '#2563eb',
      'target-arrow-color': '#2563eb',
      'width': 3,
      'color': '#1d4ed8',
    },
  },
  {
    selector: '.dimmed',
    style: {
      'opacity': 0.28,
    },
  },
  {
    selector: '.highlighted',
    style: {
      'opacity': 1,
    },
  },
];
