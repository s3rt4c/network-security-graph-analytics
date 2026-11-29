import type { ElementDefinition } from 'cytoscape';
import type {
  V2AlertInvestigationGraphResponse,
  V2InvestigationGraphEdge,
  V2InvestigationGraphNode,
} from '../../api/types';

export interface V2TransformedInvestigationGraph {
  elements: ElementDefinition[];
  nodesById: ReadonlyMap<string, V2InvestigationGraphNode>;
  edgesById: ReadonlyMap<string, V2InvestigationGraphEdge>;
}

/**
 * Format an exact Cytoscape breadthfirst root selector escaping quotes and backslashes
 * so colons/dots inside `alert:{sha256}` IDs never trigger CSS selector parse errors.
 */
export function formatV2BreadthfirstRootSelector(centerNodeId: string): string {
  const escaped = centerNodeId.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return `[id = "${escaped}"]`;
}

/**
 * Build a concise, factual multi-line node label grounded strictly in persisted fields.
 */
export function formatV2NodeLabel(node: V2InvestigationGraphNode): string {
  switch (node.type) {
    case 'AlertEvent': {
      const protoPart = node.protocol ?? 'Alert';
      const sidText = typeof node.sid === 'string' ? node.sid : String(node.sid);
      return `Suricata Alert\n${protoPart} · SID ${sidText}`;
    }
    case 'FlowObservation': {
      const portPart = node.dst_port !== null ? `:${node.dst_port}` : '';
      const svcPart = node.service ? ` (${node.service})` : '';
      return `Zeek Flow\n${node.protocol}${portPart}${svcPart}`;
    }
    case 'IPAddress':
      return `IP\n${node.address}`;
    case 'AlertDefinition': {
      const enginePart = node.engine ?? 'rule';
      const sidText = typeof node.sid === 'string' ? node.sid : String(node.sid);
      return `${enginePart} Rule\nSID ${sidText}`;
    }
  }
}

/**
 * Build a concise, directional relationship label communicating verification status truthfully.
 */
export function formatV2EdgeLabel(edge: V2InvestigationGraphEdge): string {
  if (edge.type === 'CORRELATED_WITH') {
    if (edge.verification_status === 'verified') {
      return 'CORRELATED_WITH (verified)';
    }
    if (edge.verification_status === 'unverified_incomplete') {
      return 'CORRELATED_WITH (incomplete)';
    }
    return 'CORRELATED_WITH (unknown)';
  }
  return edge.type;
}

/**
 * Transform a strictly typed V2AlertInvestigationGraphResponse into Cytoscape elements
 * plus O(1) lookup maps keyed by stable application node/edge IDs.
 *
 * Guarantees:
 * - Deduplicates nodes safely by `node.id`.
 * - Preserves parallel `CORRELATED_WITH` edges with distinct `edge.id` values without collapsing.
 * - Drops invalid/dangling edges referencing nonexistent nodes rather than inventing nodes.
 * - Uses zero unvalidated `any`/`unknown` casts.
 */
export function transformV2InvestigationGraph(
  graph: V2AlertInvestigationGraphResponse
): V2TransformedInvestigationGraph {
  const nodesById = new Map<string, V2InvestigationGraphNode>();
  const edgesById = new Map<string, V2InvestigationGraphEdge>();
  const elements: ElementDefinition[] = [];

  for (const node of graph.nodes) {
    if (nodesById.has(node.id)) {
      continue;
    }
    nodesById.set(node.id, node);
    elements.push({
      data: {
        id: node.id,
        nodeType: node.type,
        isCenter: node.id === graph.center_node_id,
        label: formatV2NodeLabel(node),
      },
    });
  }

  for (const edge of graph.edges) {
    if (edgesById.has(edge.id)) {
      continue;
    }
    if (!nodesById.has(edge.source) || !nodesById.has(edge.target)) {
      continue;
    }
    edgesById.set(edge.id, edge);

    const verificationStatus =
      edge.type === 'CORRELATED_WITH' ? edge.verification_status : 'structural';

    elements.push({
      data: {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        edgeType: edge.type,
        verificationStatus,
        label: formatV2EdgeLabel(edge),
      },
    });
  }

  return {
    elements,
    nodesById,
    edgesById,
  };
}
