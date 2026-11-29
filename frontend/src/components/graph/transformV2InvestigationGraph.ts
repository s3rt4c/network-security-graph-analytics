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

const NON_NEG_SAFE_COUNT_RE = /^\d+$/;
const VALID_V2_NODE_TYPES = new Set([
  'AlertEvent',
  'FlowObservation',
  'IPAddress',
  'AlertDefinition',
]);
const VALID_V2_EDGE_TYPES = new Set([
  'CORRELATED_WITH',
  'HAS_SOURCE',
  'HAS_DESTINATION',
  'TRIGGERED_RULE',
  'HAS_ORIGINATOR',
  'HAS_RESPONDER',
]);

/**
 * Safely parse a backend SafeCount (non-negative safe integer or canonical decimal string)
 * to BigInt without throwing on malformed runtime inputs.
 */
export function parseSafeCountToBigInt(value: unknown): bigint | null {
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      return null;
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && NON_NEG_SAFE_COUNT_RE.test(value)) {
    try {
      return BigInt(value);
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Runtime structural guard verifying that an API payload satisfies the core
 * V2AlertInvestigationGraphResponse contract before passing it into React/Cytoscape.
 */
export function isValidV2InvestigationGraphResponse(
  value: unknown
): value is V2AlertInvestigationGraphResponse {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (
    typeof obj.center_event_id !== 'string' ||
    !obj.center_event_id.trim() ||
    typeof obj.center_node_id !== 'string' ||
    !obj.center_node_id.trim() ||
    typeof obj.routing_domain_id !== 'string' ||
    !obj.routing_domain_id.trim() ||
    typeof obj.include_unverified !== 'boolean' ||
    typeof obj.max_correlations !== 'number' ||
    !Number.isSafeInteger(obj.max_correlations) ||
    obj.max_correlations < 1 ||
    typeof obj.has_more_correlations !== 'boolean' ||
    parseSafeCountToBigInt(obj.returned_correlations) === null ||
    parseSafeCountToBigInt(obj.total_matching_correlations) === null ||
    parseSafeCountToBigInt(obj.hidden_unverified_correlations) === null ||
    !Array.isArray(obj.nodes) ||
    !Array.isArray(obj.edges)
  ) {
    return false;
  }

  for (const node of obj.nodes) {
    if (typeof node !== 'object' || node === null) {
      return false;
    }
    const n = node as Record<string, unknown>;
    if (
      typeof n.id !== 'string' ||
      !n.id.trim() ||
      typeof n.type !== 'string' ||
      !VALID_V2_NODE_TYPES.has(n.type)
    ) {
      return false;
    }
  }

  for (const edge of obj.edges) {
    if (typeof edge !== 'object' || edge === null) {
      return false;
    }
    const e = edge as Record<string, unknown>;
    if (
      typeof e.id !== 'string' ||
      !e.id.trim() ||
      typeof e.source !== 'string' ||
      !e.source.trim() ||
      typeof e.target !== 'string' ||
      !e.target.trim() ||
      typeof e.type !== 'string' ||
      !VALID_V2_EDGE_TYPES.has(e.type)
    ) {
      return false;
    }
  }

  return true;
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

  const nodes = Array.isArray(graph?.nodes) ? graph.nodes : [];
  const edges = Array.isArray(graph?.edges) ? graph.edges : [];

  for (const node of nodes) {
    if (!node || typeof node.id !== 'string' || nodesById.has(node.id)) {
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

  for (const edge of edges) {
    if (!edge || typeof edge.id !== 'string' || edgesById.has(edge.id)) {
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
