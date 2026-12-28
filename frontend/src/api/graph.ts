import { request } from './client';
import type {
  GraphNeighborhoodResponse,
  PathResponse,
  V2AlertInvestigationGraphResponse,
} from './types';

export interface GetV2AlertInvestigationGraphParams {
  routing_domain_id?: string;
  include_unverified?: boolean;
  max_correlations?: number;
}

export function getV2AlertInvestigationGraph(
  eventId: string,
  params: GetV2AlertInvestigationGraphParams = {},
  signal?: AbortSignal
): Promise<V2AlertInvestigationGraphResponse> {
  return request<V2AlertInvestigationGraphResponse>(
    `/api/v1/graph/v2/alert-events/${encodeURIComponent(eventId)}`,
    { signal },
    {
      routing_domain_id: params.routing_domain_id,
      include_unverified: params.include_unverified,
      max_correlations: params.max_correlations,
    }
  );
}

export function getNeighborhood(
  address: string,
  depth: 1 | 2 = 1,
  max_nodes: number = 50,
  signal?: AbortSignal,
  domain?: string
): Promise<GraphNeighborhoodResponse> {
  return request<GraphNeighborhoodResponse>(
    `/api/v1/graph/neighborhood/${encodeURIComponent(address)}`,
    { signal },
    { depth, max_nodes, domain }
  );
}

export function getShortestPath(
  source: string,
  target: string,
  max_hops: number = 5,
  signal?: AbortSignal,
  source_domain?: string,
  target_domain?: string
): Promise<PathResponse> {
  return request<PathResponse>(
    '/api/v1/graph/path',
    { signal },
    { source, target, max_hops, source_domain, target_domain }
  );
}
