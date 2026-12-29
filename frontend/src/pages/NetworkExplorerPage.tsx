import React, { useEffect, useState, useCallback, useRef } from 'react';
import { ApiError, isAbortError, type AmbiguousEndpoint } from '../api/client';
import { getNeighborhood } from '../api/graph';
import { listIPs } from '../api/network';
import type { GraphNeighborhoodResponse, IPAddressResponse } from '../api/types';
import { formatCompactReadError } from '../utils/apiErrorHelpers';
import { CytoscapeCanvas } from '../components/graph/CytoscapeCanvas';
import type { LayoutName, CytoscapeCanvasHandle } from '../components/graph/CytoscapeCanvas';
import { getCenterNodeId, type CytoscapeEdgeData } from '../components/graph/transformGraphData';
import { DomainChoice } from '../components/common/DomainChoice';
import { identityFromNodeId, toIdentity, type IPIdentity } from '../utils/ipIdentity';
import type { NavigationContext } from '../App';
import { GraphControls } from '../components/graph/GraphControls';
import { GraphLegend } from '../components/graph/GraphLegend';
import { SlideDrawer } from '../components/layout/SlideDrawer';
import { IPDetailPanel } from '../components/network/IPDetailPanel';
import { Layer2DetailPanel } from '../components/network/Layer2DetailPanel';
import { CommunicationEdgePanel } from '../components/network/CommunicationEdgePanel';
import { Skeleton } from '../components/common/Skeleton';
import type { ActiveView } from '../components/layout/Header';

interface NetworkExplorerPageProps {
  initialCenterIp?: string | null;
  initialCenterIdentity?: IPIdentity | null;
  onNavigate?: (view: ActiveView, context?: NavigationContext) => void;
}

export const NetworkExplorerPage: React.FC<NetworkExplorerPageProps> = ({
  initialCenterIp,
  initialCenterIdentity,
  onNavigate,
}) => {
  const canvasRef = useRef<CytoscapeCanvasHandle>(null);
  const [center, setCenter] = useState<IPIdentity>(
    () => initialCenterIdentity ?? { address: initialCenterIp || '192.168.1.100' }
  );
  const centerInput = center.address;
  const [ambiguity, setAmbiguity] = useState<AmbiguousEndpoint | null>(null);
  const [depth, setDepth] = useState<1 | 2>(1);
  const [maxNodes, setMaxNodes] = useState<number>(50);
  const [layoutName, setLayoutName] = useState<LayoutName>('cose');

  // Graph state
  const [graphData, setGraphData] = useState<GraphNeighborhoodResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Selected node state
  const [selectedNode, setSelectedNode] = useState<{
    id: string;
    type: 'IPAddress' | 'Layer2Identifier';
    value: string;
  } | null>(null);

  // Selected edge state
  const [selectedEdge, setSelectedEdge] = useState<CytoscapeEdgeData | null>(null);

  // Stable selection callbacks to avoid unintended Cytoscape canvas destruction on state updates
  const handleNodeSelect = useCallback((node: {
    id: string;
    type: 'IPAddress' | 'Layer2Identifier';
    value: string;
  } | null) => {
    setSelectedNode(node);
    if (node) setSelectedEdge(null);
  }, []);

  const handleEdgeSelect = useCallback((edge: CytoscapeEdgeData | null) => {
    setSelectedEdge(edge);
    if (edge) setSelectedNode(null);
  }, []);

  // Observed IP quick-pick list with pagination support
  const [ipList, setIpList] = useState<IPAddressResponse[]>([]);
  const [ipOffset, setIpOffset] = useState<number>(0);
  const [ipTotal, setIpTotal] = useState<number>(0);
  const IP_PAGE_SIZE = 50;

  const isMountedRef = useRef<boolean>(true);
  const graphReqIdRef = useRef<number>(0);
  const graphControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      graphReqIdRef.current += 1;
      graphControllerRef.current?.abort();
      graphControllerRef.current = null;
    };
  }, []);

  // Fetch observed IPs when offset changes
  useEffect(() => {
    const controller = new AbortController();
    listIPs(IP_PAGE_SIZE, ipOffset, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted && isMountedRef.current) {
          setIpList(res.items);
          setIpTotal(res.total);
        }
      })
      .catch(() => {
        // Fallback gracefully
      });
    return () => {
      controller.abort();
    };
  }, [ipOffset]);

  // Execute graph query (AbortController + request-ID guarded against stale responses/timeouts)
  const handleFetchGraph = useCallback((requested: IPIdentity) => {
    const trimmed = requested.address.trim();
    if (!trimmed) return;

    graphControllerRef.current?.abort();
    const controller = new AbortController();
    graphControllerRef.current = controller;
    const reqId = ++graphReqIdRef.current;

    setLoading(true);
    setError(null);
    setAmbiguity(null);
    setSelectedNode(null);
    setSelectedEdge(null);

    getNeighborhood(trimmed, depth, maxNodes, controller.signal, requested.domain)
      .then((data) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          reqId !== graphReqIdRef.current
        ) {
          return;
        }
        setGraphData(data);
        const centerNode = data.nodes.find((n) => n.id === getCenterNodeId(data));
        setCenter(
          toIdentity(
            data.center,
            centerNode?.routing_domain_id ?? requested.domain,
            centerNode?.scoped_id ?? requested.scopedId
          )
        );
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          reqId !== graphReqIdRef.current ||
          isAbortError(err)
        ) {
          return;
        }
        setError(formatCompactReadError(err, 'Failed to query graph neighborhood'));
        setAmbiguity(err instanceof ApiError ? err.ambiguousEndpoint ?? null : null);
        setGraphData(null);
        setLoading(false);
      });
  }, [depth, maxNodes]);

  // Query on mount or when initialCenterIp changes
  useEffect(() => {
    const requested =
      initialCenterIdentity ?? (initialCenterIp ? { address: initialCenterIp } : center);
    if (requested.address) {
      setCenter(requested);
      handleFetchGraph(requested);
    }
  }, [initialCenterIp, initialCenterIdentity]); // eslint-disable-line react-hooks/exhaustive-deps

  // An edited address supersedes the query in flight and the domains offered for the old one.
  const handleAddressEdit = (address: string) => {
    graphReqIdRef.current += 1;
    graphControllerRef.current?.abort();
    setLoading(false);
    setAmbiguity(null);
    setCenter({ address });
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    handleFetchGraph(center);
  };

  const handleReCenter = (address: string, identity?: IPIdentity) => {
    const next = identity ?? { address };
    setCenter(next);
    handleFetchGraph(next);
  };

  const identityForNodeId = (nodeId: string): IPIdentity => {
    const node = graphData?.nodes.find((n) => n.id === nodeId);
    return node
      ? toIdentity(node.value, node.routing_domain_id, node.scoped_id)
      : identityFromNodeId(nodeId);
  };
  const selectedIdentity =
    selectedNode?.type === 'IPAddress' ? identityForNodeId(selectedNode.id) : null;

  const ipKey = (ip: IPAddressResponse) => ip.scoped_id || ip.address;
  // Without a known domain only a domain-less entry can match: one listed page does not
  // prove that an address exists in a single domain.
  const listedMatches = ipList.filter((ip) =>
    center.scopedId
      ? ipKey(ip) === center.scopedId
      : ip.address === center.address &&
        (center.domain
          ? ip.routing_domain_id === center.domain
          : !ambiguity && !ip.routing_domain_id)
  );
  const selectedKey = listedMatches.length === 1 ? ipKey(listedMatches[0]) : '';
  const showListDomains = new Set(ipList.map((ip) => ip.routing_domain_id)).size > 1;

  const totalIpPages = Math.max(1, Math.ceil(ipTotal / IP_PAGE_SIZE));
  const currentIpPage = Math.floor(ipOffset / IP_PAGE_SIZE) + 1;

  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', position: 'relative', overflow: 'hidden' }}>
      {/* Top Controls Toolbar */}
      <div
        style={{
          padding: '0.65rem 1.5rem',
          backgroundColor: 'var(--bg-card)',
          borderBottom: '1px solid var(--border-card)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '0.75rem',
          zIndex: 10,
        }}
      >
        <form onSubmit={handleFormSubmit} style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
          {/* Manual Input */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
            <label htmlFor="center-ip-input" style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
              Center IP:
            </label>
            <input
              id="center-ip-input"
              type="text"
              value={centerInput}
              onChange={(e) => handleAddressEdit(e.target.value)}
              placeholder="e.g. 192.168.1.100"
              style={{ width: '155px', fontFamily: 'var(--font-family-mono)', fontSize: '0.825rem', padding: '0.35rem 0.6rem' }}
            />
          </div>

          {/* Quick Select from Observed IPs */}
          {ipList.length > 0 && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
              <label htmlFor="ip-select" style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                or Browse:
              </label>
              <select
                id="ip-select"
                value={selectedKey}
                onChange={(e) => {
                  const ip = ipList.find((item) => ipKey(item) === e.target.value);
                  if (ip) {
                    handleReCenter(ip.address, toIdentity(ip.address, ip.routing_domain_id, ip.scoped_id));
                  }
                }}
                style={{ fontSize: '0.78rem', maxWidth: '160px', padding: '0.35rem 0.6rem' }}
              >
                <option value="" disabled>Select observed IP</option>
                {ipList.map((ip) => (
                  <option key={ipKey(ip)} value={ipKey(ip)}>
                    {showListDomains ? `${ip.address} (${ip.routing_domain_id || 'unknown'})` : ip.address}
                  </option>
                ))}
              </select>

              {/* IP Pagination Controls when total > 50 */}
              {ipTotal > IP_PAGE_SIZE && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.2rem' }}>
                  <button
                    type="button"
                    className="btn-secondary"
                    disabled={ipOffset <= 0}
                    onClick={() => setIpOffset((prev) => Math.max(0, prev - IP_PAGE_SIZE))}
                    style={{ padding: '0.2rem 0.4rem', fontSize: '0.7rem' }}
                    title="Previous IP page"
                  >
                    ◀
                  </button>
                  <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', fontFamily: 'var(--font-family-mono)' }}>
                    {currentIpPage}/{totalIpPages}
                  </span>
                  <button
                    type="button"
                    className="btn-secondary"
                    disabled={ipOffset + IP_PAGE_SIZE >= ipTotal}
                    onClick={() => setIpOffset((prev) => prev + IP_PAGE_SIZE)}
                    style={{ padding: '0.2rem 0.4rem', fontSize: '0.7rem' }}
                    title="Next IP page"
                  >
                    ▶
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Depth Toggle */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
            <label style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>Depth:</label>
            <div style={{ display: 'flex', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border-card)', overflow: 'hidden' }}>
              <button
                type="button"
                onClick={() => setDepth(1)}
                style={{
                  padding: '0.3rem 0.65rem',
                  fontSize: '0.75rem',
                  backgroundColor: depth === 1 ? 'var(--accent-primary-dim)' : 'transparent',
                  color: depth === 1 ? 'var(--text-primary)' : 'var(--text-secondary)',
                  fontWeight: depth === 1 ? 600 : 400,
                }}
              >
                1 Hop
              </button>
              <button
                type="button"
                onClick={() => setDepth(2)}
                style={{
                  padding: '0.3rem 0.65rem',
                  fontSize: '0.75rem',
                  backgroundColor: depth === 2 ? 'var(--accent-primary-dim)' : 'transparent',
                  color: depth === 2 ? 'var(--text-primary)' : 'var(--text-secondary)',
                  fontWeight: depth === 2 ? 600 : 400,
                  borderLeft: '1px solid var(--border-subtle)',
                }}
              >
                2 Hops
              </button>
            </div>
          </div>

          {/* Max Nodes */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
            <label htmlFor="max-nodes" style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
              Max Nodes:
            </label>
            <select
              id="max-nodes"
              value={maxNodes}
              onChange={(e) => setMaxNodes(Number(e.target.value))}
              style={{ fontSize: '0.78rem', padding: '0.35rem 0.6rem' }}
            >
              <option value="25">25</option>
              <option value="50">50</option>
              <option value="100">100</option>
            </select>
          </div>

          <button type="submit" className="btn-primary" disabled={loading} style={{ fontSize: '0.78rem', padding: '0.38rem 0.85rem' }}>
            {loading ? 'Investigating...' : 'Investigate'}
          </button>
        </form>

        {/* Graph Controls Toolbar */}
        <GraphControls
          layoutName={layoutName}
          onLayoutChange={setLayoutName}
          onZoomIn={() => canvasRef.current?.zoomIn()}
          onZoomOut={() => canvasRef.current?.zoomOut()}
          onFit={() => canvasRef.current?.fit()}
          onReset={() => {
            canvasRef.current?.reset();
            if (graphData) {
              handleFetchGraph(center);
            }
          }}
        />
      </div>

      {/* Main Canvas Workspace */}
      <div style={{ flex: 1, position: 'relative', minHeight: '400px' }}>
        {loading ? (
          <div
            style={{
              position: 'absolute',
              inset: 0,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              backgroundColor: 'var(--bg-canvas)',
              zIndex: 20,
              gap: '1rem',
            }}
          >
            <div style={{ width: '200px' }}>
              <Skeleton height="8px" />
            </div>
            <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
              Querying graph neighborhood for {centerInput}...
            </span>
          </div>
        ) : error ? (
          <div
            style={{
              position: 'absolute',
              inset: 0,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              padding: '2rem',
              textAlign: 'center',
            }}
          >
            <div className="warning-banner" role="alert" style={{ maxWidth: '500px' }}>
              <strong>Neighborhood Query Error:</strong>
              <div style={{ marginTop: '0.25rem' }}>{error}</div>
            </div>
            {ambiguity && (
              <DomainChoice
                label={`Choose a routing domain for ${ambiguity.address}`}
                domains={ambiguity.domains}
                onChoose={(domain) =>
                  handleReCenter(ambiguity.address, { address: ambiguity.address, domain })
                }
              />
            )}
            <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginTop: '0.5rem' }}>
              Verify that the address is a valid IPv4/IPv6 address observed in the dataset.
            </p>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => handleFetchGraph(center)}
              style={{ marginTop: '0.75rem', fontSize: '0.8rem', padding: '0.35rem 0.75rem' }}
            >
              Retry Query
            </button>
          </div>
        ) : graphData && graphData.nodes.length > 0 ? (
          <CytoscapeCanvas
            ref={canvasRef}
            data={graphData}
            layoutName={layoutName}
            onNodeSelect={handleNodeSelect}
            onEdgeSelect={handleEdgeSelect}
            selectedNodeId={selectedNode?.id}
            selectedEdgeId={selectedEdge?.id}
          />
        ) : (
          <div
            style={{
              position: 'absolute',
              inset: 0,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: 'var(--text-muted)',
            }}
          >
            No graph data to display. Enter an IP address above to begin investigation.
          </div>
        )}

        {!loading && !error && graphData?.has_more_nodes && (
          <div
            className="warning-banner"
            role="status"
            style={{
              position: 'absolute',
              top: '0.75rem',
              left: '1rem',
              right: '1rem',
              zIndex: 10,
              fontSize: '0.8rem',
            }}
          >
            <span>
              <strong>Graph truncated:</strong> showing {graphData.nodes.length} node(s) closest to
              the center;{' '}
              {graphData.omitted_node_count
                ? `${graphData.omitted_node_count} more`
                : 'additional nodes'}{' '}
              hidden by the Max Nodes limit.
            </span>
          </div>
        )}

        {/* Floating Legend */}
        <div style={{ position: 'absolute', bottom: '1rem', left: '1rem', zIndex: 10 }}>
          <GraphLegend />
        </div>

        {/* Slide Drawer for Selected Node / Edge Details */}
        <SlideDrawer
          isOpen={selectedNode !== null || selectedEdge !== null}
          onClose={() => {
            setSelectedNode(null);
            setSelectedEdge(null);
          }}
          title={
            selectedNode
              ? selectedNode.type === 'IPAddress'
                ? 'IP Investigation'
                : 'Layer 2 Inspection'
              : 'Observed Communication Aggregate'
          }
          subtitle={
            selectedNode
              ? selectedNode.id
              : selectedEdge
              ? selectedEdge.label
                ? `${selectedEdge.type} · ${selectedEdge.label}`
                : selectedEdge.type
              : undefined
          }
        >
          {selectedNode?.type === 'IPAddress' && (
            <IPDetailPanel
              key={selectedNode.id}
              address={selectedNode.value}
              domain={selectedIdentity?.domain}
              scopedId={selectedIdentity?.scopedId}
              onSelectCenter={(addr, identity) => {
                setSelectedNode(null);
                handleReCenter(addr, identity);
              }}
              onSetPathSource={(addr, identity) => {
                if (onNavigate) {
                  onNavigate('path', { sourceIp: addr, sourceIdentity: identity });
                }
              }}
              onSetPathTarget={(addr, identity) => {
                if (onNavigate) {
                  onNavigate('path', { targetIp: addr, targetIdentity: identity });
                }
              }}
            />
          )}
          {selectedNode?.type === 'Layer2Identifier' && (
            <Layer2DetailPanel identifier={selectedNode.value} />
          )}
          {selectedEdge && (
            <CommunicationEdgePanel
              edge={selectedEdge}
              sourceIdentity={identityForNodeId(selectedEdge.source)}
              targetIdentity={identityForNodeId(selectedEdge.target)}
              onSelectCenter={(addr, identity) => {
                setSelectedEdge(null);
                handleReCenter(addr, identity);
              }}
              onSetPathEndpoints={(src, dst, sourceIdentity, targetIdentity) => {
                if (onNavigate) {
                  onNavigate('path', { sourceIp: src, targetIp: dst, sourceIdentity, targetIdentity });
                }
              }}
            />
          )}
        </SlideDrawer>
      </div>
    </div>
  );
};
