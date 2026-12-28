/**
 * The same address observed in two routing domains, followed from selection to
 * detail, peers, graph and path through the real API client.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent, within, act } from '@testing-library/react';
import { App } from '../App';
import { transformGraphToElements } from '../components/graph/transformGraphData';
import type { GraphNeighborhoodResponse } from '../api/types';

vi.mock('../components/graph/CytoscapeCanvas', async () => {
  const React = await import('react');
  interface Props {
    data: { center_id?: string; nodes: { id: string; type: string; value: string }[] };
    onNodeSelect: (node: { id: string; type: string; value: string }) => void;
  }
  return {
    CytoscapeCanvas: React.forwardRef<unknown, Props>((props, _ref) => (
      <div data-testid="canvas" data-center={props.data.center_id}>
        {props.data.nodes.map((n) => (
          <button key={n.id} data-testid={`node-${n.id}`} onClick={() => props.onNodeSelect(n)}>
            {n.value}
          </button>
        ))}
      </div>
    )),
  };
});

const SHARED = '10.0.0.5';
const PEER = '10.0.0.9';
const originalFetch = globalThis.fetch;

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function page(items: unknown[]) {
  return json({ items, total: items.length, limit: 50, offset: 0 });
}

function node(address: string, domain: string) {
  return {
    id: `ip:${domain}#${address}`,
    type: 'IPAddress',
    value: address,
    scoped_id: `${domain}#${address}`,
    routing_domain_id: domain,
  };
}

type Intercept = (url: URL, path: string) => Promise<Response> | undefined;

function installBackend(intercept?: Intercept) {
  const requests: URL[] = [];
  globalThis.fetch = vi.fn((input: RequestInfo | URL) => {
    const url = new URL(String(input), 'http://test');
    requests.push(url);
    const path = decodeURIComponent(url.pathname);
    const intercepted = intercept?.(url, path);
    if (intercepted) return intercepted;
    const ambiguous = () =>
      json(
        {
          detail: {
            code: 'AMBIGUOUS_ENDPOINT',
            message: `Multiple IP endpoints match '${SHARED}'.`,
            address: SHARED,
            matching_domains: ['corp', 'lab'],
          },
        },
        409
      );

    if (path === '/api/v1/network/ips') {
      return Promise.resolve(
        page(['corp', 'lab'].map((d) => ({ address: SHARED, scoped_id: `${d}#${SHARED}`, routing_domain_id: d })))
      );
    }
    if (path.startsWith('/api/v1/graph/neighborhood/')) {
      const address = path.split('/').pop()!;
      const domain = url.searchParams.get('domain');
      if (address === SHARED && !domain) return Promise.resolve(ambiguous());
      const d = domain ?? 'lab';
      return Promise.resolve(
        json({
          center: address,
          center_id: `ip:${d}#${address}`,
          depth: 1,
          nodes: [node(address, d), node(address === SHARED ? PEER : SHARED, d)],
          edges: [],
        })
      );
    }
    if (path === '/api/v1/graph/path') {
      const source = url.searchParams.get('source')!;
      const target = url.searchParams.get('target')!;
      const sourceDomain = url.searchParams.get('source_domain');
      const targetDomain = url.searchParams.get('target_domain');
      if ((source === SHARED && !sourceDomain) || (target === SHARED && !targetDomain)) {
        return Promise.resolve(ambiguous());
      }
      const d = sourceDomain ?? targetDomain ?? 'lab';
      return Promise.resolve(
        json({
          source,
          target,
          hops: [source, target],
          protocols: ['TCP'],
          length: 1,
          hop_identities: [source, target].map((address) => ({
            address,
            scoped_id: `${d}#${address}`,
            routing_domain_id: d,
          })),
        })
      );
    }
    if (path.endsWith('/peers')) {
      return Promise.resolve(page([{ peer_address: PEER, direction: 'outbound', protocols: ['TCP'] }]));
    }
    if (path.startsWith('/api/v1/network/ips/')) {
      const address = path.split('/').pop()!;
      const domain = url.searchParams.get('domain');
      return Promise.resolve(
        json({
          address,
          scoped_id: `${domain}#${address}`,
          routing_domain_id: domain,
          layer2_identifiers: [],
          outbound_flows: 1,
          inbound_flows: 0,
          alerts_originated: 0,
          alerts_targeted: 0,
          traffic_metrics_mode: 'basic',
        })
      );
    }
    return Promise.resolve(json({ detail: 'Not found' }, 404));
  }) as unknown as typeof fetch;
  return requests;
}

const last = (requests: URL[], match: (path: string) => boolean) => {
  const url = requests.filter((u) => match(decodeURIComponent(u.pathname))).at(-1);
  return url ? Object.fromEntries(url.searchParams) : undefined;
};
const graphRequest = (requests: URL[]) => last(requests, (p) => p.includes('/neighborhood/'));
const pathRequest = (requests: URL[]) => last(requests, (p) => p.endsWith('/graph/path'));

const openView = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
const canvasCenter = () => screen.getByTestId('canvas').getAttribute('data-center');

describe('F06 routing-domain identity', () => {
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('carries the picked domain to graph, detail, peers, path and back', async () => {
    const requests = installBackend();
    render(<App />);
    openView('Network Explorer');

    const select = (await screen.findByLabelText('or Browse:')) as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(['', `corp#${SHARED}`, `lab#${SHARED}`]);
    fireEvent.change(select, { target: { value: `lab#${SHARED}` } });

    await waitFor(() => expect(canvasCenter()).toBe(`ip:lab#${SHARED}`));
    expect(graphRequest(requests)?.domain).toBe('lab');
    expect(select.value).toBe(`lab#${SHARED}`);

    fireEvent.click(screen.getByTestId(`node-ip:lab#${SHARED}`));
    fireEvent.click(await screen.findByRole('button', { name: 'Path From Here' }));
    expect(last(requests, (p) => p.endsWith(`/ips/${SHARED}`))?.domain).toBe('lab');
    expect(last(requests, (p) => p.endsWith('/peers'))?.domain).toBe('lab');

    fireEvent.change(screen.getByLabelText('Destination Target IP'), { target: { value: PEER } });
    openView('Find Path');
    await screen.findByText(/1 Hop from/);
    expect(pathRequest(requests)).toMatchObject({ source_domain: 'lab' });
    expect(pathRequest(requests)).not.toHaveProperty('target_domain');

    // Path Finder -> Network Explorer keeps the hop's domain.
    fireEvent.click(screen.getAllByTitle('Inspect in graph')[0]);
    await waitFor(() => expect(canvasCenter()).toBe(`ip:lab#${SHARED}`));
    expect(graphRequest(requests)?.domain).toBe('lab');
  });

  it('centers a peer in the domain of the endpoint it belongs to', async () => {
    const requests = installBackend();
    render(<App />);
    openView('Network Explorer');
    fireEvent.change(await screen.findByLabelText('or Browse:'), { target: { value: `corp#${SHARED}` } });
    fireEvent.click(await screen.findByTestId(`node-ip:corp#${SHARED}`));
    fireEvent.click(await screen.findByTitle('Center graph on peer'));
    await waitFor(() => expect(canvasCenter()).toBe(`ip:corp#${PEER}`));
    expect(graphRequest(requests)?.domain).toBe('corp');
  });

  it('offers the domains of a typed ambiguous address and picks none itself', async () => {
    const requests = installBackend();
    render(<App />);
    openView('Network Explorer');
    fireEvent.change(await screen.findByLabelText('Center IP:'), { target: { value: SHARED } });
    openView('Investigate');

    const choice = await screen.findByRole('group', { name: `Choose a routing domain for ${SHARED}` });
    expect(graphRequest(requests)).not.toHaveProperty('domain');
    fireEvent.click(within(choice).getByRole('button', { name: 'corp' }));
    await waitFor(() => expect(canvasCenter()).toBe(`ip:corp#${SHARED}`));
    expect(graphRequest(requests)?.domain).toBe('corp');
  });

  it('asks for the source and then the target domain of an ambiguous path', async () => {
    const requests = installBackend();
    render(<App />);
    openView('Path Finder');
    for (const label of ['Origin Source IP', 'Destination Target IP']) {
      fireEvent.change(screen.getByLabelText(label), { target: { value: SHARED } });
    }
    openView('Find Path');

    for (const [side, domain] of [['source', 'lab'], ['target', 'corp']]) {
      const choice = await screen.findByRole('group', {
        name: `Choose a routing domain for ${side} ${SHARED}`,
      });
      fireEvent.click(within(choice).getByRole('button', { name: domain }));
    }
    await screen.findByText(/1 Hop from/);
    expect(pathRequest(requests)).toMatchObject({ source_domain: 'lab', target_domain: 'corp' });

    // Retyping an address drops the domain that belonged to the old value.
    fireEvent.change(screen.getByLabelText('Origin Source IP'), { target: { value: PEER } });
    openView('Find Path');
    await waitFor(() => expect(pathRequest(requests)?.source).toBe(PEER));
    expect(pathRequest(requests)).not.toHaveProperty('source_domain');
  });
});

describe('graph center id', () => {
  const data = (centerId?: string): GraphNeighborhoodResponse => ({
    center: SHARED,
    center_id: centerId,
    depth: 1,
    nodes: [
      { id: `ip:lab#${SHARED}`, type: 'IPAddress', value: SHARED },
      { id: `ip:${PEER}`, type: 'IPAddress', value: PEER },
    ],
    edges: [],
  });
  const centers = (d: GraphNeighborhoodResponse) =>
    transformGraphToElements(d)
      .filter((el) => 'isCenter' in el.data && el.data.isCenter)
      .map((el) => el.data.id);

  it('marks the scoped center named by center_id', () => {
    expect(centers(data(`ip:lab#${SHARED}`))).toEqual([`ip:lab#${SHARED}`]);
  });

  it('falls back to the address when center_id is absent', () => {
    const fallback = data();
    fallback.center = PEER;
    expect(centers(fallback)).toEqual([`ip:${PEER}`]);
  });
});

/** Holds the first matching request until the test releases it with a chosen response. */
function deferred(matches: (path: string) => boolean) {
  let release: ((response: Response) => void) | undefined;
  const intercept: Intercept = (_url, path) => {
    if (release || !matches(path)) return undefined;
    return new Promise<Response>((resolve) => {
      release = resolve;
    });
  };
  const settle = async (response: Response) => {
    await act(async () => {
      release!(response);
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
  };
  return { intercept, settle, held: () => Boolean(release) };
}

const ambiguity = () =>
  json(
    {
      detail: {
        code: 'AMBIGUOUS_ENDPOINT',
        message: `Multiple IP endpoints match '${SHARED}'.`,
        address: SHARED,
        matching_domains: ['corp', 'lab'],
      },
    },
    409
  );
const staleGraph = () =>
  json({
    center: SHARED,
    center_id: `ip:corp#${SHARED}`,
    depth: 1,
    nodes: [node(SHARED, 'corp')],
    edges: [],
  });
const stalePath = () =>
  json({ source: SHARED, target: PEER, hops: [SHARED, PEER], protocols: ['TCP'], length: 1 });

const field = (label: string) => screen.getByLabelText(label) as HTMLInputElement;
const type = (label: string, value: string) =>
  fireEvent.change(field(label), { target: { value } });
const domainChoice = () => screen.queryByRole('group', { name: /Choose a routing domain/ });
const NEW = '10.0.0.77';

describe('F06-01 an edited address is never overwritten', () => {
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it.each([
    ['success', staleGraph],
    ['409', ambiguity],
  ])('Network Explorer ignores a late %s for the previous address', async (_kind, response) => {
    const request = deferred((p) => p.endsWith(`/neighborhood/${SHARED}`));
    installBackend(request.intercept);
    render(<App />);
    openView('Network Explorer');
    await screen.findByLabelText('or Browse:');
    type('Center IP:', SHARED);
    fireEvent.submit(field('Center IP:').closest('form')!);
    await waitFor(() => expect(request.held()).toBe(true));

    type('Center IP:', NEW);
    await request.settle(response());

    expect(field('Center IP:').value).toBe(NEW);
    expect(domainChoice()).not.toBeInTheDocument();
    expect(screen.queryByTestId(`node-ip:corp#${SHARED}`)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Investigate' })).not.toBeDisabled();
  });

  it('Network Explorer withdraws the domain buttons when the address is edited', async () => {
    installBackend();
    render(<App />);
    openView('Network Explorer');
    await screen.findByLabelText('or Browse:');
    type('Center IP:', SHARED);
    fireEvent.submit(field('Center IP:').closest('form')!);
    await waitFor(() => expect(domainChoice()).toBeInTheDocument());

    type('Center IP:', NEW);
    expect(domainChoice()).not.toBeInTheDocument();
  });

  const cases = ['Origin Source IP', 'Destination Target IP'].flatMap((label) => [
    [label, 'success', stalePath] as const,
    [label, '409', ambiguity] as const,
  ]);

  const searchSharedPath = () => {
    openView('Path Finder');
    type('Origin Source IP', SHARED);
    type('Destination Target IP', PEER);
    openView('Find Path');
  };

  it.each(cases)('Path Finder: edited %s survives a late %s', async (label, _kind, response) => {
    const request = deferred((p) => p.endsWith('/graph/path'));
    installBackend(request.intercept);
    render(<App />);
    searchSharedPath();
    await waitFor(() => expect(request.held()).toBe(true));

    type(label, NEW);
    await request.settle(response());

    expect(field(label).value).toBe(NEW);
    expect(domainChoice()).not.toBeInTheDocument();
    expect(screen.queryByText(/1 Hop from/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Find Path' })).not.toBeDisabled();
  });

  it.each(['Origin Source IP', 'Destination Target IP'])(
    'Path Finder withdraws the domain buttons when %s is edited',
    async (label) => {
      installBackend();
      render(<App />);
      searchSharedPath();
      await waitFor(() => expect(domainChoice()).toBeInTheDocument());

      type(label, NEW);
      expect(domainChoice()).not.toBeInTheDocument();
    }
  );
});

describe('F06-02 pagination does not preselect a domain', () => {
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('keeps Browse empty while the only listed match is one of two domains', async () => {
    installBackend((_url, path) =>
      path === '/api/v1/network/ips'
        ? Promise.resolve(
            json({
              items: [{ address: SHARED, scoped_id: `corp#${SHARED}`, routing_domain_id: 'corp' }],
              total: 51,
              limit: 50,
              offset: 0,
            })
          )
        : undefined
    );
    render(<App />);
    openView('Network Explorer');
    const select = (await screen.findByLabelText('or Browse:')) as HTMLSelectElement;
    type('Center IP:', SHARED);
    expect(select.value).toBe('');
    fireEvent.submit(field('Center IP:').closest('form')!);
    await waitFor(() => expect(domainChoice()).toBeInTheDocument());
    expect(select.value).toBe('');
  });
});

describe('F06-03 a late import success resets identities held by the views', () => {
  const originalScrollTo = window.scrollTo;
  afterEach(() => {
    globalThis.fetch = originalFetch;
    window.scrollTo = originalScrollTo;
    window.sessionStorage.clear();
  });

  async function startImport(extra?: Intercept) {
    window.scrollTo = vi.fn();
    const importRequest = deferred((p) => p === '/api/v1/import');
    const requests = installBackend((url, path) => {
      if (path === '/api/v1/import/status') {
        return Promise.resolve(
          json({ enabled: true, max_file_size_bytes: 10485760, max_file_size_mb: 10 })
        );
      }
      if (path === '/api/v1/import/validate') {
        const file = (provided: boolean) => ({
          provided,
          filename: provided ? 'traffic.tsv' : null,
          total_raw_records: provided ? 1 : null,
          valid_records: provided ? 1 : null,
          skipped_records: provided ? 0 : null,
          duplicate_records: provided ? 0 : null,
          warning_counts: {},
          sample_errors: [],
        });
        return Promise.resolve(
          json({ valid: true, can_import: true, traffic: file(true), alerts: file(false), message: 'ok' })
        );
      }
      return importRequest.intercept(url, path) ?? extra?.(url, path);
    });
    render(<App />);
    openView('Import Data');
    fireEvent.change(await screen.findByTestId('traffic-file-input'), {
      target: { files: [new File(['tsv'], 'traffic.tsv')] },
    });
    openView('Validate Files');
    fireEvent.click(await screen.findByTestId('replace-acknowledge-checkbox'));
    fireEvent.click(screen.getByRole('button', { name: /import & analyze/i }));
    await waitFor(() => expect(importRequest.held()).toBe(true));
    const succeed = () =>
      importRequest.settle(
        json({
          success: true,
          workspace_replaced: true,
          traffic_records_persisted: 1,
          alert_facts_persisted: 0,
          capabilities: {
            network_topology: true,
            ip_investigation: true,
            communication_paths: true,
            alert_facts: false,
            traffic_alert_correlations: false,
          },
          message: 'ok',
        })
      );
    return { requests, succeed };
  }

  it('clears the Network Explorer center domain and drops its pending request', async () => {
    const pending = deferred((p) => p.endsWith(`/neighborhood/${SHARED}`));
    let hold = false;
    const { requests, succeed } = await startImport((url, path) =>
      hold ? pending.intercept(url, path) : undefined
    );
    openView('Network Explorer');
    fireEvent.change(await screen.findByLabelText('or Browse:'), { target: { value: `corp#${SHARED}` } });
    await waitFor(() => expect(canvasCenter()).toBe(`ip:corp#${SHARED}`));
    hold = true;
    openView('Investigate');
    await waitFor(() => expect(pending.held()).toBe(true));

    await succeed();
    await pending.settle(staleGraph());

    expect(field('Center IP:').value).toBe('192.168.1.100');
    expect(graphRequest(requests)).not.toHaveProperty('domain');
    expect(screen.queryByTestId(`node-ip:corp#${SHARED}`)).not.toBeInTheDocument();
  });

  it('clears the Path Finder endpoints, domains and result', async () => {
    const { succeed } = await startImport();
    openView('Path Finder');
    type('Origin Source IP', SHARED);
    type('Destination Target IP', PEER);
    openView('Find Path');
    fireEvent.click(within(await screen.findByRole('group')).getByRole('button', { name: 'corp' }));
    await screen.findByText(/1 Hop from/);
    expect(screen.getByText('Routing domain: corp')).toBeInTheDocument();

    await succeed();

    expect(field('Origin Source IP').value).toBe('');
    expect(field('Destination Target IP').value).toBe('');
    expect(screen.queryByText('Routing domain: corp')).not.toBeInTheDocument();
    expect(screen.queryByText(/1 Hop from/)).not.toBeInTheDocument();
  });
});

describe('Overview endpoint ranking', () => {
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('shows which routing domain each same-address row belongs to', async () => {
    installBackend((_url, path) =>
      path === '/api/v1/network/analytics/endpoints'
        ? Promise.resolve(
            page(
              ['corp', 'lab'].map((domain) => ({
                address: SHARED,
                scoped_id: `${domain}#${SHARED}`,
                routing_domain_id: domain,
                distinct_outbound_peers: 1,
                distinct_inbound_peers: 0,
                distinct_destination_ports: 1,
                observed_bytes_sent: null,
                observed_bytes_received: null,
                traffic_metrics_mode: 'basic',
              }))
            )
          )
        : undefined
    );
    render(<App />);
    const rows = await screen.findAllByRole('button', { name: SHARED });
    expect(rows.map((b) => b.closest('td')!.textContent)).toEqual([
      `${SHARED} (corp)`,
      `${SHARED} (lab)`,
    ]);
  });
});
