import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { NetworkExplorerPage } from '../pages/NetworkExplorerPage';

vi.mock('../components/graph/CytoscapeCanvas', async () => {
  const React = await import('react');
  return {
    CytoscapeCanvas: React.forwardRef(() => <div data-testid="canvas" />),
  };
});

const originalFetch = globalThis.fetch;

function serve(extra: object) {
  const graph = {
    center: '10.0.0.50',
    center_id: 'ip:10.0.0.50',
    depth: 1,
    nodes: [{ id: 'ip:10.0.0.50', type: 'IPAddress', value: '10.0.0.50' }],
    edges: [],
    ...extra,
  };
  globalThis.fetch = vi.fn().mockImplementation((url: string) =>
    Promise.resolve({
      ok: true,
      json: () =>
        Promise.resolve(url.includes('/neighborhood/') ? graph : { items: [], total: 0 }),
    })
  ) as unknown as typeof fetch;
}

describe('neighborhood truncation notice', () => {
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('announces how many nodes the limit hid', async () => {
    serve({ has_more_nodes: true, omitted_node_count: 7 });
    render(<NetworkExplorerPage initialCenterIp="10.0.0.50" />);

    const notice = await screen.findByText('Graph truncated:');
    expect(notice.closest('[role="status"]')).toHaveTextContent('7 more hidden');
  });

  it.each([
    ['missing', undefined],
    ['null', null],
    ['zero', 0],
  ])('words the notice without a number when the count is %s', async (_name, count) => {
    serve({ has_more_nodes: true, omitted_node_count: count });
    render(<NetworkExplorerPage initialCenterIp="10.0.0.50" />);

    const notice = await screen.findByText('Graph truncated:');
    expect(notice.closest('[role="status"]')).toHaveTextContent(
      'center; additional nodes hidden by the Max Nodes limit.'
    );
  });

  it.each([
    ['complete', { has_more_nodes: false, omitted_node_count: 0 }],
    ['without the truncation fields', {}],
  ])('stays silent for a response that is %s', async (_name, extra) => {
    serve(extra);
    render(<NetworkExplorerPage initialCenterIp="10.0.0.50" />);

    await screen.findByTestId('canvas');
    expect(screen.queryByText('Graph truncated:')).not.toBeInTheDocument();
  });
});
