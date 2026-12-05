import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api/client';
import {
  getAlertEvent,
  getFlowObservation,
  listAlertEvents,
  listFlowObservations,
} from '../api/observations';
import type {
  AlertEventDetailResponse,
  AlertEventTriageItemResponse,
  FlowObservationDetailResponse,
  FlowObservationTriageItemResponse,
} from '../api/types';
import {
  formatSafeCount,
  parseUtcTimestampToEpochNs,
  validateNonNegativeInt64Input,
  validateUtcTimeRange,
} from '../utils/alertTriageHelpers';
import {
  describeFlowTriageListApiError,
  normalizeCommunityIdInput,
  normalizeProtocolInput,
  validateCommunityIdInput,
  validateOptionalIpInput,
  validateProtocolInput,
} from '../utils/flowTriageHelpers';

const SAMPLE_EVENT_ID = 'a'.repeat(64);
const SAMPLE_OBS_ID = 'b'.repeat(64);

function makeAlertDetail(
  overrides: Partial<AlertEventDetailResponse> = {}
): AlertEventDetailResponse {
  return {
    event_id: SAMPLE_EVENT_ID,
    alert_definition_id: 'suricata:demo-v2-rules:1:9100001',
    source_record_id: '8810001',
    log_source_id: 'corp-eve-demo-01',
    sensor_id: 'suricata-demo-01',
    ruleset_namespace: 'demo-v2-rules',
    routing_domain_id: 'demo-v2-corp',
    source_type: 'suricata',
    source_provenance: 'phase4e-corp-eve',
    engine: 'suricata',
    gid: 1,
    sid: 9100001,
    rev: 1,
    signature: 'SYNTHETIC Demo Strong Match TLS Observation',
    category: 'Not Suspicious Traffic',
    severity: 3,
    action: 'allowed',
    app_proto: 'tls',
    direction: 'to_server',
    tx_id: 0,
    pcap_cnt: 11,
    flow_id: '18446744073709551615',
    src_ip: '192.0.2.10',
    dst_ip: '198.51.100.20',
    src_scoped_id: 'demo-v2-corp#192.0.2.10',
    dst_scoped_id: 'demo-v2-corp#198.51.100.20',
    protocol: 'TCP',
    src_port: 54321,
    dst_port: 443,
    flow_key: 'c'.repeat(64),
    community_id: '1:cid==',
    timestamp_source: '2026-11-23T10:00:02.123456789123+0000',
    timestamp_epoch_decimal: '1795428002.123456789123',
    ...overrides,
  };
}

function makeFlowDetail(
  overrides: Partial<FlowObservationDetailResponse> = {}
): FlowObservationDetailResponse {
  return {
    observation_id: SAMPLE_OBS_ID,
    flow_key: 'c'.repeat(64),
    zeek_uid: 'CDemoCorpStrong01',
    routing_domain_id: 'demo-v2-corp',
    sensor_id: 'zeek-demo-01',
    source_type: 'zeek',
    source_provenance: 'phase4e-corp-zeek',
    community_id: '1:cid==',
    src_ip: '192.0.2.10',
    dst_ip: '198.51.100.20',
    src_scoped_id: 'demo-v2-corp#192.0.2.10',
    dst_scoped_id: 'demo-v2-corp#198.51.100.20',
    protocol: 'TCP',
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
    orig_pkts: 7,
    resp_pkts: 8,
    missed_bytes: 0,
    service: 'ssl',
    conn_state: 'SF',
    history: 'ShADadFf',
    local_orig: true,
    local_resp: false,
    ...overrides,
  };
}

describe('Observations Detail API Client (V2)', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('fetches AlertEvent details with path encoding, optional routing_domain_id, and AbortSignal', async () => {
    const payload = makeAlertDetail();
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve(payload),
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const controller = new AbortController();
    const res = await getAlertEvent(SAMPLE_EVENT_ID, 'corp#scope&1', controller.signal);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const parsed = new URL(url, 'http://localhost');
    expect(parsed.pathname).toBe(`/api/v1/alert-events/${SAMPLE_EVENT_ID}`);
    expect(parsed.searchParams.get('routing_domain_id')).toBe('corp#scope&1');
    expect(init.method).toBeUndefined();
    expect(init.signal).toBeInstanceOf(AbortSignal);
    expect(init.signal).not.toBe(controller.signal);
    expect(res.timestamp_epoch_decimal).toBe('1795428002.123456789123');
    expect(res.flow_id).toBe('18446744073709551615');
  });

  it('omits routing_domain_id query param when undefined and encodes path ID safely', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve(makeFlowDetail()),
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    await getFlowObservation('obs/with space');
    const [url] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/v1/flow-observations/obs%2Fwith%20space');
  });

  it('fetches FlowObservation details cleanly and forwards AbortSignal', async () => {
    const payload = makeFlowDetail();
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve(payload),
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const controller = new AbortController();
    const res = await getFlowObservation(SAMPLE_OBS_ID, 'demo-v2-corp', controller.signal);

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`/api/v1/flow-observations/${SAMPLE_OBS_ID}?routing_domain_id=demo-v2-corp`);
    expect(init.signal).toBeInstanceOf(AbortSignal);
    expect(init.signal).not.toBe(controller.signal);
    expect(res.start_epoch_decimal).toBe('1795428000.123456789');
    expect(res.orig_bytes).toBe(640);
  });

  it.each([
    [404, 'Not found'],
    [422, 'Validation failed'],
    [503, 'Database service unavailable'],
    [500, 'Internal server error'],
  ])('propagates ApiError HTTP %s without masking failures', async (statusCode, detail) => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: false,
      status: statusCode,
      statusText: 'Error',
      json: () => Promise.resolve({ detail }),
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    await expect(getAlertEvent(SAMPLE_EVENT_ID, 'demo-v2-corp')).rejects.toMatchObject({
      name: 'ApiError',
      status: statusCode,
      detail,
    });
    await expect(getFlowObservation(SAMPLE_OBS_ID, 'demo-v2-corp')).rejects.toBeInstanceOf(ApiError);
  });

  it('lists V2 Suricata AlertEvents with lossless BigInt string filters, pagination, and AbortSignal', async () => {
    const triageItem: AlertEventTriageItemResponse = {
      event_id: SAMPLE_EVENT_ID,
      routing_domain_id: 'demo-v2-corp',
      source_type: 'suricata',
      sensor_id: 'suricata-demo-01',
      sid: '9007199254740992',
      signature: 'SYNTHETIC Triage Alert',
      severity: 2,
      category: 'Potentially Bad Traffic',
      src_ip: '192.0.2.30',
      dst_ip: '198.51.100.40',
      src_port: 55000,
      dst_port: 8080,
      protocol: 'TCP',
      timestamp_source: '2026-11-23T10:01:05.123456789+0000',
      timestamp_epoch_decimal: '1795428065.123456789',
      has_persisted_correlation: false,
    };

    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: () =>
        Promise.resolve({
          items: [triageItem],
          total: '9007199254740992',
          limit: 50,
          offset: 0,
        }),
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const controller = new AbortController();
    const res = await listAlertEvents(
      {
        routing_domain_id: 'demo-v2-corp',
        severity: 2,
        sid: '9007199254740992',
        sensor_id: 'suricata-demo-01',
        start_epoch_ns: '1795428000000000001',
        end_epoch_ns: '1795428065123456789',
        limit: 50,
        offset: 0,
      },
      controller.signal
    );

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const parsed = new URL(url, 'http://localhost');
    expect(parsed.pathname).toBe('/api/v1/alert-events');
    expect(parsed.searchParams.get('routing_domain_id')).toBe('demo-v2-corp');
    expect(parsed.searchParams.get('severity')).toBe('2');
    expect(parsed.searchParams.get('sid')).toBe('9007199254740992');
    expect(parsed.searchParams.get('sensor_id')).toBe('suricata-demo-01');
    expect(parsed.searchParams.get('start_epoch_ns')).toBe('1795428000000000001');
    expect(parsed.searchParams.get('end_epoch_ns')).toBe('1795428065123456789');
    expect(parsed.searchParams.get('limit')).toBe('50');
    expect(parsed.searchParams.get('offset')).toBe('0');
    expect(init.signal).toBeInstanceOf(AbortSignal);
    expect(init.signal).not.toBe(controller.signal);
    expect(res.total).toBe('9007199254740992');
    expect(res.items[0].sid).toBe('9007199254740992');
    expect(res.items[0].has_persisted_correlation).toBe(false);
  });

  it('converts UTC ISO-8601 inputs to lossless nanosecond strings and validates int64 filters fail-closed', () => {
    expect(parseUtcTimestampToEpochNs('2026-11-23T10:00:02.123456789Z', 'Start Time').ns).toBe(
      '1795428002123456789'
    );
    expect(parseUtcTimestampToEpochNs('2026-11-23T10:00', 'Start Time').ns).toBe(
      '1795428000000000000'
    );
    expect(parseUtcTimestampToEpochNs('2026-02-30T10:00:00Z', 'Start Time').error).toBeTruthy();
    expect(parseUtcTimestampToEpochNs('2026-11-23T10:00:00+03:00', 'Start Time').error).toBeTruthy();
    expect(
      validateUtcTimeRange('2026-11-23T10:05:00Z', '2026-11-23T10:00:00Z').error
    ).toContain('must not be earlier');

    expect(validateNonNegativeInt64Input('0', 'Severity')).toBeNull();
    expect(validateNonNegativeInt64Input('9223372036854775807', 'SID')).toBeNull();
    expect(validateNonNegativeInt64Input('9223372036854775808', 'SID')).toBeTruthy();
    expect(validateNonNegativeInt64Input('-1', 'Severity')).toBeTruthy();
    expect(formatSafeCount(0)).toBe('0');
    expect(formatSafeCount(null)).toBe('Not recorded');
  });

  it('validates leap years, month-end, midnight, negative epochs, 1..9 frac precision, and exact int64 UTC boundaries', () => {
    // Leap years & non-leap centuries
    expect(parseUtcTimestampToEpochNs('2024-02-29T00:00:00Z', 'Start Time').ns).toBe(
      '1709164800000000000'
    );
    expect(parseUtcTimestampToEpochNs('2000-02-29T23:59:59.1Z', 'Start Time').ns).toBe(
      '951868799100000000'
    );
    expect(parseUtcTimestampToEpochNs('2023-02-29T00:00:00Z', 'Start Time').error).toBeTruthy();
    expect(parseUtcTimestampToEpochNs('1900-02-29T00:00:00Z', 'Start Time').error).toBeTruthy();

    // Month-end & midnight & fractional digit bounds (1..9 valid, >9 rejected)
    expect(parseUtcTimestampToEpochNs('2026-04-31T00:00:00Z', 'Start Time').error).toBeTruthy();
    expect(parseUtcTimestampToEpochNs('2026-01-31T23:59:59.123456789Z', 'Start Time').ns).toBe(
      '1769903999123456789'
    );
    expect(parseUtcTimestampToEpochNs('2026-11-23T00:00:00.5Z', 'Start Time').ns).toBe(
      '1795392000500000000'
    );
    expect(parseUtcTimestampToEpochNs('2026-11-23T10:00:00.1234567890Z', 'Start Time').error).toBeTruthy();

    // Negative Unix epochs & exact signed int64 boundaries
    expect(parseUtcTimestampToEpochNs('1970-01-01T00:00:00Z', 'Start Time').ns).toBe('0');
    expect(parseUtcTimestampToEpochNs('1969-12-31T23:59:59.123456789Z', 'Start Time').ns).toBe(
      '-876543211'
    );
    expect(parseUtcTimestampToEpochNs('1969-12-31T23:59:59.999999999Z', 'Start Time').ns).toBe('-1');
    expect(parseUtcTimestampToEpochNs('1677-09-21T00:12:43.145224192Z', 'Start Time').ns).toBe(
      '-9223372036854775808'
    );
    expect(parseUtcTimestampToEpochNs('1677-09-21T00:12:43.145224191Z', 'Start Time').error).toBeTruthy();
    expect(parseUtcTimestampToEpochNs('2262-04-11T23:47:16.854775807Z', 'End Time').ns).toBe(
      '9223372036854775807'
    );
    expect(parseUtcTimestampToEpochNs('2262-04-11T23:47:16.854775808Z', 'End Time').error).toBeTruthy();

    // Whitespace & non-UTC offsets fail closed
    expect(parseUtcTimestampToEpochNs('   ', 'Start Time').error).toBeTruthy();
    expect(parseUtcTimestampToEpochNs('2026-11-23T10:00:00-05:00', 'Start Time').error).toBeTruthy();
    expect(parseUtcTimestampToEpochNs('2026-11-23T10:00:00+00:00', 'Start Time').error).toBeTruthy();
  });

  it('lists V2 Zeek FlowObservations with lossless filters, pagination, and AbortSignal', async () => {
    const flowTriageItem: FlowObservationTriageItemResponse = {
      observation_id: SAMPLE_OBS_ID,
      routing_domain_id: 'demo-v2-corp',
      source_type: 'zeek',
      sensor_id: 'zeek-demo-01',
      zeek_uid: 'CDemoCorpOnlyFlow01',
      community_id: '1:g8RTrAfW0W5D3mT1i4M4X+Atwmw=',
      src_ip: '203.0.113.70',
      dst_ip: '203.0.113.80',
      src_port: 57000,
      dst_port: 8443,
      protocol: 'TCP',
      start_ts: '1795428180',
      start_epoch_decimal: '1795428180.000000001',
      duration_decimal: '20',
      service: 'ssl',
      conn_state: 'SF',
      has_persisted_correlation: false,
    };

    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: () =>
        Promise.resolve({
          items: [flowTriageItem],
          total: '9007199254740995',
          limit: 50,
          offset: '9007199254740992',
        }),
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const controller = new AbortController();
    const res = await listFlowObservations(
      {
        routing_domain_id: 'demo-v2-corp',
        sensor_id: 'zeek-demo-01',
        community_id: '1:g8RTrAfW0W5D3mT1i4M4X+Atwmw=',
        src_ip: '203.0.113.70',
        dst_ip: '203.0.113.80',
        protocol: 'TCP',
        start_epoch_ns: '1795428180000000000',
        end_epoch_ns: '1795428180000000001',
        limit: 50,
        offset: '9007199254740992',
      },
      controller.signal
    );

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const parsed = new URL(url, 'http://localhost');
    expect(parsed.pathname).toBe('/api/v1/flow-observations');
    expect(parsed.searchParams.get('routing_domain_id')).toBe('demo-v2-corp');
    expect(parsed.searchParams.get('sensor_id')).toBe('zeek-demo-01');
    expect(parsed.searchParams.get('community_id')).toBe('1:g8RTrAfW0W5D3mT1i4M4X+Atwmw=');
    expect(parsed.searchParams.get('src_ip')).toBe('203.0.113.70');
    expect(parsed.searchParams.get('dst_ip')).toBe('203.0.113.80');
    expect(parsed.searchParams.get('protocol')).toBe('TCP');
    expect(parsed.searchParams.get('start_epoch_ns')).toBe('1795428180000000000');
    expect(parsed.searchParams.get('end_epoch_ns')).toBe('1795428180000000001');
    expect(parsed.searchParams.get('offset')).toBe('9007199254740992');
    expect(init.signal).toBeInstanceOf(AbortSignal);
    expect(init.signal).not.toBe(controller.signal);
    expect(res.total).toBe('9007199254740995');
    expect(res.items[0].has_persisted_correlation).toBe(false);
    expect(res.items[0].start_epoch_decimal).toBe('1795428180.000000001');
  });

  it('validates IPv4/IPv6, Community ID, protocol, UTC BigInt boundaries, and FlowObservation error translation fail-closed', () => {
    for (const validIp of [
      '',
      '192.0.2.10',
      '0.0.0.0',
      '255.255.255.255',
      '::',
      '::1',
      '2001:db8::1',
      '2001:0db8:0000:0000:0000:0000:0000:0001',
      '2001:DB8::AbCd',
      '::ffff:192.0.2.1',
      '0:0:0:0:0:ffff:192.0.2.1',
      '2001:db8::192.0.2.1',
      '1:2:3:4:5::192.0.2.1',
      '1:2:3:4:5:6:192.0.2.1',
      '1:2:3:4:5:6:7::',
      '::1:2:3:4:5:6:7',
      '1:2:3:4:5:6:7:8',
      '::192.0.2.1',
    ]) {
      expect(validateOptionalIpInput(validIp, 'Source IP')).toBeNull();
    }

    for (const invalidIp of [
      '   ',
      '256.0.0.1',
      '01.02.03.04',
      '192.0.2.01',
      '192.0.2',
      '192.0.2.1.1',
      'fe80::1%eth0',
      'fe80::1%1',
      '2001:db8:::1',
      '2001::db8::1',
      '1:2:3:4:5:6::192.0.2.1',
      '1:2:3:4:5:6:7:8:9',
      '1:2:3:4:5:6:7',
      ':1:2:3:4:5:6:7',
      '1:2:3:4:5:6:7:',
      '::ffff:01.02.03.04',
      '1:2:3:4:5:6:7::1',
      '::1:2:3:4:5:6:7:8',
    ]) {
      expect(validateOptionalIpInput(invalidIp, 'Source IP')).toBeTruthy();
    }

    expect(parseUtcTimestampToEpochNs('1970-01-01T00:00:00Z', 'Start Time').ns).toBe('0');
    expect(parseUtcTimestampToEpochNs('1969-12-31T23:59:59.500Z', 'Start Time').ns).toBe('-500000000');
    expect(parseUtcTimestampToEpochNs('1677-09-21T00:12:43.145224192Z', 'Start Time').ns).toBe(
      '-9223372036854775808'
    );
    expect(parseUtcTimestampToEpochNs('1677-09-21T00:12:43.145224191Z', 'Start Time').error).toBeTruthy();
    expect(parseUtcTimestampToEpochNs('2262-04-11T23:47:16.854775807Z', 'End Time').ns).toBe(
      '9223372036854775807'
    );
    expect(parseUtcTimestampToEpochNs('2262-04-11T23:47:16.854775808Z', 'End Time').error).toBeTruthy();
    expect(parseUtcTimestampToEpochNs('2026-02-29T00:00:00Z', 'Start Time').error).toBeTruthy();
    expect(parseUtcTimestampToEpochNs('2024-02-29T00:00:00Z', 'Start Time').ns).toBe(
      '1709164800000000000'
    );

    expect(validateCommunityIdInput('   ')).toBeTruthy();
    expect(normalizeCommunityIdInput('  1:AbC==  ')).toBe('1:AbC==');
    expect(validateProtocolInput('   ')).toBeTruthy();
    expect(normalizeProtocolInput('  tcp  ')).toBe('TCP');

    expect(describeFlowTriageListApiError(new ApiError(503, 'down'), {}).status).toBe(503);
    expect(describeFlowTriageListApiError(new ApiError(422, 'bad ip'), {}).canRetry).toBe(false);
  });

  it('propagates caller AbortSignal cancellation and isolates caller signal on internal timeout across all observation wrappers', async () => {
    vi.useFakeTimers();
    try {
      const wrappers = [
        (signal: AbortSignal) => getAlertEvent(SAMPLE_EVENT_ID, 'demo-v2-corp', signal),
        (signal: AbortSignal) => getFlowObservation(SAMPLE_OBS_ID, 'demo-v2-corp', signal),
        (signal: AbortSignal) => listAlertEvents({ limit: 10 }, signal),
        (signal: AbortSignal) => listFlowObservations({ limit: 10 }, signal),
      ];

      for (const invoke of wrappers) {
        // 1. Caller abort propagates to composed fetch signal and classifies as ABORTED
        const caller = new AbortController();
        let forwardedSignal: AbortSignal | undefined;
        globalThis.fetch = vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
          forwardedSignal = init?.signal ?? undefined;
          return new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              reject(new DOMException('Aborted', 'AbortError'));
            });
          });
        }) as unknown as typeof fetch;

        const pending = invoke(caller.signal);
        expect(forwardedSignal).toBeInstanceOf(AbortSignal);
        expect(forwardedSignal).not.toBe(caller.signal);
        expect(forwardedSignal?.aborted).toBe(false);

        caller.abort();
        expect(forwardedSignal?.aborted).toBe(true);
        await expect(pending).rejects.toMatchObject({
          name: 'ApiError',
          kind: 'ABORTED',
          isAborted: true,
          isTimeout: false,
        });

        // 2. Already-aborted caller signal prevents fetch invocation
        const preAborted = new AbortController();
        preAborted.abort();
        const fetchMock = vi.fn();
        globalThis.fetch = fetchMock as unknown as typeof fetch;

        await expect(invoke(preAborted.signal)).rejects.toMatchObject({
          name: 'ApiError',
          kind: 'ABORTED',
          dispatched: false,
        });
        expect(fetchMock).not.toHaveBeenCalled();

        // 3. Internal timeout aborts composed signal without mutating caller signal
        const timeoutCaller = new AbortController();
        let timeoutForwarded: AbortSignal | undefined;
        globalThis.fetch = vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
          timeoutForwarded = init?.signal ?? undefined;
          return new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              reject(new DOMException('Aborted', 'AbortError'));
            });
          });
        }) as unknown as typeof fetch;

        const timeoutPending = invoke(timeoutCaller.signal);
        const timeoutAssert = expect(timeoutPending).rejects.toMatchObject({
          name: 'ApiError',
          kind: 'TIMEOUT',
          isTimeout: true,
          isAborted: false,
        });
        await vi.advanceTimersByTimeAsync(30000);
        await timeoutAssert;
        expect(timeoutForwarded?.aborted).toBe(true);
        expect(timeoutCaller.signal.aborted).toBe(false);
      }
    } finally {
      vi.useRealTimers();
    }
  });
});
