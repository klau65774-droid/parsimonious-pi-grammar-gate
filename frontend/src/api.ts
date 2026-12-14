import type {
  BenchmarkReport,
  GrammarRecord,
  ParseCompareResponse,
  RedactScanResponse,
  StreamProbeResponse,
  TelemetryResponse,
} from './types';

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { detail?: string | { msg: string }[] };
      if (typeof body.detail === 'string') detail = body.detail;
      else if (Array.isArray(body.detail)) detail = body.detail[0]?.msg || detail;
    } catch {
      // Ignore parse error on non-JSON error payload
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export async function getTelemetry(params?: {
  simulated_temp_c?: number | null;
  simulated_rss_mb?: number | null;
}): Promise<TelemetryResponse> {
  const q = new URLSearchParams();
  if (params?.simulated_temp_c != null) {
    q.set('simulated_temp_c', String(params.simulated_temp_c));
  }
  if (params?.simulated_rss_mb != null) {
    q.set('simulated_rss_mb', String(params.simulated_rss_mb));
  }
  const suffix = q.toString() ? `?${q.toString()}` : '';
  return fetchJson<TelemetryResponse>(`/api/v1/system/telemetry${suffix}`);
}

export async function listGrammars(): Promise<GrammarRecord[]> {
  const res = await fetchJson<{ grammars: GrammarRecord[] }>('/api/v1/grammars');
  return res.grammars;
}

export async function createGrammar(payload: {
  name: string;
  title: string;
  description: string;
  rules_text: string;
}): Promise<GrammarRecord> {
  return fetchJson<GrammarRecord>('/api/v1/grammars', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export async function parseCompare(
  payload: {
    grammar_name: string;
    custom_rules?: string | null;
    payload: string;
    run_baseline: boolean;
    strict_rfc8259: boolean;
    redact_secrets: boolean;
    max_depth: number;
    simulated_temp_c?: number | null;
  },
  signal?: AbortSignal,
): Promise<ParseCompareResponse> {
  return fetchJson<ParseCompareResponse>('/api/v1/parse/compare', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal,
  });
}

export async function streamProbe(
  payload: {
    grammar_name: string;
    chunks: string[];
    redact_secrets: boolean;
  },
  signal?: AbortSignal,
): Promise<StreamProbeResponse> {
  return fetchJson<StreamProbeResponse>('/api/v1/parse/stream-probe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal,
  });
}

export async function redactScan(payload: {
  text: string;
  check_rfc8259: boolean;
}, signal?: AbortSignal): Promise<RedactScanResponse> {
  return fetchJson<RedactScanResponse>('/api/v1/redact/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal,
  });
}

export async function getLatestBenchmarks(): Promise<BenchmarkReport> {
  return fetchJson<BenchmarkReport>('/api/v1/benchmarks/latest');
}
