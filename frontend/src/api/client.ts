import demoSnapshotRaw from '../data/demoSnapshot.json';
import type {
  AttackGraphPayload,
  CorrelatedIncident,
  CorrelationMetrics,
  MitreCatalogSummary,
  RealCicidsMlMetrics,
  RecommendedAction,
  SystemHealthState,
} from '../types/aegis';

export interface DemoSnapshot {
  snapshot_kind: string;
  generated_at: string;
  metrics: CorrelationMetrics;
  incidents: CorrelatedIncident[];
  combined_graph: AttackGraphPayload;
  mitre_catalog: MitreCatalogSummary;
  real_cicids2017_ml: RealCicidsMlMetrics;
  fraud_summary: {
    sample_transactions: number;
    note: string;
  };
}

export const DEMO_SNAPSHOT = demoSnapshotRaw as unknown as DemoSnapshot;

/** Base API URL from env variable (defaults to relative paths for Vite proxy). */
export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');

const buildUrl = (path: string) => `${API_BASE_URL}${path}`;

async function fetchJson<T>(path: string, init?: RequestInit, timeoutMs = 4000): Promise<T> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(buildUrl(path), {
      ...init,
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        ...(init?.headers || {}),
      },
    });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = String(body.detail);
      } catch {
        /* ignore non-JSON body */
      }
      throw new Error(detail);
    }
    return (await res.json()) as T;
  } finally {
    window.clearTimeout(timer);
  }
}

export async function probeLiveHealth(): Promise<SystemHealthState> {
  const endpoints: Array<{ name: string; path: string }> = [
    { name: 'FastAPI Core', path: '/health' },
    { name: 'Correlation Engine', path: '/api/v1/correlation/status' },
    { name: 'Detection Engine', path: '/api/v1/detection/status' },
    { name: 'Streaming Pipeline', path: '/api/v1/streaming/status' },
    { name: 'Threat Intelligence', path: '/api/v1/intelligence/status' },
    { name: 'SOAR Sandbox', path: '/api/v1/soar/status' },
    { name: 'Fraud Graph (Separate)', path: '/api/v1/fraud/status' },
    { name: 'AI Copilot', path: '/api/v1/copilot/status' },
  ];

  let apiReachable = false;
  let apiVersion: string | undefined;

  const results = await Promise.all(
    endpoints.map(async (ep) => {
      try {
        const data = await fetchJson<Record<string, unknown>>(ep.path, undefined, 6000);
        if (ep.path === '/health') {
          apiReachable = true;
          apiVersion = typeof data.version === 'string' ? data.version : undefined;
        }
        const statusText = typeof data.status === 'string' ? data.status : 'operational';
        return {
          name: ep.name,
          endpoint: ep.path,
          status: 'healthy' as const,
          detail: statusText,
        };
      } catch (err) {
        return {
          name: ep.name,
          endpoint: ep.path,
          status: 'offline' as const,
          detail: err instanceof Error ? err.message : 'Unreachable',
        };
      }
    }),
  );

  return {
    apiReachable,
    apiVersion,
    components: results,
  };
}

export async function fetchLiveCorrelationBundle(): Promise<{
  incidents: CorrelatedIncident[];
  metrics: CorrelationMetrics;
  combinedGraph: AttackGraphPayload;
  mitreCatalog: MitreCatalogSummary;
}> {
  const [incidents, metrics, combinedGraph, mitreCatalog] = await Promise.all([
    fetchJson<CorrelatedIncident[]>('/api/v1/correlation/incidents'),
    fetchJson<CorrelationMetrics>('/api/v1/correlation/metrics'),
    fetchJson<AttackGraphPayload>('/api/v1/correlation/graph'),
    fetchJson<MitreCatalogSummary>('/api/v1/correlation/mitre-catalog'),
  ]);
  return { incidents, metrics, combinedGraph, mitreCatalog };
}

export async function loadLiveCorrelationScenario(includeRealCicids = true): Promise<{
  incidents: CorrelatedIncident[];
  metrics: CorrelationMetrics;
}> {
  const res = await fetchJson<{ incidents: CorrelatedIncident[]; metrics: CorrelationMetrics }>(
    `/api/v1/correlation/demo/load-scenario?include_real_cicids=${includeRealCicids}`,
    { method: 'POST' },
    8000,
  );
  return res;
}

export async function decideLiveAction(
  incidentId: string,
  recommendationId: string,
  decision: 'approve' | 'reject',
  analyst: string,
  note?: string,
): Promise<RecommendedAction> {
  return fetchJson<RecommendedAction>(
    `/api/v1/correlation/incidents/${encodeURIComponent(incidentId)}/actions/${encodeURIComponent(
      recommendationId,
    )}/${decision}`,
    {
      method: 'POST',
      body: JSON.stringify({ analyst, note }),
    },
  );
}

export async function generateLiveCopilotReport(payload: {
  alert_id?: string;
  alert?: Record<string, unknown>;
  force_refresh?: boolean;
}) {
  return fetchJson<Record<string, unknown>>('/api/v1/copilot/report', {
    method: 'POST',
    body: JSON.stringify(payload),
  }, 12000);
}
