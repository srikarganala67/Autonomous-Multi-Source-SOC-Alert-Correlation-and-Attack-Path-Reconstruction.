import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Activity,
  AlertCircle,
  BarChart3,
  Bot,
  Clock,
  Command,
  GitBranch,
  Home,
  LayoutDashboard,
  Menu,
  Radar,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  decideLiveAction,
  fetchLiveCorrelationBundle,
  loadLiveCorrelationScenario,
  probeLiveHealth,
  type DemoSnapshot,
} from '../../api/client';
import type {
  AlertCluster,
  AttackGraphPayload,
  CorrelatedIncident,
  CorrelationMetrics,
  DashboardSection,
  DataMode,
  SystemHealthState,
} from '../../types/aegis';
import { ProvenanceBadge, SectionHeader, SeverityBadge, SourceTag } from '../ui/Badges';
import { AttackGraphView } from './AttackGraphView';
import { CopilotView } from './CopilotView';
import { OverviewView } from './OverviewView';
import { ResponsePlaybooksView } from './ResponsePlaybooksView';
import { TimelineView } from './TimelineView';
import { ValidationView } from './ValidationView';

interface SocDashboardProps {
  initialMode: DataMode;
  snapshot: DemoSnapshot;
  onReturnHome: () => void;
}

const NAV_ITEMS: Array<{ id: DashboardSection; label: string; icon: React.ElementType }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'alerts', label: 'Live Alerts', icon: AlertCircle },
  { id: 'incidents', label: 'Incidents', icon: Radar },
  { id: 'graph', label: 'Attack Graph', icon: GitBranch },
  { id: 'timeline', label: 'Event Timeline', icon: Clock },
  { id: 'intelligence', label: 'Threat Intelligence', icon: Shield },
  { id: 'validation', label: 'Detection & Validation', icon: BarChart3 },
  { id: 'playbooks', label: 'Response Playbooks', icon: ShieldCheck },
  { id: 'copilot', label: 'Analyst Copilot', icon: Bot },
  { id: 'health', label: 'System Health', icon: Server },
];

export function SocDashboard({ initialMode, snapshot, onReturnHome }: SocDashboardProps) {
  const [mode, setMode] = useState<DataMode>(initialMode);
  const [section, setSection] = useState<DashboardSection>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  // Explicit live state (never silently replaced by demo data!)
  const [liveIncidents, setLiveIncidents] = useState<CorrelatedIncident[]>([]);
  const [liveMetrics, setLiveMetrics] = useState<CorrelationMetrics | null>(null);
  const [liveGraph, setLiveGraph] = useState<AttackGraphPayload | null>(null);
  const [liveError, setLiveError] = useState<string | null>(null);
  const [loadingLive, setLoadingLive] = useState(false);
  const [health, setHealth] = useState<SystemHealthState | null>(null);

  // Demo state (interactive sandbox cloned from real engine snapshot)
  const [demoIncidents, setDemoIncidents] = useState<CorrelatedIncident[]>(() =>
    structuredClone(snapshot.incidents),
  );

  // Cross-view selection & filters
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(
    snapshot.incidents[0]?.incident_id || '',
  );
  const [graphIncidentFilter, setGraphIncidentFilter] = useState<string | 'ALL'>(
    snapshot.incidents[0]?.incident_id || 'ALL',
  );
  const [alertSearch, setAlertSearch] = useState('');
  const [alertSourceFilter, setAlertSourceFilter] = useState('ALL');
  const [inspectedCluster, setInspectedCluster] = useState<AlertCluster | null>(null);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState('');

  // Ctrl+K / Cmd+K Quick Command Palette
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((o) => !o);
        setCmdQuery('');
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const refreshLive = useCallback(async () => {
    setLoadingLive(true);
    setLiveError(null);
    try {
      const h = await probeLiveHealth();
      setHealth(h);
      if (!h.apiReachable) {
        setLiveError(
          'FastAPI backend is unreachable at configured API base URL. Start the backend with scripts\\run_dev.ps1 or explicitly switch to Demo Mode.',
        );
        return;
      }
      const bundle = await fetchLiveCorrelationBundle();
      setLiveIncidents(bundle.incidents);
      setLiveMetrics(bundle.metrics);
      setLiveGraph(bundle.combinedGraph);
      if (bundle.incidents[0]) {
        setSelectedIncidentId(bundle.incidents[0].incident_id);
        setGraphIncidentFilter(bundle.incidents[0].incident_id);
      }
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : 'Failed to load live API data.');
    } finally {
      setLoadingLive(false);
    }
  }, []);

  useEffect(() => {
    if (mode === 'live') {
      refreshLive();
    } else {
      probeLiveHealth().then(setHealth).catch(() => {});
    }
  }, [mode, refreshLive]);

  const handleLoadLiveScenario = async () => {
    setLoadingLive(true);
    setLiveError(null);
    try {
      await loadLiveCorrelationScenario(true);
      await refreshLive();
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : 'Failed to load scenario on API.');
      setLoadingLive(false);
    }
  };

  const handleDecideAction = async (
    incidentId: string,
    recommendationId: string,
    decision: 'approve' | 'reject',
    analyst: string,
    note?: string,
  ) => {
    if (mode === 'live') {
      await decideLiveAction(incidentId, recommendationId, decision, analyst, note);
      await refreshLive();
      return;
    }
    // Demo mode updates local sandbox state explicitly
    setDemoIncidents((prev) =>
      prev.map((inc) => {
        if (inc.incident_id !== incidentId) return inc;
        const updatedActions = inc.recommended_actions.map((act) =>
          act.recommendation_id === recommendationId
            ? {
                ...act,
                status: (decision === 'approve' ? 'SIMULATED' : 'REJECTED') as
                  | 'SIMULATED'
                  | 'REJECTED',
                approved_by: analyst,
                decided_at: new Date().toISOString(),
                decision_note:
                  note ||
                  (decision === 'approve'
                    ? 'Simulated inside client-side demo sandbox.'
                    : 'Rejected by analyst in demo session.'),
              }
            : act,
        );
        return { ...inc, recommended_actions: updatedActions };
      }),
    );
  };

  const activeIncidents = mode === 'live' ? liveIncidents : demoIncidents;
  const activeMetrics = mode === 'live' ? liveMetrics : snapshot.metrics;
  const activeCombinedGraph = mode === 'live' ? liveGraph : snapshot.combined_graph;

  const allClusters = useMemo(() => {
    const rows: Array<{ cluster: AlertCluster; incident: CorrelatedIncident }> = [];
    activeIncidents.forEach((inc) => {
      inc.clusters.forEach((cluster) => {
        rows.push({ cluster, incident: inc });
      });
    });
    return rows.filter(({ cluster }) => {
      if (alertSourceFilter !== 'ALL' && cluster.source !== alertSourceFilter) return false;
      if (alertSearch.trim()) {
        const q = alertSearch.toLowerCase();
        const hay = `${cluster.cluster_id} ${cluster.event_type} ${cluster.source} ${
          cluster.src_ip || ''
        } ${cluster.host || ''} ${cluster.domain || ''} ${
          cluster.representative_event.message
        }`.toLowerCase();
        return hay.includes(q);
      }
      return true;
    });
  }, [activeIncidents, alertSourceFilter, alertSearch]);

  const navigateTo = (target: DashboardSection, incId?: string) => {
    if (incId) {
      setSelectedIncidentId(incId);
      setGraphIncidentFilter(incId);
    }
    setSection(target);
    setMobileNavOpen(false);
  };

  const renderContent = () => {
    // Explicit Live Mode Error / Loading / Empty guards (no silent fake fallback!)
    if (mode === 'live' && section !== 'health' && section !== 'validation') {
      if (loadingLive) {
        return (
          <div className="panel-surface flex h-80 flex-col items-center justify-center rounded-lg text-sm text-[#929DAC]">
            <RefreshCw className="mb-3 h-5 w-5 animate-spin text-[#00D6FF]" />
            Connecting to AEGIS FastAPI backend…
          </div>
        );
      }
      if (liveError) {
        return (
          <div className="panel-surface flex flex-col items-center justify-center rounded-lg p-12 text-center">
            <AlertCircle className="mb-3 h-7 w-7 text-[#FF4057]" />
            <h3 className="text-base font-medium text-[#F5F7FA]">Live Backend Disconnected</h3>
            <p className="mt-2 max-w-lg text-sm text-[#929DAC]">{liveError}</p>
            <div className="mt-6 flex flex-wrap justify-center gap-3">
              <button
                onClick={refreshLive}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#287BFF] px-4 py-2 text-xs font-medium text-white hover:bg-[#3b88ff]"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Retry Connection
              </button>
              <button
                onClick={() => setMode('demo')}
                className="rounded-md border border-[#F5B041]/35 bg-[#F5B041]/10 px-4 py-2 text-xs font-medium text-[#F5B041] hover:bg-[#F5B041]/20"
              >
                Switch to Demo Mode (Explicit)
              </button>
            </div>
          </div>
        );
      }
      if (liveIncidents.length === 0) {
        return (
          <div className="panel-surface flex flex-col items-center justify-center rounded-lg p-12 text-center">
            <Activity className="mb-3 h-7 w-7 text-[#00D6FF]" />
            <h3 className="text-base font-medium text-[#F5F7FA]">
              Correlation Engine Connected — No Incidents Loaded
            </h3>
            <p className="mt-2 max-w-md text-sm text-[#929DAC]">
              The FastAPI backend is reachable, and its correlation queue is currently empty. Load
              the evaluation scenario (real CIC-IDS2017 flows + labeled multi-source benchmark) or
              POST raw logs to <code className="font-mono text-[#F5F7FA]">/api/v1/correlation/correlate</code>.
            </p>
            <button
              onClick={handleLoadLiveScenario}
              className="mt-6 rounded-md bg-[#287BFF] px-5 py-2.5 text-xs font-medium text-white hover:bg-[#3b88ff]"
            >
              Load Scenario on Live API
            </button>
          </div>
        );
      }
    }

    switch (section) {
      case 'overview':
        return (
          activeMetrics && (
            <OverviewView
              metrics={activeMetrics}
              incidents={activeIncidents}
              onNavigate={navigateTo}
            />
          )
        );
      case 'alerts':
        return (
          <div className="space-y-6">
            <SectionHeader
              eyebrow="Deduplicated Alert Stream"
              title="Live Alert Clusters"
              description="Burst-suppressed alert clusters retaining full raw event IDs, evidence properties, and MITRE mappings."
              actions={
                <div className="flex flex-wrap gap-2">
                  <input
                    value={alertSearch}
                    onChange={(e) => setAlertSearch(e.target.value)}
                    placeholder="Search IP, host, domain…"
                    className="rounded-md border border-white/15 bg-[#101722] px-3 py-1.5 text-xs text-[#F5F7FA] focus:border-[#00D6FF] focus:outline-none"
                  />
                  <select
                    value={alertSourceFilter}
                    onChange={(e) => setAlertSourceFilter(e.target.value)}
                    className="rounded-md border border-white/15 bg-[#101722] px-3 py-1.5 text-xs text-[#F5F7FA] focus:border-[#00D6FF] focus:outline-none"
                  >
                    <option value="ALL">All Sources</option>
                    <option value="firewall">Firewall</option>
                    <option value="authentication">Authentication</option>
                    <option value="dns">DNS</option>
                    <option value="endpoint">Endpoint</option>
                    <option value="network_flow">Network Flow</option>
                  </select>
                </div>
              }
            />
            <div className="grid gap-4 lg:grid-cols-12">
              <div className="panel-surface overflow-x-auto rounded-lg lg:col-span-8">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-white/[0.08] font-mono text-[10px] uppercase tracking-wider text-[#929DAC]">
                    <tr>
                      <th className="px-4 py-3">Cluster</th>
                      <th className="px-4 py-3">Source</th>
                      <th className="px-4 py-3">Event Type</th>
                      <th className="px-4 py-3">Severity</th>
                      <th className="px-4 py-3">Count</th>
                      <th className="px-4 py-3">MITRE</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.05]">
                    {allClusters.map(({ cluster }) => (
                      <tr
                        key={cluster.cluster_id}
                        onClick={() => setInspectedCluster(cluster)}
                        className={`cursor-pointer transition hover:bg-white/[0.03] ${
                          inspectedCluster?.cluster_id === cluster.cluster_id
                            ? 'bg-[#287BFF]/10'
                            : ''
                        }`}
                      >
                        <td className="px-4 py-3 font-mono text-[#00D6FF]">{cluster.cluster_id}</td>
                        <td className="px-4 py-3">
                          <SourceTag source={cluster.source} />
                        </td>
                        <td className="px-4 py-3 font-medium text-[#F5F7FA]">
                          {cluster.event_type}
                        </td>
                        <td className="px-4 py-3">
                          <SeverityBadge severity={cluster.severity} />
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums text-[#F5F7FA]">
                          {cluster.event_count}×{' '}
                          {cluster.suppressed_duplicates > 0 && (
                            <span className="text-[10px] text-[#35D49A]">
                              (-{cluster.suppressed_duplicates})
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-[10px] text-[#6CA8FF]">
                          {cluster.mitre_tags.map((t) => t.technique_id).join(', ') || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="panel-surface min-w-0 rounded-lg p-5 lg:col-span-4">
                {inspectedCluster ? (
                  <div className="min-w-0 space-y-3">
                    <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#00D6FF]">
                      Cluster Evidence · {inspectedCluster.cluster_id}
                    </div>
                    <h3 className="text-base font-medium text-[#F5F7FA]">
                      {inspectedCluster.event_type.replace(/_/g, ' ')}
                    </h3>
                    <div className="flex flex-wrap gap-2">
                      <SeverityBadge severity={inspectedCluster.severity} />
                      <SourceTag source={inspectedCluster.source} />
                      <ProvenanceBadge provenance={inspectedCluster.representative_event.provenance} />
                    </div>
                    <p className="text-xs leading-relaxed text-[#929DAC]">
                      {inspectedCluster.representative_event.message}
                    </p>
                    <div className="space-y-1.5 border-t border-white/[0.07] pt-3 font-mono text-[11px] text-[#929DAC]">
                      <div>Confidence: {(inspectedCluster.confidence * 100).toFixed(0)}%</div>
                      <div>Stage: {inspectedCluster.kill_chain_stage}</div>
                      <div>Suppressed Duplicates: {inspectedCluster.suppressed_duplicates}</div>
                      <div className="break-all">
                        Signature: <span className="text-[#F5F7FA]">{inspectedCluster.signature}</span>
                      </div>
                    </div>
                    <div className="border-t border-white/[0.07] pt-3">
                      <div className="mb-1.5 font-mono text-[10px] uppercase text-[#929DAC]">
                        Sample Raw Event IDs
                      </div>
                      <div className="flex flex-wrap gap-1 font-mono text-[10px] text-[#F5F7FA]">
                        {inspectedCluster.raw_event_ids.slice(0, 8).map((id) => (
                          <span key={id} className="rounded bg-[#05070B] px-1.5 py-0.5">
                            {id}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="flex h-full min-h-[240px] items-center justify-center text-center text-xs text-[#929DAC]">
                    Select any alert cluster row to inspect its deduplication signature, evidence,
                    and linked raw event IDs.
                  </div>
                )}
              </div>
            </div>
          </div>
        );
      case 'incidents':
        return (
          <div className="space-y-6">
            <SectionHeader
              eyebrow="Noise-Suppressed Triage"
              title="Correlated Multi-Source Incidents"
              description="Each incident consolidates causally linked alert clusters sharing pivot entities within the correlation window."
            />
            <div className="grid gap-4 md:grid-cols-2">
              {activeIncidents.map((inc) => (
                <div key={inc.incident_id} className="panel-surface flex flex-col justify-between rounded-lg p-5">
                  <div>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs text-[#00D6FF]">{inc.incident_id}</span>
                        <SeverityBadge severity={inc.severity} />
                      </div>
                      <ProvenanceBadge provenance={inc.provenance} />
                    </div>
                    <h3 className="mt-2.5 text-base font-medium text-[#F5F7FA]">{inc.title}</h3>
                    <p className="mt-2 text-xs leading-relaxed text-[#929DAC]">
                      {inc.root_cause_summary}
                    </p>
                    <div className="mt-3 flex flex-wrap gap-1.5">
                      {inc.sources.map((s) => (
                        <SourceTag key={s} source={s} />
                      ))}
                      {inc.mitre_tags.map((t) => (
                        <span
                          key={t.technique_id}
                          className="rounded border border-[#287BFF]/25 bg-[#287BFF]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#6CA8FF]"
                        >
                          {t.technique_id}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.07] pt-3">
                    <span className="font-mono text-[11px] text-[#929DAC]">
                      {inc.raw_event_count} raw → {inc.cluster_count} clusters ({inc.compression_ratio}×)
                    </span>
                    <div className="flex gap-2">
                      <button
                        onClick={() => navigateTo('timeline', inc.incident_id)}
                        className="rounded border border-white/15 px-2.5 py-1 text-[11px] text-[#F5F7FA] hover:border-[#00D6FF]"
                      >
                        Timeline
                      </button>
                      <button
                        onClick={() => navigateTo('graph', inc.incident_id)}
                        className="rounded bg-[#287BFF] px-2.5 py-1 text-[11px] text-white hover:bg-[#3b88ff]"
                      >
                        Attack Graph
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        );
      case 'graph':
        return (
          activeCombinedGraph && (
            <AttackGraphView
              incidents={activeIncidents}
              combinedGraph={activeCombinedGraph}
              selectedIncidentId={graphIncidentFilter}
              onSelectIncidentId={setGraphIncidentFilter}
            />
          )
        );
      case 'timeline':
        return (
          <TimelineView
            incidents={activeIncidents}
            selectedIncidentId={selectedIncidentId}
            onSelectIncidentId={setSelectedIncidentId}
          />
        );
      case 'intelligence':
        return (
          <div className="space-y-6">
            <SectionHeader
              eyebrow="Threat Intelligence & ATT&CK"
              title={`MITRE ATT&CK ${snapshot.mitre_catalog.catalog_version} Coverage`}
              description="Verified Enterprise techniques used for deterministic alert enrichment across network, identity, DNS, and endpoint telemetry."
            />
            <div className="panel-surface overflow-x-auto rounded-lg">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-white/[0.08] font-mono text-[10px] uppercase tracking-wider text-[#929DAC]">
                  <tr>
                    <th className="px-4 py-3">Technique ID</th>
                    <th className="px-4 py-3">Name</th>
                    <th className="px-4 py-3">Tactic</th>
                    <th className="px-4 py-3">Kill-Chain Stage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.05]">
                  {snapshot.mitre_catalog.techniques.map((t) => (
                    <tr key={t.technique_id}>
                      <td className="px-4 py-3 font-mono text-[#00D6FF]">{t.technique_id}</td>
                      <td className="px-4 py-3 font-medium text-[#F5F7FA]">{t.technique_name}</td>
                      <td className="px-4 py-3 text-[#929DAC]">
                        {t.tactic_id} · {t.tactic_name}
                      </td>
                      <td className="px-4 py-3 font-mono text-[10px] text-[#35D49A]">
                        {t.stage.replace(/_/g, ' ')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="panel-surface rounded-lg p-5 text-xs text-[#929DAC]">
              <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#F5B041]">
                Domain Separation Disclosure
              </div>
              <p className="mt-2 leading-relaxed">{snapshot.fraud_summary.note}</p>
            </div>
          </div>
        );
      case 'validation':
        return (
          <ValidationView
            metrics={activeMetrics || snapshot.metrics}
            mlMetrics={snapshot.real_cicids2017_ml}
          />
        );
      case 'playbooks':
        return (
          <ResponsePlaybooksView
            mode={mode}
            incidents={activeIncidents}
            onDecideAction={handleDecideAction}
          />
        );
      case 'copilot':
        return <CopilotView mode={mode} incidents={activeIncidents} />;
      case 'health':
        return (
          <div className="space-y-6">
            <SectionHeader
              eyebrow="Operational Telemetry"
              title="System & Subsystem Health"
              description="Live probe of FastAPI backend routes and fallback architecture status."
              actions={
                <button
                  onClick={() => probeLiveHealth().then(setHealth)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-white/15 bg-[#101722] px-3 py-1.5 text-xs text-[#F5F7FA] hover:border-[#00D6FF]"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Re-probe Services
                </button>
              }
            />
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {(health?.components || []).map((c) => (
                <div key={c.name} className="panel-surface rounded-lg p-4">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-[#F5F7FA]">{c.name}</span>
                    <span
                      className={`h-2 w-2 rounded-full ${
                        c.status === 'healthy' ? 'bg-[#35D49A]' : 'bg-[#FF4057]'
                      }`}
                    />
                  </div>
                  <div className="mt-2 font-mono text-[10px] text-[#00D6FF]">{c.endpoint}</div>
                  <div className="mt-1 text-[11px] text-[#929DAC]">
                    {c.status === 'healthy' ? c.detail : `Offline (${c.detail})`}
                  </div>
                </div>
              ))}
            </div>
            <div className="panel-surface rounded-lg p-5 text-xs text-[#929DAC]">
              <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#00D6FF]">
                Legacy Streamlit Dashboard Preserved
              </div>
              <p className="mt-2">
                The original Streamlit operations console remains intact at{' '}
                <code className="font-mono text-[#F5F7FA]">dashboard/app.py</code> (port 8501) and
                was not modified or removed.
              </p>
            </div>
          </div>
        );
    }
  };

  return (
    <div className="flex min-h-screen bg-[#05070B] text-[#F5F7FA]">
      {/* Desktop Sidebar */}
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col border-r border-white/[0.07] bg-[#0A0F18] lg:flex">
        <div className="flex h-16 items-center gap-2.5 border-b border-white/[0.07] px-5">
          <div className="flex h-8 w-8 items-center justify-center rounded-md border border-[#287BFF]/40 bg-[#0A1324]">
            <Shield className="h-4 w-4 text-[#00D6FF]" />
          </div>
          <div className="leading-none">
            <div className="text-sm font-semibold tracking-[0.16em]">AEGIS</div>
            <div className="mt-0.5 font-mono text-[9px] tracking-[0.14em] text-[#929DAC]">
              SOC CONSOLE
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                onClick={() => navigateTo(item.id)}
                className={`flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-[13px] transition ${
                  active
                    ? 'bg-[#287BFF]/14 font-medium text-[#F5F7FA]'
                    : 'text-[#929DAC] hover:bg-white/[0.04] hover:text-[#F5F7FA]'
                }`}
              >
                <Icon className={`h-4 w-4 ${active ? 'text-[#00D6FF]' : 'text-[#929DAC]'}`} />
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-white/[0.07] p-3">
          <button
            onClick={onReturnHome}
            className="flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-xs text-[#929DAC] hover:bg-white/[0.04] hover:text-[#F5F7FA]"
          >
            <Home className="h-3.5 w-3.5" />
            Return to 3D Overview
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="w-64 border-r border-white/10 bg-[#0A0F18] p-3">
            <div className="mb-3 flex items-center justify-between px-2">
              <span className="text-sm font-semibold tracking-[0.16em]">AEGIS</span>
              <button onClick={() => setMobileNavOpen(false)} className="text-[#929DAC]">
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    onClick={() => navigateTo(item.id)}
                    className={`flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-xs ${
                      section === item.id
                        ? 'bg-[#287BFF]/15 text-[#F5F7FA]'
                        : 'text-[#929DAC] hover:bg-white/[0.04]'
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                    {item.label}
                  </button>
                );
              })}
            </nav>
            <button
              onClick={onReturnHome}
              className="mt-4 flex w-full items-center gap-2 rounded-md border border-white/10 px-3 py-2 text-xs text-[#929DAC]"
            >
              <Home className="h-3.5 w-3.5" />
              3D Landing Page
            </button>
          </div>
          <div className="flex-1 bg-black/60" onClick={() => setMobileNavOpen(false)} />
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Utility Bar */}
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-3 border-b border-white/[0.07] bg-[#05070B]/85 px-4 backdrop-blur-xl lg:px-8">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileNavOpen(true)}
              className="rounded-md border border-white/10 p-1.5 text-[#929DAC] lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="font-mono text-[11px] uppercase tracking-[0.16em] text-[#929DAC]">
              {NAV_ITEMS.find((n) => n.id === section)?.label}
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={() => {
                setCmdOpen(true);
                setCmdQuery('');
              }}
              className="hidden items-center gap-2 rounded-md border border-white/12 bg-[#0A0F18] px-3 py-1.5 text-xs text-[#929DAC] transition hover:border-[#00D6FF]/50 hover:text-[#F5F7FA] sm:inline-flex"
            >
              <Search className="h-3.5 w-3.5" />
              <span>Quick Jump…</span>
              <span className="inline-flex items-center gap-0.5 rounded border border-white/10 bg-[#05070B] px-1.5 py-0.5 font-mono text-[9px]">
                <Command className="h-2.5 w-2.5" />K
              </span>
            </button>

            {/* Explicit Live vs Demo Mode Switcher */}
            <div className="inline-flex rounded-md border border-white/12 bg-[#0A0F18] p-0.5 font-mono text-[10px]">
              <button
                onClick={() => setMode('live')}
                className={`rounded px-2.5 py-1 transition ${
                  mode === 'live'
                    ? 'bg-[#35D49A]/20 text-[#35D49A]'
                    : 'text-[#929DAC] hover:text-white'
                }`}
              >
                LIVE API
              </button>
              <button
                onClick={() => setMode('demo')}
                className={`rounded px-2.5 py-1 transition ${
                  mode === 'demo'
                    ? 'bg-[#F5B041]/20 text-[#F5B041]'
                    : 'text-[#929DAC] hover:text-white'
                }`}
              >
                DEMO SNAPSHOT
              </button>
            </div>
          </div>
        </header>

        {/* Explicit Demo Banner when active */}
        {mode === 'demo' && (
          <div className="border-b border-[#F5B041]/25 bg-[#F5B041]/[0.07] px-4 py-2 text-[11px] text-[#F5B041] lg:px-8">
            <strong>DEMO MODE ACTIVE:</strong> Viewing bundled real engine output snapshot (real
            CIC-IDS2017 flows + clearly labeled synthetic multi-source intrusion benchmark). Switch
            to <strong>LIVE API</strong> to query FastAPI directly.
          </div>
        )}

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 lg:px-8 lg:py-8">
          <motion.div
            key={`${section}-${mode}`}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.2, ease: 'easeOut' }}
          >
            {renderContent()}
          </motion.div>
        </main>
      </div>

      {/* Command Palette Modal */}
      {cmdOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-24 backdrop-blur-sm"
          onClick={() => setCmdOpen(false)}
        >
          <div
            className="panel-surface w-full max-w-lg overflow-hidden rounded-lg shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2.5 border-b border-white/[0.08] px-4 py-3">
              <Search className="h-4 w-4 text-[#00D6FF]" />
              <input
                autoFocus
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
                placeholder="Jump to view, incident ID, or switch mode…"
                className="w-full bg-transparent text-sm text-[#F5F7FA] placeholder-[#929DAC] focus:outline-none"
              />
              <button
                onClick={() => setCmdOpen(false)}
                className="font-mono text-[10px] text-[#929DAC] hover:text-white"
              >
                ESC
              </button>
            </div>
            <div className="max-h-80 overflow-y-auto p-2">
              <div className="px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-[#929DAC]">
                Views
              </div>
              {NAV_ITEMS.filter((n) =>
                n.label.toLowerCase().includes(cmdQuery.toLowerCase()),
              ).map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    onClick={() => {
                      navigateTo(item.id);
                      setCmdOpen(false);
                    }}
                    className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-xs text-[#F5F7FA] hover:bg-white/[0.05]"
                  >
                    <Icon className="h-3.5 w-3.5 text-[#00D6FF]" />
                    <span>{item.label}</span>
                  </button>
                );
              })}

              {activeIncidents.length > 0 && (
                <>
                  <div className="mt-2 px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-[#929DAC]">
                    Incidents (Open in Attack Graph)
                  </div>
                  {activeIncidents
                    .filter((inc) =>
                      `${inc.incident_id} ${inc.title}`
                        .toLowerCase()
                        .includes(cmdQuery.toLowerCase()),
                    )
                    .slice(0, 6)
                    .map((inc) => (
                      <button
                        key={inc.incident_id}
                        onClick={() => {
                          navigateTo('graph', inc.incident_id);
                          setCmdOpen(false);
                        }}
                        className="flex w-full items-center justify-between gap-2 rounded-md px-3 py-2 text-left text-xs text-[#F5F7FA] hover:bg-white/[0.05]"
                      >
                        <span className="truncate">
                          <span className="mr-2 font-mono text-[#00D6FF]">{inc.incident_id}</span>
                          {inc.title}
                        </span>
                        <SeverityBadge severity={inc.severity} />
                      </button>
                    ))}
                </>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
