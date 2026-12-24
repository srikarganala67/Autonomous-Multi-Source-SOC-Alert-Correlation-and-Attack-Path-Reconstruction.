import React from 'react';
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight } from 'lucide-react';
import type {
  CorrelatedIncident,
  CorrelationMetrics,
  DashboardSection,
} from '../../types/aegis';
import { ProvenanceBadge, SectionHeader, SeverityBadge, SourceTag } from '../ui/Badges';

interface OverviewViewProps {
  metrics: CorrelationMetrics;
  incidents: CorrelatedIncident[];
  onNavigate: (section: DashboardSection, incidentId?: string) => void;
}

const SEV_COLORS: Record<string, string> = {
  CRITICAL: '#FF4057',
  HIGH: '#F5B041',
  MEDIUM: '#287BFF',
  LOW: '#35D49A',
};

export function OverviewView({ metrics, incidents, onNavigate }: OverviewViewProps) {
  const severityCounts = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => ({
    name: sev,
    count: incidents.filter((i) => i.severity === sev).length,
    color: SEV_COLORS[sev],
  }));

  const sourceMap: Record<string, number> = {};
  incidents.forEach((inc) => {
    inc.clusters.forEach((c) => {
      sourceMap[c.source] = (sourceMap[c.source] || 0) + c.event_count;
    });
  });
  const sourceData = Object.entries(sourceMap)
    .map(([source, count]) => ({ source, count }))
    .sort((a, b) => b.count - a.count);

  const pendingApprovals = incidents.reduce(
    (acc, inc) => acc + inc.recommended_actions.filter((a) => a.status === 'PROPOSED').length,
    0,
  );

  return (
    <div className="space-y-6">
      <SectionHeader
        eyebrow="SOC Operations Overview"
        title="Correlated Security Posture"
        description="Unified telemetry compression, active multi-stage incidents, and pending analyst containment decisions."
        actions={
          <button
            onClick={() => onNavigate('graph')}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#287BFF] px-3.5 py-2 text-xs font-medium text-white hover:bg-[#3b88ff]"
          >
            Open Attack Graph
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        }
      />

      {/* KPI Strip */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="panel-surface rounded-lg p-5">
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
            Active Incidents
          </div>
          <div className="mt-2 font-mono text-3xl font-medium tabular-nums text-[#F5F7FA]">
            {metrics.incidents_created}
          </div>
          <div className="mt-1 text-xs text-[#929DAC]">
            From {metrics.raw_events_processed} raw events ({metrics.deduplicated_clusters} clusters)
          </div>
        </div>
        <div className="panel-surface rounded-lg p-5">
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
            Compression Ratio
          </div>
          <div className="mt-2 font-mono text-3xl font-medium tabular-nums text-[#00D6FF]">
            {metrics.alert_compression_ratio}×
          </div>
          <div className="mt-1 text-xs text-[#929DAC]">
            {metrics.noise_suppression_pct}% noise suppressed ({metrics.suppressed_duplicates} dup +{' '}
            {metrics.benign_filtered} benign)
          </div>
        </div>
        <div className="panel-surface rounded-lg p-5">
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
            Pending Approvals
          </div>
          <div className="mt-2 font-mono text-3xl font-medium tabular-nums text-[#F5B041]">
            {pendingApprovals}
          </div>
          <div className="mt-1 text-xs text-[#929DAC]">
            Sandbox containment actions awaiting human review
          </div>
        </div>
        <div className="panel-surface rounded-lg p-5">
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
            Correlation Latency
          </div>
          <div className="mt-2 font-mono text-3xl font-medium tabular-nums text-[#35D49A]">
            {metrics.correlation_runtime_ms} ms
          </div>
          <div className="mt-1 text-xs text-[#929DAC]">Measured end-to-end pipeline runtime</div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid gap-4 lg:grid-cols-12">
        <div className="panel-surface rounded-lg p-5 lg:col-span-7">
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00D6FF]">
            Telemetry Source Distribution
          </div>
          <h3 className="mt-1 text-sm font-medium text-[#F5F7FA]">
            Raw Event Volume by Log Source
          </h3>
          <div className="mt-4 h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={sourceData} margin={{ top: 8, right: 12, left: -12, bottom: 8 }}>
                <XAxis dataKey="source" tick={{ fill: '#929DAC', fontSize: 11 }} axisLine={false} />
                <YAxis tick={{ fill: '#929DAC', fontSize: 11 }} axisLine={false} />
                <Tooltip
                  cursor={{ fill: 'rgba(40, 123, 255, 0.08)' }}
                  contentStyle={{
                    backgroundColor: '#0A0F18',
                    border: '1px solid rgba(146,157,172,0.2)',
                    borderRadius: 6,
                    fontSize: 11,
                  }}
                />
                <Bar dataKey="count" fill="#287BFF" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="panel-surface rounded-lg p-5 lg:col-span-5">
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00D6FF]">
            Severity Breakdown
          </div>
          <h3 className="mt-1 text-sm font-medium text-[#F5F7FA]">Incidents by Severity Tier</h3>
          <div className="mt-4 flex h-48 items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={severityCounts.filter((s) => s.count > 0)}
                  dataKey="count"
                  nameKey="name"
                  innerRadius={48}
                  outerRadius={76}
                  paddingAngle={3}
                >
                  {severityCounts
                    .filter((s) => s.count > 0)
                    .map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0A0F18',
                    border: '1px solid rgba(146,157,172,0.2)',
                    borderRadius: 6,
                    fontSize: 11,
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-2 grid grid-cols-2 gap-2 font-mono text-[11px]">
            {severityCounts.map((s) => (
              <div
                key={s.name}
                className="flex items-center justify-between rounded border border-white/[0.06] bg-[#0A0F18] px-2.5 py-1.5"
              >
                <span className="inline-flex items-center gap-1.5 text-[#929DAC]">
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: s.color }}
                  />
                  {s.name}
                </span>
                <span className="tabular-nums text-[#F5F7FA]">{s.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Correlated Incidents */}
      <div className="panel-surface rounded-lg p-5">
        <div className="flex items-center justify-between gap-2">
          <div>
            <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00D6FF]">
              Correlated Incidents
            </div>
            <h3 className="mt-1 text-sm font-medium text-[#F5F7FA]">
              Prioritized Multi-Stage Triage Queue
            </h3>
          </div>
          <button
            onClick={() => onNavigate('incidents')}
            className="font-mono text-[11px] text-[#00D6FF] hover:underline"
          >
            View all →
          </button>
        </div>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/[0.08] font-mono text-[10px] uppercase tracking-wider text-[#929DAC]">
              <tr>
                <th className="py-2.5 pr-4">ID</th>
                <th className="py-2.5 pr-4">Incident</th>
                <th className="py-2.5 pr-4">Severity</th>
                <th className="py-2.5 pr-4">Sources</th>
                <th className="py-2.5 pr-4">Compression</th>
                <th className="py-2.5">Provenance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05]">
              {incidents.slice(0, 6).map((inc) => (
                <tr
                  key={inc.incident_id}
                  onClick={() => onNavigate('graph', inc.incident_id)}
                  className="cursor-pointer transition hover:bg-white/[0.03]"
                >
                  <td className="py-3 pr-4 font-mono text-[#00D6FF]">{inc.incident_id}</td>
                  <td className="py-3 pr-4 font-medium text-[#F5F7FA]">{inc.title}</td>
                  <td className="py-3 pr-4">
                    <SeverityBadge severity={inc.severity} />
                  </td>
                  <td className="py-3 pr-4">
                    <div className="flex flex-wrap gap-1">
                      {inc.sources.map((s) => (
                        <SourceTag key={s} source={s} />
                      ))}
                    </div>
                  </td>
                  <td className="py-3 pr-4 font-mono tabular-nums text-[#F5F7FA]">
                    {inc.raw_event_count} → {inc.cluster_count} ({inc.compression_ratio}×)
                  </td>
                  <td className="py-3">
                    <ProvenanceBadge provenance={inc.provenance} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
