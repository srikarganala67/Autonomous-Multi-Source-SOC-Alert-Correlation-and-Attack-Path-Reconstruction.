import React, { useState } from 'react';
import { Bot, CheckCircle2, RefreshCw, ShieldCheck } from 'lucide-react';
import { generateLiveCopilotReport } from '../../api/client';
import type { CorrelatedIncident, DataMode } from '../../types/aegis';
import { ProvenanceBadge, SectionHeader, SeverityBadge } from '../ui/Badges';

interface CopilotViewProps {
  mode: DataMode;
  incidents: CorrelatedIncident[];
}

export function CopilotView({ mode, incidents }: CopilotViewProps) {
  const [selectedId, setSelectedId] = useState(incidents[0]?.incident_id || '');
  const [loading, setLoading] = useState(false);
  const [liveReport, setLiveReport] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);

  const inc = incidents.find((i) => i.incident_id === selectedId) || incidents[0];

  const handleGenerateLive = async () => {
    if (!inc) return;
    setLoading(true);
    setError(null);
    setLiveReport(null);
    try {
      const alertPayload = {
        id: inc.incident_id,
        title: inc.title,
        description: inc.root_cause_summary,
        source: 'correlation_engine',
        category: 'NETWORK_INTRUSION',
        severity: inc.severity,
        status: 'ENRICHED',
        confidence_score: inc.confidence,
        raw_event: {
          src_ip: inc.involved_ips[0] || undefined,
          dst_ip: inc.involved_ips[1] || undefined,
        },
        mitre_attack: inc.mitre_tags.map((t) => ({
          tactic_id: t.tactic_id,
          tactic_name: t.tactic_name,
          technique_id: t.technique_id,
          technique_name: t.technique_name,
          confidence: t.confidence,
        })),
        metadata: {
          sources: inc.sources,
          stages: inc.stages,
          raw_event_count: inc.raw_event_count,
          provenance: inc.provenance,
        },
      };
      const res = await generateLiveCopilotReport({ alert: alertPayload, force_refresh: true });
      setLiveReport(res);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Could not reach POST /api/v1/copilot/report on FastAPI.',
      );
    } finally {
      setLoading(false);
    }
  };

  if (!inc) {
    return (
      <div className="panel-surface rounded-lg p-12 text-center text-sm text-[#929DAC]">
        No incident selected for Copilot analysis.
      </div>
    );
  }

  // Strictly evidence-bounded brief derived directly from observed incident fields
  const observedFacts = [
    `Consolidated ${inc.raw_event_count} raw events into ${inc.cluster_count} deduplicated clusters (${inc.suppressed_count} duplicates suppressed).`,
    `Telemetry sources observed: ${inc.sources.join(', ')}.`,
    `Kill-chain progression: ${inc.stages.join(' → ')}.`,
    `MITRE techniques matched: ${inc.mitre_tags.map((t) => `${t.technique_id} (${t.technique_name})`).join('; ') || 'None'}.`,
    inc.involved_ips.length ? `Observed IPs: ${inc.involved_ips.join(', ')}.` : 'Observed IPs: None present in source telemetry.',
    inc.involved_hosts.length ? `Observed Hosts: ${inc.involved_hosts.join(', ')}.` : 'Observed Hosts: None present in source telemetry.',
  ];

  return (
    <div className="space-y-6">
      <SectionHeader
        eyebrow="AI Analyst Copilot"
        title="Evidence-Bounded Investigation Brief"
        description="Synthesizes strictly grounded incident reports using POST /api/v1/copilot/report (with anti-hallucination guardrails verifying every referenced IP, host, and MITRE ID)."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={inc.incident_id}
              onChange={(e) => {
                setSelectedId(e.target.value);
                setLiveReport(null);
                setError(null);
              }}
              className="rounded-md border border-white/15 bg-[#101722] px-3 py-1.5 text-xs text-[#F5F7FA] focus:border-[#00D6FF] focus:outline-none"
            >
              {incidents.map((item) => (
                <option key={item.incident_id} value={item.incident_id}>
                  {item.incident_id} — {item.title}
                </option>
              ))}
            </select>
            {mode === 'live' && (
              <button
                onClick={handleGenerateLive}
                disabled={loading}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#287BFF] px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#3b88ff] disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
                Generate via Copilot API
              </button>
            )}
          </div>
        }
      />

      {error && (
        <div className="rounded-lg border border-[#FF4057]/35 bg-[#FF4057]/10 px-4 py-3 text-xs text-[#FF4057]">
          Live Copilot API error: {error}
        </div>
      )}

      <div className="panel-surface space-y-5 rounded-lg p-6">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.07] pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-md border border-[#287BFF]/35 bg-[#0A1324]">
              <Bot className="h-4 w-4 text-[#00D6FF]" />
            </div>
            <div>
              <div className="text-sm font-medium text-[#F5F7FA]">{inc.title}</div>
              <div className="mt-0.5 flex flex-wrap items-center gap-2">
                <SeverityBadge severity={inc.severity} />
                <ProvenanceBadge provenance={inc.provenance} />
              </div>
            </div>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded border border-[#35D49A]/30 bg-[#35D49A]/10 px-2.5 py-1 font-mono text-[10px] text-[#35D49A]">
            <ShieldCheck className="h-3.5 w-3.5" />
            {liveReport
              ? `LIVE API · ${String(liveReport.provider || 'offline_template')}`
              : 'EVIDENCE-BOUNDED TEMPLATE'}
          </span>
        </div>

        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#00D6FF]">
            Executive Summary
          </div>
          <p className="mt-2 text-sm leading-relaxed text-[#F5F7FA]">
            {liveReport && typeof liveReport.executive_summary === 'string'
              ? liveReport.executive_summary
              : inc.root_cause_summary}
          </p>
        </div>

        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#00D6FF]">
            Observed Empirical Facts
          </div>
          <ul className="mt-2 space-y-1.5">
            {(liveReport && Array.isArray(liveReport.observed_evidence)
              ? (liveReport.observed_evidence as string[])
              : observedFacts
            ).map((fact, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 rounded bg-[#0A0F18] px-3 py-2 text-xs text-[#929DAC]"
              >
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#35D49A]" />
                <span>{fact}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div className="rounded border border-white/[0.07] bg-[#0A0F18] p-4">
            <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
              Recommended Analyst Next Steps
            </div>
            <ul className="mt-2 space-y-1.5 text-xs text-[#F5F7FA]">
              {(liveReport && Array.isArray(liveReport.recommended_analyst_next_steps)
                ? (liveReport.recommended_analyst_next_steps as string[])
                : inc.recommended_actions.map(
                    (a) => `[${a.status}] ${a.action_type} on ${a.target} — ${a.reason}`,
                  )
              ).map((step, i) => (
                <li key={i} className="border-l-2 border-[#287BFF]/50 pl-2.5">
                  {step}
                </li>
              ))}
              {inc.recommended_actions.length === 0 && !liveReport && (
                <li className="text-[#929DAC]">No containment escalation required; monitor flow.</li>
              )}
            </ul>
          </div>
          <div className="rounded border border-white/[0.07] bg-[#0A0F18] p-4">
            <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#F5B041]">
              Limitations & Missing Telemetry
            </div>
            <ul className="mt-2 space-y-1.5 text-xs text-[#929DAC]">
              <li>
                No external LLM API key is required; the backend defaults to{' '}
                <code className="font-mono text-[#F5F7FA]">OfflineTemplateProvider</code>.
              </li>
              <li>
                All statements are bounded strictly to observed entities without attributing
                unverified threat actors.
              </li>
              {inc.provenance.includes('synthetic') && (
                <li>
                  Source incident includes synthetic multi-source benchmark events (labeled
                  transparently).
                </li>
              )}
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
}
