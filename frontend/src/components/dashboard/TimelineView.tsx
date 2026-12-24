import React from 'react';
import { Clock, Flag } from 'lucide-react';
import type { CorrelatedIncident } from '../../types/aegis';
import { ProvenanceBadge, SectionHeader, SeverityBadge, SourceTag } from '../ui/Badges';

interface TimelineViewProps {
  incidents: CorrelatedIncident[];
  selectedIncidentId: string;
  onSelectIncidentId: (id: string) => void;
}

export function TimelineView({
  incidents,
  selectedIncidentId,
  onSelectIncidentId,
}: TimelineViewProps) {
  const incident = incidents.find((i) => i.incident_id === selectedIncidentId) || incidents[0];

  if (!incident) {
    return (
      <div className="panel-surface rounded-lg p-12 text-center text-sm text-[#929DAC]">
        No correlated incidents available to display a timeline.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        eyebrow="Root-Cause Chronology"
        title="Incident Event Timeline"
        description="Chronologically ordered sequence of deduplicated alert clusters with observed entry point, MITRE ATT&CK context, and evidence."
        actions={
          <select
            value={incident.incident_id}
            onChange={(e) => onSelectIncidentId(e.target.value)}
            className="rounded-md border border-white/15 bg-[#101722] px-3 py-1.5 text-xs text-[#F5F7FA] focus:border-[#00D6FF] focus:outline-none"
          >
            {incidents.map((inc) => (
              <option key={inc.incident_id} value={inc.incident_id}>
                {inc.incident_id} — {inc.title}
              </option>
            ))}
          </select>
        }
      />

      {/* Root-Cause Summary Banner */}
      <div className="panel-surface rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs text-[#00D6FF]">{incident.incident_id}</span>
            <SeverityBadge severity={incident.severity} />
            <ProvenanceBadge provenance={incident.provenance} />
          </div>
          <div className="flex items-center gap-4 font-mono text-[11px] text-[#929DAC]">
            <span className="inline-flex items-center gap-1.5">
              <Clock className="h-3.5 w-3.5 text-[#00D6FF]" />
              Dwell: {Math.round(incident.dwell_time_seconds)}s
            </span>
            <span>Compression: {incident.compression_ratio}×</span>
          </div>
        </div>
        <h3 className="mt-3 text-lg font-medium text-[#F5F7FA]">{incident.title}</h3>
        <p className="mt-2 text-sm leading-relaxed text-[#929DAC]">{incident.root_cause_summary}</p>
      </div>

      {/* Vertical Timeline */}
      <div className="relative space-y-4 pl-6 before:absolute before:bottom-2 before:left-[11px] before:top-2 before:w-px before:bg-white/10">
        {incident.timeline.map((entry) => {
          const dotColor = entry.is_entry_point
            ? '#FF4057'
            : entry.severity === 'CRITICAL'
              ? '#FF4057'
              : entry.severity === 'HIGH'
                ? '#F5B041'
                : '#287BFF';
          return (
            <div key={entry.cluster_id} className="relative">
              <span
                className="absolute -left-[21px] top-4 h-3 w-3 rounded-full border-2 border-[#05070B]"
                style={{ backgroundColor: dotColor }}
              />
              <div className="panel-surface rounded-lg p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[11px] text-[#00D6FF]">
                      STEP {String(entry.step).padStart(2, '0')}
                    </span>
                    <SourceTag source={entry.source} />
                    <SeverityBadge severity={entry.severity} />
                    {entry.is_entry_point && (
                      <span className="inline-flex items-center gap-1 rounded border border-[#FF4057]/35 bg-[#FF4057]/10 px-2 py-0.5 font-mono text-[10px] text-[#FF4057]">
                        <Flag className="h-2.5 w-2.5" />
                        ENTRY POINT
                      </span>
                    )}
                  </div>
                  <div className="font-mono text-[11px] tabular-nums text-[#929DAC]">
                    {new Date(entry.timestamp).toISOString().replace('T', ' ').slice(0, 19)} UTC ·{' '}
                    {entry.event_count}× raw
                  </div>
                </div>

                <div className="mt-2.5 text-sm font-medium text-[#F5F7FA]">
                  {entry.stage.replace(/_/g, ' ')} — {entry.event_type.replace(/_/g, ' ')}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-[#929DAC]">{entry.summary}</p>

                <div className="mt-3 flex flex-wrap items-center gap-1.5">
                  {entry.mitre_techniques.map((tid) => (
                    <span
                      key={tid}
                      className="rounded border border-[#287BFF]/30 bg-[#287BFF]/10 px-2 py-0.5 font-mono text-[10px] text-[#6CA8FF]"
                    >
                      {tid}
                    </span>
                  ))}
                  {entry.entities.map((ent) => (
                    <span
                      key={ent}
                      className="rounded border border-white/10 bg-[#05070B] px-2 py-0.5 font-mono text-[10px] text-[#929DAC]"
                    >
                      {ent}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
