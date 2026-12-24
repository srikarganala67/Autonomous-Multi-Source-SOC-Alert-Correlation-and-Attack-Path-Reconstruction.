import React, { useState } from 'react';
import { CheckCircle2, ShieldAlert, XCircle } from 'lucide-react';
import type { CorrelatedIncident, DataMode, RecommendedAction } from '../../types/aegis';
import { SectionHeader, SeverityBadge } from '../ui/Badges';

interface ResponsePlaybooksViewProps {
  mode: DataMode;
  incidents: CorrelatedIncident[];
  onDecideAction: (
    incidentId: string,
    recommendationId: string,
    decision: 'approve' | 'reject',
    analyst: string,
    note?: string,
  ) => Promise<void>;
}

export function ResponsePlaybooksView({
  mode,
  incidents,
  onDecideAction,
}: ResponsePlaybooksViewProps) {
  const [analystName, setAnalystName] = useState('soc_analyst');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [filter, setFilter] = useState<'ALL' | 'PROPOSED' | 'SIMULATED' | 'REJECTED'>('ALL');

  const allActions: Array<{ action: RecommendedAction; incident: CorrelatedIncident }> = [];
  incidents.forEach((inc) => {
    inc.recommended_actions.forEach((action) => {
      if (filter === 'ALL' || action.status === filter) {
        allActions.push({ action, incident: inc });
      }
    });
  });

  const proposedCount = incidents.reduce(
    (sum, i) => sum + i.recommended_actions.filter((a) => a.status === 'PROPOSED').length,
    0,
  );
  const simulatedCount = incidents.reduce(
    (sum, i) => sum + i.recommended_actions.filter((a) => a.status === 'SIMULATED').length,
    0,
  );
  const rejectedCount = incidents.reduce(
    (sum, i) => sum + i.recommended_actions.filter((a) => a.status === 'REJECTED').length,
    0,
  );

  const handleDecision = async (
    incId: string,
    recId: string,
    decision: 'approve' | 'reject',
  ) => {
    setBusyId(recId);
    setErrorMsg(null);
    try {
      await onDecideAction(incId, recId, decision, analystName.trim() || 'soc_analyst');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Action decision failed.');
    } finally {
      setBusyId(null);
    }
  };

  const statusBadge = (status: RecommendedAction['status']) => {
    const map: Record<string, string> = {
      PROPOSED: 'bg-[#F5B041]/12 text-[#F5B041] border-[#F5B041]/30',
      APPROVED: 'bg-[#287BFF]/12 text-[#5CA0FF] border-[#287BFF]/30',
      SIMULATED: 'bg-[#35D49A]/12 text-[#35D49A] border-[#35D49A]/30',
      REJECTED: 'bg-[#FF4057]/12 text-[#FF4057] border-[#FF4057]/30',
    };
    return (
      <span
        className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider ${
          map[status] || map.PROPOSED
        }`}
      >
        {status}
      </span>
    );
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        eyebrow="SOAR Containment Gate"
        title="Human-Approved Response Playbooks"
        description="Consequential containment steps strictly require human analyst sign-off. Approved actions execute solely inside the AEGIS sandbox—no external systems are modified."
        actions={
          <div className="flex items-center gap-2">
            <input
              type="text"
              value={analystName}
              onChange={(e) => setAnalystName(e.target.value)}
              placeholder="Analyst ID"
              className="w-36 rounded-md border border-white/15 bg-[#101722] px-3 py-1.5 font-mono text-xs text-[#F5F7FA] focus:border-[#00D6FF] focus:outline-none"
            />
            <select
              value={filter}
              onChange={(e) => setFilter(e.target.value as typeof filter)}
              className="rounded-md border border-white/15 bg-[#101722] px-3 py-1.5 text-xs text-[#F5F7FA] focus:border-[#00D6FF] focus:outline-none"
            >
              <option value="ALL">All Statuses</option>
              <option value="PROPOSED">Proposed</option>
              <option value="SIMULATED">Simulated</option>
              <option value="REJECTED">Rejected</option>
            </select>
          </div>
        }
      />

      {/* Sandbox notice */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#F5B041]/25 bg-[#F5B041]/[0.06] px-4 py-3 text-xs text-[#F5F7FA]">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-[#F5B041]" />
          <span>
            <strong>Sandbox Mode Enforced:</strong> Decisions update{' '}
            {mode === 'live' ? 'FastAPI correlation state' : 'local demo session state'} without
            modifying firewalls, Active Directory, or endpoints.
          </span>
        </div>
        <div className="flex gap-4 font-mono text-[11px]">
          <span className="text-[#F5B041]">Proposed: {proposedCount}</span>
          <span className="text-[#35D49A]">Simulated: {simulatedCount}</span>
          <span className="text-[#FF4057]">Rejected: {rejectedCount}</span>
        </div>
      </div>

      {errorMsg && (
        <div className="rounded-lg border border-[#FF4057]/35 bg-[#FF4057]/10 px-4 py-3 text-xs text-[#FF4057]">
          {errorMsg}
        </div>
      )}

      {allActions.length === 0 ? (
        <div className="panel-surface rounded-lg p-12 text-center text-sm text-[#929DAC]">
          No playbook actions match the selected filter.
        </div>
      ) : (
        <div className="space-y-3">
          {allActions.map(({ action, incident }) => (
            <div key={action.recommendation_id} className="panel-surface rounded-lg p-5">
              <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-medium text-[#00D6FF]">
                      {action.action_type}
                    </span>
                    <span className="font-mono text-xs text-[#F5F7FA]">{action.target}</span>
                    {statusBadge(action.status)}
                    <SeverityBadge severity={action.severity} />
                    <span className="rounded border border-white/10 bg-[#05070B] px-1.5 py-0.5 font-mono text-[10px] text-[#929DAC]">
                      {incident.incident_id}
                    </span>
                  </div>
                  <p className="text-sm text-[#929DAC]">{action.reason}</p>
                  {action.expected_impact && (
                    <div className="text-xs text-[#929DAC]">
                      <span className="font-mono text-[#00D6FF]">Impact:</span>{' '}
                      {action.expected_impact}{' '}
                      {action.operational_risk && (
                        <span className="ml-2 font-mono text-[#F5B041]">
                          (Risk: {action.operational_risk})
                        </span>
                      )}
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-[#929DAC]">
                    <span>Sandbox Only: YES</span>
                    {action.approval_required && <span>· Human Approval Required</span>}
                    {action.linked_mitre.length > 0 && (
                      <span>· MITRE: {action.linked_mitre.join(', ')}</span>
                    )}
                    {action.approved_by && (
                      <span className="text-[#F5F7FA]">
                        · Decided by {action.approved_by}
                        {action.decided_at
                          ? ` at ${new Date(action.decided_at).toLocaleTimeString()}`
                          : ''}
                      </span>
                    )}
                  </div>
                </div>

                {action.status === 'PROPOSED' ? (
                  <div className="flex shrink-0 items-center gap-2">
                    <button
                      disabled={busyId === action.recommendation_id}
                      onClick={() =>
                        handleDecision(incident.incident_id, action.recommendation_id, 'approve')
                      }
                      className="inline-flex items-center gap-1.5 rounded-md bg-[#35D49A]/15 px-3.5 py-2 text-xs font-medium text-[#35D49A] transition hover:bg-[#35D49A]/25 disabled:opacity-50"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Approve & Simulate
                    </button>
                    <button
                      disabled={busyId === action.recommendation_id}
                      onClick={() =>
                        handleDecision(incident.incident_id, action.recommendation_id, 'reject')
                      }
                      className="inline-flex items-center gap-1.5 rounded-md border border-[#FF4057]/30 bg-[#FF4057]/10 px-3.5 py-2 text-xs font-medium text-[#FF4057] transition hover:bg-[#FF4057]/20 disabled:opacity-50"
                    >
                      <XCircle className="h-3.5 w-3.5" />
                      Reject
                    </button>
                  </div>
                ) : (
                  <div className="shrink-0 text-right font-mono text-[11px] text-[#929DAC]">
                    {action.decision_note || 'Decision recorded'}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
