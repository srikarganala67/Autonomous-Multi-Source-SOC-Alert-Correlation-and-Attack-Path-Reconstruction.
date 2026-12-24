
import React, { useState } from 'react';
import {
  ShieldCheck,
  CheckCircle2,
  XCircle,
  Clock3,
  AlertTriangle,
  LockKeyhole,
  UserRound,
  MessageSquareText,
} from 'lucide-react';

import type {
  CorrelatedIncident,
  DataMode,
  RecommendedAction,
} from '../../types/aegis';

import {
  ProvenanceBadge,
  SectionHeader,
  SeverityBadge,
} from '../ui/Badges';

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
  const [selectedId, setSelectedId] = useState(
    incidents[0]?.incident_id || '',
  );

  const [analyst, setAnalyst] = useState('');
  const [note, setNote] = useState('');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const incident =
    incidents.find((item) => item.incident_id === selectedId) ||
    incidents[0];

  const handleDecision = async (
    action: RecommendedAction,
    decision: 'approve' | 'reject',
  ) => {
    if (!incident || busyId) return;

    if (!analyst.trim()) {
      setError('Enter the analyst name before recording a decision.');
      return;
    }

    if (decision === 'approve' && !action.sandbox_only) {
      setError(
        'Approval blocked: this recommendation is not marked sandbox-only.',
      );
      return;
    }

    setBusyId(action.recommendation_id);
    setError(null);
    setSuccess(null);

    try {
      await onDecideAction(
        incident.incident_id,
        action.recommendation_id,
        decision,
        analyst.trim(),
        note.trim() || undefined,
      );

      setSuccess(
        decision === 'approve'
          ? mode === 'demo'
            ? 'Action approved in the client-side demo simulation.'
            : 'Approval decision successfully submitted to the live backend.'
          : 'Recommendation rejected successfully.',
      );

      setNote('');
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Could not record the analyst decision.',
      );
    } finally {
      setBusyId(null);
    }
  };

  if (!incident) {
    return (
      <div className="panel-surface rounded-lg p-12 text-center text-sm text-[#929DAC]">
        No incidents available for response planning.
      </div>
    );
  }

  const statusStyles: Record<string, string> = {
    PROPOSED:
      'border-[#F5B041]/30 bg-[#F5B041]/10 text-[#F5B041]',
    APPROVED:
      'border-[#35D49A]/30 bg-[#35D49A]/10 text-[#35D49A]',
    SIMULATED:
      'border-[#00D6FF]/30 bg-[#00D6FF]/10 text-[#00D6FF]',
    REJECTED:
      'border-[#FF4057]/30 bg-[#FF4057]/10 text-[#FF4057]',
  };

  const proposedCount = incident.recommended_actions.filter(
    (action) => action.status === 'PROPOSED',
  ).length;

  return (
    <div className="space-y-6">
      <SectionHeader
        eyebrow="SOAR · Response Management"
        title="Response Playbooks"
        description="Review evidence-linked response recommendations and record explicit analyst decisions. Recommendations are not automatically executed by this interface."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={incident.incident_id}
              onChange={(event) => {
                setSelectedId(event.target.value);
                setError(null);
                setSuccess(null);
                setNote('');
              }}
              className="max-w-full rounded-md border border-white/15 bg-[#101722] px-3 py-2 text-xs text-[#F5F7FA] focus:border-[#00D6FF] focus:outline-none"
            >
              {incidents.map((item) => (
                <option
                  key={item.incident_id}
                  value={item.incident_id}
                >
                  {item.incident_id} — {item.title}
                </option>
              ))}
            </select>
          </div>
        }
      />

      {/* Operational mode */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-white/[0.08] bg-[#0A0F18] px-4 py-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-[#00D6FF]" />
          <span className="text-xs font-medium text-[#F5F7FA]">
            {mode === 'demo'
              ? 'DEMO · Client-side simulation'
              : 'LIVE · Backend decision workflow'}
          </span>
        </div>

        <div className="flex items-center gap-2 text-xs text-[#929DAC]">
          <Clock3 className="h-3.5 w-3.5" />
          {proposedCount} pending recommendation
          {proposedCount === 1 ? '' : 's'}
        </div>
      </div>

      {/* Selected incident */}
      <div className="panel-surface space-y-3 rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
              Selected Incident
            </div>
            <h3 className="mt-1 text-sm font-semibold text-[#F5F7FA]">
              {incident.title}
            </h3>
            <p className="mt-1 font-mono text-[10px] text-[#929DAC]">
              {incident.incident_id}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={incident.severity} />
            <ProvenanceBadge provenance={incident.provenance} />
          </div>
        </div>

        <div className="border-t border-white/[0.07] pt-3">
          <div className="text-[10px] font-mono uppercase tracking-[0.15em] text-[#00D6FF]">
            Root Cause Summary
          </div>
          <p className="mt-2 text-xs leading-relaxed text-[#929DAC]">
            {incident.root_cause_summary}
          </p>
        </div>
      </div>

      {/* Analyst decision details */}
      <div className="panel-surface space-y-4 rounded-lg p-5">
        <div>
          <div className="flex items-center gap-2 text-sm font-medium text-[#F5F7FA]">
            <UserRound className="h-4 w-4 text-[#00D6FF]" />
            Analyst Decision Details
          </div>
          <p className="mt-1 text-xs text-[#929DAC]">
            Identify the analyst responsible for each decision.
          </p>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <label className="block">
            <span className="mb-2 block text-xs text-[#929DAC]">
              Analyst name
            </span>
            <input
              value={analyst}
              onChange={(event) => setAnalyst(event.target.value)}
              placeholder="Enter analyst name"
              className="w-full rounded-md border border-white/10 bg-[#0A0F18] px-3 py-2.5 text-xs text-[#F5F7FA] placeholder:text-[#657080] focus:border-[#00D6FF] focus:outline-none"
            />
          </label>

          <label className="block">
            <span className="mb-2 flex items-center gap-1.5 text-xs text-[#929DAC]">
              <MessageSquareText className="h-3.5 w-3.5" />
              Decision note (optional)
            </span>
            <input
              value={note}
              onChange={(event) => setNote(event.target.value)}
              placeholder="Reason for the decision"
              className="w-full rounded-md border border-white/10 bg-[#0A0F18] px-3 py-2.5 text-xs text-[#F5F7FA] placeholder:text-[#657080] focus:border-[#00D6FF] focus:outline-none"
            />
          </label>
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2 rounded-lg border border-[#FF4057]/30 bg-[#FF4057]/10 px-4 py-3 text-xs text-[#FF4057]">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {success && (
        <div className="flex items-start gap-2 rounded-lg border border-[#35D49A]/30 bg-[#35D49A]/10 px-4 py-3 text-xs text-[#35D49A]">
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
          {success}
        </div>
      )}

      {/* Recommendations */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-[#F5F7FA]">
            Recommended Response Actions
          </h3>
          <span className="font-mono text-[10px] text-[#929DAC]">
            {incident.recommended_actions.length} TOTAL
          </span>
        </div>

        {incident.recommended_actions.length === 0 ? (
          <div className="panel-surface rounded-lg p-10 text-center">
            <ShieldCheck className="mx-auto h-8 w-8 text-[#35D49A]" />
            <p className="mt-3 text-sm font-medium text-[#F5F7FA]">
              No response recommendations
            </p>
            <p className="mt-1 text-xs text-[#929DAC]">
              No recommended response actions are associated with this
              incident.
            </p>
          </div>
        ) : (
          incident.recommended_actions.map((action) => {
            const isBusy = busyId === action.recommendation_id;
            const isPending = action.status === 'PROPOSED';
            const canApprove = action.sandbox_only;

            return (
              <div
                key={action.recommendation_id}
                className="panel-surface space-y-4 rounded-lg p-5"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h4 className="text-sm font-semibold text-[#F5F7FA]">
                        {action.action_type.replace(/_/g, ' ')}
                      </h4>

                      <SeverityBadge severity={action.severity} />
                    </div>

                    <p className="mt-1 font-mono text-[10px] text-[#929DAC]">
                      {action.recommendation_id}
                    </p>
                  </div>

                  <span
                    className={`rounded border px-2.5 py-1 font-mono text-[10px] ${
                      statusStyles[action.status] ||
                      'border-white/10 bg-white/5 text-[#929DAC]'
                    }`}
                  >
                    {action.status}
                  </span>
                </div>

                <div className="rounded-md border border-white/[0.06] bg-[#0A0F18] p-3">
                  <div className="text-[10px] font-mono uppercase tracking-[0.15em] text-[#929DAC]">
                    Target
                  </div>
                  <p className="mt-1 break-all text-xs text-[#00D6FF]">
                    {action.target}
                  </p>
                </div>

                <div>
                  <div className="text-[10px] font-mono uppercase tracking-[0.15em] text-[#929DAC]">
                    Recommendation Rationale
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-[#F5F7FA]">
                    {action.reason}
                  </p>
                </div>

                {action.expected_impact && (
                  <div>
                    <div className="text-[10px] font-mono uppercase tracking-[0.15em] text-[#35D49A]">
                      Expected Impact
                    </div>
                    <p className="mt-1 text-xs text-[#929DAC]">
                      {action.expected_impact}
                    </p>
                  </div>
                )}

                {action.operational_risk && (
                  <div>
                    <div className="text-[10px] font-mono uppercase tracking-[0.15em] text-[#F5B041]">
                      Operational Risk
                    </div>
                    <p className="mt-1 text-xs text-[#929DAC]">
                      {action.operational_risk}
                    </p>
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2 text-[10px] text-[#929DAC]">
                  <span className="rounded border border-white/10 px-2 py-1">
                    {action.approval_required
                      ? 'Analyst approval required'
                      : 'Approval not required'}
                  </span>

                  <span className="inline-flex items-center gap-1 rounded border border-[#00D6FF]/20 bg-[#00D6FF]/5 px-2 py-1 text-[#00D6FF]">
                    <LockKeyhole className="h-3 w-3" />
                    {action.sandbox_only
                      ? 'Sandbox only'
                      : 'Not sandbox restricted'}
                  </span>
                </div>

                {action.linked_mitre.length > 0 && (
                  <div>
                    <div className="text-[10px] font-mono uppercase tracking-[0.15em] text-[#929DAC]">
                      Linked MITRE Techniques
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {action.linked_mitre.map((technique) => (
                        <span
                          key={technique}
                          className="rounded border border-[#287BFF]/25 bg-[#287BFF]/10 px-2 py-1 font-mono text-[10px] text-[#7EACFF]"
                        >
                          {technique}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {action.approved_by && (
                  <div className="border-t border-white/[0.07] pt-3 text-xs text-[#929DAC]">
                    Decision recorded by{' '}
                    <span className="text-[#F5F7FA]">
                      {action.approved_by}
                    </span>
                    {action.decided_at && (
                      <span>
                        {' '}· {new Date(action.decided_at).toLocaleString()}
                      </span>
                    )}
                    {action.decision_note && (
                      <p className="mt-1 text-[#929DAC]">
                        Note: {action.decision_note}
                      </p>
                    )}
                  </div>
                )}

                {isPending ? (
                  <div className="flex flex-wrap gap-2 border-t border-white/[0.07] pt-4">
                    <button
                      onClick={() => handleDecision(action, 'approve')}
                      disabled={
                        !!busyId ||
                        !analyst.trim() ||
                        !canApprove
                      }
                      title={
                        !canApprove
                          ? 'Approval blocked because this action is not sandbox-only.'
                          : 'Record analyst approval'
                      }
                      className="inline-flex items-center gap-1.5 rounded-md bg-[#35D49A] px-3.5 py-2 text-xs font-semibold text-[#06120D] hover:bg-[#50e5ad] disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      {isBusy ? 'Submitting...' : 'Approve'}
                    </button>

                    <button
                      onClick={() => handleDecision(action, 'reject')}
                      disabled={!!busyId || !analyst.trim()}
                      className="inline-flex items-center gap-1.5 rounded-md border border-[#FF4057]/35 bg-[#FF4057]/10 px-3.5 py-2 text-xs font-medium text-[#FF4057] hover:bg-[#FF4057]/20 disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <XCircle className="h-3.5 w-3.5" />
                      Reject
                    </button>
                  </div>
                ) : (
                  <div className="flex items-center gap-2 border-t border-white/[0.07] pt-3 text-xs text-[#929DAC]">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    This recommendation already has a recorded decision.
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      <div className="rounded-lg border border-[#F5B041]/20 bg-[#F5B041]/5 p-4">
        <div className="flex items-start gap-2">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#F5B041]" />
          <div>
            <div className="text-xs font-semibold text-[#F5B041]">
              Response Safety Boundary
            </div>
            <p className="mt-1 text-xs leading-relaxed text-[#929DAC]">
              This interface records analyst decisions; it does not itself
              execute containment actions. Demo approvals are simulated.
              Live decisions are submitted to the existing backend, where
              sandbox restrictions and human-approval safeguards must remain
              enforced.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
