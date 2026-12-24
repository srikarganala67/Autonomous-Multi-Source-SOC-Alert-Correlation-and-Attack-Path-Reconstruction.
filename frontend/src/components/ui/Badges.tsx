import React from 'react';
import type { Severity } from '../../types/aegis';

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const norm = severity.toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: 'bg-[#FF4057]/12 text-[#FF4057] border-[#FF4057]/30',
    HIGH: 'bg-[#F5B041]/12 text-[#F5B041] border-[#F5B041]/30',
    MEDIUM: 'bg-[#287BFF]/12 text-[#5CA0FF] border-[#287BFF]/30',
    LOW: 'bg-[#35D49A]/10 text-[#35D49A] border-[#35D49A]/25',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wider ${styles[norm] || styles.LOW}`}
    >
      {norm}
    </span>
  );
}

export function ProvenanceBadge({ provenance }: { provenance: string }) {
  const p = provenance.toLowerCase();
  const isReal = p.includes('real') || p.includes('cicids');
  const isSynth = p.includes('synthetic');
  const cls = isReal
    ? 'bg-[#35D49A]/10 text-[#35D49A] border-[#35D49A]/25'
    : isSynth
      ? 'bg-[#F5B041]/10 text-[#F5B041] border-[#F5B041]/25'
      : 'bg-[#929DAC]/10 text-[#929DAC] border-[#929DAC]/25';
  const label = isReal ? 'REAL · CIC-IDS2017' : isSynth ? 'SYNTHETIC BENCHMARK' : provenance.toUpperCase();

  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wider ${cls}`}
    >
      {label}
    </span>
  );
}

export function SourceTag({ source }: { source: string }) {
  const map: Record<string, string> = {
    firewall: 'text-[#5CA0FF] bg-[#287BFF]/10 border-[#287BFF]/25',
    authentication: 'text-[#F5B041] bg-[#F5B041]/10 border-[#F5B041]/25',
    dns: 'text-[#00D6FF] bg-[#00D6FF]/10 border-[#00D6FF]/25',
    endpoint: 'text-[#FF4057] bg-[#FF4057]/10 border-[#FF4057]/25',
    network_flow: 'text-[#35D49A] bg-[#35D49A]/10 border-[#35D49A]/25',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider ${
        map[source.toLowerCase()] || 'text-[#929DAC] bg-white/5 border-white/10'
      }`}
    >
      {source.replace('_', ' ')}
    </span>
  );
}

export function SectionHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string;
  title: string;
  description?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-3 border-b border-white/[0.07] pb-5 md:flex-row md:items-end md:justify-between">
      <div>
        <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00D6FF]">
          {eyebrow}
        </div>
        <h2 className="mt-1.5 text-2xl font-medium tracking-[-0.025em] text-[#F5F7FA]">
          {title}
        </h2>
        {description && (
          <p className="mt-1 max-w-2xl text-sm text-[#929DAC]">{description}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}
