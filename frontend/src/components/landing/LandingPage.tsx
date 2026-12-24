import React, { useEffect, useRef, useState } from 'react';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  Cpu,
  Database,
  GitBranch,
  Layers,
  Lock,
  Network,
  Radar,
  Shield,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { EarthCanvas } from '../../scene/EarthCanvas';
import { GLOBE_NODES, type GlobeTelemetryNode } from '../../scene/HolographicEarth';
import { STORY_BEATS } from '../../scene/keyframes';
import type { DemoSnapshot } from '../../api/client';

gsap.registerPlugin(ScrollTrigger);

interface LandingPageProps {
  snapshot: DemoSnapshot;
  onGetStarted: () => void;
  onExploreDemo: () => void;
}

const TELEMETRY_SOURCES = [
  {
    id: 'firewall',
    name: 'Firewall Logs',
    desc: 'Edge SYN sweeps, port probes, ACL denies, and volumetric floods.',
    fields: 'src_ip · dst_ip · dst_port · action',
    accent: '#287BFF',
    rawSample: {
      ts: '2026-12-24T05:10:00Z',
      log_source: 'palo_alto_fw',
      srcip: '198.51.100.44',
      dstip: '10.20.4.15',
      dsport: 445,
      action: 'blocked',
      type: 'port_scan',
    },
    normalizedSample: {
      source: 'firewall',
      event_type: 'port_scan',
      severity: 'MEDIUM',
      kill_chain_stage: 'RECONNAISSANCE',
      mitre_tags: ['T1046 · Network Service Discovery'],
      signature: 'firewall|port_scan|198.51.100.44|10.20.4.15||b5993630',
    },
  },
  {
    id: 'authentication',
    name: 'Authentication',
    desc: 'SSH/VPN brute-force bursts, anomalous logons, and privilege events.',
    fields: 'user · auth_result · src_ip · host',
    accent: '#F5B041',
    rawSample: {
      timestamp: '2026-12-24T05:12:00Z',
      source: 'vpn_sso',
      AccountName: 'svc_backup',
      auth_result: 'failure',
      IpAddress: '198.51.100.44',
      hostname: 'vpn-gw-01',
    },
    normalizedSample: {
      source: 'authentication',
      event_type: 'auth_failed',
      severity: 'HIGH',
      kill_chain_stage: 'CREDENTIAL_ACCESS',
      mitre_tags: ['T1110 · Brute Force'],
      signature: 'authentication|auth_failed|198.51.100.44|vpn-gw-01||b5993630',
    },
  },
  {
    id: 'dns',
    name: 'DNS Telemetry',
    desc: 'High-entropy queries, tunneling indicators, and C2 beaconing.',
    fields: 'domain · qtype · src_ip · protocol',
    accent: '#00D6FF',
    rawSample: {
      '@timestamp': '2026-12-24T05:18:40Z',
      source: 'zeek_dns',
      src_ip: '10.20.1.10',
      host: 'dc-core-01',
      qname: 'sync-a9f3.beacon-telemetry.invalid',
      type: 'dns_c2_beacon',
    },
    normalizedSample: {
      source: 'dns',
      event_type: 'dns_c2_beacon',
      severity: 'HIGH',
      kill_chain_stage: 'COMMAND_AND_CONTROL',
      mitre_tags: ['T1071.004 · Application Layer Protocol: DNS'],
      signature: 'dns|dns_c2_beacon|10.20.1.10|sync-a9f3.beacon-telemetry.invalid||b5993631',
    },
  },
  {
    id: 'endpoint',
    name: 'Endpoint / EDR',
    desc: 'Obfuscated PowerShell, LSASS access, and SMB lateral pivots.',
    fields: 'host · process · parent · cmdline',
    accent: '#FF4057',
    rawSample: {
      UtcTime: '2026-12-24T05:14:50Z',
      Channel: 'Sysmon',
      Hostname: 'ws-finance-04',
      User: 'svc_backup',
      Image: 'powershell.exe',
      CommandLine: 'powershell.exe -nop -w hidden -enc ...',
    },
    normalizedSample: {
      source: 'endpoint',
      event_type: 'powershell_encoded_command',
      severity: 'HIGH',
      kill_chain_stage: 'EXECUTION',
      mitre_tags: ['T1059.001 · PowerShell'],
      signature: 'endpoint|powershell_encoded_command|svc_backup|ws-finance-04|powershell.exe',
    },
  },
  {
    id: 'network_flow',
    name: 'Network Flows',
    desc: 'Real CIC-IDS2017 feature vectors scored by RF + IF + Autoencoder.',
    fields: 'flow_duration · iat · flags · bytes/s',
    accent: '#35D49A',
    rawSample: {
      event_id: 'cicids-portscan-001',
      source_file: 'Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv',
      data_provenance: 'real_cicids2017_csv',
      ground_truth_label: 'PortScan',
      destination_port: 80,
    },
    normalizedSample: {
      source: 'network_flow',
      event_type: 'port_scan',
      severity: 'MEDIUM',
      provenance: 'real_cicids2017_csv',
      mitre_tags: ['T1046 · Network Service Discovery'],
      note: 'No synthetic IPs fabricated for real CIC-IDS2017 flow records',
    },
  },
];

const ARCH_STACK = [
  {
    layer: 'API & Orchestration',
    items: ['FastAPI (9 route modules)', 'Pydantic v2 Schemas', 'SQLite WAL Sandboxes', 'Apache Kafka / Local Broker'],
    icon: Terminal,
  },
  {
    layer: 'Correlation Engine',
    items: ['Multi-Source Normalizer', 'Windowed Signature Dedup', 'Union-Find Entity Clustering', 'Directed Temporal DAG'],
    icon: GitBranch,
  },
  {
    layer: 'ML & Intelligence',
    items: ['CIC-IDS2017 Random Forest', 'Isolation Forest + PyTorch AE', 'SHAP Feature Attribution', 'MITRE ATT&CK v14.1 + OTX'],
    icon: Cpu,
  },
  {
    layer: 'Presentation & Fraud',
    items: ['React + TypeScript + Three.js', 'GSAP ScrollTrigger + Recharts', 'Preserved Streamlit Fallback', 'Separate GraphSAGE Fraud Domain'],
    icon: Layers,
  },
];

export function LandingPage({ snapshot, onGetStarted, onExploreDemo }: LandingPageProps) {
  const storyContainerRef = useRef<HTMLDivElement>(null);
  const scrollProgressRef = useRef(0);
  const [activeBeat, setActiveBeat] = useState(0);
  const [scrolled, setScrolled] = useState(false);
  const [selectedNode, setSelectedNode] = useState<GlobeTelemetryNode | null>(null);
  const [signalFilter, setSignalFilter] = useState<'all' | 'threat' | 'core'>('all');
  const [activeSourceId, setActiveSourceId] = useState<string>('firewall');
  const [activeStageIdx, setActiveStageIdx] = useState<number>(0);

  const m = snapshot.metrics;
  const primaryIncident = snapshot.incidents[0];
  const activeSource =
    TELEMETRY_SOURCES.find((s) => s.id === activeSourceId) || TELEMETRY_SOURCES[0];
  const activeTimelineStep = primaryIncident?.timeline[activeStageIdx] || primaryIncident?.timeline[0];

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 36);
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    const el = storyContainerRef.current;
    if (!el) return;

    const trigger = ScrollTrigger.create({
      trigger: el,
      start: 'top top',
      end: 'bottom bottom',
      scrub: 0.25,
      onUpdate: (self) => {
        scrollProgressRef.current = self.progress;
      },
    });

    return () => {
      trigger.kill();
    };
  }, []);

  const beat = STORY_BEATS[activeBeat] || STORY_BEATS[0];

  const scrollToBeat = (index: number) => {
    const el = storyContainerRef.current;
    if (!el) return;
    const totalScroll = el.offsetHeight - window.innerHeight;
    const targetFrac = (STORY_BEATS[index].start + STORY_BEATS[index].end) / 2;
    window.scrollTo({
      top: el.offsetTop + totalScroll * targetFrac,
      behavior: 'smooth',
    });
  };

  return (
    <div className="min-h-screen bg-[#05070B] text-[#F5F7FA]">
      {/* Minimal Fixed Navigation */}
      <header
        className={`fixed inset-x-0 top-0 z-50 transition-all duration-300 ${
          scrolled
            ? 'border-b border-white/[0.08] bg-[#05070B]/80 backdrop-blur-xl'
            : 'bg-transparent'
        }`}
      >
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-6 lg:px-10">
          <a href="#top" className="flex shrink-0 items-center gap-2.5 whitespace-nowrap">
            <div className="flex h-8 w-8 items-center justify-center rounded-md border border-[#287BFF]/40 bg-[#0A1324]">
              <Shield className="h-4 w-4 text-[#00D6FF]" />
            </div>
            <div className="leading-none">
              <div className="text-sm font-semibold tracking-[0.18em] text-[#F5F7FA]">AEGIS</div>
              <div className="mt-0.5 font-mono text-[9px] tracking-[0.16em] text-[#929DAC]">
                AUTONOMOUS GUARDIAN
              </div>
            </div>
          </a>

          <nav className="hidden items-center gap-8 whitespace-nowrap text-[13px] text-[#929DAC] lg:flex">
            <a href="#overview" className="transition hover:text-[#F5F7FA]">
              Overview
            </a>
            <a href="#intelligence" className="transition hover:text-[#F5F7FA]">
              Intelligence
            </a>
            <a href="#technology" className="transition hover:text-[#F5F7FA]">
              Technology
            </a>
            <a href="#architecture" className="transition hover:text-[#F5F7FA]">
              Architecture
            </a>
            <button onClick={onExploreDemo} className="transition hover:text-[#00D6FF]">
              Live Demo
            </button>
          </nav>

          <button
            onClick={onGetStarted}
            className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-[#287BFF] px-4 py-2 text-xs font-medium tracking-wider text-white transition hover:bg-[#3b88ff]"
          >
            GET STARTED
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </header>

      {/* FIVE-BEAT CINEMATIC 3D SCROLL STAGE */}
      <section id="top" ref={storyContainerRef} className="relative h-[440vh]">
        <div className="sticky top-0 h-screen w-full overflow-hidden">
          {/* 3D Holographic Earth Stage */}
          <div className="absolute inset-0">
            <EarthCanvas
              scrollProgressRef={scrollProgressRef}
              selectedNodeId={selectedNode?.id ?? null}
              signalFilter={signalFilter}
              onSelectNode={setSelectedNode}
              onBeatChange={setActiveBeat}
            />
          </div>

          {/* Subtle vignette for legible editorial typography */}
          <div
            className="pointer-events-none absolute inset-0"
            style={{
              background:
                'radial-gradient(ellipse at center, rgba(5,7,11,0.08) 0%, rgba(5,7,11,0.58) 72%, rgba(5,7,11,0.92) 100%)',
            }}
          />

          {/* Beat Story Copy Overlay */}
          <div className="pointer-events-none relative z-10 mx-auto flex h-full max-w-7xl flex-col justify-between px-6 pb-8 pt-24 lg:px-10">
            {/* Top Bar: Beat indicator + Interactive 3D Signal Filter + Beat Dots */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="inline-flex items-center gap-2.5 rounded-full border border-white/10 bg-[#0A0F18]/65 px-3.5 py-1.5 backdrop-blur-md">
                <span className="h-1.5 w-1.5 rounded-full bg-[#00D6FF]" />
                <span className="font-mono text-[10px] tracking-[0.22em] text-[#F5F7FA]">
                  BEAT {beat.number} / 05 — {beat.label}
                </span>
              </div>

              <div className="pointer-events-auto flex items-center gap-3">
                {/* Interactive 3D signal layer filter */}
                <div className="hidden items-center rounded-md border border-white/12 bg-[#0A0F18]/75 p-0.5 font-mono text-[10px] backdrop-blur-md sm:inline-flex">
                  {(['all', 'threat', 'core'] as const).map((f) => (
                    <button
                      key={f}
                      onClick={() => setSignalFilter(f)}
                      className={`rounded px-2.5 py-1 uppercase transition ${
                        signalFilter === f
                          ? f === 'threat'
                            ? 'bg-[#FF4057]/20 text-[#FF4057]'
                            : 'bg-[#287BFF]/25 text-[#00D6FF]'
                          : 'text-[#929DAC] hover:text-[#F5F7FA]'
                      }`}
                    >
                      {f === 'all' ? 'All Signals' : f === 'threat' ? 'Threat Paths' : 'Core Mesh'}
                    </button>
                  ))}
                </div>

                <div className="hidden items-center gap-1.5 md:flex">
                  {STORY_BEATS.map((b, i) => (
                    <button
                      key={b.id}
                      onClick={() => scrollToBeat(i)}
                      title={b.label}
                      className={`h-1.5 rounded-full transition-all duration-300 ${
                        i === activeBeat ? 'w-7 bg-[#00D6FF]' : 'w-2 bg-white/20 hover:bg-white/40'
                      }`}
                    />
                  ))}
                </div>
              </div>
            </div>

            {/* Active Beat Editorial Copy */}
            <AnimatePresence mode="wait">
              <motion.div
                key={beat.id}
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -10 }}
                transition={{ duration: 0.35, ease: 'easeOut' }}
                className={`flex flex-col ${
                  beat.align === 'center'
                    ? 'items-center text-center'
                    : beat.align === 'right'
                      ? 'items-end text-right'
                      : 'items-start text-left'
                }`}
              >
                {activeBeat === 0 && (
                  <div className="mb-4 font-mono text-[11px] uppercase tracking-[0.32em] text-[#00D6FF]">
                    AEGIS · Autonomous AI Guardian
                  </div>
                )}

                <h1
                  className="max-w-3xl text-balance font-medium tracking-[-0.035em] text-[#F5F7FA]"
                  style={{
                    fontSize:
                      activeBeat === 0
                        ? 'clamp(2.8rem, 6.2vw, 5.4rem)'
                        : 'clamp(2.1rem, 4.4vw, 3.8rem)',
                    lineHeight: activeBeat === 0 ? 0.98 : 1.04,
                  }}
                >
                  {beat.headline}
                </h1>

                <p className="mt-4 max-w-xl text-sm leading-relaxed text-[#929DAC] sm:text-base">
                  {beat.subcopy}
                </p>

                {(activeBeat === 0 || activeBeat === 4) && (
                  <div className="pointer-events-auto mt-8 flex flex-wrap items-center justify-center gap-3">
                    <button
                      onClick={onGetStarted}
                      className="inline-flex items-center gap-2 rounded-md bg-[#287BFF] px-6 py-3 text-xs font-medium tracking-[0.12em] text-white transition hover:bg-[#3b88ff]"
                    >
                      GET STARTED
                      <ArrowRight className="h-4 w-4" />
                    </button>
                    <button
                      onClick={onExploreDemo}
                      className="inline-flex items-center gap-2 rounded-md border border-white/15 bg-[#0A0F18]/70 px-6 py-3 text-xs font-medium tracking-[0.12em] text-[#F5F7FA] backdrop-blur-md transition hover:border-[#00D6FF]/60 hover:text-[#00D6FF]"
                    >
                      EXPLORE LIVE DEMO
                      <ArrowUpRight className="h-4 w-4" />
                    </button>
                  </div>
                )}
              </motion.div>
            </AnimatePresence>

            {/* Bottom contextual intelligence strip + Interactive Sensor Quick-Select */}
            <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
              <div className="grid grid-cols-2 gap-3 sm:flex sm:items-center sm:gap-3">
                <div className="panel-glass rounded-md px-3.5 py-2">
                  <div className="font-mono text-[9px] uppercase tracking-[0.18em] text-[#929DAC]">
                    Compression
                  </div>
                  <div className="font-mono text-sm font-medium tabular-nums text-[#F5F7FA]">
                    {m.alert_compression_ratio}×
                  </div>
                </div>
                <div className="panel-glass rounded-md px-3.5 py-2">
                  <div className="font-mono text-[9px] uppercase tracking-[0.18em] text-[#929DAC]">
                    Noise Suppressed
                  </div>
                  <div className="font-mono text-sm font-medium tabular-nums text-[#00D6FF]">
                    {m.noise_suppression_pct}%
                  </div>
                </div>
                <div className="panel-glass rounded-md px-3.5 py-2">
                  <div className="font-mono text-[9px] uppercase tracking-[0.18em] text-[#929DAC]">
                    Eval Runtime
                  </div>
                  <div className="font-mono text-sm font-medium tabular-nums text-[#35D49A]">
                    {m.correlation_runtime_ms} ms
                  </div>
                </div>
                <div className="panel-glass hidden rounded-md px-3.5 py-2 sm:block">
                  <div className="font-mono text-[9px] uppercase tracking-[0.18em] text-[#929DAC]">
                    MITRE Techniques
                  </div>
                  <div className="font-mono text-sm font-medium tabular-nums text-[#F5F7FA]">
                    {snapshot.mitre_catalog.technique_count} mapped
                  </div>
                </div>
              </div>

              {/* Interactive globe sensor pills or selected node card */}
              <div className="pointer-events-auto flex flex-col items-end gap-2">
                {selectedNode && (
                  <div className="panel-glass flex items-start justify-between gap-4 rounded-md px-3.5 py-2.5 text-left">
                    <div>
                      <div className="flex items-center gap-2 font-mono text-[10px] text-[#00D6FF]">
                        <span
                          className="h-1.5 w-1.5 rounded-full"
                          style={{
                            backgroundColor:
                              selectedNode.kind === 'threat' ? '#FF4057' : '#00D6FF',
                          }}
                        />
                        {selectedNode.label} · {selectedNode.source}
                      </div>
                      <div className="mt-0.5 max-w-xs text-[11px] text-[#929DAC]">
                        {selectedNode.detail}
                      </div>
                    </div>
                    <button
                      onClick={() => setSelectedNode(null)}
                      className="text-[#929DAC] hover:text-white"
                      aria-label="Clear selected globe node"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                )}

                <div className="hidden flex-wrap items-center justify-end gap-1.5 sm:flex">
                  {GLOBE_NODES.slice(0, 5).map((node) => {
                    const active = selectedNode?.id === node.id;
                    return (
                      <button
                        key={node.id}
                        onClick={() => setSelectedNode(active ? null : node)}
                        className={`rounded border px-2 py-1 font-mono text-[10px] transition ${
                          active
                            ? 'border-[#00D6FF] bg-[#00D6FF]/15 text-[#F5F7FA]'
                            : 'border-white/10 bg-[#0A0F18]/70 text-[#929DAC] hover:border-white/25 hover:text-[#F5F7FA]'
                        }`}
                      >
                        {node.label}
                      </button>
                    );
                  })}
                </div>
                <div className="font-mono text-[10px] tracking-[0.16em] text-[#929DAC]">
                  DRAG GLOBE TO ORBIT · CLICK NODES TO INSPECT
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* INTELLIGENCE OVERVIEW */}
      <section id="overview" className="border-t border-white/[0.06] bg-[#0A0F18] py-24">
        <div className="mx-auto max-w-7xl px-6 lg:px-10">
          <div className="max-w-3xl">
            <div className="font-mono text-[11px] uppercase tracking-[0.22em] text-[#00D6FF]">
              Intelligence Overview
            </div>
            <h2 className="mt-3 text-3xl font-medium tracking-[-0.03em] text-[#F5F7FA] sm:text-4xl">
              Intelligence That Protects. Insights That Connect.
            </h2>
            <p className="mt-4 text-base leading-relaxed text-[#929DAC]">
              Enterprise SOC teams drown in thousands of disconnected firewall, identity, DNS, and
              endpoint alerts. AEGIS normalizes heterogeneous telemetry, suppresses duplicate burst
              noise, and reconstructs directed, MITRE-mapped attack narratives backed by human-approved
              containment playbooks.
            </p>
          </div>

          <div className="mt-14 grid gap-px overflow-hidden rounded-lg border border-white/[0.08] bg-white/[0.08] md:grid-cols-3">
            <div className="bg-[#0A0F18] p-8 transition hover:bg-[#0D1420]">
              <Radar className="h-5 w-5 text-[#00D6FF]" />
              <div className="mt-5 font-mono text-3xl font-medium tabular-nums text-[#F5F7FA]">
                {m.raw_events_processed} → {m.incidents_created}
              </div>
              <div className="mt-1.5 text-sm font-medium text-[#F5F7FA]">
                Measured Alert Consolidation
              </div>
              <p className="mt-2 text-sm leading-relaxed text-[#929DAC]">
                {m.benign_filtered} routine benign events filtered and {m.suppressed_duplicates}{' '}
                repeated burst duplicates suppressed on the reproducible benchmark run.
              </p>
            </div>
            <div className="bg-[#0A0F18] p-8 transition hover:bg-[#0D1420]">
              <Network className="h-5 w-5 text-[#287BFF]" />
              <div className="mt-5 font-mono text-3xl font-medium tabular-nums text-[#F5F7FA]">
                {primaryIncident?.stages.length ?? 0} Stages
              </div>
              <div className="mt-1.5 text-sm font-medium text-[#F5F7FA]">
                Causal Attack-Path Reconstruction
              </div>
              <p className="mt-2 text-sm leading-relaxed text-[#929DAC]">
                Directed temporal graph connecting source IPs, accounts, hosts, processes, and
                domains strictly from observed timestamps and shared entities.
              </p>
            </div>
            <div className="bg-[#0A0F18] p-8 transition hover:bg-[#0D1420]">
              <ShieldCheck className="h-5 w-5 text-[#35D49A]" />
              <div className="mt-5 font-mono text-3xl font-medium tabular-nums text-[#F5F7FA]">
                Sandbox Gate
              </div>
              <div className="mt-1.5 text-sm font-medium text-[#F5F7FA]">
                Human-Approved Containment
              </div>
              <p className="mt-2 text-sm leading-relaxed text-[#929DAC]">
                High-impact actions like host isolation and account freezes always require explicit
                analyst approval and remain isolated in local SQLite sandboxes.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* MULTI-SOURCE TELEMETRY (INTERACTIVE NORMALIZATION INSPECTOR) */}
      <section id="intelligence" className="border-t border-white/[0.06] bg-[#05070B] py-24">
        <div className="mx-auto max-w-7xl px-6 lg:px-10">
          <div className="flex flex-col justify-between gap-6 md:flex-row md:items-end">
            <div className="max-w-2xl">
              <div className="font-mono text-[11px] uppercase tracking-[0.22em] text-[#00D6FF]">
                Multi-Source Intelligence
              </div>
              <h2 className="mt-3 text-3xl font-medium tracking-[-0.03em] text-[#F5F7FA] sm:text-4xl">
                Five heterogeneous sources. One canonical schema.
              </h2>
            </div>
            <div className="font-mono text-[11px] text-[#929DAC]">
              Click any source below to inspect live schema normalization
            </div>
          </div>

          <div className="mt-10 grid gap-4 md:grid-cols-2 lg:grid-cols-5">
            {TELEMETRY_SOURCES.map((src) => {
              const selected = src.id === activeSource.id;
              return (
                <button
                  key={src.id}
                  onClick={() => setActiveSourceId(src.id)}
                  className={`panel-surface flex flex-col justify-between rounded-lg p-5 text-left transition ${
                    selected
                      ? 'border-[#00D6FF]/60 bg-[#131C2B]'
                      : 'hover:border-white/25 hover:bg-[#121A27]'
                  }`}
                >
                  <div>
                    <div
                      className="h-1 w-8 rounded-full"
                      style={{ backgroundColor: src.accent }}
                    />
                    <h3 className="mt-4 text-base font-medium text-[#F5F7FA]">{src.name}</h3>
                    <p className="mt-2 text-xs leading-relaxed text-[#929DAC]">{src.desc}</p>
                  </div>
                  <div className="mt-5 border-t border-white/[0.07] pt-3 font-mono text-[10px] text-[#929DAC]">
                    {src.fields}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Interactive Raw -> Normalized Inspector */}
          <div className="panel-surface mt-6 grid gap-4 rounded-lg p-5 lg:grid-cols-2">
            <div>
              <div className="mb-2 flex items-center justify-between font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
                <span>Raw Heterogeneous Input ({activeSource.name})</span>
                <span className="text-[#F5B041]">UNNORMALIZED</span>
              </div>
              <pre className="overflow-x-auto rounded-md border border-white/[0.06] bg-[#05070B] p-4 font-mono text-[11px] leading-relaxed text-[#929DAC]">
                {JSON.stringify(activeSource.rawSample, null, 2)}
              </pre>
            </div>
            <div>
              <div className="mb-2 flex items-center justify-between font-mono text-[10px] uppercase tracking-[0.18em] text-[#00D6FF]">
                <span>Canonical NormalizedEvent Output</span>
                <span className="text-[#35D49A]">MITRE TAGGED</span>
              </div>
              <pre className="overflow-x-auto rounded-md border border-[#287BFF]/25 bg-[#05070B] p-4 font-mono text-[11px] leading-relaxed text-[#F5F7FA]">
                {JSON.stringify(activeSource.normalizedSample, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      </section>

      {/* ATTACK-PATH & EXPLAINABLE PIPELINE (INTERACTIVE STAGE EXPLORER) */}
      <section className="aegis-grid-bg border-t border-white/[0.06] bg-[#0A0F18] py-24">
        <div className="mx-auto max-w-7xl px-6 lg:px-10">
          <div className="grid gap-12 lg:grid-cols-12 lg:items-start">
            <div className="lg:col-span-5">
              <div className="font-mono text-[11px] uppercase tracking-[0.22em] text-[#00D6FF]">
                Explainable Correlation
              </div>
              <h2 className="mt-3 text-3xl font-medium tracking-[-0.03em] text-[#F5F7FA] sm:text-4xl">
                Every hop backed by timestamps, entities, and MITRE evidence.
              </h2>
              <p className="mt-4 text-sm leading-relaxed text-[#929DAC]">
                Select any stage on the right to inspect how AEGIS links fragmented alerts into a
                single chronological narrative without inventing unverified facts.
              </p>

              <div className="mt-8 space-y-3">
                <div className="flex items-start gap-3">
                  <Activity className="mt-0.5 h-4 w-4 text-[#00D6FF]" />
                  <div>
                    <div className="text-sm font-medium text-[#F5F7FA]">
                      Windowed Signature Deduplication
                    </div>
                    <div className="text-xs text-[#929DAC]">
                      Retains full raw event IDs while collapsing noisy bursts.
                    </div>
                  </div>
                </div>
                <div className="flex items-start gap-3">
                  <Lock className="mt-0.5 h-4 w-4 text-[#35D49A]" />
                  <div>
                    <div className="text-sm font-medium text-[#F5F7FA]">
                      Evidence-Bounded Copilot Guardrails
                    </div>
                    <div className="text-xs text-[#929DAC]">
                      Verifies every IP, host, user, and technique ID against empirical context.
                    </div>
                  </div>
                </div>
                <div className="flex items-start gap-3">
                  <Database className="mt-0.5 h-4 w-4 text-[#F5B041]" />
                  <div>
                    <div className="text-sm font-medium text-[#F5F7FA]">
                      Fraud Graph Kept Strictly Separate
                    </div>
                    <div className="text-xs text-[#929DAC]">
                      Undirected GraphSAGE fraud intelligence remains isolated under{' '}
                      <code className="font-mono text-[#F5F7FA]">/api/v1/fraud</code>.
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* Interactive Attack-Chain Stepper */}
            <div className="panel-surface rounded-lg p-6 lg:col-span-7">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] pb-4">
                <div>
                  <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#FF4057]">
                    {primaryIncident?.incident_id} · {primaryIncident?.severity}
                  </div>
                  <div className="mt-1 text-base font-medium text-[#F5F7FA]">
                    {primaryIncident?.title}
                  </div>
                </div>
                <span className="rounded border border-[#F5B041]/30 bg-[#F5B041]/10 px-2 py-0.5 font-mono text-[10px] text-[#F5B041]">
                  SYNTHETIC BENCHMARK
                </span>
              </div>

              <div className="mt-5 grid gap-2.5 sm:grid-cols-2">
                {primaryIncident?.timeline.slice(0, 8).map((entry, idx) => {
                  const selected = idx === activeStageIdx;
                  return (
                    <button
                      key={entry.cluster_id}
                      onClick={() => setActiveStageIdx(idx)}
                      className={`rounded-md border p-3 text-left transition ${
                        selected
                          ? 'border-[#00D6FF]/65 bg-[#121D2E]'
                          : 'border-white/[0.06] bg-[#0A0F18] hover:border-white/20'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10px] text-[#00D6FF]">
                          {String(entry.step).padStart(2, '0')} · {entry.source.toUpperCase()}
                        </span>
                        <span className="font-mono text-[10px] text-[#929DAC]">
                          {entry.event_count}×
                        </span>
                      </div>
                      <div className="mt-1 text-xs font-medium text-[#F5F7FA]">
                        {entry.stage.replace(/_/g, ' ')}
                      </div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {entry.mitre_techniques.map((tid) => (
                          <span
                            key={tid}
                            className="rounded bg-[#287BFF]/12 px-1.5 py-0.5 font-mono text-[9px] text-[#6CA8FF]"
                          >
                            {tid}
                          </span>
                        ))}
                      </div>
                    </button>
                  );
                })}
              </div>

              {activeTimelineStep && (
                <div className="mt-4 rounded-md border border-[#287BFF]/25 bg-[#05070B] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-[#00D6FF]">
                    <span>
                      STEP {String(activeTimelineStep.step).padStart(2, '0')} EVIDENCE DETAIL
                    </span>
                    <span className="text-[#929DAC]">
                      {new Date(activeTimelineStep.timestamp).toISOString().replace('T', ' ').slice(0, 19)}{' '}
                      UTC
                    </span>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-[#F5F7FA]">
                    {activeTimelineStep.summary}
                  </p>
                  <div className="mt-2.5 flex flex-wrap gap-1.5">
                    {activeTimelineStep.entities.map((ent) => (
                      <span
                        key={ent}
                        className="rounded border border-white/10 bg-[#0A0F18] px-2 py-0.5 font-mono text-[10px] text-[#929DAC]"
                      >
                        {ent}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* TECHNOLOGY ARCHITECTURE */}
      <section id="technology" className="border-t border-white/[0.06] bg-[#05070B] py-24">
        <div id="architecture" className="mx-auto max-w-7xl px-6 lg:px-10">
          <div className="max-w-2xl">
            <div className="font-mono text-[11px] uppercase tracking-[0.22em] text-[#00D6FF]">
              Technology Architecture
            </div>
            <h2 className="mt-3 text-3xl font-medium tracking-[-0.03em] text-[#F5F7FA] sm:text-4xl">
              Built directly on the real AEGIS codebase.
            </h2>
            <p className="mt-3 text-sm text-[#929DAC]">
              Zero rewritten mocks. Every existing FastAPI route, trained CIC-IDS2017 model, SQLite
              sandbox, and Streamlit dashboard is preserved alongside the new correlation engine and
              React 3D platform.
            </p>
          </div>

          <div className="mt-12 grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            {ARCH_STACK.map((group) => {
              const Icon = group.icon;
              return (
                <div key={group.layer} className="panel-surface rounded-lg p-6">
                  <Icon className="h-5 w-5 text-[#287BFF]" />
                  <h3 className="mt-4 text-sm font-medium text-[#F5F7FA]">{group.layer}</h3>
                  <ul className="mt-4 space-y-2">
                    {group.items.map((item) => (
                      <li
                        key={item}
                        className="border-l border-white/10 pl-3 font-mono text-[11px] text-[#929DAC]"
                      >
                        {item}
                      </li>
                    ))}
                  </ul>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* FINAL CTA */}
      <section className="border-t border-white/[0.06] bg-[#0A0F18] py-24">
        <div className="mx-auto max-w-4xl px-6 text-center lg:px-10">
          <div className="font-mono text-[11px] uppercase tracking-[0.24em] text-[#00D6FF]">
            Autonomous AI Guardian
          </div>
          <h2 className="mt-4 text-balance text-3xl font-medium tracking-[-0.03em] text-[#F5F7FA] sm:text-5xl">
            Understand the Threat. See the Bigger Picture.
          </h2>
          <p className="mx-auto mt-4 max-w-xl text-sm leading-relaxed text-[#929DAC]">
            Launch the full enterprise SOC console to explore live API health, directed temporal
            attack graphs, chronological timelines, validation metrics, and sandboxed containment
            playbooks.
          </p>
          <div className="mt-9 flex flex-wrap items-center justify-center gap-3">
            <button
              onClick={onGetStarted}
              className="inline-flex items-center gap-2 rounded-md bg-[#287BFF] px-7 py-3.5 text-xs font-medium tracking-[0.12em] text-white transition hover:bg-[#3b88ff]"
            >
              GET STARTED
              <ArrowRight className="h-4 w-4" />
            </button>
            <button
              onClick={onExploreDemo}
              className="inline-flex items-center gap-2 rounded-md border border-white/15 bg-[#101722] px-7 py-3.5 text-xs font-medium tracking-[0.12em] text-[#F5F7FA] transition hover:border-[#00D6FF]/60 hover:text-[#00D6FF]"
            >
              EXPLORE LIVE DEMO
              <ArrowUpRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </section>

      <footer className="border-t border-white/[0.06] bg-[#05070B] py-8">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-3 px-6 text-xs text-[#929DAC] sm:flex-row lg:px-10">
          <div className="font-mono text-[11px]">
            AEGIS — Autonomous Multi-Source SOC Alert Correlation & Attack-Path Reconstruction
          </div>
          <div className="font-mono text-[10px]">
            Defensive Sandbox · Human-Approved Actions Only
          </div>
        </div>
      </footer>
    </div>
  );
}
