import React, { useEffect, useMemo, useState } from 'react';
import { Maximize2, Minus, Pause, Play, RotateCcw, SkipForward, X } from 'lucide-react';
import type {
  AttackGraphEdge,
  AttackGraphNode,
  AttackGraphPayload,
  AttackNodeType,
  CorrelatedIncident,
} from '../../types/aegis';
import { SectionHeader, SeverityBadge, SourceTag } from '../ui/Badges';

const NODE_STYLE: Record<AttackNodeType, { color: string; short: string; rank: number }> = {
  SOURCE_IP: { color: '#FF4057', short: 'SRC', rank: 0 },
  USER: { color: '#F5B041', short: 'USR', rank: 1 },
  HOST: { color: '#287BFF', short: 'HST', rank: 2 },
  PROCESS: { color: '#A78BFA', short: 'PRC', rank: 3 },
  DOMAIN: { color: '#00D6FF', short: 'DNS', rank: 3 },
  DEST_IP: { color: '#38BDF8', short: 'DST', rank: 3 },
  ALERT: { color: '#5CA0FF', short: 'ALT', rank: 4 },
  INCIDENT: { color: '#35D49A', short: 'INC', rank: 5 },
};

interface AttackGraphViewProps {
  incidents: CorrelatedIncident[];
  combinedGraph: AttackGraphPayload;
  selectedIncidentId: string | 'ALL';
  onSelectIncidentId: (id: string | 'ALL') => void;
}

export function AttackGraphView({
  incidents,
  combinedGraph,
  selectedIncidentId,
  onSelectIncidentId,
}: AttackGraphViewProps) {
  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [selectedNode, setSelectedNode] = useState<AttackGraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<AttackGraphEdge | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 });
  const [tracing, setTracing] = useState(false);
  const [traceIdx, setTraceIdx] = useState(-1);

  const activeGraph = useMemo(() => {
    if (selectedIncidentId === 'ALL') return combinedGraph;
    return incidents.find((i) => i.incident_id === selectedIncidentId)?.attack_graph || combinedGraph;
  }, [incidents, combinedGraph, selectedIncidentId]);

  // Step through causal attack_path automatically when tracing is active
  useEffect(() => {
    if (!tracing) return;
    const path = activeGraph.attack_path || [];
    if (path.length === 0) {
      setTracing(false);
      return;
    }
    const timer = window.setInterval(() => {
      setTraceIdx((prev) => {
        const next = prev + 1;
        if (next >= path.length) {
          setTracing(false);
          return path.length - 1;
        }
        const targetNode = activeGraph.nodes.find((n) => n.id === path[next]);
        if (targetNode) {
          setSelectedNode(targetNode);
          setSelectedEdge(null);
        }
        return next;
      });
    }, 1150);
    return () => window.clearInterval(timer);
  }, [tracing, activeGraph]);

  const handleStepTrace = () => {
    const path = activeGraph.attack_path || [];
    if (path.length === 0) return;
    const next = (traceIdx + 1) % path.length;
    setTraceIdx(next);
    const targetNode = activeGraph.nodes.find((n) => n.id === path[next]);
    if (targetNode) {
      setSelectedNode(targetNode);
      setSelectedEdge(null);
    }
  };

  const { filteredNodes, filteredEdges, positions, width, height } = useMemo(() => {
    const sevRank: Record<string, number> = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
    const minSev = severityFilter === 'ALL' ? 0 : sevRank[severityFilter] || 0;

    const nodes = activeGraph.nodes.filter((n) => {
      if (minSev > 0 && (sevRank[n.severity] || 1) < minSev) return false;
      if (
        sourceFilter !== 'ALL' &&
        n.type !== 'INCIDENT' &&
        n.source &&
        n.source.toLowerCase() !== sourceFilter.toLowerCase()
      ) {
        return false;
      }
      return true;
    });

    const nodeIds = new Set(nodes.map((n) => n.id));
    const edges = activeGraph.edges.filter((e) => nodeIds.has(e.source) && nodeIds.has(e.target));

    // Layered left-to-right causal layout by entity rank
    const columns: Record<number, AttackGraphNode[]> = {};
    nodes.forEach((n) => {
      const col = NODE_STYLE[n.type]?.rank ?? 2;
      if (!columns[col]) columns[col] = [];
      columns[col].push(n);
    });

    const colKeys = Object.keys(columns)
      .map(Number)
      .sort((a, b) => a - b);

    const maxRows = Math.max(1, ...colKeys.map((k) => columns[k].length));
    const colSpacing = 220;
    const rowSpacing = 88;
    const w = Math.max(920, colKeys.length * colSpacing + 180);
    const h = Math.max(460, maxRows * rowSpacing + 140);

    const pos: Record<string, { x: number; y: number }> = {};
    colKeys.forEach((k, ci) => {
      const colNodes = [...columns[k]].sort((a, b) =>
        (a.timestamp || '').localeCompare(b.timestamp || ''),
      );
      const totalH = (colNodes.length - 1) * rowSpacing;
      const startY = h / 2 - totalH / 2;
      colNodes.forEach((n, ri) => {
        pos[n.id] = {
          x: 110 + ci * colSpacing,
          y: startY + ri * rowSpacing,
        };
      });
    });

    return { filteredNodes: nodes, filteredEdges: edges, positions: pos, width: w, height: h };
  }, [activeGraph, sourceFilter, severityFilter]);

  const connectedSet = useMemo(() => {
    const s = new Set<string>();
    if (!selectedNode) return s;
    s.add(selectedNode.id);
    filteredEdges.forEach((e) => {
      if (e.source === selectedNode.id || e.target === selectedNode.id) {
        s.add(e.source);
        s.add(e.target);
      }
    });
    return s;
  }, [selectedNode, filteredEdges]);

  const availableSources = useMemo(() => {
    const set = new Set<string>();
    activeGraph.nodes.forEach((n) => {
      if (n.source && n.source !== 'correlation_engine') set.add(n.source);
    });
    return Array.from(set).sort();
  }, [activeGraph]);

  const resetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        eyebrow="Causal Temporal Graph"
        title="Interactive Attack-Path Reconstruction"
        description="Directed graph linking SOURCE_IP, USER, HOST, PROCESS, DOMAIN, DEST_IP, ALERT, and INCIDENT nodes chronologically. Strictly separate from the undirected financial fraud graph."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={selectedIncidentId}
              onChange={(e) => {
                onSelectIncidentId(e.target.value);
                setSelectedNode(null);
                setSelectedEdge(null);
              }}
              className="rounded-md border border-white/15 bg-[#101722] px-3 py-1.5 text-xs text-[#F5F7FA] focus:border-[#00D6FF] focus:outline-none"
            >
              <option value="ALL">All Correlated Incidents</option>
              {incidents.map((inc) => (
                <option key={inc.incident_id} value={inc.incident_id}>
                  {inc.incident_id} — {inc.title}
                </option>
              ))}
            </select>
            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="rounded-md border border-white/15 bg-[#101722] px-3 py-1.5 text-xs text-[#F5F7FA] focus:border-[#00D6FF] focus:outline-none"
            >
              <option value="ALL">All Sources</option>
              {availableSources.map((s) => (
                <option key={s} value={s}>
                  {s.replace('_', ' ')}
                </option>
              ))}
            </select>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded-md border border-white/15 bg-[#101722] px-3 py-1.5 text-xs text-[#F5F7FA] focus:border-[#00D6FF] focus:outline-none"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High+</option>
              <option value="MEDIUM">Medium+</option>
            </select>
          </div>
        }
      />

      {/* Node Legend & Zoom Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-[#929DAC]">
          {(Object.keys(NODE_STYLE) as AttackNodeType[]).map((t) => (
            <span key={t} className="inline-flex items-center gap-1.5 font-mono">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: NODE_STYLE[t].color }}
              />
              {t}
            </span>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {activeGraph.attack_path.length > 0 && (
            <>
              <button
                onClick={() => {
                  if (!tracing && traceIdx >= activeGraph.attack_path.length - 1) {
                    setTraceIdx(-1);
                  }
                  setTracing((t) => !t);
                }}
                className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1.5 font-mono text-[11px] transition ${
                  tracing
                    ? 'border-[#00D6FF] bg-[#00D6FF]/15 text-[#00D6FF]'
                    : 'border-white/10 bg-[#101722] text-[#F5F7FA] hover:border-[#00D6FF]/50'
                }`}
              >
                {tracing ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
                {tracing ? 'Pause Trace' : 'Trace Attack Path'}
              </button>
              <button
                onClick={handleStepTrace}
                className="inline-flex items-center gap-1 rounded border border-white/10 bg-[#101722] px-2 py-1.5 font-mono text-[11px] text-[#929DAC] hover:text-white"
                title="Step to next hop in attack path"
              >
                <SkipForward className="h-3 w-3" />
                Step
              </button>
            </>
          )}
          <button
            onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.15).toFixed(2)))}
            className="rounded border border-white/10 bg-[#101722] p-1.5 text-[#929DAC] hover:text-white"
            aria-label="Zoom out"
          >
            <Minus className="h-3.5 w-3.5" />
          </button>
          <span className="w-12 text-center font-mono text-[11px] tabular-nums text-[#929DAC]">
            {Math.round(zoom * 100)}%
          </span>
          <button
            onClick={() => setZoom((z) => Math.min(2.2, +(z + 0.15).toFixed(2)))}
            className="rounded border border-white/10 bg-[#101722] p-1.5 text-[#929DAC] hover:text-white"
            aria-label="Zoom in"
          >
            +
          </button>
          <button
            onClick={() => {
              resetView();
              setTracing(false);
              setTraceIdx(-1);
              setSelectedNode(null);
            }}
            className="rounded border border-white/10 bg-[#101722] p-1.5 text-[#929DAC] hover:text-white"
            aria-label="Reset view"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Interactive SVG Canvas + Side Details Panel */}
      <div className="grid gap-4 lg:grid-cols-12">
        <div
          className="panel-surface relative h-[520px] overflow-hidden rounded-lg lg:col-span-8"
          onWheel={(e) => {
            e.preventDefault();
            const delta = e.deltaY < 0 ? 0.1 : -0.1;
            setZoom((z) => Math.max(0.5, Math.min(2.2, +(z + delta).toFixed(2))));
          }}
          onMouseDown={(e) => {
            setDragging(true);
            setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
          }}
          onMouseMove={(e) => {
            if (!dragging) return;
            setPan({ x: e.clientX - dragStart.x, y: e.clientY - dragStart.y });
          }}
          onMouseUp={() => setDragging(false)}
          onMouseLeave={() => setDragging(false)}
        >
          {filteredNodes.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center p-6 text-center text-sm text-[#929DAC]">
              <Maximize2 className="mb-2 h-6 w-6 opacity-50" />
              No graph nodes match the current filters.
            </div>
          ) : (
            <svg
              viewBox={`0 0 ${width} ${height}`}
              className="h-full w-full cursor-grab active:cursor-grabbing"
              style={{
                backgroundImage:
                  'radial-gradient(rgba(146,157,172,0.12) 1px, transparent 1px)',
                backgroundSize: '24px 24px',
              }}
            >
              <defs>
                <marker
                  id="arrow-blue"
                  viewBox="0 0 10 10"
                  refX="10"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#4f88ff" />
                </marker>
                <marker
                  id="arrow-red"
                  viewBox="0 0 10 10"
                  refX="10"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#FF4057" />
                </marker>
              </defs>

              <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
                {/* Directed edges */}
                {filteredEdges.map((edge) => {
                  const a = positions[edge.source];
                  const b = positions[edge.target];
                  if (!a || !b) return null;
                  const isHighlighted =
                    selectedEdge?.id === edge.id ||
                    (selectedNode &&
                      (edge.source === selectedNode.id || edge.target === selectedNode.id));
                  const dimmed = selectedNode && !isHighlighted;
                  const isThreatEdge = edge.severity === 'CRITICAL' && edge.type !== 'CORRELATED_INTO';
                  const dx = b.x - a.x;
                  const cx1 = a.x + dx * 0.45;
                  const cx2 = b.x - dx * 0.45;
                  const pathD = `M ${a.x} ${a.y} C ${cx1} ${a.y}, ${cx2} ${b.y}, ${b.x} ${b.y}`;
                  return (
                    <g
                      key={edge.id}
                      onClick={(ev) => {
                        ev.stopPropagation();
                        setSelectedEdge(edge);
                        setSelectedNode(null);
                      }}
                      className="cursor-pointer"
                    >
                      <path
                        d={pathD}
                        fill="none"
                        stroke={isThreatEdge ? '#FF4057' : '#287BFF'}
                        strokeWidth={isHighlighted ? 2.4 : 1.3}
                        strokeOpacity={dimmed ? 0.14 : isHighlighted ? 0.95 : 0.48}
                        strokeDasharray={isHighlighted ? '6 4' : undefined}
                        markerEnd={isThreatEdge ? 'url(#arrow-red)' : 'url(#arrow-blue)'}
                      >
                        {isHighlighted && (
                          <animate
                            attributeName="stroke-dashoffset"
                            from="20"
                            to="0"
                            dur="1s"
                            repeatCount="indefinite"
                          />
                        )}
                      </path>
                      {isHighlighted && (
                        <text
                          x={(a.x + b.x) / 2}
                          y={(a.y + b.y) / 2 - 7}
                          textAnchor="middle"
                          fill="#F5F7FA"
                          stroke="#05070B"
                          strokeWidth="3.5"
                          paintOrder="stroke fill"
                          fontSize="9.5"
                          fontFamily="JetBrains Mono, monospace"
                        >
                          {edge.label}
                        </text>
                      )}
                    </g>
                  );
                })}

                {/* Nodes */}
                {filteredNodes.map((node) => {
                  const p = positions[node.id];
                  if (!p) return null;
                  const style = NODE_STYLE[node.type] || NODE_STYLE.ALERT;
                  const isSelected = selectedNode?.id === node.id;
                  const isConnected = connectedSet.has(node.id);
                  const dimmed = selectedNode && !isConnected;
                  return (
                    <g
                      key={node.id}
                      transform={`translate(${p.x}, ${p.y})`}
                      onClick={(ev) => {
                        ev.stopPropagation();
                        setSelectedNode(isSelected ? null : node);
                        setSelectedEdge(null);
                      }}
                      className="cursor-pointer"
                      opacity={dimmed ? 0.25 : 1}
                    >
                      {node.is_root_cause && (
                        <rect
                          x={-72}
                          y={-26}
                          width={144}
                          height={52}
                          rx={9}
                          fill="none"
                          stroke="#FF4057"
                          strokeWidth={1.2}
                          strokeDasharray="4 3"
                          opacity={0.75}
                        />
                      )}
                      <rect
                        x={-66}
                        y={-21}
                        width={132}
                        height={42}
                        rx={7}
                        fill="#0A0F18"
                        stroke={isSelected ? '#00D6FF' : style.color}
                        strokeWidth={isSelected ? 2 : 1.1}
                        strokeOpacity={isSelected ? 1 : 0.72}
                      />
                      <circle cx={-52} cy={0} r={4} fill={style.color} />
                      <text
                        x={-42}
                        y={-4}
                        fill={style.color}
                        fontSize="8.5"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {style.short}
                        {node.is_root_cause ? ' · ENTRY' : ''}
                      </text>
                      <text
                        x={-42}
                        y={10}
                        fill="#F5F7FA"
                        fontSize="10"
                        fontFamily="Inter, sans-serif"
                      >
                        {node.label.length > 16 ? `${node.label.slice(0, 15)}…` : node.label}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          )}
        </div>

        {/* Inspector Drawer */}
        <div className="panel-surface flex flex-col justify-between rounded-lg p-5 lg:col-span-4">
          {selectedNode ? (
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#00D6FF]">
                    {selectedNode.type}
                    {selectedNode.is_root_cause ? ' · ROOT CAUSE ANCHOR' : ''}
                  </div>
                  <div className="mt-1 break-all text-base font-medium text-[#F5F7FA]">
                    {selectedNode.label}
                  </div>
                </div>
                <button
                  onClick={() => setSelectedNode(null)}
                  className="text-[#929DAC] hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <div className="flex flex-wrap gap-2">
                <SeverityBadge severity={selectedNode.severity} />
                {selectedNode.source && <SourceTag source={selectedNode.source} />}
              </div>
              <div className="space-y-2 border-t border-white/[0.07] pt-3 font-mono text-[11px]">
                <div className="flex justify-between gap-3">
                  <span className="text-[#929DAC]">Node ID</span>
                  <span className="truncate text-[#F5F7FA]">{selectedNode.id}</span>
                </div>
                <div className="flex justify-between gap-3">
                  <span className="text-[#929DAC]">Risk Score</span>
                  <span className="text-[#F5F7FA]">
                    {(selectedNode.risk_score * 100).toFixed(0)}%
                  </span>
                </div>
                {selectedNode.stage && (
                  <div className="flex justify-between gap-3">
                    <span className="text-[#929DAC]">Stage</span>
                    <span className="text-[#00D6FF]">
                      {selectedNode.stage.replace(/_/g, ' ')}
                    </span>
                  </div>
                )}
                {selectedNode.timestamp && (
                  <div className="flex justify-between gap-3">
                    <span className="text-[#929DAC]">Observed</span>
                    <span className="text-[#F5F7FA]">
                      {new Date(selectedNode.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                )}
              </div>
              {Object.keys(selectedNode.properties || {}).length > 0 && (
                <div className="border-t border-white/[0.07] pt-3">
                  <div className="mb-2 font-mono text-[10px] uppercase tracking-[0.16em] text-[#929DAC]">
                    Evidence Properties
                  </div>
                  <pre className="max-h-48 overflow-auto rounded bg-[#05070B] p-3 font-mono text-[10px] text-[#929DAC]">
                    {JSON.stringify(selectedNode.properties, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          ) : selectedEdge ? (
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#00D6FF]">
                    DIRECTED EDGE · #{selectedEdge.causal_order}
                  </div>
                  <div className="mt-1 text-base font-medium text-[#F5F7FA]">
                    {selectedEdge.type.replace(/_/g, ' ')}
                  </div>
                </div>
                <button
                  onClick={() => setSelectedEdge(null)}
                  className="text-[#929DAC] hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <SeverityBadge severity={selectedEdge.severity} />
              <div className="space-y-2 border-t border-white/[0.07] pt-3 font-mono text-[11px]">
                <div className="text-[#929DAC]">
                  Relation:{' '}
                  <span
                    className={
                      selectedEdge.relationship_kind === 'inferred'
                        ? 'text-[#F5B041]'
                        : 'text-[#35D49A]'
                    }
                  >
                    {(selectedEdge.relationship_kind || 'observed').toUpperCase()}
                  </span>{' '}
                  ({Math.round((selectedEdge.confidence ?? 0.9) * 100)}%)
                </div>
                {selectedEdge.rule_id && (
                  <div className="text-[#929DAC]">Rule: {selectedEdge.rule_id}</div>
                )}
                {selectedEdge.rationale && (
                  <div className="font-sans text-xs text-[#F5F7FA]">{selectedEdge.rationale}</div>
                )}
                <div className="text-[#929DAC]">Source: {selectedEdge.source}</div>
                <div className="text-[#929DAC]">Target: {selectedEdge.target}</div>
                <div className="text-[#929DAC]">Events: {selectedEdge.event_count}</div>
                {selectedEdge.log_source && (
                  <div className="text-[#929DAC]">Log Source: {selectedEdge.log_source}</div>
                )}
              </div>
              {selectedEdge.evidence.length > 0 && (
                <div className="border-t border-white/[0.07] pt-3">
                  <div className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-[#929DAC]">
                    Edge Evidence
                  </div>
                  <ul className="space-y-1 font-mono text-[11px] text-[#F5F7FA]">
                    {selectedEdge.evidence.map((ev, i) => (
                      <li key={i} className="rounded bg-[#05070B] px-2 py-1">
                        {ev}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-4 text-sm text-[#929DAC]">
              <div>
                <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#00D6FF]">
                  Graph Summary
                </div>
                <div className="mt-2 grid grid-cols-2 gap-3">
                  <div className="rounded border border-white/[0.07] bg-[#0A0F18] p-3">
                    <div className="font-mono text-xl tabular-nums text-[#F5F7FA]">
                      {filteredNodes.length}
                    </div>
                    <div className="text-[11px]">Visible Nodes</div>
                  </div>
                  <div className="rounded border border-white/[0.07] bg-[#0A0F18] p-3">
                    <div className="font-mono text-xl tabular-nums text-[#F5F7FA]">
                      {filteredEdges.length}
                    </div>
                    <div className="text-[11px]">Causal Edges</div>
                  </div>
                </div>
              </div>
              <p className="text-xs leading-relaxed">
                Click any node to highlight its direct causal neighborhood and inspect entity
                properties, or click an edge arrow to inspect its supporting telemetry evidence.
                Drag the canvas to pan.
              </p>
              <div className="rounded border border-white/[0.07] bg-[#05070B] p-3 font-mono text-[10px] text-[#929DAC]">
                NOTE: Financial fraud rings use a separate undirected GraphSAGE entity graph
                served at <span className="text-[#F5F7FA]">/api/v1/fraud/graph</span>.
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
