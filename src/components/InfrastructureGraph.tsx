'use client';

import React, { useMemo, useState } from 'react';
import { ZoomIn, ZoomOut, RefreshCw, Info } from 'lucide-react';
import type { EntityRelationshipRecord, InvestigationBundle } from '@/lib/types';

interface InfrastructureGraphProps {
  investigations: InvestigationBundle[];
  selectedIndicatorId?: string | null;
}

interface GraphNode {
  id: string;
  label: string;
  type: EntityRelationshipRecord['sourceType'];
  x: number;
  y: number;
  degree: number;
}

const TYPE_COLORS: Record<EntityRelationshipRecord['sourceType'], string> = {
  Complaint: '#3b82f6',
  Domain: '#ef4444',
  URL: '#f97316',
  IP: '#22d3ee',
  ASN: '#a855f7',
  Nameserver: '#eab308',
  Certificate: '#10b981',
  Payment: '#ec4899',
  Social: '#6366f1',
};

const TYPE_LANES: Record<EntityRelationshipRecord['sourceType'], number> = {
  Complaint: 0,
  Domain: 1,
  URL: 1,
  Payment: 2,
  Social: 2,
  IP: 3,
  Certificate: 3,
  Nameserver: 4,
  ASN: 4,
};

export default function InfrastructureGraph({
  investigations,
  selectedIndicatorId,
}: InfrastructureGraphProps) {
  const [scopeMode, setScopeMode] = useState<'all' | 'selected'>(
    selectedIndicatorId ? 'selected' : 'all'
  );
  const [zoom, setZoom] = useState(1);
  const [activeNodeId, setActiveNodeId] = useState<string | null>(null);

  const { nodes, edges } = useMemo(() => {
    const targetInvs =
      scopeMode === 'selected' && selectedIndicatorId
        ? investigations.filter((i) => i.indicator.indicatorId === selectedIndicatorId)
        : investigations;

    const allRels = targetInvs.flatMap((i) => i.relationships);
    const nodeMap = new Map<string, Omit<GraphNode, 'x' | 'y'>>();
    const edgeList: EntityRelationshipRecord[] = [];
    const seenEdge = new Set<string>();

    for (const rel of allRels) {
      const ek = `${rel.sourceId}->${rel.relationshipType}->${rel.targetId}`;
      if (!seenEdge.has(ek)) {
        seenEdge.add(ek);
        edgeList.push(rel);
      }

      const sNode = nodeMap.get(rel.sourceId) ?? {
        id: rel.sourceId,
        label: rel.sourceLabel,
        type: rel.sourceType,
        degree: 0,
      };
      sNode.degree += 1;
      nodeMap.set(rel.sourceId, sNode);

      const tNode = nodeMap.get(rel.targetId) ?? {
        id: rel.targetId,
        label: rel.targetLabel,
        type: rel.targetType,
        degree: 0,
      };
      tNode.degree += 1;
      nodeMap.set(rel.targetId, tNode);
    }

    // Group by vertical lanes for clean, deterministic layered architecture diagram
    const lanes: Omit<GraphNode, 'x' | 'y'>[][] = [[], [], [], [], []];
    for (const n of nodeMap.values()) {
      const laneIdx = TYPE_LANES[n.type] ?? 2;
      lanes[laneIdx].push(n);
    }

    const laidOut: GraphNode[] = [];
    const laneX = [100, 300, 510, 720, 920];
    const height = 500;

    lanes.forEach((laneNodes, li) => {
      const count = Math.max(1, laneNodes.length);
      laneNodes.forEach((n, idx) => {
        const y = ((idx + 1) / (count + 1)) * height;
        laidOut.push({ ...n, x: laneX[li], y });
      });
    });

    return { nodes: laidOut, edges: edgeList };
  }, [investigations, scopeMode, selectedIndicatorId]);

  const nodeLookup = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const activeNode = activeNodeId ? nodeLookup.get(activeNodeId) ?? null : null;
  const connectedEdges = useMemo(
    () =>
      activeNodeId
        ? edges.filter((e) => e.sourceId === activeNodeId || e.targetId === activeNodeId)
        : [],
    [edges, activeNodeId]
  );

  return (
    <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 sm:p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-bold">Infrastructure Correlation Graph</h3>
          <p className="text-xs text-[var(--text-secondary)]">
            Maps shared hosting IPs, ASNs, nameservers, SSL certificates, payment identifiers &amp; NCRP complaints ({nodes.length} entities, {edges.length} links)
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {selectedIndicatorId && (
            <div className="inline-flex rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setScopeMode('selected')}
                className={`px-2.5 py-1 rounded-md cursor-pointer ${
                  scopeMode === 'selected' ? 'bg-cyan-500/20 text-[var(--accent-cyan)] font-semibold' : 'text-[var(--text-secondary)]'
                }`}
              >
                Selected Case
              </button>
              <button
                type="button"
                onClick={() => setScopeMode('all')}
                className={`px-2.5 py-1 rounded-md cursor-pointer ${
                  scopeMode === 'all' ? 'bg-cyan-500/20 text-[var(--accent-cyan)] font-semibold' : 'text-[var(--text-secondary)]'
                }`}
              >
                All Scoped Cases
              </button>
            </div>
          )}

          <button
            type="button"
            aria-label="Zoom out"
            onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.15).toFixed(2))))}
            className="p-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] hover:border-[var(--border-strong)] cursor-pointer"
          >
            <ZoomOut className="w-4 h-4" />
          </button>
          <button
            type="button"
            aria-label="Reset zoom"
            onClick={() => {
              setZoom(1);
              setActiveNodeId(null);
            }}
            className="p-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] hover:border-[var(--border-strong)] cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
          <button
            type="button"
            aria-label="Zoom in"
            onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.15).toFixed(2))))}
            className="p-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] hover:border-[var(--border-strong)] cursor-pointer"
          >
            <ZoomIn className="w-4 h-4" />
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200 flex items-center gap-2">
        <Info className="w-4 h-4 shrink-0 text-amber-400" aria-hidden="true" />
        <span>
          Technical co-occurrence (shared IP, ASN, nameserver, or SSL certificate) is an investigative lead — not standalone proof of common ownership or malicious control.
        </span>
      </div>

      <div className="overflow-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-2">
        <svg
          viewBox="0 0 1040 520"
          style={{ width: `${Math.round(100 * zoom)}%`, minWidth: '760px', height: '420px' }}
          role="img"
          aria-label="Infrastructure entity relationship graph"
        >
          {/* Lane labels */}
          {[
            { x: 100, text: 'NCRP COMPLAINTS' },
            { x: 300, text: 'DOMAINS & URLS' },
            { x: 510, text: 'PAYMENTS & SOCIAL' },
            { x: 720, text: 'IPS & CERTIFICATES' },
            { x: 920, text: 'NAMESERVERS & ASNS' },
          ].map((l) => (
            <text
              key={l.text}
              x={l.x}
              y={20}
              textAnchor="middle"
              fill="#64748b"
              fontSize="10"
              fontFamily="monospace"
              fontWeight="700"
            >
              {l.text}
            </text>
          ))}

          {/* Edges */}
          {edges.map((edge) => {
            const s = nodeLookup.get(edge.sourceId);
            const t = nodeLookup.get(edge.targetId);
            if (!s || !t) return null;
            const highlighted =
              !activeNodeId || edge.sourceId === activeNodeId || edge.targetId === activeNodeId;
            return (
              <g key={edge.id} opacity={highlighted ? 0.85 : 0.16}>
                <path
                  d={`M ${s.x} ${s.y} C ${(s.x + t.x) / 2} ${s.y}, ${(s.x + t.x) / 2} ${t.y}, ${t.x} ${t.y}`}
                  fill="none"
                  stroke={activeNodeId && highlighted ? '#22d3ee' : '#475569'}
                  strokeWidth={highlighted && activeNodeId ? 2.2 : 1.3}
                />
                {activeNodeId && highlighted && (
                  <text
                    x={(s.x + t.x) / 2}
                    y={(s.y + t.y) / 2 - 4}
                    textAnchor="middle"
                    fill="#94a3b8"
                    fontSize="9"
                    fontFamily="monospace"
                  >
                    {edge.relationshipType}
                  </text>
                )}
              </g>
            );
          })}

          {/* Nodes */}
          {nodes.map((node) => {
            const color = TYPE_COLORS[node.type] ?? '#94a3b8';
            const isSelected = activeNodeId === node.id;
            const isSharedCluster = node.degree >= 2 && node.type !== 'Complaint' && node.type !== 'Domain';
            const radius = isSelected ? 15 : isSharedCluster ? 13 : 10;
            return (
              <g
                key={node.id}
                transform={`translate(${node.x}, ${node.y})`}
                onClick={() => setActiveNodeId((prev) => (prev === node.id ? null : node.id))}
                style={{ cursor: 'pointer' }}
              >
                {isSharedCluster && (
                  <circle r={radius + 5} fill="none" stroke="#f59e0b" strokeDasharray="3 2" strokeWidth={1.3} />
                )}
                <circle
                  r={radius}
                  fill={color}
                  fillOpacity={0.22}
                  stroke={color}
                  strokeWidth={isSelected ? 2.5 : 1.6}
                />
                <text
                  y={radius + 13}
                  textAnchor="middle"
                  fill="#e2e8f0"
                  fontSize="10"
                  fontFamily="monospace"
                >
                  {node.label.length > 26 ? `${node.label.slice(0, 24)}…` : node.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Legend + Active Node Inspector */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap gap-3">
          {Object.entries(TYPE_COLORS).map(([type, color]) => (
            <span key={type} className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
              <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: color }} />
              {type}
            </span>
          ))}
          <span className="inline-flex items-center gap-1.5 text-amber-400">
            <span className="w-2.5 h-2.5 rounded-full border border-dashed border-amber-400" />
            Shared Infrastructure Hub (degree ≥ 2)
          </span>
        </div>
      </div>

      {activeNode && (
        <div className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] p-3 text-xs">
          <div className="font-bold text-[var(--accent-cyan)]">
            {activeNode.type}: <span className="font-mono">{activeNode.label}</span> ({connectedEdges.length} linked edges)
          </div>
          <ul className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-1.5">
            {connectedEdges.map((e) => (
              <li key={e.id} className="font-mono text-[11px] text-[var(--text-secondary)]">
                {e.sourceLabel} —[{e.relationshipType}]→ {e.targetLabel} ({e.evidenceRef})
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
