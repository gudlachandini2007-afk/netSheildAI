import React, { useMemo, useState } from 'react';
import { geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import worldData from 'world-atlas/countries-110m.json';
import type { MapArc, MapHotspot, ThreatLevel } from '../types';

interface LiveThreatMapProps {
  hotspots: MapHotspot[];
  arcs: MapArc[];
  activeFilter: ThreatLevel | 'all';
  onFilterChange: (filter: ThreatLevel | 'all') => void;
  onSelectEvent: (eventId: string) => void;
}

const VIEW_W = 1000;
const VIEW_H = 440;

// Decorative cyber-mesh points inside key landmasses to match reference texture
const MESH_CLUSTERS: Array<[number, number]> = [
  [-118, 35], [-108, 39], [-98, 38], [-90, 41], [-83, 35], [-77, 39], [-73, 41], [-95, 31], [-105, 32],
  [-114, 52], [-96, 56], [-80, 50], [-148, 63], [-42, 72],
  [-74, 4], [-60, -10], [-47, -23], [-58, -34], [-70, -18],
  [-8, 40], [2, 48], [10, 51], [19, 52], [30, 50], [37, 55], [24, 60], [12, 43],
  [29, 41], [44, 33], [46, 24], [55, 25], [35, 31],
  [6, 10], [14, -8], [28, -26], [36, -1], [20, 18], [32, 26],
  [73, 19], [77, 28], [80, 13], [88, 22], [69, 31],
  [103, 35], [116, 39], [114, 23], [121, 31], [104, 1], [100, 14], [127, 37], [140, 36],
  [62, 55], [82, 58], [108, 56], [134, 52],
  [116, -31], [134, -24], [151, -33], [145, -37], [147, -18],
];

const COLOR_MAP: Record<ThreatLevel, { core: string; glow: string; label: string }> = {
  threat: { core: '#ff425b', glow: '#ff1f40', label: 'Threat' },
  suspicious: { core: '#ffa526', glow: '#ff8800', label: 'Suspicious' },
  normal: { core: '#26a8ff', glow: '#0088ff', label: 'Normal' },
};

export const LiveThreatMap: React.FC<LiveThreatMapProps> = ({
  hotspots,
  arcs,
  activeFilter,
  onFilterChange,
  onSelectEvent,
}) => {
  const [hoveredHotspot, setHoveredHotspot] = useState<{
    hs: MapHotspot;
    x: number;
    y: number;
  } | null>(null);

  const { countries, projection, pathGen, meshPoints } = useMemo(() => {
    const topo = worldData as unknown as {
      type: 'Topology';
      objects: { countries: { type: 'GeometryCollection'; geometries: Array<{ id?: string }> } };
    };
    // Filter out Antarctica (ISO numeric 010) to match reference crop
    const fc = feature(topo as never, topo.objects.countries as never) as unknown as {
      features: Array<{ id?: string; properties?: { name?: string }; geometry: unknown }>;
    };
    const filteredFeatures = fc.features.filter((f) => String(f.id) !== '010');

    const proj = geoNaturalEarth1().fitExtent(
      [
        [24, 10],
        [VIEW_W - 24, VIEW_H - 18],
      ],
      { type: 'FeatureCollection', features: filteredFeatures } as never
    );

    const gen = geoPath().projection(proj);
    const pts = MESH_CLUSTERS.map((coord) => proj(coord)).filter(Boolean) as Array<[number, number]>;

    return {
      countries: filteredFeatures,
      projection: proj,
      pathGen: gen,
      meshPoints: pts,
    };
  }, []);

  const visibleHotspots = useMemo(
    () =>
      activeFilter === 'all'
        ? hotspots
        : hotspots.filter((h) => h.level === activeFilter),
    [hotspots, activeFilter]
  );

  const visibleArcs = useMemo(
    () =>
      activeFilter === 'all'
        ? arcs
        : arcs.filter((a) => a.level === activeFilter),
    [arcs, activeFilter]
  );

  // Subtle mesh edges linking nearby cyber cluster nodes inside continents
  const meshLines = useMemo(() => {
    const segs: Array<[number, number, number, number]> = [];
    for (let i = 0; i < meshPoints.length; i++) {
      for (let j = i + 1; j < meshPoints.length; j++) {
        const dx = meshPoints[i][0] - meshPoints[j][0];
        const dy = meshPoints[i][1] - meshPoints[j][1];
        const dist = Math.hypot(dx, dy);
        if (dist > 14 && dist < 64) {
          segs.push([meshPoints[i][0], meshPoints[i][1], meshPoints[j][0], meshPoints[j][1]]);
        }
      }
    }
    return segs;
  }, [meshPoints]);

  return (
    <div className="relative w-full h-full flex flex-col select-none">
      {/* Header row inside Live Threat Map panel */}
      <div className="flex items-center justify-between px-5 pt-3.5 pb-1 z-10">
        <div className="flex items-center gap-2.5">
          <span
            className="w-3.5 h-3.5 rounded-full bg-[#00e5ff] shrink-0"
            style={{ boxShadow: '0 0 12px #00e5ff, 0 0 22px rgba(0,229,255,0.65)' }}
          />
          <h2 className="font-display text-[23px] sm:text-[25px] font-semibold tracking-wide text-white leading-none">
            Live Threat Map
          </h2>
        </div>
        {activeFilter !== 'all' && (
          <button
            type="button"
            onClick={() => onFilterChange('all')}
            className="text-xs font-mono text-[#7ceeff] hover:text-white underline underline-offset-4 cursor-pointer whitespace-nowrap"
          >
            Show all
          </button>
        )}
      </div>

      {/* Main SVG Map Viewport */}
      <div className="relative flex-1 min-h-[220px] w-full overflow-hidden">
        <svg
          viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
          preserveAspectRatio="xMidYMid meet"
          className="w-full h-full"
          role="img"
          aria-label="Interactive global simulated threat map"
        >
          <defs>
            <linearGradient id="nsLandFill" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#083075" stopOpacity="0.82" />
              <stop offset="50%" stopColor="#0b2868" stopOpacity="0.72" />
              <stop offset="100%" stopColor="#07225e" stopOpacity="0.86" />
            </linearGradient>

            <filter id="nsMapBorderGlow" x="-10%" y="-10%" width="120%" height="120%">
              <feGaussianBlur stdDeviation="2.2" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>

            <filter id="nsArcGlow" x="-20%" y="-20%" width="140%" height="140%">
              <feGaussianBlur stdDeviation="2.8" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>

            <radialGradient id="nsFlareThreat">
              <stop offset="0%" stopColor="#ffffff" stopOpacity="1" />
              <stop offset="18%" stopColor="#ff6b7c" stopOpacity="0.95" />
              <stop offset="46%" stopColor="#ff1f40" stopOpacity="0.52" />
              <stop offset="100%" stopColor="#ff0033" stopOpacity="0" />
            </radialGradient>

            <radialGradient id="nsFlareSuspicious">
              <stop offset="0%" stopColor="#fff7e0" stopOpacity="1" />
              <stop offset="22%" stopColor="#ffaa2b" stopOpacity="0.92" />
              <stop offset="52%" stopColor="#ff7b00" stopOpacity="0.45" />
              <stop offset="100%" stopColor="#ff7b00" stopOpacity="0" />
            </radialGradient>

            <radialGradient id="nsFlareNormal">
              <stop offset="0%" stopColor="#e6f9ff" stopOpacity="1" />
              <stop offset="28%" stopColor="#00c8ff" stopOpacity="0.8" />
              <stop offset="65%" stopColor="#0077ff" stopOpacity="0.32" />
              <stop offset="100%" stopColor="#0055ff" stopOpacity="0" />
            </radialGradient>
          </defs>

          {/* Faint coordinate grid background */}
          <g stroke="#0e4585" strokeOpacity="0.22" strokeWidth="0.7">
            {Array.from({ length: 17 }).map((_, i) => (
              <line key={`v-${i}`} x1={(i + 1) * 58} y1={0} x2={(i + 1) * 58} y2={VIEW_H} />
            ))}
            {Array.from({ length: 8 }).map((_, i) => (
              <line key={`h-${i}`} x1={0} y1={(i + 1) * 49} x2={VIEW_W} y2={(i + 1) * 49} />
            ))}
          </g>

          {/* Glowing world countries */}
          <g>
            {countries.map((country, idx) => {
              const d = pathGen(country as never);
              if (!d) return null;
              return (
                <path
                  key={country.id ?? idx}
                  d={d}
                  fill="url(#nsLandFill)"
                  stroke="#28a9ff"
                  strokeOpacity="0.72"
                  strokeWidth="0.75"
                />
              );
            })}
          </g>

          {/* Faint glowing continent outline overlay */}
          <g filter="url(#nsMapBorderGlow)" pointerEvents="none" opacity="0.5">
            {countries.map((country, idx) => {
              const d = pathGen(country as never);
              if (!d) return null;
              return (
                <path
                  key={`glow-${country.id ?? idx}`}
                  d={d}
                  fill="none"
                  stroke="#38d9ff"
                  strokeWidth="0.65"
                />
              );
            })}
          </g>

          {/* Cyber network node mesh inside continents */}
          <g pointerEvents="none" opacity="0.48">
            {meshLines.map(([x1, y1, x2, y2], idx) => (
              <line
                key={`ml-${idx}`}
                x1={x1}
                y1={y1}
                x2={x2}
                y2={y2}
                stroke="#63d8ff"
                strokeWidth="0.55"
                strokeOpacity="0.45"
              />
            ))}
            {meshPoints.map(([x, y], idx) => (
              <circle key={`mp-${idx}`} cx={x} cy={y} r="1.4" fill="#9deaff" fillOpacity="0.85" />
            ))}
          </g>

          {/* Animated connecting threat arcs */}
          <g filter="url(#nsArcGlow)">
            {visibleArcs.map((arc) => {
              const p1 = projection([arc.source.lon, arc.source.lat]);
              const p2 = projection([arc.target.lon, arc.target.lat]);
              if (!p1 || !p2) return null;
              const mx = (p1[0] + p2[0]) / 2;
              const dist = Math.hypot(p2[0] - p1[0], p2[1] - p1[1]);
              const my = (p1[1] + p2[1]) / 2 - Math.min(115, Math.max(36, dist * 0.28));
              const d = `M ${p1[0]} ${p1[1]} Q ${mx} ${my} ${p2[0]} ${p2[1]}`;
              const color = COLOR_MAP[arc.level].core;

              return (
                <g
                  key={arc.id}
                  onClick={() => onSelectEvent(arc.eventId)}
                  className="cursor-pointer"
                >
                  <path
                    d={d}
                    fill="none"
                    stroke={color}
                    strokeOpacity="0.34"
                    strokeWidth="2.8"
                  />
                  <path
                    d={d}
                    fill="none"
                    stroke={color}
                    strokeOpacity="0.95"
                    strokeWidth="1.55"
                    className="arc-animated"
                  />
                  {/* Traveling pulse dot */}
                  <circle r="2.6" fill="#fff">
                    <animateMotion dur="3.4s" repeatCount="indefinite" path={d} />
                  </circle>
                </g>
              );
            })}
          </g>

          {/* Glowing hotspot flares */}
          <g>
            {visibleHotspots.map((hs) => {
              const pt = projection([hs.geo.lon, hs.geo.lat]);
              if (!pt) return null;
              const [cx, cy] = pt;
              const flareId =
                hs.level === 'threat'
                  ? 'url(#nsFlareThreat)'
                  : hs.level === 'suspicious'
                    ? 'url(#nsFlareSuspicious)'
                    : 'url(#nsFlareNormal)';
              const radius =
                hs.level === 'threat'
                  ? 18 + hs.intensity * 16
                  : hs.level === 'suspicious'
                    ? 14 + hs.intensity * 10
                    : 10 + hs.intensity * 8;

              return (
                <g
                  key={hs.id}
                  onMouseEnter={() => setHoveredHotspot({ hs, x: cx, y: cy })}
                  onMouseLeave={() => setHoveredHotspot(null)}
                  onClick={() => hs.lastEventId && onSelectEvent(hs.lastEventId)}
                  className="cursor-pointer"
                >
                  <circle cx={cx} cy={cy} r={radius} fill={flareId} opacity={0.9} />
                  <circle cx={cx} cy={cy} r={3.6} fill="#ffffff" />
                  <circle
                    cx={cx}
                    cy={cy}
                    r={6.2}
                    fill="none"
                    stroke={COLOR_MAP[hs.level].core}
                    strokeWidth="1.1"
                    strokeOpacity="0.7"
                  />
                </g>
              );
            })}
          </g>
        </svg>

        {/* Interactive hover tooltip */}
        {hoveredHotspot && (
          <div
            className="pointer-events-none absolute z-20 rounded-md border border-[#00d9ff]/60 bg-[#020d22]/95 px-3 py-2 text-xs font-mono text-[#e6f6ff] shadow-[0_0_16px_rgba(0,180,255,0.3)]"
            style={{
              left: `${Math.min(78, Math.max(4, (hoveredHotspot.x / VIEW_W) * 100))}%`,
              top: `${Math.max(4, (hoveredHotspot.y / VIEW_H) * 100 - 16)}%`,
            }}
          >
            <div className="font-semibold text-white">
              {hoveredHotspot.hs.geo.city}, {hoveredHotspot.hs.geo.country}
            </div>
            <div className="mt-0.5 text-[#93c5fd]">
              {hoveredHotspot.hs.ip} · {hoveredHotspot.hs.eventCount} events
            </div>
            <div
              className="mt-0.5 uppercase tracking-wider"
              style={{ color: COLOR_MAP[hoveredHotspot.hs.level].core }}
            >
              {COLOR_MAP[hoveredHotspot.hs.level].label}
            </div>
          </div>
        )}
      </div>

      {/* Bottom-left Legend exactly matching reference */}
      <div className="flex items-center gap-6 px-5 pb-3 pt-1 z-10">
        {(['threat', 'suspicious', 'normal'] as ThreatLevel[]).map((lvl) => {
          const isSelected = activeFilter === lvl;
          const isDimmed = activeFilter !== 'all' && !isSelected;
          return (
            <button
              key={lvl}
              type="button"
              onClick={() => onFilterChange(isSelected ? 'all' : lvl)}
              className={`flex items-center gap-2 text-[16px] font-medium tracking-wide cursor-pointer transition-opacity whitespace-nowrap ${
                isDimmed ? 'opacity-40 hover:opacity-80' : 'opacity-100'
              }`}
            >
              <span
                className="w-3.5 h-3.5 rounded-full shrink-0"
                style={{
                  backgroundColor: COLOR_MAP[lvl].core,
                  boxShadow: `0 0 10px ${COLOR_MAP[lvl].glow}`,
                }}
              />
              <span className="text-[#dcefff]">{COLOR_MAP[lvl].label}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
};
