import { useCallback, useEffect, useState } from 'react';
import {
  BlockedShieldIcon,
  BrandShieldIcon,
  CyberShieldEmblem,
  EventsBarsIcon,
  ThreatsTriangleIcon,
} from './components/HudIcons';
import { LiveThreatMap } from './components/LiveThreatMap';
import { AgentConsole } from './components/AgentConsole';
import {
  AgentInspectorDrawer,
  type InspectorTab,
} from './components/AgentInspectorDrawer';
import { BankingPortal } from './components/BankingPortal';
import { apiUrl } from './api';
import type {
  AgentSnapshot,
  ConsoleLogEntry,
  NetworkEvent,
  ScenarioType,
  ThreatLevel,
} from './types';

function formatCompactCount(n: number): string {
  if (n >= 1000) {
    return `${(n / 1000).toFixed(1)}K`;
  }
  return String(n);
}

function DashboardView() {
  const [snapshot, setSnapshot] = useState<AgentSnapshot | null>(null);
  const [mapFilter, setMapFilter] = useState<ThreatLevel | 'all'>('all');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('controls');
  const [selectedEvent, setSelectedEvent] = useState<NetworkEvent | null>(null);
  const [isInjecting, setIsInjecting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const fetchStatus = useCallback(async () => {
    try {
      const res = await fetch(apiUrl('/api/status'));
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as AgentSnapshot;
      setSnapshot(data);
      setErrorMsg(null);
    } catch {
      setErrorMsg('Reconnecting to NetShield AI backend...');
    }
  }, []);

  useEffect(() => {
    fetchStatus();
    const id = setInterval(fetchStatus, 1400);
    return () => clearInterval(id);
  }, [fetchStatus]);

  const handleToggleRunning = async () => {
    if (!snapshot) return;
    const endpoint = snapshot.running ? '/api/agent/stop' : '/api/agent/start';
    try {
      const res = await fetch(apiUrl(endpoint), { method: 'POST' });
      if (res.ok) {
        const data = (await res.json()) as AgentSnapshot;
        setSnapshot(data);
      }
    } catch {
      setErrorMsg('Failed to toggle autonomous agent.');
    }
  };

  const handleStart = async () => {
    const res = await fetch(apiUrl('/api/agent/start'), { method: 'POST' });
    if (res.ok) setSnapshot(await res.json());
  };

  const handleStop = async () => {
    const res = await fetch(apiUrl('/api/agent/stop'), { method: 'POST' });
    if (res.ok) setSnapshot(await res.json());
  };

  const handleReset = async () => {
    const res = await fetch(apiUrl('/api/agent/reset'), { method: 'POST' });
    if (res.ok) {
      const data = (await res.json()) as AgentSnapshot;
      setSnapshot(data);
      setSelectedEvent(data.recentEvents[0] ?? null);
    }
  };

  const handleInjectScenario = async (scenario: ScenarioType) => {
    setIsInjecting(true);
    try {
      const res = await fetch(apiUrl('/api/agent/inject'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario }),
      });
      if (res.ok) {
        const data = (await res.json()) as {
          event: NetworkEvent;
          snapshot: AgentSnapshot;
        };
        setSnapshot(data.snapshot);
        setSelectedEvent(data.event);
      }
    } finally {
      setIsInjecting(false);
    }
  };

  const handleUnblockIp = async (ip: string) => {
    const res = await fetch(apiUrl(`/api/blocked/${encodeURIComponent(ip)}`), {
      method: 'DELETE',
    });
    if (res.ok) setSnapshot(await res.json());
  };

  const openInspector = (tab: InspectorTab, eventId?: string) => {
    if (eventId && snapshot) {
      const match = snapshot.recentEvents.find((e) => e.id === eventId);
      if (match) setSelectedEvent(match);
    }
    setInspectorTab(tab);
    setDrawerOpen(true);
  };

  const handleSelectLog = (log: ConsoleLogEntry) => {
    openInspector('controls', log.eventId);
  };

  return (
    <div className="relative min-h-screen lg:h-screen lg:overflow-hidden w-full cyber-bg p-2.5 sm:p-4 flex flex-col">
      {/* Outer Cyberpunk HUD Frame SVG traces matching reference border */}
      <svg
        className="pointer-events-none fixed inset-0 w-full h-full z-0"
        preserveAspectRatio="none"
        viewBox="0 0 1440 810"
        fill="none"
        aria-hidden="true"
      >
        <defs>
          <filter id="nsFrameGlow" x="-5%" y="-5%" width="110%" height="110%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>
        <g filter="url(#nsFrameGlow)" stroke="#00c8ff" strokeOpacity="0.65" strokeWidth="1.6">
          {/* Outer perimeter chamfered frame */}
          <path d="M 12 42 L 42 12 L 440 12 L 470 36 L 645 36 L 680 12 L 1060 12 L 1090 36 L 1110 12 L 1404 12 L 1428 36 L 1428 774 L 1404 798 L 42 798 L 12 768 Z" />
          {/* Inner top stepped circuit trace */}
          <path
            d="M 480 48 L 540 94 L 668 94 L 702 68 L 835 68 L 868 42 L 1045 42"
            strokeOpacity="0.52"
            strokeWidth="1.3"
          />
          <path
            d="M 608 106 L 716 106 L 748 80 L 892 80 L 920 56 L 1052 56"
            strokeOpacity="0.38"
            strokeWidth="1.2"
          />
          {/* Segmented accent dashes near top right */}
          <path
            d="M 884 91 H 902 M 909 91 H 916 M 923 91 H 930 M 937 91 H 944"
            stroke="#3cefff"
            strokeOpacity="0.7"
            strokeWidth="3.2"
            strokeLinecap="round"
          />
        </g>
      </svg>

      {/* Main HUD Container inside outer frame */}
      <div className="relative z-10 flex flex-col flex-1 min-h-0 px-3 sm:px-5 pt-1 pb-2 gap-3.5 w-full mx-auto">
        {/* TOP HEADER ROW — exact match to reference */}
        <header className="flex items-center justify-between gap-4 pt-1 pb-0.5 shrink-0">
          {/* Left: Shield Emblem + NetShield AI + Subtitle */}
          <button
            type="button"
            onClick={() => openInspector('controls')}
            title="Open NetShield AI Console"
            className="flex items-center gap-3.5 text-left cursor-pointer group focus:outline-none focus-visible:ring-2 focus-visible:ring-[#00d9ff] rounded-md"
          >
            <BrandShieldIcon className="w-11 h-12 sm:w-12 sm:h-14 shrink-0 transition-transform duration-200 group-hover:scale-105" />
            <div className="leading-tight">
              <h1 className="font-display text-[30px] sm:text-[38px] font-bold tracking-wide text-[#24dcff] glow-text-cyan leading-[1.02] whitespace-nowrap">
                ShieldX
              </h1>
              <p className="text-[15px] sm:text-[16px] font-medium tracking-wide text-[#8bc9ff] whitespace-nowrap mt-0.5">
                Autonomous Security Agent · Powered by NetShield AI
              </p>
            </div>
          </button>

          {/* Right: SYSTEM ACTIVE toggle badge */}
          <button
            type="button"
            onClick={handleToggleRunning}
            aria-label={snapshot?.running ? 'Pause autonomous agent' : 'Start autonomous agent'}
            className="flex items-center gap-3 px-4 sm:px-6 py-2 sm:py-2.5 rounded-lg border border-[#00c8ff]/65 bg-[#031938]/80 shadow-[0_0_20px_rgba(0,195,255,0.2)] hover:border-[#00f59b] transition-colors cursor-pointer shrink-0 whitespace-nowrap focus:outline-none focus-visible:ring-2 focus-visible:ring-[#00ff88]"
          >
            <span
              className="w-4 h-4 rounded-full shrink-0"
              style={{
                backgroundColor: snapshot?.running !== false ? '#00ff88' : '#ffaa2b',
                boxShadow:
                  snapshot?.running !== false
                    ? '0 0 14px #00ff88, 0 0 26px rgba(0,255,136,0.75)'
                    : '0 0 14px #ffaa2b',
              }}
            />
            <span
              className={`font-display text-[19px] sm:text-[23px] font-bold tracking-[0.06em] ${
                snapshot?.running !== false
                  ? 'text-[#00ff88] glow-text-green'
                  : 'text-[#ffbe55]'
              }`}
            >
              {snapshot?.running !== false ? 'SYSTEM ACTIVE' : 'SYSTEM PAUSED'}
            </span>
          </button>
        </header>

        {/* Connection warning only if unreachable */}
        {errorMsg && (
          <div className="text-xs font-mono text-[#ffbe55] px-2 -mt-2 shrink-0">
            {errorMsg}
          </div>
        )}

        {/* MAIN 2-COLUMN DASHBOARD GRID — exact reference layout */}
        <main className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_310px] xl:grid-cols-[minmax(0,1fr)_350px] 2xl:grid-cols-[minmax(0,1fr)_400px] gap-4 flex-1 min-h-0">
          {/* LEFT COLUMN: Live Threat Map (top) + Agent Console (bottom) */}
          <div className="flex flex-col gap-4 min-h-0">
            {/* Large Live Threat Map Panel */}
            <section className="hud-panel flex-[1.95] min-h-[300px] overflow-hidden">
              {snapshot ? (
                <LiveThreatMap
                  hotspots={snapshot.hotspots}
                  arcs={snapshot.activeArcs}
                  activeFilter={mapFilter}
                  onFilterChange={setMapFilter}
                  onSelectEvent={(eventId) => openInspector('controls', eventId)}
                />
              ) : (
                <div className="w-full h-full flex items-center justify-center font-mono text-sm text-[#6fd8ff]">
                  Initializing live threat map...
                </div>
              )}
            </section>

            {/* Agent Console Panel */}
            <section className="hud-panel flex-1 min-h-[185px] overflow-hidden">
              {snapshot ? (
                <AgentConsole
                  logs={snapshot.consoleLogs}
                  cycleProgress={snapshot.cycleProgress}
                  running={snapshot.running}
                  onExpand={() => openInspector('controls')}
                  onSelectLog={handleSelectLog}
                />
              ) : (
                <div className="w-full h-full flex items-center justify-center font-mono text-sm text-[#1cff8a]">
                  Starting autonomous console...
                </div>
              )}
            </section>
          </div>

          {/* RIGHT COLUMN: 3 Stacked KPI Cards + Large Glowing Shield Emblem */}
          <div className="flex flex-col gap-4 min-h-0">
            {/* 1. Events Card */}
            <button
              type="button"
              onClick={() => openInspector('events')}
              className="hud-panel-blue flex items-center gap-5 px-6 py-4 min-h-[112px] flex-1 max-h-[145px] text-left cursor-pointer hover:brightness-110 transition-all focus:outline-none focus-visible:ring-2 focus-visible:ring-[#00d9ff]"
            >
              <EventsBarsIcon className="w-16 h-14 shrink-0" />
              <div className="flex-1 min-w-0">
                <div className="text-[21px] font-medium text-[#d4ecff] leading-tight">
                  Events
                </div>
                <div className="mt-1 flex items-baseline gap-3.5 flex-wrap">
                  <span className="font-display text-[46px] xl:text-[52px] font-bold text-white leading-none tabular-nums">
                    {snapshot ? formatCompactCount(snapshot.metrics.totalEvents) : '0'}
                  </span>
                  <span className="font-display text-[22px] font-semibold text-[#1cff8a] tabular-nums whitespace-nowrap">
                    ↑ {snapshot?.metrics.eventsTrendPct ?? 0}%
                  </span>
                </div>
              </div>
            </button>

            {/* 2. Threats Card */}
            <button
              type="button"
              onClick={() => openInspector('controls')}
              className="hud-panel-red flex items-center gap-5 px-6 py-4 min-h-[112px] flex-1 max-h-[145px] text-left cursor-pointer hover:brightness-110 transition-all focus:outline-none focus-visible:ring-2 focus-visible:ring-[#ff3b5c]"
            >
              <ThreatsTriangleIcon className="w-16 h-14 shrink-0" />
              <div className="flex-1 min-w-0">
                <div className="text-[21px] font-medium text-[#ffd8df] leading-tight">
                  Threats
                </div>
                <div className="mt-1 flex items-baseline gap-3.5 flex-wrap">
                  <span className="font-display text-[46px] xl:text-[52px] font-bold text-white leading-none tabular-nums">
                    {snapshot ? snapshot.metrics.totalThreats : 0}
                  </span>
                  <span className="font-display text-[22px] font-semibold text-[#ff5872] tabular-nums whitespace-nowrap">
                    ↑ {snapshot?.metrics.threatsTrendPct ?? 0}%
                  </span>
                </div>
              </div>
            </button>

            {/* 3. Blocked Card */}
            <button
              type="button"
              onClick={() => openInspector('blocked')}
              className="hud-panel-green flex items-center gap-5 px-6 py-4 min-h-[112px] flex-1 max-h-[145px] text-left cursor-pointer hover:brightness-110 transition-all focus:outline-none focus-visible:ring-2 focus-visible:ring-[#00ff88]"
            >
              <BlockedShieldIcon className="w-15 h-15 shrink-0" />
              <div className="flex-1 min-w-0">
                <div className="text-[21px] font-medium text-[#cbffe8] leading-tight">
                  Blocked
                </div>
                <div className="mt-1 flex items-baseline gap-3.5 flex-wrap">
                  <span className="font-display text-[46px] xl:text-[52px] font-bold text-white leading-none tabular-nums">
                    {snapshot ? snapshot.metrics.totalBlocked : 0}
                  </span>
                  <span className="font-display text-[22px] font-semibold text-[#1cff8a] tabular-nums whitespace-nowrap">
                    ↑ {snapshot?.metrics.blockedTrendPct ?? 0}%
                  </span>
                </div>
              </div>
            </button>

            {/* Large Glowing Cyan Shield Emblem (bottom-right) */}
            <div className="flex-1 min-h-[190px] flex flex-col items-center justify-center pt-1 gap-1.5">
              <CyberShieldEmblem
                active={snapshot?.running !== false}
                onClick={() => openInspector('controls')}
              />
              <div className="text-center leading-tight select-none">
                <div className="font-display text-sm font-bold tracking-[0.18em] text-[#24dcff] uppercase">
                  ShieldX
                </div>
                <div className="text-[13px] font-mono tracking-[0.06em] text-[#8bc9ff]">
                  Detect. Analyze. Protect. Respond.
                </div>
              </div>
            </div>
          </div>
        </main>
      </div>

      {/* Slide-over Inspector Drawer (hidden on load so main view matches reference 100%) */}
      {snapshot && (
        <AgentInspectorDrawer
          open={drawerOpen}
          activeTab={inspectorTab}
          onTabChange={setInspectorTab}
          onClose={() => setDrawerOpen(false)}
          snapshot={snapshot}
          selectedEvent={selectedEvent}
          onSelectEvent={(ev) => setSelectedEvent(ev)}
          onStart={handleStart}
          onStop={handleStop}
          onReset={handleReset}
          onInjectScenario={handleInjectScenario}
          onUnblockIp={handleUnblockIp}
          isInjecting={isInjecting}
        />
      )}
    </div>
  );
}

export default function App() {
  if (typeof window !== 'undefined' && window.location.pathname === '/portal') {
    return <BankingPortal />;
  }
  return <DashboardView />;
}
