import React, { useEffect, useState } from 'react';
import {
  Activity,
  BookOpen,
  CheckCircle2,
  Cpu,
  Download,
  Landmark,
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldBan,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import type {
  AgentSnapshot,
  NetworkEvent,
  ScenarioType,
} from '../types';
import { apiUrl } from '../api';

export type InspectorTab = 'controls' | 'events' | 'blocked' | 'kb';

interface EmailAlertRecord {
  id: string;
  incidentId: string;
  recipient: string;
  subject: string;
  body: string;
  status: 'Sent (SMTP)' | 'Local Outbox';
  createdAt: string;
}

interface SmsAlertRecord {
  id: string;
  incidentId: string;
  sender: string;
  recipient: string;
  message: string;
  status: 'Sent (SMS Gateway)' | 'Local Outbox';
  createdAt: string;
}

interface UnblockRequestRecord {
  id: string;
  ip: string;
  username: string;
  portalName: string;
  reason: string;
  note: string;
  status: 'pending' | 'approved' | 'dismissed';
  createdAt: string;
}

interface AgentInspectorDrawerProps {
  open: boolean;
  activeTab: InspectorTab;
  onTabChange: (tab: InspectorTab) => void;
  onClose: () => void;
  snapshot: AgentSnapshot;
  selectedEvent: NetworkEvent | null;
  onSelectEvent: (event: NetworkEvent) => void;
  onStart: () => void;
  onStop: () => void;
  onReset: () => void;
  onInjectScenario: (scenario: ScenarioType) => Promise<void>;
  onUnblockIp: (ip: string) => void;
  isInjecting: boolean;
}

export const AgentInspectorDrawer: React.FC<AgentInspectorDrawerProps> = ({
  open,
  activeTab,
  onTabChange,
  onClose,
  snapshot,
  selectedEvent,
  onSelectEvent,
  onStart,
  onStop,
  onReset,
  onInjectScenario,
  onUnblockIp,
  isInjecting,
}) => {
  const [emailAlerts, setEmailAlerts] = useState<EmailAlertRecord[]>([]);
  const [smsAlerts, setSmsAlerts] = useState<SmsAlertRecord[]>([]);
  const [unblockRequests, setUnblockRequests] = useState<UnblockRequestRecord[]>([]);

  const refreshAlerts = async () => {
    try {
      const res = await fetch(apiUrl('/api/alerts/emails'));
      if (!res.ok) return;
      const data = await res.json();
      setEmailAlerts(data.emails ?? []);
      setSmsAlerts(data.smsAlerts ?? []);
      setUnblockRequests(data.unblockRequests ?? []);
    } catch {
      // Keep the existing outbox view when the API is temporarily unavailable.
    }
  };

  useEffect(() => {
    if (open && activeTab === 'blocked') void refreshAlerts();
  }, [open, activeTab, snapshot.blockedIps.length]);

  const approveRequest = async (id: string) => {
    const res = await fetch(apiUrl(`/api/unblock-requests/${encodeURIComponent(id)}/approve`), { method: 'POST' });
    if (res.ok) await refreshAlerts();
  };

  const dismissRequest = async (id: string) => {
    const res = await fetch(apiUrl(`/api/unblock-requests/${encodeURIComponent(id)}/dismiss`), { method: 'POST' });
    if (res.ok) await refreshAlerts();
  };

  if (!open) return null;

  const eventToInspect = selectedEvent ?? snapshot.recentEvents[0] ?? null;

  const tabs: Array<{ id: InspectorTab; label: string; icon: React.ReactNode }> = [
    { id: 'controls', label: 'Controls & Trace', icon: <Cpu className="w-4 h-4" /> },
    { id: 'events', label: 'Events', icon: <Activity className="w-4 h-4" /> },
    { id: 'blocked', label: 'Blocked IPs', icon: <ShieldBan className="w-4 h-4" /> },
    { id: 'kb', label: 'Knowledge Base', icon: <BookOpen className="w-4 h-4" /> },
  ];

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="NetShield AI Console"
    >
      <div
        className="relative flex flex-col w-full max-w-[740px] h-full border-l border-[#00d9ff]/60 bg-[#020c1f]/98 text-[#e2f2ff] shadow-[-12px_0_40px_rgba(0,180,255,0.22)]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-[#00d9ff]/25">
          <div>
            <h2 className="font-display text-xl font-bold tracking-wide text-[#00d9ff] leading-tight">
              ShieldX — Autonomous Security Agent
            </h2>
            <p className="text-[13px] font-mono text-[#8bc9ff] mt-0.5">
              Powered by NetShield AI · Detect. Analyze. Protect. Respond.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close console"
            className="p-2 rounded-md border border-[#00d9ff]/30 text-[#7ceeff] hover:text-white hover:border-[#00d9ff] transition-colors cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Navigation Tabs */}
        <div className="flex items-center gap-1.5 px-6 py-2.5 border-b border-[#00d9ff]/20 overflow-x-auto cyber-scroll">
          {tabs.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => onTabChange(tab.id)}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium tracking-wide whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                  active
                    ? 'bg-[#00d9ff]/20 text-[#66f0ff] border border-[#00d9ff]/60'
                    : 'text-[#8ec5ec] border border-transparent hover:bg-white/5 hover:text-white'
                }`}
              >
                {tab.icon}
                {tab.label}
              </button>
            );
          })}
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 overflow-y-auto cyber-scroll px-6 py-5 space-y-6">
          {/* CONTROLS & REASONING TRACE TAB */}
          {activeTab === 'controls' && (
            <>
              <div className="flex flex-wrap items-center gap-2.5 pb-4 border-b border-[#00d9ff]/15">
                {snapshot.running ? (
                  <button
                    type="button"
                    onClick={onStop}
                    className="flex items-center gap-2 px-4 py-2 rounded-md border border-[#ffaa2b]/70 bg-[#ffaa2b]/15 text-[#ffd180] text-sm font-medium hover:bg-[#ffaa2b]/25 transition-colors cursor-pointer"
                  >
                    <Pause className="w-4 h-4" />
                    Pause Agent
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={onStart}
                    className="flex items-center gap-2 px-4 py-2 rounded-md border border-[#00ff88]/70 bg-[#00ff88]/15 text-[#66ffba] text-sm font-medium hover:bg-[#00ff88]/25 transition-colors cursor-pointer"
                  >
                    <Play className="w-4 h-4" />
                    Start Agent
                  </button>
                )}
                <button
                  type="button"
                  onClick={onReset}
                  className="flex items-center gap-2 px-3.5 py-2 rounded-md border border-[#00d9ff]/35 text-[#a8dcff] text-sm font-medium hover:border-[#00d9ff] hover:text-white transition-colors cursor-pointer"
                >
                  <RotateCcw className="w-4 h-4" />
                  Reset
                </button>
                <a
                  href="/portal"
                  className="ml-auto flex items-center gap-2 px-3.5 py-2 rounded-md border border-[#38bdf8]/55 bg-[#0a2444] text-[#7dd3fc] text-sm font-medium hover:border-[#38bdf8] hover:text-white transition-colors"
                >
                  <Landmark className="w-4 h-4" />
                  Banking Portal
                </a>
              </div>

              {/* Scenario Triggers */}
              <div>
                <h3 className="font-display text-sm font-semibold uppercase tracking-wider text-[#66e5ff] mb-2.5">
                  Scenarios
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <button
                    type="button"
                    disabled={isInjecting}
                    onClick={() => onInjectScenario('brute_force')}
                    className="flex items-center gap-2.5 p-3 rounded-lg border border-[#ff3b5c]/60 bg-[#ff3b5c]/10 hover:bg-[#ff3b5c]/20 text-left transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <ShieldAlert className="w-5 h-5 text-[#ff5c77] shrink-0" />
                    <div>
                      <div className="text-sm font-semibold text-white">Brute-Force Attack</div>
                      <div className="text-xs text-[#ffb3bf]">Repeated failed logins</div>
                    </div>
                  </button>

                  <button
                    type="button"
                    disabled={isInjecting}
                    onClick={() => onInjectScenario('data_transfer')}
                    className="flex items-center gap-2.5 p-3 rounded-lg border border-[#ff9f1c]/60 bg-[#ff9f1c]/10 hover:bg-[#ff9f1c]/20 text-left transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <Zap className="w-5 h-5 text-[#ffba52] shrink-0" />
                    <div>
                      <div className="text-sm font-semibold text-white">Unusual Data Transfer</div>
                      <div className="text-xs text-[#ffdba3]">High-volume transfer</div>
                    </div>
                  </button>

                  <button
                    type="button"
                    disabled={isInjecting}
                    onClick={() => onInjectScenario('normal')}
                    className="flex items-center gap-2.5 p-3 rounded-lg border border-[#00bfff]/55 bg-[#00bfff]/10 hover:bg-[#00bfff]/20 text-left transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <CheckCircle2 className="w-5 h-5 text-[#4cd4ff] shrink-0" />
                    <div>
                      <div className="text-sm font-semibold text-white">Normal Activity</div>
                      <div className="text-xs text-[#a6e6ff]">Legitimate login</div>
                    </div>
                  </button>
                </div>
              </div>

              {/* Latest / Selected Reasoning Trace */}
              {eventToInspect && (
                <div className="space-y-4 pt-3 border-t border-[#00d9ff]/15">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="font-display text-sm font-semibold uppercase tracking-wider text-[#66e5ff]">
                      Decision Trace
                    </h3>
                    <span className="font-mono text-xs text-[#8ec5ec]">
                      {eventToInspect.sourceIp} → {eventToInspect.targetIp} · {eventToInspect.protocol}:{eventToInspect.port}
                    </span>
                  </div>

                  <div className="rounded-lg border border-[#00d9ff]/30 bg-[#041430]/75 p-4 space-y-2 text-sm">
                    <div className="font-semibold text-white">{eventToInspect.summary}</div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-[#89c4f0]">
                      <span>{eventToInspect.sourceGeo.city}, {eventToInspect.sourceGeo.country}</span>
                      <span>·</span>
                      <span>Failed: {eventToInspect.failedLogins}</span>
                      <span>·</span>
                      <span>{eventToInspect.dataTransferMB} MB</span>
                      <span>·</span>
                      <span className="text-[#00f59b]">{eventToInspect.actionTaken}</span>
                    </div>
                    <div className="text-xs font-mono text-[#7ceeff] pt-1">
                      {eventToInspect.verificationNote}
                    </div>
                  </div>

                  <div>
                    <div className="text-xs font-mono uppercase tracking-wider text-[#7cb9e8] mb-1.5">
                      Facts
                    </div>
                    <div className="font-mono text-xs text-[#d6eeff] bg-[#031026] border border-[#00d9ff]/20 rounded-md p-3">
                      {eventToInspect.initialFacts.join('  ∧  ') || 'no_anomaly_facts'}
                    </div>
                  </div>

                  <div>
                    <div className="text-xs font-mono uppercase tracking-wider text-[#7cb9e8] mb-1.5">
                      Fired Rules
                    </div>
                    <div className="space-y-2">
                      {eventToInspect.firedRules.map((rule) => (
                        <div
                          key={rule.ruleId}
                          className="rounded-md border border-[#00d9ff]/20 bg-[#031026] px-3.5 py-2.5 text-xs font-mono"
                        >
                          <div className="flex flex-wrap items-center gap-2 text-[#e0f2fe]">
                            <span className="text-[#00e5ff] font-semibold">{rule.ruleId}</span>
                            <span>IF {rule.antecedents.join(' ∧ ')}</span>
                            <span className="text-[#00f59b]">⇒ {rule.conclusion}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono uppercase tracking-wider text-[#7cb9e8] mb-1.5">
                      <span>State Plan ({eventToInspect.goalState})</span>
                      {eventToInspect.ucsCost !== undefined && (
                        <span className="text-[#00f59b] normal-case">
                          UCS cost: {eventToInspect.ucsCost} · A* cost: {eventToInspect.astarCost}
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-y-2 gap-x-1.5 bg-[#031026] border border-[#00d9ff]/20 rounded-md p-3 font-mono text-[13px]">
                      {eventToInspect.planPath.map((step, idx) => (
                        <React.Fragment key={`${step.state}-${idx}`}>
                          <span className="text-[#c8eaff]">
                            {step.state}
                            {step.f !== undefined && (
                              <span className="text-[#69c9ff]"> (g={step.g},h={step.h},f={step.f})</span>
                            )}
                          </span>
                          {idx < eventToInspect.planPath.length - 1 && (
                            <span className="text-[#00f59b]">→</span>
                          )}
                        </React.Fragment>
                      ))}
                    </div>
                  </div>

                  {/* Module VIII: Bayesian Risk + Module IV: CSP Checks */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {eventToInspect.bayesianRiskPct !== undefined && (
                      <div className="rounded-md border border-[#00d9ff]/20 bg-[#031026] p-3">
                        <div className="text-[13px] font-mono uppercase tracking-wider text-[#7cb9e8]">
                          Bayesian Threat Risk
                        </div>
                        <div
                          className={`mt-1 font-display text-2xl font-bold tabular-nums ${
                            eventToInspect.bayesianRiskPct >= 70
                              ? 'text-[#ff5d73]'
                              : eventToInspect.bayesianRiskPct >= 35
                                ? 'text-[#ffba52]'
                                : 'text-[#00f59b]'
                          }`}
                        >
                          {eventToInspect.bayesianRiskPct}%
                        </div>
                        <div className="text-[13px] font-mono text-[#7caed6]">
                          P(Threat | Evidence)
                        </div>
                      </div>
                    )}

                    {eventToInspect.cspChecks && eventToInspect.cspChecks.length > 0 && (
                      <div className="rounded-md border border-[#00d9ff]/20 bg-[#031026] p-3 space-y-1">
                        <div className="text-[13px] font-mono uppercase tracking-wider text-[#7cb9e8]">
                          CSP Policy Checks
                        </div>
                        {eventToInspect.cspChecks.map((c) => (
                          <div key={c.id} className="text-[13px] font-mono flex items-center justify-between gap-2">
                            <span className="text-[#c8eaff] truncate">{c.id}: {c.label}</span>
                            <span className={c.satisfied ? 'text-[#00f59b]' : 'text-[#ff5d73]'}>
                              {c.satisfied ? 'OK' : 'FAIL'}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Module V: Backward Chaining Proof */}
                  {eventToInspect.backwardChainProof && eventToInspect.backwardChainProof.length > 0 && (
                    <div>
                      <div className="text-xs font-mono uppercase tracking-wider text-[#7cb9e8] mb-1.5">
                        Backward Chaining Proof
                      </div>
                      <div className="rounded-md border border-[#00d9ff]/20 bg-[#031026] p-3 space-y-1 font-mono text-[13px] text-[#cfe9ff]">
                        {eventToInspect.backwardChainProof.map((line, idx) => (
                          <div key={idx}>{line}</div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Module VI: Frame Representation */}
                  {eventToInspect.eventFrame && (
                    <div>
                      <div className="text-xs font-mono uppercase tracking-wider text-[#7cb9e8] mb-1.5">
                        Event Frame ({eventToInspect.eventFrame.frameType})
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 gap-x-4 gap-y-1.5 rounded-md border border-[#00d9ff]/20 bg-[#031026] p-3 font-mono text-[13px]">
                        {Object.entries(eventToInspect.eventFrame.slots).map(([slot, val]) => (
                          <div key={slot} className="truncate">
                            <span className="text-[#6cb4e8]">{slot}: </span>
                            <span className="text-white">{String(val)}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}

          {/* EVENTS TAB */}
          {activeTab === 'events' && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-display text-sm font-semibold uppercase tracking-wider text-[#66e5ff]">
                  Events ({snapshot.recentEvents.length})
                </h3>
                <div className="flex items-center gap-2">
                  <a
                    href={apiUrl('/api/export?format=csv')}
                    download
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#00d9ff]/45 text-xs font-mono text-[#7ceeff] hover:text-white hover:bg-[#00d9ff]/15 transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" />
                    CSV
                  </a>
                  <a
                    href={apiUrl('/api/export?format=json')}
                    download
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#00f59b]/45 text-xs font-mono text-[#66ffba] hover:text-white hover:bg-[#00f59b]/15 transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" />
                    JSON
                  </a>
                </div>
              </div>
              <div className="overflow-x-auto rounded-lg border border-[#00d9ff]/25">
                <table className="w-full text-left border-collapse text-xs font-mono">
                  <thead className="bg-[#041838] text-[#7ceeff]">
                    <tr>
                      <th className="py-2.5 px-3">Time</th>
                      <th className="py-2.5 px-3">Source IP</th>
                      <th className="py-2.5 px-3">Scenario</th>
                      <th className="py-2.5 px-3 text-right">Fails / MB</th>
                      <th className="py-2.5 px-3">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#00d9ff]/12">
                    {snapshot.recentEvents.map((ev) => (
                      <tr
                        key={ev.id}
                        onClick={() => {
                          onSelectEvent(ev);
                          onTabChange('controls');
                        }}
                        className="hover:bg-[#00d9ff]/10 cursor-pointer transition-colors"
                      >
                        <td className="py-2 px-3 text-[#9ecff5] tabular-nums">
                          {Number.isNaN(new Date(ev.timestamp).getTime())
                            ? ev.timeShort
                            : new Date(ev.timestamp).toLocaleTimeString([], {
                                hour: '2-digit',
                                minute: '2-digit',
                                second: '2-digit',
                                hour12: false,
                              })}
                        </td>
                        <td className="py-2 px-3 text-white tabular-nums">{ev.sourceIp}</td>
                        <td
                          className={`py-2 px-3 capitalize ${
                            ev.classification === 'threat'
                              ? 'text-[#ff5d73]'
                              : ev.classification === 'suspicious'
                                ? 'text-[#ffba52]'
                                : 'text-[#4cd4ff]'
                          }`}
                        >
                          {ev.scenario.replace('_', ' ')}
                        </td>
                        <td className="py-2 px-3 text-right text-[#cfe9ff] tabular-nums">
                          {ev.failedLogins} / {ev.dataTransferMB}
                        </td>
                        <td className="py-2 px-3 text-[#00f59b]">{ev.actionTaken}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* BLOCKED IPS TAB */}
          {activeTab === 'blocked' && (
            <div className="space-y-3">
              <h3 className="font-display text-sm font-semibold uppercase tracking-wider text-[#66e5ff]">
                Blocked IPs ({snapshot.blockedIps.length})
              </h3>
              {snapshot.blockedIps.length === 0 ? (
                <div className="rounded-lg border border-[#00d9ff]/20 bg-[#031026] p-6 text-center text-sm text-[#8ec5ec]">
                  No blocked IPs.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {snapshot.blockedIps.map((rec) => {
                    const key = rec.blockKey ?? rec.ip;
                    return (
                      <div
                        key={key}
                        className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#00f59b]/35 bg-[#041d24]/60 px-4 py-3"
                      >
                        <div>
                          <div className="flex flex-wrap items-center gap-2 font-mono text-sm">
                            <span className="text-white font-semibold tabular-nums">{rec.ip}</span>
                            {rec.targetAccount && (
                              <span className="text-xs text-[#7dd3fc]">({rec.targetAccount})</span>
                            )}
                            <span className="text-xs text-[#00f59b]">· Verified</span>
                          </div>
                          <div className="text-xs text-[#9bd6ea] mt-0.5">{rec.reason}</div>
                          <div className="text-xs font-mono text-[#6ca3c7] mt-0.5">
                            {rec.geoLabel} · Dropped: {rec.hitsAfterBlock}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => onUnblockIp(key)}
                          className="flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#ff5d73]/45 text-xs text-[#ff9aa8] hover:bg-[#ff5d73]/15 transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          Unblock
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
          {activeTab === 'blocked' && (
            <div className="space-y-5">
              <div>
                <h3 className="font-display text-sm font-semibold uppercase tracking-wider text-[#66e5ff] mb-2">
                  Pending Unblock Requests
                </h3>
                {unblockRequests.filter((request) => request.status === 'pending').length === 0 ? (
                  <div className="text-xs text-[#8ec5ec] rounded-lg border border-white/10 p-3">No pending requests.</div>
                ) : (
                  unblockRequests.filter((request) => request.status === 'pending').map((request) => (
                    <div key={request.id} className="rounded-lg border border-[#ff9f1c]/30 bg-[#241809]/40 p-3 mb-2">
                      <div className="text-xs text-white font-mono">{request.ip} · {request.username || 'Unknown account'}</div>
                      <div className="text-xs text-[#ffc979] mt-1">{request.reason}</div>
                      {request.note && <div className="text-xs text-[#d7c7a8] mt-1">Note: {request.note}</div>}
                      <div className="flex gap-2 mt-2">
                        <button type="button" onClick={() => void approveRequest(request.id)} className="px-2.5 py-1.5 rounded border border-[#00f59b]/50 text-xs text-[#91ffc9]">Approve &amp; Unblock</button>
                        <button type="button" onClick={() => void dismissRequest(request.id)} className="px-2.5 py-1.5 rounded border border-white/20 text-xs text-[#b6cadb]">Dismiss</button>
                      </div>
                    </div>
                  ))
                )}
              </div>
              <div>
                <h3 className="font-display text-sm font-semibold uppercase tracking-wider text-[#66e5ff] mb-2">Security Email Alerts</h3>
                {emailAlerts.length === 0 ? (
                  <div className="text-xs text-[#8ec5ec]">No email alerts.</div>
                ) : emailAlerts.map((alert) => (
                  <details key={alert.id} className="rounded-lg border border-white/10 bg-[#031026] p-3 mb-2">
                    <summary className="cursor-pointer text-xs text-white flex items-center justify-between">
                      <span>{alert.subject}</span>
                      <span className={alert.status === 'Sent (SMTP)' ? 'text-[#00f59b]' : 'text-[#ffba52]' }>{alert.status}</span>
                    </summary>
                    <div className="text-xs text-[#a9c3d8] mt-2 whitespace-pre-wrap">{alert.body}</div>
                  </details>
                ))}
              </div>
              <div>
                <h3 className="font-display text-sm font-semibold uppercase tracking-wider text-[#66e5ff] mb-2">Security SMS Alerts</h3>
                {smsAlerts.length === 0 ? (
                  <div className="text-xs text-[#8ec5ec]">No SMS alerts.</div>
                ) : smsAlerts.map((alert) => (
                  <details key={alert.id} className="rounded-lg border border-white/10 bg-[#031026] p-3 mb-2">
                    <summary className="cursor-pointer text-xs text-white">
                      Sender {alert.sender} · Recipient {alert.recipient} · <span className={alert.status === 'Sent (SMS Gateway)' ? 'text-[#00f59b]' : 'text-[#ffba52]'}>{alert.status}</span>
                    </summary>
                    <div className="text-xs text-[#a9c3d8] mt-2 whitespace-pre-wrap">{alert.message}</div>
                  </details>
                ))}
              </div>
            </div>
          )}

          {/* KNOWLEDGE BASE TAB */}
          {activeTab === 'kb' && (
            <div className="space-y-3">
              <h3 className="font-display text-sm font-semibold uppercase tracking-wider text-[#66e5ff]">
                Rules ({snapshot.rules.length})
              </h3>
              <div className="space-y-2.5">
                {snapshot.rules.map((rule) => (
                  <div
                    key={rule.id}
                    className="rounded-lg border border-[#00d9ff]/25 bg-[#031026] px-4 py-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-display text-sm font-semibold text-white">
                        {rule.id}. {rule.name}
                      </span>
                      <span className="text-xs font-mono text-[#6ce5ff] capitalize">
                        {rule.category}
                      </span>
                    </div>
                    <div className="mt-1.5 font-mono text-xs text-[#d6eeff]">
                      {rule.antecedents.join(' ∧ ')}
                      {rule.negatedAntecedents && rule.negatedAntecedents.length > 0 && (
                        <> ∧ {rule.negatedAntecedents.map((n) => `¬${n}`).join(' ∧ ')}</>
                      )}
                      <span className="text-[#00f59b]"> ⇒ {rule.conclusion}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
