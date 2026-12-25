import fs from 'fs';
import path from 'path';
import type {
  AgentCycleStage,
  AgentSnapshot,
  BlockedIpRecord,
  ConsoleLogEntry,
  ConstraintCheckResult,
  EventFrame,
  FiredRule,
  GeoPoint,
  IngestDecisionResult,
  IngestEventInput,
  KnowledgeRule,
  MapArc,
  MapHotspot,
  NetworkEvent,
  PlanStep,
  ScenarioType,
  ThreatLevel,
} from '../src/types';

// Controlled simulation geographic nodes (no real monitoring or targets)
const SOURCE_NODES: GeoPoint[] = [
  { id: 'us-east', city: 'Ashburn', country: 'United States', lon: -77.5, lat: 39.0 },
  { id: 'us-mid', city: 'Chicago', country: 'United States', lon: -87.6, lat: 41.8 },
  { id: 'us-west', city: 'Los Angeles', country: 'United States', lon: -118.2, lat: 34.0 },
  { id: 'mx-cen', city: 'Mexico City', country: 'Mexico', lon: -99.1, lat: 19.4 },
  { id: 'br-se', city: 'São Paulo', country: 'Brazil', lon: -46.6, lat: -23.5 },
  { id: 'uk-lon', city: 'London', country: 'United Kingdom', lon: -0.1, lat: 51.5 },
  { id: 'de-fra', city: 'Frankfurt', country: 'Germany', lon: 8.7, lat: 50.1 },
  { id: 'es-mad', city: 'Madrid', country: 'Spain', lon: -3.7, lat: 40.4 },
  { id: 'ua-kyv', city: 'Kyiv', country: 'Ukraine', lon: 30.5, lat: 50.4 },
  { id: 'tr-ist', city: 'Istanbul', country: 'Turkey', lon: 28.9, lat: 41.0 },
  { id: 'ae-dxb', city: 'Dubai', country: 'UAE', lon: 55.3, lat: 25.2 },
  { id: 'ao-lad', city: 'Luanda', country: 'Angola', lon: 13.2, lat: -8.8 },
  { id: 'in-telangana', city: 'Hyderabad, Telangana', country: 'India', lon: 78.4867, lat: 17.385 },
  { id: 'in-del', city: 'New Delhi', country: 'India', lon: 77.2, lat: 28.6 },
  { id: 'in-blr', city: 'Bengaluru', country: 'India', lon: 77.6, lat: 12.9 },
  { id: 'cn-bj', city: 'Beijing', country: 'China', lon: 116.4, lat: 39.9 },
  { id: 'cn-sz', city: 'Shenzhen', country: 'China', lon: 114.0, lat: 22.5 },
  { id: 'jp-tyo', city: 'Tokyo', country: 'Japan', lon: 139.7, lat: 35.7 },
  { id: 'au-syd', city: 'Sydney', country: 'Australia', lon: 151.2, lat: -33.9 },
];

const DEFAULT_PORTAL_GEO: GeoPoint = {
  id: 'in-telangana',
  city: 'Hyderabad, Telangana',
  country: 'India',
  lon: 78.4867,
  lat: 17.385,
};

const TARGET_NODES: GeoPoint[] = [
  { id: 'tgt-in', city: 'Hyderabad Core', country: 'India', lon: 78.4867, lat: 17.385 },
  { id: 'tgt-mu', city: 'Mumbai Gateway', country: 'India', lon: 72.8, lat: 19.1 },
  { id: 'tgt-sg', city: 'APAC Vault', country: 'Singapore', lon: 103.8, lat: 1.3 },
  { id: 'tgt-eu', city: 'Central EU Hub', country: 'Germany', lon: 11.5, lat: 48.1 },
];

// RFC 5737 documentation/simulated IP pools (never real external targets)
const SIM_THREAT_IPS = [
  '203.0.113.42',
  '198.51.100.77',
  '192.0.2.118',
  '203.0.113.19',
  '198.51.100.204',
  '192.0.2.63',
  '203.0.113.88',
  '198.51.100.151',
];

const SIM_SUSPICIOUS_IPS = [
  '198.51.100.14',
  '192.0.2.91',
  '203.0.113.135',
  '198.51.100.62',
];

const SIM_NORMAL_IPS = [
  '10.0.12.24',
  '10.0.14.88',
  '10.0.20.11',
  '10.0.8.105',
  '10.0.19.47',
];

// Knowledge Base: 5 Formal Propositional Logic Rules for Forward & Backward Chaining
export const KNOWLEDGE_BASE_RULES: KnowledgeRule[] = [
  {
    id: 'R1',
    name: 'Suspicious Activity (Rate Limit)',
    antecedents: ['suspicious_activity'],
    negatedAntecedents: ['ip_already_blocked'],
    conclusion: 'goal_rate_limit',
    category: 'detection',
    explanation: '3–4 failed logins, large business-hours transfers, or rapid domestic location jumps trigger rate limiting.',
  },
  {
    id: 'R2',
    name: 'Brute-Force Threat (Block)',
    antecedents: ['repeated_source_ip', 'failed_logins_high'],
    negatedAntecedents: ['ip_already_blocked'],
    conclusion: 'goal_block_ip',
    category: 'severity',
    explanation: '5 or more repeated failed logins from one source trigger an immediate block.',
  },
  {
    id: 'R3',
    name: 'Exfiltration / Policy Breach (Block)',
    antecedents: ['critical_policy_violation'],
    negatedAntecedents: ['ip_already_blocked'],
    conclusion: 'goal_block_ip',
    category: 'severity',
    explanation: 'Off-hours bulk exports (500 MB+), impossible international travel, or unauthorized admin access trigger a block.',
  },
  {
    id: 'R4',
    name: 'Blocked Source Policy (Drop)',
    antecedents: ['ip_already_blocked'],
    conclusion: 'goal_drop_blocked',
    category: 'goal',
    explanation: 'Repeat requests from an already blocked IP or account are dropped immediately.',
  },
  {
    id: 'R5',
    name: 'Normal Activity (Allow)',
    antecedents: ['legitimate_auth_pattern'],
    negatedAntecedents: [
      'failed_logins_high',
      'data_volume_extreme',
      'suspicious_activity',
      'critical_policy_violation',
      'ip_already_blocked',
    ],
    conclusion: 'goal_allow',
    category: 'normal',
    explanation: 'Verified low-risk activity with normal volume and expected location is allowed and logged.',
  },
];

// Forward Chaining Inference Engine
function runForwardChaining(initialFacts: string[]): {
  derivedFacts: string[];
  firedRules: FiredRule[];
} {
  const known = new Set<string>(initialFacts);
  const firedRules: FiredRule[] = [];
  const firedIds = new Set<string>();
  let changed = true;

  while (changed) {
    changed = false;
    for (const rule of KNOWLEDGE_BASE_RULES) {
      if (firedIds.has(rule.id)) continue;
      const positivesMatch = rule.antecedents.every((fact) => known.has(fact));
      const negativesMatch = (rule.negatedAntecedents ?? []).every(
        (fact) => !known.has(fact)
      );
      if (positivesMatch && negativesMatch && !known.has(rule.conclusion)) {
        known.add(rule.conclusion);
        firedIds.add(rule.id);
        firedRules.push({
          ruleId: rule.id,
          name: rule.name,
          antecedents: [...rule.antecedents],
          conclusion: rule.conclusion,
          explanation: rule.explanation,
        });
        changed = true;
      }
    }
  }

  return {
    derivedFacts: Array.from(known),
    firedRules,
  };
}

// --- MODULE II & III: Uniform Cost Search (UCS) & A* Search Planner ---
interface Transition {
  from: string;
  to: string;
  operator: string;
  cost: number;
}

const STATE_SPACE_TRANSITIONS: Transition[] = [
  { from: 'EVENT_RECEIVED', to: 'PERCEIVED', operator: 'PARSE_TELEMETRY', cost: 1 },
  { from: 'PERCEIVED', to: 'FACTS_EXTRACTED', operator: 'QUERY_KNOWLEDGE_BASE', cost: 1 },
  { from: 'FACTS_EXTRACTED', to: 'SEVERITY_EVALUATED', operator: 'FORWARD_CHAIN_INFER', cost: 2 },
  { from: 'SEVERITY_EVALUATED', to: 'ACTION_BLOCK_SELECTED', operator: 'SELECT_CONTAINMENT', cost: 2 },
  { from: 'SEVERITY_EVALUATED', to: 'ACTION_LIMIT_SELECTED', operator: 'SELECT_THROTTLE', cost: 1 },
  { from: 'SEVERITY_EVALUATED', to: 'ACTION_ALLOW_SELECTED', operator: 'SELECT_ALLOW', cost: 1 },
  { from: 'SEVERITY_EVALUATED', to: 'ACTION_DROP_SELECTED', operator: 'SELECT_DROP_RULE', cost: 1 },
  { from: 'ACTION_BLOCK_SELECTED', to: 'IP_BLOCKED_SIMULATED', operator: 'ACTUATOR_BLOCK_IP', cost: 3 },
  { from: 'IP_BLOCKED_SIMULATED', to: 'CONTAINMENT_VERIFIED', operator: 'VERIFY_PACKET_DROP', cost: 2 },
  { from: 'ACTION_LIMIT_SELECTED', to: 'RATE_LIMITED_SIMULATED', operator: 'ACTUATOR_RATE_LIMIT', cost: 2 },
  { from: 'RATE_LIMITED_SIMULATED', to: 'FLOW_MONITORED', operator: 'VERIFY_THROUGHPUT_CAP', cost: 1 },
  { from: 'ACTION_ALLOW_SELECTED', to: 'TRAFFIC_PERMITTED', operator: 'LOG_NORMAL_FLOW', cost: 1 },
  { from: 'ACTION_DROP_SELECTED', to: 'CONTAINMENT_VERIFIED', operator: 'CONFIRM_BLOCKLIST_HIT', cost: 1 },
];

// Admissible heuristic h(n): conservative remaining cost estimate to goalState
function heuristicCost(state: string, goalState: string): number {
  if (state === goalState) return 0;
  const dist: Record<string, number> = {
    EVENT_RECEIVED: 5,
    PERCEIVED: 4,
    FACTS_EXTRACTED: 3,
    SEVERITY_EVALUATED: 2,
    ACTION_BLOCK_SELECTED: 5,
    IP_BLOCKED_SIMULATED: 2,
    ACTION_DROP_SELECTED: 1,
    ACTION_LIMIT_SELECTED: 3,
    RATE_LIMITED_SIMULATED: 1,
    ACTION_ALLOW_SELECTED: 1,
  };
  return dist[state] ?? 1;
}

// Module II: Uniform Cost Search (expands lowest path cost g(n))
function planWithUCS(goalState: string, allowDropRule: boolean): { path: PlanStep[]; totalCost: number } {
  const start = 'EVENT_RECEIVED';
  const frontier: Array<{ state: string; g: number; path: PlanStep[] }> = [
    { state: start, g: 0, path: [{ state: start, operator: 'SENSOR_INGEST', cost: 0, g: 0 }] },
  ];
  const bestCost = new Map<string, number>([[start, 0]]);

  while (frontier.length > 0) {
    frontier.sort((a, b) => a.g - b.g);
    const current = frontier.shift()!;
    if (current.state === goalState) {
      return { path: current.path, totalCost: current.g };
    }
    for (const edge of STATE_SPACE_TRANSITIONS) {
      if (edge.from !== current.state) continue;
      if (edge.to === 'ACTION_DROP_SELECTED' && !allowDropRule) continue;
      if (edge.to === 'ACTION_BLOCK_SELECTED' && allowDropRule) continue;
      const nextG = current.g + edge.cost;
      if (nextG < (bestCost.get(edge.to) ?? Infinity)) {
        bestCost.set(edge.to, nextG);
        frontier.push({
          state: edge.to,
          g: nextG,
          path: [...current.path, { state: edge.to, operator: edge.operator, cost: edge.cost, g: nextG }],
        });
      }
    }
  }

  return { path: [{ state: start, operator: 'SENSOR_INGEST', cost: 0, g: 0 }], totalCost: 0 };
}

// Module III: A* Informed Search (expands lowest f(n) = g(n) + h(n))
function planWithAStar(goalState: string, allowDropRule: boolean): { path: PlanStep[]; totalCost: number } {
  const start = 'EVENT_RECEIVED';
  const h0 = heuristicCost(start, goalState);
  const frontier: Array<{ state: string; g: number; f: number; path: PlanStep[] }> = [
    {
      state: start,
      g: 0,
      f: h0,
      path: [{ state: start, operator: 'SENSOR_INGEST', cost: 0, g: 0, h: h0, f: h0 }],
    },
  ];
  const bestCost = new Map<string, number>([[start, 0]]);

  while (frontier.length > 0) {
    frontier.sort((a, b) => a.f - b.f || a.g - b.g);
    const current = frontier.shift()!;
    if (current.state === goalState) {
      return { path: current.path, totalCost: current.g };
    }
    for (const edge of STATE_SPACE_TRANSITIONS) {
      if (edge.from !== current.state) continue;
      if (edge.to === 'ACTION_DROP_SELECTED' && !allowDropRule) continue;
      if (edge.to === 'ACTION_BLOCK_SELECTED' && allowDropRule) continue;
      const nextG = current.g + edge.cost;
      if (nextG < (bestCost.get(edge.to) ?? Infinity)) {
        bestCost.set(edge.to, nextG);
        const h = heuristicCost(edge.to, goalState);
        const f = nextG + h;
        frontier.push({
          state: edge.to,
          g: nextG,
          f,
          path: [...current.path, { state: edge.to, operator: edge.operator, cost: edge.cost, g: nextG, h, f }],
        });
      }
    }
  }

  return { path: [{ state: start, operator: 'SENSOR_INGEST', cost: 0, g: 0, h: 0, f: 0 }], totalCost: 0 };
}

// --- MODULE V: Backward Chaining Goal Proof ---
function proveGoalBackwardChaining(
  goalFact: string,
  initialFacts: string[],
  visited = new Set<string>()
): string[] {
  if (visited.has(goalFact)) return [];
  visited.add(goalFact);

  if (initialFacts.includes(goalFact)) {
    return [`Fact verified: ${goalFact}`];
  }

  const baseSet = new Set(initialFacts);
  const candidateRules = KNOWLEDGE_BASE_RULES.filter((r) => {
    if (r.conclusion !== goalFact) return false;
    return (r.negatedAntecedents ?? []).every((neg) => !baseSet.has(neg));
  });

  for (const rule of candidateRules) {
    const subProofs: string[] = [];
    let allProved = true;
    for (const ant of rule.antecedents) {
      const sub = proveGoalBackwardChaining(ant, initialFacts, new Set(visited));
      if (sub.length === 0) {
        allProved = false;
        break;
      }
      subProofs.push(...sub);
    }
    if (allProved) {
      return [
        `${rule.id} proves ${goalFact} IF (${rule.antecedents.join(' ∧ ')})`,
        ...subProofs,
      ];
    }
  }

  return [];
}

// --- MODULE IV: Constraint Satisfaction Problem (CSP) Policy Checker ---
const TRUSTED_ADMIN_ALLOWLIST = new Set<string>(['10.0.0.1', '10.0.1.1']);

function checkPolicyConstraints(params: {
  sourceIp: string;
  targetAccount?: string;
  severity: NetworkEvent['severity'];
  actionTaken: NetworkEvent['actionTaken'];
  portalName?: string;
}): ConstraintCheckResult[] {
  const isAllowlisted = TRUSTED_ADMIN_ALLOWLIST.has(params.sourceIp);
  const blocksAllowlisted = isAllowlisted && params.actionTaken === 'BLOCK_IP';
  const severityMatchesAction =
    (params.actionTaken === 'BLOCK_IP' && (params.severity === 'critical' || params.severity === 'high')) ||
    (params.actionTaken === 'DROP_BLOCKED') ||
    (params.actionTaken === 'RATE_LIMIT' && params.severity === 'medium') ||
    (params.actionTaken === 'ALLOW' && params.severity === 'none');
  const sharedWifiSafe = !params.portalName || Boolean(params.targetAccount);

  return [
    {
      id: 'C1',
      label: 'Admin allowlist protected',
      satisfied: !blocksAllowlisted,
      detail: blocksAllowlisted ? 'Conflict: allowlisted IP' : `${params.sourceIp} not allowlisted`,
    },
    {
      id: 'C2',
      label: 'Action matches severity',
      satisfied: severityMatchesAction,
      detail: `${params.severity} → ${params.actionTaken}`,
    },
    {
      id: 'C3',
      label: 'Shared Wi-Fi isolation',
      satisfied: sharedWifiSafe,
      detail: params.targetAccount ? `Scoped to ${params.sourceIp}::${params.targetAccount}` : 'Direct IP rule',
    },
  ];
}

// --- MODULE VIII: Bayesian Network Posterior Threat Probability P(Threat | Evidence) ---
function computeBayesianThreatProbability(evidence: {
  failedLogins: number;
  dataTransferMB: number;
  isOffHours: boolean;
  isCriticalTarget: boolean;
  isTrustedSubnet: boolean;
  alreadyBlocked: boolean;
  impossibleTravel?: boolean;
  travelDistanceKm?: number;
  unauthorizedAccess?: boolean;
}): number {
  if (evidence.alreadyBlocked) return 99;

  // Prior P(Threat) = 0.12, P(Normal) = 0.88
  let odds = 0.12 / 0.88;

  // Likelihood ratios P(e | Threat) / P(e | Normal) from CPT
  if (evidence.failedLogins >= 5) {
    odds *= 0.92 / 0.02;
  } else if (evidence.failedLogins >= 3) {
    odds *= 0.65 / 0.12;
  } else if (evidence.failedLogins > 0) {
    odds *= 0.25 / 0.22;
  } else if (!evidence.impossibleTravel && !evidence.unauthorizedAccess) {
    odds *= 0.08 / 0.64;
  }

  if (evidence.dataTransferMB >= 500) {
    odds *= 0.88 / 0.04;
  } else if (!evidence.impossibleTravel && !evidence.unauthorizedAccess) {
    odds *= 0.12 / 0.96;
  }

  if (evidence.impossibleTravel) {
    odds *= (evidence.travelDistanceKm ?? 0) >= 2500 ? 0.93 / 0.03 : 0.70 / 0.14;
  }
  if (evidence.unauthorizedAccess) {
    odds *= 0.94 / 0.02;
  }

  if (!evidence.impossibleTravel && !evidence.unauthorizedAccess) {
    odds *= evidence.isOffHours ? 0.72 / 0.22 : 0.28 / 0.78;
  } else if (evidence.isOffHours) {
    odds *= 0.72 / 0.22;
  }
  odds *= evidence.isCriticalTarget ? 0.78 / 0.35 : 0.22 / 0.65;
  odds *= evidence.isTrustedSubnet ? 0.15 / 0.80 : 0.85 / 0.20;

  const prob = odds / (1 + odds);
  return Math.max(1, Math.min(99, Math.round(prob * 100)));
}

function haversineDistanceKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) *
    Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return Math.round(R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a)));
}

export interface UserLocationRecord {
  geoId: string;
  city: string;
  country: string;
  lat: number;
  lon: number;
  timestampMs: number;
}

function formatHHMM(date: Date): string {
  const h = String(date.getHours()).padStart(2, '0');
  const m = String(date.getMinutes()).padStart(2, '0');
  return `${h}:${m}`;
}

function pickRandom<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

interface PersistedState {
  running: boolean;
  totalEvents: number;
  baselineEvents: number;
  totalThreats: number;
  baselineThreats: number;
  totalBlocked: number;
  baselineBlocked: number;
  totalSuspicious: number;
  totalNormal: number;
  totalCyclesCompleted: number;
  consoleLogs: ConsoleLogEntry[];
  recentEvents: NetworkEvent[];
  blockedIps: BlockedIpRecord[];
  activeArcs: MapArc[];
  hotspots: MapHotspot[];
  lastUserLocations: Record<string, UserLocationRecord>;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'netshield_db.json');

function buildInitialState(): PersistedState {
  const now = new Date();
  const timeShort = formatHHMM(now);

  return {
    running: true,
    totalEvents: 0,
    baselineEvents: 0,
    totalThreats: 0,
    baselineThreats: 0,
    totalBlocked: 0,
    baselineBlocked: 0,
    totalSuspicious: 0,
    totalNormal: 0,
    totalCyclesCompleted: 0,
    consoleLogs: [
      {
        id: 'log-init-1',
        timestamp: now.toISOString(),
        timeShort,
        stage: 'Monitor',
        message: 'Monitoring network...',
        tone: 'green',
      },
    ],
    recentEvents: [],
    blockedIps: [],
    activeArcs: [],
    hotspots: [],
    lastUserLocations: {},
  };
}

class NetShieldAgentEngine {
  private state: PersistedState;
  private cycleStage: AgentCycleStage = 'Monitor';
  private cycleProgress = 32;
  private timer: NodeJS.Timeout | null = null;
  private saveCounter = 0;

  constructor() {
    this.state = this.loadState();
    this.startLoop();
  }

  private loadState(): PersistedState {
    try {
      if (fs.existsSync(DB_PATH)) {
        const raw = fs.readFileSync(DB_PATH, 'utf-8');
        const parsed = JSON.parse(raw) as PersistedState;
        if (parsed && typeof parsed.totalEvents === 'number') {
          return {
            ...parsed,
            lastUserLocations: parsed.lastUserLocations ?? {},
          };
        }
      }
    } catch {
      // Fallback to clean seed state if file is unreadable
    }
    return buildInitialState();
  }

  private saveState(): void {
    try {
      if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
      }
      fs.writeFileSync(DB_PATH, JSON.stringify(this.state, null, 2), 'utf-8');
    } catch {
      // Ignore write failures in read-only environments
    }
  }

  private startLoop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = setInterval(() => {
      if (!this.state.running) return;
      // Keep live scan indicator moving while passively listening for real /portal and /api/ingest events
      this.cycleProgress = (this.cycleProgress + 16) % 100;
      if (this.cycleProgress < 16) this.cycleProgress = 16;
      this.cycleStage = 'Monitor';
    }, 1100);
  }

  public start(): AgentSnapshot {
    this.state.running = true;
    this.pushLog('Monitor', 'Monitoring network...', 'green');
    this.saveState();
    return this.getSnapshot();
  }

  public stop(): AgentSnapshot {
    this.state.running = false;
    this.cycleStage = 'Monitor';
    this.pushLog('Monitor', 'Agent paused by operator.', 'amber');
    this.saveState();
    return this.getSnapshot();
  }

  public reset(): AgentSnapshot {
    this.state = buildInitialState();
    this.cycleStage = 'Monitor';
    this.cycleProgress = 32;
    this.saveState();
    return this.getSnapshot();
  }

  public unblockIp(ipOrKey: string): AgentSnapshot {
    this.state.blockedIps = this.state.blockedIps.filter(
      (item) => item.ip !== ipOrKey && item.blockKey !== ipOrKey
    );
    this.state.totalBlocked = this.state.blockedIps.length;
    // Update map hotspots if this IP is no longer blocked
    this.state.hotspots = this.state.hotspots.map((hs) =>
      this.state.blockedIps.some((b) => b.ip === hs.ip)
        ? hs
        : hs.ip === ipOrKey.split('::')[0] && hs.level === 'threat'
          ? { ...hs, level: 'normal' }
          : hs
    );
    this.pushLog('Act', `Block removed for ${ipOrKey}.`, 'cyan');
    this.saveState();
    return this.getSnapshot();
  }

  public isBlocked(sourceIp: string, targetAccount?: string): BlockedIpRecord | undefined {
    const key = targetAccount ? `${sourceIp}::${targetAccount}` : sourceIp;
    return this.state.blockedIps.find(
      (b) => b.blockKey === key || (!b.blockKey && b.ip === sourceIp)
    );
  }

  public getGeoNode(sourceGeoId?: string): GeoPoint {
    return SOURCE_NODES.find((g) => g.id === sourceGeoId) ?? DEFAULT_PORTAL_GEO;
  }

  public checkImpossibleTravel(
    username: string,
    newGeoId: string
  ): { detected: boolean; distanceKm: number; prevLocation?: string; critical: boolean } {
    const prev = this.state.lastUserLocations?.[username];
    if (!prev || prev.geoId === newGeoId) {
      return { detected: false, distanceKm: 0, critical: false };
    }
    const nextGeo = this.getGeoNode(newGeoId);
    const distanceKm = haversineDistanceKm(prev.lat, prev.lon, nextGeo.lat, nextGeo.lon);
    const elapsedHours = Math.max(0.01, (Date.now() - prev.timestampMs) / 3_600_000);
    const speedKmh = distanceKm / elapsedHours;

    if (distanceKm >= 400 && speedKmh > 900) {
      return {
        detected: true,
        distanceKm,
        prevLocation: `${prev.city}, ${prev.country}`,
        critical: distanceKm >= 2500,
      };
    }
    return { detected: false, distanceKm, critical: false };
  }

  public recordUserLocation(username: string, sourceGeoId: string): void {
    const geo = this.getGeoNode(sourceGeoId);
    if (!this.state.lastUserLocations) {
      this.state.lastUserLocations = {};
    }
    this.state.lastUserLocations[username] = {
      geoId: geo.id,
      city: geo.city,
      country: geo.country,
      lat: geo.lat,
      lon: geo.lon,
      timestampMs: Date.now(),
    };
    this.saveState();
  }

  public ingestExternalEvent(input: IngestEventInput): IngestDecisionResult {
    const geo = this.getGeoNode(input.sourceGeoId);
    const targetGeo = TARGET_NODES[0];
    const blockKey = input.targetAccount
      ? `${input.sourceIp}::${input.targetAccount}`
      : input.sourceIp;

    const event = this.processEvent({
      scenario: input.scenario,
      sourceIp: input.sourceIp,
      targetIp: input.targetIp ?? '10.0.10.25',
      sourceGeo: geo,
      targetGeo,
      protocol: input.protocol ?? 'HTTPS',
      port: input.port ?? 443,
      failedLogins: Math.max(0, Math.floor(input.failedLogins)),
      dataTransferMB: Math.max(0, Number(input.dataTransferMB.toFixed(1))),
      isOffHours: Boolean(input.isOffHours),
      isTrustedSubnet: Boolean(input.isTrustedSubnet),
      isCriticalTarget: Boolean(input.isCriticalTarget),
      portalName: input.portalName,
      targetAccount: input.targetAccount,
      blockKey,
      previousLocation: input.previousLocation,
      travelDistanceKm: input.travelDistanceKm,
      targetResource: input.targetResource,
      isCriticalPolicyViolation: input.isCriticalPolicyViolation,
      forceSave: true,
      forceArc: true,
    });

    const blocked =
      event.actionTaken === 'BLOCK_IP' || event.actionTaken === 'DROP_BLOCKED';
    const retryAfterSeconds = event.actionTaken === 'RATE_LIMIT' ? 10 : 0;

    return {
      decision: event.actionTaken,
      classification: event.classification,
      severity: event.severity,
      blocked,
      retryAfterSeconds,
      event,
    };
  }

  public runAutonomousCycle(forcedScenario?: ScenarioType): NetworkEvent {
    // 1. ENVIRONMENT & SENSORS: Generate simulated network event
    const roll = Math.random();
    const scenario: ScenarioType =
      forcedScenario ??
      (roll < 0.34 ? 'brute_force' : roll < 0.60 ? 'data_transfer' : 'normal');

    const targetGeo = pickRandom(TARGET_NODES);
    const sourceGeo = pickRandom(SOURCE_NODES);

    let sourceIp = pickRandom(SIM_NORMAL_IPS);
    let protocol = 'HTTPS';
    let port = 443;
    let failedLogins = 0;
    let dataTransferMB = Number((Math.random() * 45 + 5).toFixed(1));
    let isOffHours = false;
    let isTrustedSubnet = true;
    let isCriticalTarget = false;

    if (scenario === 'brute_force') {
      sourceIp = pickRandom(SIM_THREAT_IPS);
      protocol = Math.random() > 0.5 ? 'SSH' : 'HTTPS';
      port = protocol === 'SSH' ? 22 : 443;
      failedLogins = Math.floor(Math.random() * 15) + 5;
      dataTransferMB = Number((Math.random() * 6 + 1).toFixed(1));
      isOffHours = Math.random() > 0.35;
      isTrustedSubnet = false;
      isCriticalTarget = Math.random() > 0.25;
    } else if (scenario === 'data_transfer') {
      isOffHours = Math.random() > 0.4;
      sourceIp = isOffHours ? pickRandom(SIM_THREAT_IPS) : pickRandom(SIM_SUSPICIOUS_IPS);
      protocol = 'TLS/EXFIL';
      port = 8443;
      failedLogins = Math.floor(Math.random() * 2);
      dataTransferMB = Number((Math.random() * 1800 + 620).toFixed(0));
      isTrustedSubnet = false;
      isCriticalTarget = true;
    }

    return this.processEvent({
      scenario,
      sourceIp,
      targetIp: `10.0.0.${Math.floor(Math.random() * 20) + 2}`,
      sourceGeo,
      targetGeo,
      protocol,
      port,
      failedLogins,
      dataTransferMB,
      isOffHours,
      isTrustedSubnet,
      isCriticalTarget,
      blockKey: sourceIp,
      forceSave: Boolean(forcedScenario),
      forceArc: Boolean(forcedScenario),
    });
  }

  private processEvent(params: {
    scenario: ScenarioType;
    sourceIp: string;
    targetIp: string;
    sourceGeo: GeoPoint;
    targetGeo: GeoPoint;
    protocol: string;
    port: number;
    failedLogins: number;
    dataTransferMB: number;
    isOffHours: boolean;
    isTrustedSubnet: boolean;
    isCriticalTarget: boolean;
    portalName?: string;
    targetAccount?: string;
    blockKey: string;
    previousLocation?: string;
    travelDistanceKm?: number;
    targetResource?: string;
    isCriticalPolicyViolation?: boolean;
    forceSave?: boolean;
    forceArc?: boolean;
  }): NetworkEvent {
    const {
      scenario,
      sourceIp,
      targetIp,
      sourceGeo,
      targetGeo,
      protocol,
      port,
      failedLogins,
      dataTransferMB,
      isOffHours,
      isTrustedSubnet,
      isCriticalTarget,
      portalName,
      targetAccount,
      blockKey,
      previousLocation,
      travelDistanceKm,
      targetResource,
      isCriticalPolicyViolation,
      forceSave,
      forceArc,
    } = params;

    const now = new Date();
    const timeShort = formatHHMM(now);
    const eventId = `evt-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
    const targetLabel = portalName
      ? `${portalName}${targetAccount ? ` (${targetAccount})` : ''}`
      : targetIp;

    // 2. PERCEPTION: Extract symbolic propositional facts
    const blockedMatch = this.state.blockedIps.find(
      (b) => b.blockKey === blockKey || (!b.blockKey && b.ip === sourceIp)
    );
    const alreadyBlocked = Boolean(blockedMatch);
    const isImpossibleTravel = scenario === 'unusual_location';
    const isUnauthorized = scenario === 'unauthorized_access';

    const initialFacts: string[] = [];
    if (failedLogins >= 5) {
      initialFacts.push('repeated_source_ip', 'failed_logins_high');
    } else if (failedLogins >= 3) {
      initialFacts.push('repeated_source_ip', 'suspicious_activity');
    }
    if (dataTransferMB >= 500) {
      initialFacts.push('data_volume_extreme');
      if (isOffHours) {
        initialFacts.push('off_hours_transfer', 'critical_policy_violation');
      } else {
        initialFacts.push('suspicious_activity');
      }
    } else if (isOffHours) {
      initialFacts.push('off_hours_transfer');
    }
    if (isImpossibleTravel) {
      initialFacts.push('impossible_travel', 'location_changed');
      if (isCriticalPolicyViolation || (travelDistanceKm ?? 0) >= 2500) {
        initialFacts.push('critical_policy_violation');
      } else {
        initialFacts.push('suspicious_activity');
      }
    }
    if (isUnauthorized) {
      initialFacts.push('unauthorized_access', 'restricted_resource', 'critical_policy_violation');
    }
    if (isTrustedSubnet) {
      initialFacts.push('trusted_subnet');
    }
    if (isCriticalTarget) {
      initialFacts.push('critical_target');
    }
    if (
      scenario === 'normal' &&
      failedLogins < 3 &&
      dataTransferMB < 500 &&
      !isImpossibleTravel &&
      !isUnauthorized
    ) {
      initialFacts.push('legitimate_auth_pattern');
    }
    if (alreadyBlocked) {
      initialFacts.push('ip_already_blocked');
    }

    // 3. REASONING ENGINE: Forward chaining inference over Knowledge Base (R1–R5)
    const { derivedFacts, firedRules } = runForwardChaining(initialFacts);

    // 4. DECISION ENGINE: Map derived conclusions to classification & goal state
    let classification: ThreatLevel = 'normal';
    let severity: NetworkEvent['severity'] = 'none';
    let actionTaken: NetworkEvent['actionTaken'] = 'ALLOW';
    let goalState = 'TRAFFIC_PERMITTED';
    let verificationNote = `Access to ${targetLabel} matched normal policy; allowed.`;
    let summary = portalName
      ? failedLogins > 0
        ? `Failed login (${failedLogins}) on ${targetLabel} from ${sourceIp} allowed.`
        : `Normal access to ${targetLabel} from ${sourceIp} permitted.`
      : `Normal login from ${sourceIp} (${dataTransferMB} MB) permitted.`;

    if (derivedFacts.includes('goal_drop_blocked')) {
      classification = 'threat';
      severity = isCriticalTarget || (dataTransferMB >= 500 && isOffHours) || isUnauthorized ? 'critical' : 'high';
      actionTaken = 'DROP_BLOCKED';
      goalState = 'CONTAINMENT_VERIFIED';
      verificationNote = `Blocked client ${sourceIp}${targetAccount ? ` (${targetAccount})` : ''} rejected at ${targetLabel}.`;
      summary = `Blocked source ${sourceIp} denied on ${targetLabel}.`;
    } else if (derivedFacts.includes('goal_block_ip')) {
      classification = 'threat';
      severity = isCriticalTarget || (dataTransferMB >= 500 && isOffHours) || isUnauthorized || isImpossibleTravel ? 'critical' : 'high';
      actionTaken = 'BLOCK_IP';
      goalState = 'CONTAINMENT_VERIFIED';
      verificationNote = `Access blocked for ${sourceIp}${targetAccount ? ` (${targetAccount})` : ''} on ${targetLabel} and verified.`;
      if (scenario === 'brute_force') {
        summary = `Brute-force attack on ${targetLabel} from ${sourceIp} (${failedLogins} failed logins) blocked.`;
      } else if (scenario === 'unusual_location') {
        summary = `Impossible travel on ${targetLabel}: ${previousLocation ?? 'previous city'} → ${sourceGeo.city} (${travelDistanceKm ?? 0} km) blocked.`;
      } else if (scenario === 'unauthorized_access') {
        summary = `Unauthorized access attempt by ${targetAccount ?? sourceIp} to ${targetResource ?? targetLabel} blocked.`;
      } else {
        summary = `Unusual off-hours transfer on ${targetLabel} from ${sourceIp} (${dataTransferMB} MB) blocked.`;
      }
    } else if (derivedFacts.includes('goal_rate_limit')) {
      classification = 'suspicious';
      severity = 'medium';
      actionTaken = 'RATE_LIMIT';
      goalState = 'FLOW_MONITORED';
      if (scenario === 'data_transfer') {
        verificationNote = `Bandwidth cap applied for ${sourceIp} on ${targetLabel}.`;
        summary = `Large transfer on ${targetLabel} from ${sourceIp} (${dataTransferMB} MB) rate-limited.`;
      } else if (scenario === 'unusual_location') {
        verificationNote = `Location jump cooldown applied for ${targetAccount ?? sourceIp}: ${previousLocation ?? 'previous city'} → ${sourceGeo.city} (${travelDistanceKm ?? 0} km).`;
        summary = `Unusual login location on ${targetLabel}: ${previousLocation ?? 'previous city'} → ${sourceGeo.city} (${travelDistanceKm ?? 0} km) rate-limited.`;
      } else {
        verificationNote = `Login cooldown applied for ${sourceIp} on ${targetLabel} (${failedLogins} failed tries).`;
        summary = `Suspicious logins on ${targetLabel} from ${sourceIp} (${failedLogins} fails) rate-limited.`;
      }
    }

    // 5. STATE SPACE PLANNING: Optimal path via Module II (UCS) & Module III (A*)
    const ucsResult = planWithUCS(goalState, actionTaken === 'DROP_BLOCKED');
    const astarResult = planWithAStar(goalState, actionTaken === 'DROP_BLOCKED');
    const planPath = astarResult.path;

    // Module IV: Constraint Satisfaction policy check
    const cspChecks = checkPolicyConstraints({
      sourceIp,
      targetAccount,
      severity,
      actionTaken,
      portalName,
    });

    // Module V: Backward chaining goal proof
    const goalFact =
      actionTaken === 'DROP_BLOCKED'
        ? 'goal_drop_blocked'
        : actionTaken === 'BLOCK_IP'
          ? 'goal_block_ip'
          : actionTaken === 'RATE_LIMIT'
            ? 'goal_rate_limit'
            : 'goal_allow';
    const backwardChainProof = proveGoalBackwardChaining(goalFact, initialFacts);

    // Module VIII: Bayesian posterior threat probability P(Threat | Evidence)
    const bayesianRiskPct = computeBayesianThreatProbability({
      failedLogins,
      dataTransferMB,
      isOffHours,
      isCriticalTarget,
      isTrustedSubnet,
      alreadyBlocked,
      impossibleTravel: isImpossibleTravel,
      travelDistanceKm,
      unauthorizedAccess: isUnauthorized,
    });

    // Module VI: Structured Frame Representation
    const eventFrame: EventFrame = {
      frameType: 'SecurityIncidentFrame',
      slots: {
        actorIp: sourceIp,
        targetSystem: targetResource ? `${portalName ?? targetIp} (${targetResource})` : (portalName ?? targetIp),
        account: targetAccount ?? '—',
        location: previousLocation
          ? `${previousLocation} → ${sourceGeo.city}, ${sourceGeo.country}`
          : `${sourceGeo.city}, ${sourceGeo.country}`,
        protocol: `${protocol}:${port}`,
        failedLogins,
        dataTransferMB,
        severity,
        action: actionTaken,
        verified: true,
      },
    };

    // 6. ACTUATORS & VERIFICATION: Execute defense & record DB state
    this.state.totalEvents += 1;
    this.state.totalCyclesCompleted += 1;

    if (classification === 'threat') {
      this.state.totalThreats += 1;
      if (actionTaken === 'BLOCK_IP' && !alreadyBlocked) {
        this.state.totalBlocked += 1;
        const blockReason =
          scenario === 'brute_force'
            ? `Brute-force on ${targetLabel} (${failedLogins} failed ${protocol} logins)`
            : scenario === 'unusual_location'
              ? `Impossible travel on ${targetLabel}: ${previousLocation ?? 'prior city'} → ${sourceGeo.city} (${travelDistanceKm ?? 0} km)`
              : scenario === 'unauthorized_access'
                ? `Unauthorized access to ${targetResource ?? targetLabel}`
                : `Off-hours exfiltration on ${targetLabel} (${dataTransferMB} MB)`;
        this.state.blockedIps.unshift({
          ip: sourceIp,
          blockKey,
          portalName,
          targetAccount,
          reason: blockReason,
          severity: severity === 'critical' ? 'critical' : 'high',
          geoLabel: `${sourceGeo.city}, ${sourceGeo.country}`,
          blockedAt: now.toISOString(),
          hitsAfterBlock: 0,
          verified: true,
          eventId,
        });
        this.state.blockedIps = this.state.blockedIps.slice(0, 40);
      } else if (alreadyBlocked && blockedMatch) {
        blockedMatch.hitsAfterBlock += 1;
      }
    } else if (classification === 'suspicious') {
      this.state.totalSuspicious += 1;
    } else {
      this.state.totalNormal += 1;
    }

    const networkEvent: NetworkEvent = {
      id: eventId,
      timestamp: now.toISOString(),
      timeShort,
      scenario,
      sourceIp,
      targetIp,
      sourceGeo,
      targetGeo,
      protocol,
      port,
      failedLogins,
      dataTransferMB,
      isOffHours,
      isTrustedSubnet,
      isCriticalTarget,
      classification,
      severity,
      actionTaken,
      verified: true,
      verificationNote,
      initialFacts,
      firedRules,
      derivedFacts,
      goalState,
      planPath,
      summary,
      portalName,
      targetAccount,
      blockKey,
      planAlgorithm: 'A* + UCS',
      ucsCost: ucsResult.totalCost,
      astarCost: astarResult.totalCost,
      cspChecks,
      backwardChainProof,
      eventFrame,
      bayesianRiskPct,
      previousLocation,
      travelDistanceKm,
      targetResource,
    };

    this.state.recentEvents.unshift(networkEvent);
    this.state.recentEvents = this.state.recentEvents.slice(0, 60);

    // Update map arcs & hotspots
    if (classification !== 'normal' || forceArc) {
      this.state.activeArcs.unshift({
        id: `arc-${eventId}`,
        eventId,
        source: sourceGeo,
        target: targetGeo,
        level: classification,
        createdAt: Date.now(),
        label: summary,
      });
      this.state.activeArcs = this.state.activeArcs.slice(0, 10);
    }

    const existingHs = this.state.hotspots.find((h) => h.geo.id === sourceGeo.id);
    if (existingHs) {
      existingHs.eventCount += 1;
      existingHs.ip = sourceIp;
      existingHs.lastEventId = eventId;
      if (classification === 'threat') existingHs.level = 'threat';
      else if (classification === 'suspicious' && existingHs.level !== 'threat') {
        existingHs.level = 'suspicious';
      }
      existingHs.intensity = Math.min(1, existingHs.intensity + 0.15);
    } else {
      this.state.hotspots.push({
        id: `hs-${sourceGeo.id}`,
        geo: sourceGeo,
        level: classification,
        intensity: classification === 'threat' ? 0.9 : 0.6,
        ip: sourceIp,
        eventCount: 1,
        lastEventId: eventId,
      });
    }

    // 7. CONSOLE LOG OUTPUT matching the reference console style
    this.cycleStage = 'Verify';
    if (classification === 'threat' && actionTaken === 'BLOCK_IP') {
      const detectMsg =
        scenario === 'unusual_location'
          ? `Impossible travel detected (${sourceGeo.city}).`
          : scenario === 'unauthorized_access'
            ? `Unauthorized access to ${targetResource ?? portalName ?? 'admin'} detected.`
            : portalName
              ? `Threat on ${portalName} detected.`
              : 'Suspicious activity detected.';
      this.pushLog('Perceive', detectMsg, 'white', eventId);
      this.pushLog('Reason', 'Analyzing security risks...', 'white', eventId);
      this.pushLog('Verify', portalName ? `Blocked ${targetAccount || sourceIp} successfully.` : 'IP blocked successfully.', 'green', eventId);
    } else if (classification === 'threat' && actionTaken === 'DROP_BLOCKED') {
      this.pushLog('Act', `Blocked ${targetAccount ? `${sourceIp} (${targetAccount})` : sourceIp} dropped.`, 'cyan', eventId);
    } else if (classification === 'suspicious') {
      this.pushLog(
        'Perceive',
        scenario === 'data_transfer'
          ? 'Unusual data transfer detected.'
          : scenario === 'unusual_location'
            ? `Unusual login location (${sourceGeo.city}) detected.`
            : `Suspicious logins (${failedLogins}) detected.`,
        'amber',
        eventId
      );
      this.pushLog('Decide', `Rate limiting ${targetAccount || sourceIp}...`, 'white', eventId);
    } else {
      this.pushLog('Monitor', 'Monitoring network...', 'green', eventId);
    }

    this.saveCounter += 1;
    if (this.saveCounter >= 2 || forceSave) {
      this.saveCounter = 0;
      this.saveState();
    }

    return networkEvent;
  }

  private pushLog(
    stage: AgentCycleStage,
    message: string,
    tone: ConsoleLogEntry['tone'],
    eventId?: string
  ): void {
    const now = new Date();
    this.state.consoleLogs.push({
      id: `log-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      timestamp: now.toISOString(),
      timeShort: formatHHMM(now),
      stage,
      message,
      tone,
      eventId,
    });
    if (this.state.consoleLogs.length > 50) {
      this.state.consoleLogs = this.state.consoleLogs.slice(-50);
    }
  }

  public exportCsv(): string {
    const escapeCsv = (val: string | number | boolean): string => {
      const str = String(val);
      if (str.includes(',') || str.includes('"') || str.includes('\n')) {
        return `"${str.replace(/"/g, '""')}"`;
      }
      return str;
    };

    const headers = [
      'id',
      'timestamp',
      'scenario',
      'portal',
      'target_account',
      'source_ip',
      'target_ip',
      'location',
      'protocol',
      'port',
      'failed_logins',
      'data_transfer_mb',
      'classification',
      'severity',
      'action_taken',
      'verified',
      'goal_state',
      'fired_rules',
      'summary',
    ];

    const rows = this.state.recentEvents.map((ev) =>
      [
        ev.id,
        ev.timestamp,
        ev.scenario,
        ev.portalName ?? 'Network Simulation',
        ev.targetAccount ?? '',
        ev.sourceIp,
        ev.targetIp,
        `${ev.sourceGeo.city}, ${ev.sourceGeo.country}`,
        ev.protocol,
        ev.port,
        ev.failedLogins,
        ev.dataTransferMB,
        ev.classification,
        ev.severity,
        ev.actionTaken,
        ev.verified,
        ev.goalState,
        ev.firedRules.map((r) => r.ruleId).join('|'),
        ev.summary,
      ]
        .map(escapeCsv)
        .join(',')
    );

    return [headers.join(','), ...rows].join('\n');
  }

  public exportJson(): object {
    return {
      exportedAt: new Date().toISOString(),
      metrics: this.getSnapshot().metrics,
      blockedIps: this.state.blockedIps,
      events: this.state.recentEvents,
      consoleLogs: this.state.consoleLogs,
    };
  }

  public getSnapshot(): AgentSnapshot {
    const { totalEvents, totalThreats, totalNormal } = this.state;
    const activeBlocked = this.state.blockedIps.length;
    const eventsTrendPct =
      totalEvents === 0 ? 0 : Math.round((totalNormal / totalEvents) * 100);
    const threatsTrendPct =
      totalEvents === 0 ? 0 : Math.round((totalThreats / totalEvents) * 100);
    const blockedTrendPct =
      totalThreats === 0
        ? 0
        : Math.min(100, Math.round((activeBlocked / totalThreats) * 100));

    return {
      running: this.state.running,
      cycleStage: this.cycleStage,
      cycleProgress: this.cycleProgress,
      lastUpdated: new Date().toISOString(),
      metrics: {
        totalEvents: this.state.totalEvents,
        baselineEvents: this.state.baselineEvents,
        totalThreats: this.state.totalThreats,
        baselineThreats: this.state.baselineThreats,
        totalBlocked: activeBlocked,
        baselineBlocked: this.state.baselineBlocked,
        totalSuspicious: this.state.totalSuspicious,
        totalNormal: this.state.totalNormal,
        eventsTrendPct,
        threatsTrendPct,
        blockedTrendPct,
      },
      consoleLogs: this.state.consoleLogs,
      recentEvents: this.state.recentEvents,
      blockedIps: this.state.blockedIps,
      activeArcs: this.state.activeArcs,
      hotspots: this.state.hotspots,
      rules: KNOWLEDGE_BASE_RULES,
      totalCyclesCompleted: this.state.totalCyclesCompleted,
    };
  }
}

export const agentEngine = new NetShieldAgentEngine();
