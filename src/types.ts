export type ThreatLevel = 'threat' | 'suspicious' | 'normal';

export type ScenarioType =
  | 'brute_force'
  | 'data_transfer'
  | 'unusual_location'
  | 'unauthorized_access'
  | 'normal';

export type AgentCycleStage =
  | 'Perceive'
  | 'Analyze'
  | 'Reason'
  | 'Decide'
  | 'Act'
  | 'Verify'
  | 'Monitor';

export interface GeoPoint {
  id: string;
  city: string;
  country: string;
  lon: number;
  lat: number;
}

export interface NetworkEvent {
  id: string;
  timestamp: string;
  timeShort: string;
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
  classification: ThreatLevel;
  severity: 'critical' | 'high' | 'medium' | 'none';
  actionTaken: 'BLOCK_IP' | 'RATE_LIMIT' | 'DROP_BLOCKED' | 'ALLOW';
  verified: boolean;
  verificationNote: string;
  initialFacts: string[];
  firedRules: FiredRule[];
  derivedFacts: string[];
  goalState: string;
  planPath: PlanStep[];
  summary: string;
  portalName?: string;
  targetAccount?: string;
  blockKey?: string;
  previousLocation?: string;
  travelDistanceKm?: number;
  targetResource?: string;
  /** Module II & III: Optimal plan costs from Uniform Cost Search & A* */
  planAlgorithm?: string;
  ucsCost?: number;
  astarCost?: number;
  /** Module IV: Constraint Satisfaction policy checks */
  cspChecks?: ConstraintCheckResult[];
  /** Module V: Backward chaining goal proof */
  backwardChainProof?: string[];
  /** Module VI: Structured Frame Representation */
  eventFrame?: EventFrame;
  /** Module VIII: Bayesian posterior probability (0-100) */
  bayesianRiskPct?: number;
}

export interface FiredRule {
  ruleId: string;
  name: string;
  antecedents: string[];
  conclusion: string;
  explanation: string;
}

export interface PlanStep {
  state: string;
  operator: string;
  cost: number;
  g?: number;
  h?: number;
  f?: number;
}

export interface ConstraintCheckResult {
  id: string;
  label: string;
  satisfied: boolean;
  detail: string;
}

export interface EventFrame {
  frameType: string;
  slots: {
    actorIp: string;
    targetSystem: string;
    account: string;
    location: string;
    protocol: string;
    failedLogins: number;
    dataTransferMB: number;
    severity: string;
    action: string;
    verified: boolean;
  };
}

export interface KnowledgeRule {
  id: string;
  name: string;
  antecedents: string[];
  negatedAntecedents?: string[];
  conclusion: string;
  category: 'detection' | 'severity' | 'goal' | 'normal';
  explanation: string;
}

export interface ConsoleLogEntry {
  id: string;
  timestamp: string;
  timeShort: string;
  stage: AgentCycleStage;
  message: string;
  tone: 'green' | 'white' | 'red' | 'amber' | 'cyan';
  eventId?: string;
}

export interface BlockedIpRecord {
  ip: string;
  blockKey?: string;
  portalName?: string;
  targetAccount?: string;
  reason: string;
  severity: 'critical' | 'high' | 'medium';
  geoLabel: string;
  blockedAt: string;
  hitsAfterBlock: number;
  verified: boolean;
  eventId: string;
}

export interface IngestEventInput {
  scenario: ScenarioType;
  sourceIp: string;
  targetIp?: string;
  portalName?: string;
  targetAccount?: string;
  protocol?: string;
  port?: number;
  failedLogins: number;
  dataTransferMB: number;
  isOffHours: boolean;
  isTrustedSubnet: boolean;
  isCriticalTarget: boolean;
  sourceGeoId?: string;
  previousLocation?: string;
  travelDistanceKm?: number;
  targetResource?: string;
  isCriticalPolicyViolation?: boolean;
}

export interface IngestDecisionResult {
  decision: NetworkEvent['actionTaken'];
  classification: ThreatLevel;
  severity: NetworkEvent['severity'];
  blocked: boolean;
  retryAfterSeconds: number;
  event: NetworkEvent;
}

export interface MapArc {
  id: string;
  eventId: string;
  source: GeoPoint;
  target: GeoPoint;
  level: ThreatLevel;
  createdAt: number;
  label: string;
}

export interface MapHotspot {
  id: string;
  geo: GeoPoint;
  level: ThreatLevel;
  intensity: number;
  ip: string;
  eventCount: number;
  lastEventId?: string;
}

export interface AgentMetrics {
  totalEvents: number;
  baselineEvents: number;
  totalThreats: number;
  baselineThreats: number;
  totalBlocked: number;
  baselineBlocked: number;
  totalSuspicious: number;
  totalNormal: number;
  eventsTrendPct: number;
  threatsTrendPct: number;
  blockedTrendPct: number;
}

export interface AgentSnapshot {
  running: boolean;
  cycleStage: AgentCycleStage;
  cycleProgress: number;
  lastUpdated: string;
  metrics: AgentMetrics;
  consoleLogs: ConsoleLogEntry[];
  recentEvents: NetworkEvent[];
  blockedIps: BlockedIpRecord[];
  activeArcs: MapArc[];
  hotspots: MapHotspot[];
  rules: KnowledgeRule[];
  totalCyclesCompleted: number;
}
