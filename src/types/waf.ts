export type ActionDecision = 'ALLOW' | 'SHADOW_ALERT' | 'BLOCK' | 'ALLOWLISTED';

export type SeverityLevel = 'Crítico' | 'Alto' | 'Médio' | 'Baixo';

export interface WafFeatures {
  urlLen: number;
  params: number;
  entropy: number;
  bodyLen: number;
  err5m: number;
  rate10s: number;
}

export interface EvasionMatch {
  ruleId: string;
  label: string;
  weight: number;
  matchedToken: string;
  category: 'IIS_EVASION' | 'PATH_TRAVERSAL' | 'INJECTION' | 'CONFIG_EXPOSURE' | 'ANOMALY';
}

export interface WafInspectionEvent {
  id: string;
  timestamp: string;
  ip: string;
  method: string;
  url: string;
  headers?: Record<string, string>;
  bodySize: number;
  statusCode: number | null;
  features: WafFeatures;
  baseAnomalyScore: number;
  evasionBoost: number;
  finalScore: number;
  decision: ActionDecision;
  reason: string;
  matches: EvasionMatch[];
  learned: boolean;
  warmupBlocked: boolean;
  latencyMs: number;
  backend?: string;
  host?: string;
}

export interface BannedIpEntry {
  ip: string;
  reason: string;
  score: number;
  bannedAt: string;
  expiresAt: string;
  remainingSeconds: number;
  pfsenseAlias: string;
  apiVersion: 'v1' | 'v2';
  source?: 'wafbot' | 'crowdsec';
}

export interface SnmpTrapEntry {
  id: string;
  timestamp: string;
  oid: string;
  targetHost: string;
  targetPort: number;
  attackerIp: string;
  score: number;
  reason: string;
  url: string;
}

export interface DomainPolicyOverride {
  id: string;
  domainPattern: string;
  pathPrefix: string;
  mode: 'inherit' | 'shadow' | 'block' | 'bypass_ml';
  blockThreshold?: number;
  enabled: boolean;
}

export interface WafConfig {
  wafLxcIp: string;
  wafVip1: string;
  wafVip2: string;
  wanIp1: string;
  wanIp2: string;
  adminLanCidr: string;
  natPort1: number;
  iisIp: string;
  iis1Port: number;
  iis1Protocol: 'http' | 'https';
  natPort2: number;
  iis2Ip: string;
  iis2Port: number;
  iis2Protocol: 'http' | 'https';
  domain: string;
  email: string;
  blockThreshold: number;
  shadowMode: boolean;
  minWarmupSamples: number;
  banTtlSeconds: number;
  protectPrivateIps: boolean;
  allowlistCidrs: string[];
  snmpEnabled: boolean;
  snmpHost: string;
  snmpPort: number;
  snmpCommunity: string;
  pfsenseEnabled: boolean;
  pfsenseUrl: string;
  pfsenseApiVersion: 'v1' | 'v2';
  pfsenseAlias: string;
  pfsenseVerifyTls: boolean;
  maxPfsenseAliasIps: number;
  failOpenOnTimeout: boolean;
  engineTimeoutMs: number;
  internalProxyVerifyTls: boolean;
  internalCaPath: string;
  domainPolicies: DomainPolicyOverride[];
  nginxRateLimitRps: number;
  nginxMaxBodyMb: number;
  internalSecretToken: string;
  crowdsecEnabled: boolean;
  crowdsecLapiUrl: string;
  crowdsecSyncSeconds: number;
  crowdsecBlockOnCapi: boolean;
}

export type RuleTargetField = 'url' | 'body' | 'headers' | 'all';

export interface DynamicPatchRule {
  ruleId: string;
  cveId: string;
  label: string;
  pattern: string;
  flags: string;
  targetField: RuleTargetField;
  weight: number;
  enabled: boolean;
  autoApplied: boolean;
  regressionPassed: boolean;
  attackCaught: boolean;
  testAttackPayload: {
    method: string;
    url: string;
    body?: string;
    headers?: Record<string, string>;
  };
  createdAt: string;
}

export type CveCoverageStatus = 'UNANALYZED' | 'COVERED' | 'PATCH_APPLIED' | 'GAP_PATCHABLE' | 'OS_PATCH_REQUIRED';

export interface CveAdvisoryItem {
  id: string;
  source: 'CISA_KEV' | 'NVD_NIST' | 'MANUAL';
  title: string;
  published: string;
  severity: string;
  cvssScore?: number;
  knownExploited: boolean;
  description: string;
  references: Array<{ title: string; url: string }>;
  coverageStatus: CveCoverageStatus;
  canMitigateAtWaf: boolean;
  reasoning?: string;
  osRemediation?: string;
  proposedRule?: DynamicPatchRule;
  analyzedAt?: string;
}

export interface WafTelemetryState {
  config: WafConfig;
  stats: {
    totalRequests: number;
    allowedRequests: number;
    shadowAlerts: number;
    blockedRequests: number;
    samplesLearned: number;
    activeBans: number;
    snmpTrapsSent: number;
    avgLatencyMs: number;
    modelReady: boolean;
    activeDynamicRules: number;
    crowdsecDecisions?: number;
  };
  events: WafInspectionEvent[];
  bans: BannedIpEntry[];
  traps: SnmpTrapEntry[];
  dynamicRules: DynamicPatchRule[];
  runtime?: {
    mode: 'production' | 'simulation';
    source: 'python-redis' | 'node-simulation';
    observedAt: string;
    redisConnected?: boolean;
    resources?: {
      cpuLoad1m: number | null;
      cpuCores: number;
      memoryUsedPercent: number;
      diskUsedPercent: number;
      observedAt: string;
    };
  };
}

export interface AuditFinding {
  id: string;
  number: string;
  title: string;
  severity: SeverityLevel;
  component: 'app/main.py' | 'nginx/waf.lua' | 'nginx/nginx.conf' | 'setup.sh' | 'test_attack.py' | 'pfSense API';
  mdReference: string;
  summary: string;
  impact: string;
  originalCode: string;
  improvedCode: string;
  remediationNotes: string[];
}
