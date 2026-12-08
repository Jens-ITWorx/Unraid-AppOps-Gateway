import { ActionID, RiskLevel, PolicyDecision, Status, SourceType, ActionPlan, RagCitation, ManagedAiStatus } from './appops';

export type AIAutonomyLevel = 0 | 1 | 2 | 3 | 4 | 5;

export interface AIRecommendation {
  id: string;
  title: string;
  severity: RiskLevel;
  confidence: number;
  evidence: string;
  affectedApps: string[];
  suggestedAction: string;
  actionPlan?: ActionPlan;
  status: 'open' | 'applied' | 'snoozed' | 'dismissed';
}

export interface AIChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  metadata?: {
    evidence?: string;
    risk?: RiskLevel;
    suggestedActions?: string[];
    policyResult?: PolicyDecision;
    nextStep?: string;
    citations?: RagCitation[];
    confidence?: string;
    provider?: 'modelforge';
    capability?: string;
    model?: string;
    modelRevision?: string;
    deploymentId?: string;
    requestId?: string;
    artifactDigest?: string;
    contextTruncated?: boolean;
  };
}

export interface AIAutopilotRule {
  id: string;
  name: string;
  trigger: string;
  condition: string;
  allowedActions: string[];
  blockedActions: string[];
  approvalRequired: boolean;
  cooldown: string;
  enabled: boolean;
}

export interface AIMemoryItem {
  id: string;
  key: string;
  value: string;
  category: 'app_note' | 'known_issue' | 'preference' | 'policy_hint';
  pinned: boolean;
  updatedAt: string;
}

export interface AITool {
  id: string;
  name: string;
  description: string;
  type: 'read' | 'mutate';
  permissionLevel: AIAutonomyLevel;
  requiresApproval: boolean;
  rateLimit: string;
}

export interface AISummary {
  dailySummary: string;
  currentRisks: number;
  recommendedActions: number;
  storageForecast: string;
  securityScore: number;
  autopilotStatus: 'active' | 'paused' | 'off';
  inference?: ManagedAiStatus;
  recommendationEngine?: 'deterministic_policy_evidence';
}
