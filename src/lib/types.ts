export type UserRole = 'ADMIN' | 'OFFICER' | 'ANALYST';

export interface UserRecord {
  userId: string;
  username: string;
  displayName: string;
  badgeNumber: string;
  role: UserRole;
  assignedCases: string[]; // 'ALL' for Admin/Officer or specific complaintIds for Analyst case-level scoping
  passwordHash: string; // scrypt$salt$hash
  failedAttempts: number;
  lockedUntil: number | null;
}

export interface SessionPayload {
  userId: string;
  username: string;
  displayName: string;
  badgeNumber: string;
  role: UserRole;
  assignedCases: string[];
  csrfToken: string;
  iat: number;
  exp: number;
}

export type IndicatorType =
  | 'URL'
  | 'DOMAIN'
  | 'SOCIAL_PROFILE'
  | 'INSTAGRAM'
  | 'FACEBOOK'
  | 'TELEGRAM'
  | 'WHATSAPP'
  | 'EMAIL'
  | 'PHONE'
  | 'PAYMENT_IDENTIFIER'
  | 'IP_ADDRESS';

export type DomainIntelStatus =
  | 'New'
  | 'Previously Reported'
  | 'Blacklisted'
  | 'Under Monitoring'
  | 'Previously Actioned'
  | 'Whitelisted / Benign';

export type ThreatMatchStatus =
  | 'Confirmed Blacklisted'
  | 'Reported'
  | 'Suspected'
  | 'Not Found'
  | 'Unknown';

export type WebsiteAccessStatus =
  | 'Accessible'
  | 'Page unavailable'
  | 'Login required'
  | 'Private profile'
  | 'Account suspended'
  | 'Access denied'
  | 'CAPTCHA/bot protection'
  | 'Geo-blocked'
  | 'Timeout'
  | 'Domain expired'
  | 'DNS resolution failure'
  | 'Blocked by SSRF policy';

export type PaymentMode =
  | 'UPI'
  | 'UPI QR'
  | 'Bank Transfer'
  | 'IMPS/NEFT/RTGS'
  | 'Debit/Credit Card'
  | 'Net Banking'
  | 'Payment Gateway'
  | 'Wallets'
  | 'Cryptocurrency'
  | 'Gift Cards/Vouchers'
  | 'Payment Links'
  | 'International Payment'
  | 'Other';

export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical';

export type HumanDecision =
  | 'Pending'
  | 'Confirmed'
  | 'Rejected'
  | 'Modified'
  | 'Requires Further Examination'
  | 'Benign / False Positive';

export type WebsiteCategory =
  | 'Phishing website'
  | 'Fake website'
  | 'Impersonation website'
  | 'Fake government website'
  | 'Fake banking/financial website'
  | 'Fake investment/trading website'
  | 'Fake loan website'
  | 'Fake job/recruitment website'
  | 'Fake e-commerce/shopping website'
  | 'Fake customer-care/support website'
  | 'Fake service-provider website'
  | 'Fake social-media/login page'
  | 'Malware/malicious download website'
  | 'Scam/fraud landing page'
  | 'Gambling/betting-related website'
  | 'Illegal content website'
  | 'Fraudulent payment website'
  | 'Cryptocurrency/virtual-asset scam website'
  | 'Other cyber-fraud website'
  | 'Suspicious website - category undetermined'
  | 'Benign/legitimate website';

export type AgentName =
  | 'complaint_analysis'
  | 'domain_intelligence'
  | 'website_analysis'
  | 'payment_intelligence'
  | 'threat_intelligence'
  | 'infrastructure_correlation'
  | 'risk_assessment'
  | 'monitoring';

export type JobStatus =
  | 'QUEUED'
  | 'RUNNING'
  | 'COMPLETED'
  | 'PARTIALLY_COMPLETED'
  | 'RETRY_PENDING'
  | 'FAILED'
  | 'CANCELLED'
  | 'WAITING_FOR_REVIEW';

export interface ComplaintRecord {
  complaintId: string;
  ncrpReference: string;
  reportedDate: string;
  categoryReported: string;
  narrative: string;
  suspectDetails: string;
  importBatchId: string;
  sourceRow: number;
  amountReportedInr: number;
  promptInjectionDetected: boolean;
  sanitizationNotes: string[];
  createdAt: string;
}

export interface LookalikeMatch {
  targetBrand: string;
  legitimateDomain: string;
  editDistance: number;
  technique: 'Typographical' | 'TLD Variation' | 'Unicode Confusable' | 'Combo-squatting';
}

export interface IndicatorRecord {
  indicatorId: string;
  complaintId: string;
  type: IndicatorType;
  originalValue: string;
  normalizedValue: string;
  startOffset: number;
  endOffset: number;
  confidence: number;
  status: DomainIntelStatus;
  lookalikes: LookalikeMatch[];
  extractionMethod: 'Regex' | 'NLP/NER' | 'Local LLM Contextual';
}

export interface DomainIntelligenceRecord {
  indicatorId: string;
  domain: string;
  registrar: string;
  creationDate: string | null;
  expiryDate: string | null;
  domainAgeDays: number | null;
  domainStatus: string;
  abuseContactEmail: string | null;
  nameservers: string[];
  mxRecords: string[];
  dnsRecords: Record<string, string[]>;
  resolvedIps: string[];
  hostingOrg: string;
  asn: string;
  cdnProxy: string | null;
  sslIssuer: string | null;
  sslValidFrom: string | null;
  sslValidTo: string | null;
  source: string;
  retrievedAt: string;
  freshness: 'Live' | 'Cached' | 'Offline Synthetic';
  unavailableFields: string[];
}

export interface WebsiteAnalysisRecord {
  indicatorId: string;
  originalUrl: string;
  finalUrl: string;
  redirectChain: { url: string; status: number }[];
  httpStatus: number | null;
  pageTitle: string;
  accessStatus: WebsiteAccessStatus;
  failureReason: string | null;
  visibleText: string;
  detectedElements: {
    hasLoginForm: boolean;
    hasRegistrationForm: boolean;
    hasPaymentForm: boolean;
    contactClaims: string[];
    suspiciousClaims: string[];
  };
  htmlMetadata: Record<string, string>;
  screenshotLabel: string;
  screenshotHash: string;
  capturedAt: string;
  ssrfValidated: boolean;
  promptInjectionFlags: string[];
}

export interface RedFlagItem {
  id: string;
  category: 'Domain' | 'Content' | 'Payment' | 'Correlation';
  label: string;
  weight: number;
  applies: boolean;
  evidenceRef: string;
  reason: string;
}

export interface PaymentIntelligenceRecord {
  analysisId: string;
  indicatorId: string;
  paymentModes: PaymentMode[];
  upiIds: string[];
  qrPayloads: string[];
  bankDetails: string[];
  paymentLinks: string[];
  paymentGateway: string | null;
  gatewayDomain: string | null;
  beneficiaryVisible: boolean;
  anonymousPaymentIndicator: boolean;
  suspiciousPaymentIndicator: boolean;
  illegalGatewayIndicator: 'Yes' | 'No' | 'Requires Verification';
  redFlags: RedFlagItem[];
  paymentScore: number;
  aiExplanation: string;
  retrievedAt: string;
}

export interface ThreatMatchRecord {
  indicatorId: string;
  source: string;
  matchStatus: ThreatMatchStatus;
  category: string;
  confidence: number;
  matchBasis: string;
  previousComplaints: number;
  priorBlockingAction: string | null;
  retrievedAt: string;
}

export interface RiskAssessmentRecord {
  indicatorId: string;
  ruleVersion: string;
  componentScores: {
    D: number; // Domain & Infrastructure
    W: number; // Website Content
    P: number; // Payment
    T: number; // Threat Intelligence
    H: number; // Historical Correlation
  };
  overallScore: number; // R = 0.20D + 0.25W + 0.25P + 0.20T + 0.10H
  riskLevel: RiskLevel;
  redFlagCount: number;
  applicableCriteriaCount: number;
  missingDataFields: string[];
  redFlags: RedFlagItem[];
  recommendedCategory: WebsiteCategory;
  aiConfidence: number;
  aiExplanation: string;
  recommendedAction: 'Monitor' | 'Verify' | 'Block' | 'Notice' | 'No Action';
  assessedAt: string;
}

export interface EntityRelationshipRecord {
  id: string;
  sourceType: 'Complaint' | 'Domain' | 'URL' | 'IP' | 'ASN' | 'Nameserver' | 'Certificate' | 'Payment' | 'Social';
  sourceId: string;
  sourceLabel: string;
  targetType: 'Complaint' | 'Domain' | 'URL' | 'IP' | 'ASN' | 'Nameserver' | 'Certificate' | 'Payment' | 'Social';
  targetId: string;
  targetLabel: string;
  relationshipType: string;
  evidenceRef: string;
  observedAt: string;
  source: string;
}

export interface EvidenceFileRecord {
  evidenceId: string;
  indicatorId: string;
  evidenceType: 'Screenshot Snapshot' | 'Page Extract' | 'Payment Artifact' | 'RDAP/DNS Record' | 'NCRP Batch' | 'Draft Notice';
  filename: string;
  sha256: string;
  captureTime: string;
  sourceRef: string;
  originalUrl: string | null;
  finalUrl: string | null;
  contentPreview: string;
  verifiedStatus: 'VERIFIED' | 'TAMPERED' | 'UNVERIFIED';
}

export interface HumanReviewRecord {
  reviewId: string;
  indicatorId: string;
  complaintId: string;
  reviewerId: string;
  reviewerName: string;
  decision: HumanDecision;
  aiRecommendedCategory: WebsiteCategory;
  verifiedCategory: WebsiteCategory;
  confirmedRedFlagIds: string[];
  remarks: string;
  supportingRefs: string[];
  reviewedAt: string;
}

export interface GeneratedNoticeRecord {
  noticeId: string;
  indicatorId: string;
  reviewId: string;
  templateVersion: string;
  targetUrl: string;
  domain: string;
  verifiedCategory: WebsiteCategory;
  sha256: string;
  generatedBy: string;
  generatedAt: string;
  status: 'DRAFT_ONLY';
  noticeText: string;
}

export interface MonitoringSnapshot {
  checkedAt: string;
  ip: string;
  sslIssuer: string | null;
  paymentIdentifiers: string[];
  httpStatus: number | null;
  contentHash: string;
  blacklistStatus: ThreatMatchStatus;
}

export interface MonitoringChangeAlert {
  alertId: string;
  detectedAt: string;
  changeType:
    | 'IP Address Changed'
    | 'New SSL Certificate'
    | 'New Payment Identifier'
    | 'Website Content Changed'
    | 'Unavailable Site Became Accessible'
    | 'Threat Feed Match'
    | 'Related Infrastructure Discovered';
  summary: string;
  previousValue: string;
  currentValue: string;
  acknowledged: boolean;
}

export interface MonitoringRecord {
  monitorId: string;
  indicatorId: string;
  domain: string;
  enabled: boolean;
  intervalHours: number;
  lastChecked: string;
  previousSnapshot: MonitoringSnapshot;
  currentSnapshot: MonitoringSnapshot;
  alerts: MonitoringChangeAlert[];
}

export interface AgentExecutionRecord {
  jobId: string;
  indicatorId: string;
  agentName: AgentName;
  status: JobStatus;
  toolCalls: string[];
  durationMs: number;
  retries: number;
  schemaValidated: boolean;
  retrievedAt: string;
  errors: string[];
  summary: string;
}

export interface AuditLogEntry {
  seq: number;
  id: string;
  timestamp: string;
  userId: string;
  username: string;
  role: UserRole | 'SYSTEM';
  action: string;
  target: string;
  details: string;
  severity: 'INFO' | 'WARN' | 'CRITICAL' | 'SECURITY_BLOCK';
  prevHash: string;
  entryHash: string;
}

export interface RuleWeightConfig {
  id: string;
  category: 'Domain' | 'Content' | 'Payment' | 'Correlation';
  label: string;
  weight: number;
  enabled: boolean;
}

export interface RiskConfig {
  version: string;
  updatedAt: string;
  updatedBy: string;
  componentWeights: {
    D: number;
    W: number;
    P: number;
    T: number;
    H: number;
  };
  rules: RuleWeightConfig[];
  customCategories: string[];
  authorizedFeeds: {
    id: string;
    name: string;
    enabled: boolean;
    reliability: number;
  }[];
}

export interface InvestigationBundle {
  indicator: IndicatorRecord;
  complaint: ComplaintRecord;
  domainIntel: DomainIntelligenceRecord;
  websiteAnalysis: WebsiteAnalysisRecord;
  paymentIntel: PaymentIntelligenceRecord;
  threatMatches: ThreatMatchRecord[];
  riskAssessment: RiskAssessmentRecord;
  relationships: EntityRelationshipRecord[];
  evidenceFiles: EvidenceFileRecord[];
  review: HumanReviewRecord;
  notices: GeneratedNoticeRecord[];
  monitoring: MonitoringRecord | null;
  agentExecutions: AgentExecutionRecord[];
}
