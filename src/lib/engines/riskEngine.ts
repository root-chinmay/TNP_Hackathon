import type {
  DomainIntelligenceRecord,
  IndicatorRecord,
  PaymentIntelligenceRecord,
  RedFlagItem,
  RiskAssessmentRecord,
  RiskConfig,
  RiskLevel,
  ThreatMatchRecord,
  WebsiteAnalysisRecord,
  WebsiteCategory,
} from '../types';

/**
 * Deterministic Weighted Risk & Payment Scoring Engine (§6 & §7 of System Design).
 * - Payment formula: P = min(100, Σ (w_i * f_i))
 * - Overall risk: R = 0.20*D + 0.25*W + 0.25*P + 0.20*T + 0.10*H
 * - Missing information is tracked explicitly and NEVER counted as a positive red flag.
 * - AI explains the deterministic score but CANNOT alter numerical values.
 */

export const DEFAULT_RISK_CONFIG: RiskConfig = {
  version: 'v2.4-cyber-wing',
  updatedAt: '2026-12-20T09:00:00.000Z',
  updatedBy: 'SYSTEM_POLICY',
  componentWeights: {
    D: 0.2,
    W: 0.25,
    P: 0.25,
    T: 0.2,
    H: 0.1,
  },
  rules: [
    // Domain & Infrastructure rules
    { id: 'DOM_RECENT', category: 'Domain', label: 'Domain recently registered (< 90 days)', weight: 25, enabled: true },
    { id: 'DOM_LOOKALIKE', category: 'Domain', label: 'Look-alike / typosquatting / homoglyph characteristics', weight: 30, enabled: true },
    { id: 'DOM_PRIVACY_MISSING', category: 'Domain', label: 'Registrar privacy / unavailable RDAP details', weight: 15, enabled: true },
    { id: 'DOM_SUSPICIOUS_SSL', category: 'Domain', label: 'Short-lived / newly issued DV SSL certificate mismatch', weight: 15, enabled: true },
    { id: 'DOM_SHARED_HOSTING', category: 'Domain', label: 'Co-hosted on infrastructure with flagged domains', weight: 15, enabled: true },
    // Website Content rules
    { id: 'WEB_FAKE_IDENTITY', category: 'Content', label: 'Fake government / banking / institutional identity claims', weight: 30, enabled: true },
    { id: 'WEB_LOGIN_COLLECT', category: 'Content', label: 'Deceptive credential / KYC / OTP collection forms', weight: 25, enabled: true },
    { id: 'WEB_URGENT_LURE', category: 'Content', label: 'Unrealistic returns or urgent payment/blocking demands', weight: 20, enabled: true },
    { id: 'WEB_SUSPICIOUS_REDIRECT', category: 'Content', label: 'Multi-hop or cross-domain deceptive redirect chain', weight: 15, enabled: true },
    { id: 'WEB_PROMPT_INJECTION', category: 'Content', label: 'Adversarial prompt injection / obfuscated script detected', weight: 10, enabled: true },
    // Payment rules (§6 of System Design — illustrative weights)
    { id: 'PAY_PERSONAL_UPI', category: 'Payment', label: 'Personal account/UPI used for commercial claims', weight: 15, enabled: true },
    { id: 'PAY_MULTI_UPI', category: 'Payment', label: 'Multiple unrelated UPI IDs or accounts', weight: 10, enabled: true },
    { id: 'PAY_GATEWAY_MISMATCH', category: 'Payment', label: 'Suspicious payment gateway/domain mismatch', weight: 20, enabled: true },
    { id: 'PAY_UNIDENTIFIED_QR', category: 'Payment', label: 'QR codes with unidentified beneficiary information', weight: 10, enabled: true },
    { id: 'PAY_GIFT_CARD', category: 'Payment', label: 'Gift-card / voucher payment request', weight: 15, enabled: true },
    { id: 'PAY_CRYPTO_ONLY', category: 'Payment', label: 'Cryptocurrency-only / difficult-to-trace transfer', weight: 15, enabled: true },
    { id: 'PAY_UNKNOWN_REDIRECT', category: 'Payment', label: 'Unknown payment redirect or unverified payment link', weight: 15, enabled: true },
    // Correlation rules
    { id: 'CORR_PRIOR_NCRP', category: 'Correlation', label: 'Matches previous NCRP complaints or internal reports', weight: 40, enabled: true },
    { id: 'CORR_BLACKLIST_CLUSTER', category: 'Correlation', label: 'Associated with blacklisted domains or malicious ASN', weight: 35, enabled: true },
    { id: 'CORR_SHARED_PAYMENT', category: 'Correlation', label: 'Repeated payment identifiers across unrelated domains', weight: 25, enabled: true },
  ],
  customCategories: [],
  authorizedFeeds: [
    { id: 'FEED_NCRP_INTERNAL', name: 'NCRP Internal Cybercrime Blacklist', enabled: true, reliability: 0.98 },
    { id: 'FEED_I4C_URL', name: 'I4C / Cyber Wing Suspect URL Registry', enabled: true, reliability: 0.96 },
    { id: 'FEED_CERT_IN', name: 'CERT-In Authorised Phishing Feed', enabled: true, reliability: 0.95 },
    { id: 'FEED_RBI_ALERT', name: 'RBI Unauthorised Financial Entity List', enabled: true, reliability: 0.94 },
  ],
};

export function classifyRiskBand(score: number): RiskLevel {
  if (score >= 75) return 'Critical';
  if (score >= 50) return 'High';
  if (score >= 25) return 'Medium';
  return 'Low';
}

export function calculatePaymentScore(redFlags: RedFlagItem[]): number {
  const sum = redFlags
    .filter((rf) => rf.category === 'Payment' && rf.applies)
    .reduce((acc, rf) => acc + rf.weight, 0);
  return Math.min(100, Math.max(0, sum));
}

export function computeDeterministicRisk(params: {
  indicator: IndicatorRecord;
  domainIntel: DomainIntelligenceRecord;
  websiteAnalysis: WebsiteAnalysisRecord;
  paymentIntel: PaymentIntelligenceRecord;
  threatMatches: ThreatMatchRecord[];
  correlationCount: number;
  config: RiskConfig;
}): RiskAssessmentRecord {
  const {
    indicator,
    domainIntel,
    websiteAnalysis,
    paymentIntel,
    threatMatches,
    correlationCount,
    config,
  } = params;

  const ruleMap = new Map(config.rules.map((r) => [r.id, r]));
  const flagResults: RedFlagItem[] = [];
  const missingDataFields: string[] = [...domainIntel.unavailableFields];

  if (websiteAnalysis.httpStatus === null) {
    missingDataFields.push('Live HTTP Response (Site unreachable or access restricted)');
  }
  if (paymentIntel.paymentModes.length === 0) {
    missingDataFields.push('Publicly visible payment mechanisms');
  }

  const pushFlag = (
    id: string,
    applies: boolean,
    evidenceRef: string,
    reason: string
  ) => {
    const rule = ruleMap.get(id);
    if (!rule || !rule.enabled) return;
    flagResults.push({
      id: rule.id,
      category: rule.category,
      label: rule.label,
      weight: rule.weight,
      applies,
      evidenceRef,
      reason,
    });
  };

  // --- Domain & Infrastructure (D) ---
  const isRecentDomain = domainIntel.domainAgeDays !== null && domainIntel.domainAgeDays < 90;
  pushFlag(
    'DOM_RECENT',
    isRecentDomain,
    `RDAP:${domainIntel.domain}`,
    isRecentDomain
      ? `Domain registered ${domainIntel.domainAgeDays} days ago (< 90 day threshold).`
      : domainIntel.domainAgeDays === null
      ? 'Registration date unavailable (not counted as positive flag).'
      : `Established domain age (${domainIntel.domainAgeDays} days).`
  );

  const hasLookalike = indicator.lookalikes.length > 0;
  pushFlag(
    'DOM_LOOKALIKE',
    hasLookalike,
    `IND:${indicator.indicatorId}`,
    hasLookalike
      ? `Resembles ${indicator.lookalikes.map((l) => `${l.legitimateDomain} (${l.technique}, d=${l.editDistance})`).join('; ')}.`
      : 'No protected brand look-alike match.'
  );

  const hasPrivacyOnly = domainIntel.registrar.toLowerCase().includes('redacted') || !domainIntel.abuseContactEmail;
  pushFlag(
    'DOM_PRIVACY_MISSING',
    hasPrivacyOnly,
    `RDAP:${domainIntel.domain}`,
    hasPrivacyOnly ? 'Abuse contact or registrant metadata unavailable/redacted.' : 'Registrar & abuse contact disclosed.'
  );

  const hasSuspiciousSsl =
    Boolean(domainIntel.sslIssuer?.includes("Let's Encrypt")) && isRecentDomain;
  pushFlag(
    'DOM_SUSPICIOUS_SSL',
    hasSuspiciousSsl,
    `TLS:${domainIntel.domain}`,
    hasSuspiciousSsl ? 'Newly issued free DV certificate on newly registered look-alike domain.' : 'SSL profile within normal bounds or unavailable.'
  );

  const hasSharedInfra = correlationCount >= 2;
  pushFlag(
    'DOM_SHARED_HOSTING',
    hasSharedInfra,
    `CORR:${domainIntel.resolvedIps[0] ?? 'unknown'}`,
    hasSharedInfra
      ? `Shares IP/ASN/NS with ${correlationCount} related entities in local intelligence graph.`
      : 'No multi-case infrastructure clustering observed.'
  );

  // --- Website Content (W) ---
  const textLower = `${websiteAnalysis.pageTitle} ${websiteAnalysis.visibleText}`.toLowerCase();
  const fakeIdentity =
    hasLookalike ||
    /rbi|sbi|kyc|aadhaar|income tax|ministry|official portal|customer care/.test(textLower);
  pushFlag(
    'WEB_FAKE_IDENTITY',
    fakeIdentity && websiteAnalysis.detectedElements.suspiciousClaims.length > 0,
    `WEB:${websiteAnalysis.screenshotHash.slice(0, 12)}`,
    fakeIdentity && websiteAnalysis.detectedElements.suspiciousClaims.length > 0
      ? `Claims official/institutional identity alongside suspicious claims: ${websiteAnalysis.detectedElements.suspiciousClaims.join(', ')}.`
      : 'No deceptive institutional impersonation detected in extracted content.'
  );

  const loginCollect = websiteAnalysis.detectedElements.hasLoginForm && hasLookalike;
  pushFlag(
    'WEB_LOGIN_COLLECT',
    loginCollect,
    `WEB:${websiteAnalysis.screenshotHash.slice(0, 12)}`,
    loginCollect
      ? 'Presents credential/KYC login form on non-official look-alike domain.'
      : 'No deceptive credential collection form confirmed.'
  );

  const urgentLure =
    /guaranteed|double your money|urgent|account suspended|blocked within|200% return|daily profit|vip task/.test(textLower);
  pushFlag(
    'WEB_URGENT_LURE',
    urgentLure,
    `WEB:${websiteAnalysis.screenshotHash.slice(0, 12)}`,
    urgentLure ? 'Contains high-urgency coercion or unrealistic investment return claims.' : 'No coercive or unrealistic offer language observed.'
  );

  const suspiciousRedirect = websiteAnalysis.redirectChain.length >= 2;
  pushFlag(
    'WEB_SUSPICIOUS_REDIRECT',
    suspiciousRedirect,
    `WEB:${websiteAnalysis.originalUrl}`,
    suspiciousRedirect
      ? `Multi-hop redirect chain (${websiteAnalysis.redirectChain.length} hops) ending at ${websiteAnalysis.finalUrl}.`
      : 'Direct or single-hop resolution.'
  );

  const promptInjection = websiteAnalysis.promptInjectionFlags.length > 0;
  pushFlag(
    'WEB_PROMPT_INJECTION',
    promptInjection,
    `SEC:PROMPT_FIREWALL`,
    promptInjection
      ? `Adversarial prompt-injection payload quarantined: ${websiteAnalysis.promptInjectionFlags.join('; ')}`
      : 'No prompt-injection patterns detected.'
  );

  // --- Payment Red Flags (P) ---
  for (const payFlag of paymentIntel.redFlags) {
    flagResults.push(payFlag);
  }

  // --- Historical Correlation (H) ---
  const priorReports = threatMatches.reduce((acc, t) => acc + t.previousComplaints, 0);
  pushFlag(
    'CORR_PRIOR_NCRP',
    priorReports > 0,
    `THREAT:${indicator.normalizedValue}`,
    priorReports > 0
      ? `Linked to ${priorReports} prior NCRP / internal intelligence reports.`
      : 'No prior NCRP complaints on record.'
  );

  const confirmedBlacklist = threatMatches.some(
    (t) => t.matchStatus === 'Confirmed Blacklisted' || t.matchStatus === 'Reported'
  );
  pushFlag(
    'CORR_BLACKLIST_CLUSTER',
    confirmedBlacklist,
    `FEED:${threatMatches[0]?.source ?? 'Internal'}`,
    confirmedBlacklist
      ? `Matched authorised threat feed (${threatMatches.filter((t) => t.matchStatus !== 'Not Found').map((t) => t.source).join(', ')}).`
      : 'Not present in current blacklist feeds (Note: Not Found != Safe).'
  );

  const sharedPayment = paymentIntel.upiIds.length > 0 && correlationCount >= 2;
  pushFlag(
    'CORR_SHARED_PAYMENT',
    sharedPayment,
    `PAY:${paymentIntel.analysisId}`,
    sharedPayment
      ? 'Payment identifier co-occurs with multiple correlated complaints/domains.'
      : 'No cross-case payment reuse detected.'
  );

  // Component scores (0-100)
  const sumCat = (cat: RedFlagItem['category']) =>
    Math.min(
      100,
      flagResults
        .filter((f) => f.category === cat && f.applies)
        .reduce((a, b) => a + b.weight, 0)
    );

  const D = sumCat('Domain');
  const W = sumCat('Content');
  const P = Math.min(100, paymentIntel.paymentScore);

  let T = 0;
  for (const tm of threatMatches) {
    if (tm.matchStatus === 'Confirmed Blacklisted') T = Math.max(T, 92);
    else if (tm.matchStatus === 'Reported') T = Math.max(T, 70);
    else if (tm.matchStatus === 'Suspected') T = Math.max(T, 45);
  }

  const H = sumCat('Correlation');

  const cw = config.componentWeights;
  const overallScore = Math.round(cw.D * D + cw.W * W + cw.P * P + cw.T * T + cw.H * H);
  const riskLevel = classifyRiskBand(overallScore);

  // Deterministic + contextual category recommendation
  let recommendedCategory: WebsiteCategory = 'Suspicious website - category undetermined';
  if (overallScore < 20 && !confirmedBlacklist && !hasLookalike) {
    recommendedCategory = 'Benign/legitimate website';
  } else if (/incometax|epfo|uidai|cybercrime|gov\.in|pm-kisan|passport/.test(`${domainIntel.domain} ${textLower}`)) {
    recommendedCategory = 'Fake government website';
  } else if (/sbi|hdfc|icici|axis|kyc|netbanking|otp|login/.test(`${domainIntel.domain} ${textLower}`)) {
    recommendedCategory = 'Fake banking/financial website';
  } else if (/trading|profit|vip task|investment|double|forex|stock/.test(textLower)) {
    recommendedCategory = 'Fake investment/trading website';
  } else if (/crypto|usdt|wallet|bet|casino|aviator/.test(textLower)) {
    recommendedCategory = 'Cryptocurrency/virtual-asset scam website';
  } else if (/customer care|helpline|support|refund/.test(textLower)) {
    recommendedCategory = 'Fake customer-care/support website';
  } else if (/job|recruitment|work from home|hr/.test(textLower)) {
    recommendedCategory = 'Fake job/recruitment website';
  } else if (websiteAnalysis.detectedElements.hasLoginForm) {
    recommendedCategory = 'Phishing website';
  } else if (paymentIntel.suspiciousPaymentIndicator) {
    recommendedCategory = 'Fraudulent payment website';
  }

  const activeFlags = flagResults.filter((f) => f.applies);
  const aiConfidence = Number(
    Math.min(0.97, 0.55 + activeFlags.length * 0.055 - missingDataFields.length * 0.04).toFixed(2)
  );

  const recommendedAction: RiskAssessmentRecord['recommendedAction'] =
    riskLevel === 'Critical'
      ? 'Notice'
      : riskLevel === 'High'
      ? 'Block'
      : riskLevel === 'Medium'
      ? 'Verify'
      : overallScore < 15
      ? 'No Action'
      : 'Monitor';

  const aiExplanation =
    `Deterministic weighted risk score is ${overallScore}/100 (${riskLevel} band), computed from ` +
    `Domain=${D} (w=${cw.D}), Website=${W} (w=${cw.W}), Payment=${P} (w=${cw.P}), Threat=${T} (w=${cw.T}), ` +
    `and Correlation=${H} (w=${cw.H}). ${activeFlags.length} of ${flagResults.length} evaluated criteria triggered. ` +
    (missingDataFields.length > 0
      ? `Note: ${missingDataFields.length} unavailable field(s) were isolated and excluded from positive scoring. `
      : '') +
    `Recommended classification "${recommendedCategory}" is advisory only and requires Cyber Patrolling Officer verification.`;

  return {
    indicatorId: indicator.indicatorId,
    ruleVersion: config.version,
    componentScores: { D, W, P, T, H },
    overallScore,
    riskLevel,
    redFlagCount: activeFlags.length,
    applicableCriteriaCount: flagResults.length,
    missingDataFields,
    redFlags: flagResults,
    recommendedCategory,
    aiConfidence: Math.max(0.25, aiConfidence),
    aiExplanation,
    recommendedAction,
    assessedAt: new Date().toISOString(),
  };
}
