import { db } from "../db/database.ts";
import { hmacIndicator } from "./crypto.ts";
import type { LinkCheckSummary } from "./links.ts";
import type { ExtractedIndicators } from "./mask.ts";

export type RiskLevel = "low" | "medium" | "high";

export interface MatchedRule {
  id: string;
  title: string;
  detail: string;
  points: number;
}

export interface CommunityIndicatorHit {
  type: "upi" | "phone" | "domain";
  displayMasked: string;
  reportCount: number;
}

export interface RuleEngineResult {
  score: number;
  riskLevel: RiskLevel;
  inputType: "url" | "upi" | "phone" | "message";
  matchedRules: MatchedRule[];
  highlightedPhrases: string[];
  communityHits: CommunityIndicatorHit[];
  totalCommunityReports: number;
  suggestedScamType: string;
}

export function scoreToRiskLevel(score: number): RiskLevel {
  if (score >= 50) return "high";
  if (score >= 25) return "medium";
  return "low";
}

function collectMatches(text: string, regexes: RegExp[]): string[] {
  const found = new Set<string>();
  for (const re of regexes) {
    const flags = re.flags.includes("g") ? re.flags : `${re.flags}g`;
    const cloned = new RegExp(re.source, flags);
    let m: RegExpExecArray | null;
    while ((m = cloned.exec(text)) !== null) {
      if (m[0]) found.add(m[0].trim());
    }
  }
  return Array.from(found);
}

export function lookupCommunityIndicators(indicators: ExtractedIndicators): CommunityIndicatorHit[] {
  const hits: CommunityIndicatorHit[] = [];
  const stmt = db.prepare(
    "SELECT type, display_masked, report_count FROM indicators WHERE value_hash = ? AND report_count > 0"
  );

  for (const upi of indicators.upis) {
    const row = stmt.get(hmacIndicator("upi", upi)) as
      | { type: "upi"; display_masked: string; report_count: number }
      | undefined;
    if (row) {
      hits.push({ type: row.type, displayMasked: row.display_masked, reportCount: row.report_count });
    }
  }

  for (const phone of indicators.phones) {
    const row = stmt.get(hmacIndicator("phone", phone)) as
      | { type: "phone"; display_masked: string; report_count: number }
      | undefined;
    if (row) {
      hits.push({ type: row.type, displayMasked: row.display_masked, reportCount: row.report_count });
    }
  }

  for (const domain of indicators.domains) {
    const row = stmt.get(hmacIndicator("domain", domain)) as
      | { type: "domain"; display_masked: string; report_count: number }
      | undefined;
    if (row) {
      hits.push({ type: row.type, displayMasked: row.display_masked, reportCount: row.report_count });
    }
  }

  return hits;
}

export function evaluateRules(
  maskedText: string,
  indicators: ExtractedIndicators,
  linkSummary: LinkCheckSummary
): RuleEngineResult {
  let score = 0;
  const matchedRules: MatchedRule[] = [];
  const highlightedPhrases = new Set<string>();

  const trimmed = maskedText.trim();
  const wordCount = trimmed.split(/\s+/).length;
  let inputType: "url" | "upi" | "phone" | "message" = "message";
  if (wordCount <= 2 && indicators.upis.length > 0 && indicators.urls.length === 0) {
    inputType = "upi";
  } else if (wordCount <= 2 && indicators.urls.length > 0) {
    inputType = "url";
  } else if (wordCount <= 2 && indicators.phones.length > 0) {
    inputType = "phone";
  }

  // 1. Asks for OTP, PIN, CVV, or password (+40)
  const credentialMatches = collectMatches(maskedText, [
    /\b(?:share|send|enter|provide|tell|verify|confirm)\s+(?:your\s+)?(?:upi\s*pin|mpin|otp|cvv|atm\s*pin|password|netbanking\s*password)\b/i,
    /\b(?:enter|type)\s+(?:your\s+)?(?:upi\s*)?pin\s+to\s+(?:receive|claim|get|accept)\b/i,
    /\bcollect\s+request\b.*\b(?:pin|cashback|refund)\b/i,
    /\b(?:otp|cvv|upi\s*pin)\s*(?:for|to)\s*(?:refund|cashback|kyc|cancel)\b/i,
  ]);
  if (credentialMatches.length > 0) {
    score += 40;
    credentialMatches.forEach((p) => highlightedPhrases.add(p));
    matchedRules.push({
      id: "otp_pin_request",
      title: "Asks for OTP, UPI PIN, CVV, or password",
      detail:
        "Legitimate banks and UPI apps never ask you to share an OTP or enter your UPI PIN to receive a refund or cashback.",
      points: 40,
    });
  }

  // 2. URL on known-threat list / Safe Browsing (+40)
  if (linkSummary.hasKnownThreat) {
    score += 40;
    for (const f of linkSummary.findings.filter((x) => x.isKnownThreat)) {
      highlightedPhrases.add(f.url || f.domain);
    }
    matchedRules.push({
      id: "known_threat_url",
      title: linkSummary.safeBrowsingMatched
        ? "URL flagged as possibly unsafe (Safe Browsing)"
        : "Matches known phishing URL pattern",
      detail: linkSummary.safeBrowsingMatched
        ? "Flagged by Google Safe Browsing as possibly unsafe (checks can occasionally be wrong — do not open unless verified)."
        : "The link pattern matches known KYC, fake courier, or credential-harvesting scam URLs.",
      points: 40,
    });
  }

  // 3. Remote-access app or APK download (+35)
  const remoteMatches = collectMatches(maskedText, [
    /\b(?:anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen\s*share)\b/i,
    /\b(?:download|install|update)\b.*\b(?:\.apk|app\s+from\s+link|support\s+app)\b/i,
    /\S+\.apk\b/i,
  ]);
  if (remoteMatches.length > 0) {
    score += 35;
    remoteMatches.forEach((p) => highlightedPhrases.add(p));
    matchedRules.push({
      id: "remote_access_apk",
      title: "Asks to install a remote-access app or APK",
      detail:
        "Screen-sharing apps and direct APK files let strangers view your screen, steal OTPs, or drain accounts.",
      points: 35,
    });
  }

  // 4. Threat or "digital arrest" language (+35)
  const threatMatches = collectMatches(maskedText, [
    /\bdigital\s+arrest\b/i,
    /\b(?:cbi|ncb|ed|enforcement\s+directorate|cyber\s+police|mumbai\s+police|trai|customs)\b.*\b(?:warrant|case|arrest|parcel|drugs|seized|fir|aadhaar)\b/i,
    /\b(?:arrest\s+warrant|legal\s+action|police\s+case|fir\s+registered|sim\s+will\s+be\s+blocked|number\s+disconnected)\b/i,
  ]);
  if (threatMatches.length > 0) {
    score += 35;
    threatMatches.forEach((p) => highlightedPhrases.add(p));
    matchedRules.push({
      id: "threat_digital_arrest",
      title: 'Threat or "digital arrest" intimidation language',
      detail:
        "Police, CBI, customs, and TRAI never conduct 'digital arrests' over video calls or demand money to clear a case.",
      points: 35,
    });
  }

  // 5. Guaranteed investment returns / trading scams (+30) — extra attention per 76-77% losses stat
  const investmentMatches = collectMatches(maskedText, [
    /\b(?:double|triple|10x|guaranteed|assured|fixed)\s+(?:your\s+)?(?:money|return|returns|profit|income)\b/i,
    /\b(?:daily|weekly|monthly)\s+(?:profit|return|returns|income)\s+(?:of\s+)?(?:\d+%|\₹|rs)/i,
    /\b(?:vip|telegram|whatsapp)\s+(?:trading|stock|ipo|crypto|forex)\s+(?:group|signal|tips|mentor)\b/i,
    /\b(?:prepaid\s+task|like\s+and\s+earn|youtube\s+task|part[- ]time\s+income)\b/i,
  ]);
  if (investmentMatches.length > 0) {
    score += 30;
    investmentMatches.forEach((p) => highlightedPhrases.add(p));
    matchedRules.push({
      id: "guaranteed_returns",
      title: "Promises guaranteed returns or paid online tasks",
      detail:
        "Investment and task scams caused over three-quarters of reported financial losses; legitimate markets never guarantee fixed returns.",
      points: 30,
    });
  }

  // 6. Lookalike domain or raw IP address (+25)
  if (linkSummary.hasLookalike) {
    score += 25;
    for (const f of linkSummary.findings.filter((x) => x.isLookalike)) {
      highlightedPhrases.add(f.url || f.domain);
    }
    matchedRules.push({
      id: "lookalike_domain",
      title: "Lookalike or suspicious website domain",
      detail:
        "The web address imitates a trusted bank, courier, or government service using extra words or an unofficial extension.",
      points: 25,
    });
  }

  if (linkSummary.hasRawIp) {
    score += 25;
    for (const f of linkSummary.findings.filter((x) => x.isRawIp)) {
      highlightedPhrases.add(f.url || f.domain);
    }
    matchedRules.push({
      id: "raw_ip_url",
      title: "Link uses a raw IP address instead of a domain name",
      detail:
        "Legitimate banks, couriers, and government portals do not ask you to open or pay through raw IP links.",
      points: 25,
    });
  }

  // 7. Reviewed community reports on the same ID (+25 when >= 3 reports)
  const communityHits = lookupCommunityIndicators(indicators);
  const totalCommunityReports = communityHits.reduce((acc, h) => acc + h.reportCount, 0);
  if (totalCommunityReports >= 3) {
    score += 25;
    matchedRules.push({
      id: "community_reports",
      title: `Mentioned in ${totalCommunityReports} reviewed community reports`,
      detail:
        "Multiple users reported a matching masked UPI ID, phone number, or domain to ScamShield moderators.",
      points: 25,
    });
  }

  // 8. Urgency / account block pressure (+15)
  const urgencyMatches = collectMatches(maskedText, [
    /\b(?:suspended\s+today|blocked\s+today|account\s+block|avoid\s+account\s+block|kyc\s+(?:is\s+)?suspended|disconnected\s+tonight)\b/i,
    /\b(?:update\s+immediately|act\s+now|within\s+\d+\s+(?:hour|hours|min|minutes)|last\s+warning|final\s+notice)\b/i,
  ]);
  if (urgencyMatches.length > 0) {
    score += 15;
    urgencyMatches.forEach((p) => highlightedPhrases.add(p));
    matchedRules.push({
      id: "urgency",
      title: "Creates artificial urgency to rush you",
      detail:
        "Scammers warn of immediate account suspension or disconnection so you act before verifying.",
      points: 15,
    });
  }

  // 9. Shortened link (+10)
  if (linkSummary.hasShortener) {
    score += 10;
    for (const f of linkSummary.findings.filter((x) => x.isShortener)) {
      highlightedPhrases.add(f.url || f.domain);
    }
    matchedRules.push({
      id: "shortened_link",
      title: "Shortened link hides the real destination",
      detail:
        "URL shorteners hide where a link actually leads. Banks and official portals rarely ask for KYC or payments via short links.",
      points: 10,
    });
  }

  // Derive suggested scam type
  let suggestedScamType = "No clear warning signs found";
  if (matchedRules.some((r) => r.id === "threat_digital_arrest")) {
    suggestedScamType = "Digital Arrest / Authority Impersonation";
  } else if (matchedRules.some((r) => r.id === "guaranteed_returns")) {
    suggestedScamType = "Investment & Trading Scam";
  } else if (
    credentialMatches.length > 0 &&
    (indicators.upis.length > 0 || /upi|collect|cashback|refund/i.test(maskedText))
  ) {
    suggestedScamType = "UPI Collect / Refund Fraud";
  } else if (/parcel|delivery|india\s*post|indpost|courier|customs/i.test(maskedText) && score >= 25) {
    suggestedScamType = "Fake Delivery Fee Scam";
  } else if (/kyc|bank|pan|account\s+block|sbi|hdfc|icici/i.test(maskedText) && score >= 25) {
    suggestedScamType = "Bank KYC Phishing";
  } else if (score >= 25) {
    suggestedScamType = "Suspicious Message or Link";
  } else if (matchedRules.length > 0) {
    suggestedScamType = "Minor Caution Signal";
  }

  const riskLevel = scoreToRiskLevel(score);

  return {
    score,
    riskLevel,
    inputType,
    matchedRules: matchedRules.slice(0, 5),
    highlightedPhrases: Array.from(highlightedPhrases).slice(0, 8),
    communityHits,
    totalCommunityReports,
    suggestedScamType,
  };
}
