import type { CheckResult, DetectedArtifact, LangCode, RedFlag, RiskLevel } from "../types/scam";
import { maskSensitiveData } from "./maskPii";

const SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "rb.gy",
  "is.gd",
  "cutt.ly",
  "ow.ly",
  "shorturl.at",
]);

const BRANDS = ["sbi", "hdfc", "icici", "axis", "kotak", "indpost", "indiapost", "paytm", "phonepe", "npci", "uidai", "rbi", "trai"];
const OFFICIAL = ["onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com", "indiapost.gov.in", "paytm.com", "phonepe.com", "npci.org.in", "uidai.gov.in", "rbi.org.in", "trai.gov.in"];

const LOW_TITLES: Record<LangCode, string> = {
  en: "No clear warning signs found",
  hi: "खतरे का कोई स्पष्ट संकेत नहीं मिला",
  mr: "धोक्याची कोणतीही स्पष्ट चिन्हे आढळली नाहीत",
};

/**
 * Deterministic client-side rule & link check used ONLY when the backend server
 * is unavailable (e.g., if only the static frontend bundle was deployed).
 */
export function runLocalFallbackCheck(rawInput: string, lang: LangCode): CheckResult {
  const masked = maskSensitiveData(rawInput);
  const text = masked.maskedText;
  let score = 0;
  const redFlags: RedFlag[] = [];
  const highlights = new Set<string>();
  const artifacts: DetectedArtifact[] = [];

  if (/\b(?:share|send|enter|provide|verify)\s+(?:your\s+)?(?:upi\s*pin|mpin|otp|cvv|password)\b|\benter\s+(?:your\s+)?(?:upi\s*)?pin\s+to\s+(?:receive|claim)\b/i.test(text)) {
    score += 40;
    redFlags.push({
      title: "Asks for OTP, UPI PIN, or password",
      detail: "Banks and UPI apps never ask for an OTP or UPI PIN to receive a refund or cashback.",
    });
  }

  if (/\b(?:anydesk|teamviewer|quicksupport|rustdesk)\b|\.apk\b/i.test(text)) {
    score += 35;
    redFlags.push({
      title: "Requests remote-access app or APK",
      detail: "Screen-sharing apps or direct APK files allow strangers to access your phone and OTPs.",
    });
  }

  if (/\bdigital\s+arrest\b|\b(?:cbi|ncb|trai|cyber\s+police|customs)\b.*\b(?:warrant|arrest|seized|fir)\b/i.test(text)) {
    score += 35;
    redFlags.push({
      title: 'Threat or "digital arrest" language',
      detail: "Police and government agencies never conduct digital arrests or demand money over calls.",
    });
  }

  if (/\b(?:double|guaranteed|assured|fixed)\s+(?:your\s+)?(?:money|return|returns|profit)\b/i.test(text)) {
    score += 30;
    redFlags.push({
      title: "Promises guaranteed returns",
      detail: "Legitimate investments never guarantee fixed or doubled returns.",
    });
  }

  if (/\b(?:suspended\s+today|blocked\s+today|account\s+block|update\s+immediately|within\s+\d+\s+hour)\b/i.test(text)) {
    score += 15;
    redFlags.push({
      title: "Artificial urgency",
      detail: "Urgent threats of immediate account blocking are a common phishing tactic.",
    });
  }

  const urls = text.match(/https?:\/\/[^\s<>"')]+/gi) || [];
  for (const u of urls.slice(0, 3)) {
    try {
      const host = new URL(u).hostname.toLowerCase();
      artifacts.push({ kind: "url", value: host });
      if (SHORTENERS.has(host)) {
        score += 10;
        highlights.add(u);
        redFlags.push({
          title: "Shortened link",
          detail: `${host} hides the real destination website.`,
        });
      }
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
        score += 25;
        highlights.add(u);
        redFlags.push({
          title: "Raw IP link",
          detail: "Uses a numeric IP address instead of an official registered domain.",
        });
      }
      if (BRANDS.some((b) => host.includes(b)) && !OFFICIAL.some((o) => host === o || host.endsWith(`.${o}`))) {
        score += 25;
        highlights.add(u);
        redFlags.push({
          title: "Lookalike domain",
          detail: `${host} imitates an official brand or bank name.`,
        });
      }
    } catch {
      // Ignore unparseable URL
    }
  }

  const upis = text.match(/\b[a-zA-Z0-9._-]{2,64}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl)\b/gi) || [];
  for (const upi of upis.slice(0, 2)) {
    artifacts.push({ kind: "upi", value: upi.toLowerCase() });
  }

  const riskLevel: RiskLevel = score >= 50 ? "high" : score >= 25 ? "medium" : "low";

  return {
    riskLevel,
    score,
    verdictTitle:
      riskLevel === "low"
        ? LOW_TITLES[lang]
        : riskLevel === "high"
          ? "High risk — Do not click or pay"
          : "Use caution — Verify before acting",
    scamType: riskLevel === "low" ? LOW_TITLES[lang] : "Local Rule Check",
    summary:
      riskLevel === "low"
        ? LOW_TITLES[lang]
        : redFlags[0]?.detail || "Verify independently via your official bank or UPI app.",
    redFlags: redFlags.slice(0, 5),
    nextSteps:
      riskLevel === "low"
        ? [
            "No obvious warning patterns matched locally, though automated checks can miss new scams.",
            "Verify independently before sending money or sharing personal details.",
          ]
        : [
            "Do not open suspicious links or enter any UPI PIN or OTP.",
            "Verify directly inside your official bank or UPI app.",
          ],
    highlightedPhrases: Array.from(highlights),
    detectedArtifacts: artifacts,
    communityHits: [],
    totalCommunityReports: 0,
    safeBrowsingChecked: false,
    safeBrowsingMatched: false,
    aiUsed: false,
    disclaimer:
      "Backend API was unreachable on this host — showing offline rule & link checks only. Run the Node server (npm start) for full AI explanations & community lookup.",
  };
}
