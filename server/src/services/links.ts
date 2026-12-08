export interface LinkFinding {
  domain: string;
  url?: string;
  isShortener: boolean;
  isRawIp: boolean;
  isLookalike: boolean;
  isKnownThreat: boolean;
  safeBrowsingMatched: boolean;
  reasons: string[];
}

export interface LinkCheckSummary {
  findings: LinkFinding[];
  hasShortener: boolean;
  hasRawIp: boolean;
  hasLookalike: boolean;
  hasKnownThreat: boolean;
  safeBrowsingChecked: boolean;
  safeBrowsingMatched: boolean;
}

const SHORTENER_DOMAINS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "rb.gy",
  "is.gd",
  "cutt.ly",
  "ow.ly",
  "shorturl.at",
  "rebrand.ly",
  "tiny.cc",
  "t.ly",
  "short.io",
  "s.id",
  "v.gd",
]);

const OFFICIAL_BRAND_DOMAINS: Array<{ brand: string; officialHosts: string[] }> = [
  { brand: "sbi", officialHosts: ["onlinesbi.sbi", "sbi.co.in", "bank.sbi"] },
  { brand: "hdfc", officialHosts: ["hdfcbank.com", "hdfc.com"] },
  { brand: "icici", officialHosts: ["icicibank.com"] },
  { brand: "axis", officialHosts: ["axisbank.com"] },
  { brand: "kotak", officialHosts: ["kotak.com", "kotakbank.com"] },
  { brand: "pnb", officialHosts: ["pnbindia.in"] },
  { brand: "bob", officialHosts: ["bankofbaroda.in"] },
  { brand: "indpost", officialHosts: ["indiapost.gov.in"] },
  { brand: "indiapost", officialHosts: ["indiapost.gov.in"] },
  { brand: "paytm", officialHosts: ["paytm.com", "paytmbank.com"] },
  { brand: "phonepe", officialHosts: ["phonepe.com"] },
  { brand: "gpay", officialHosts: ["pay.google.com"] },
  { brand: "npci", officialHosts: ["npci.org.in"] },
  { brand: "uidai", officialHosts: ["uidai.gov.in"] },
  { brand: "epfo", officialHosts: ["epfindia.gov.in"] },
  { brand: "incometax", officialHosts: ["incometax.gov.in"] },
  { brand: "trai", officialHosts: ["trai.gov.in"] },
  { brand: "rbi", officialHosts: ["rbi.org.in"] },
  { brand: "delhivery", officialHosts: ["delhivery.com"] },
  { brand: "bluedart", officialHosts: ["bluedart.com"] },
];

const KNOWN_THREAT_PATTERNS = [
  /kyc[-_.]?(update|verify|suspend|alert)/i,
  /indpost[-_.]?track/i,
  /sbi[-_.]?(kyc|yono|update|reward)/i,
  /hdfc[-_.]?(kyc|reward|verify)/i,
  /electricity[-_.]?(bill|pay|update)/i,
  /challan[-_.]?(pay|parivahan)/i,
  /\.apk(\?|$)/i,
];

const RISKY_TLDS = new Set(["xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "icu", "buzz"]);

function isRawIpHost(host: string): boolean {
  const clean = host.replace(/^\[|\]$/g, "");
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) return true;
  if (/^[0-9a-f:]+$/i.test(clean) && clean.includes(":")) return true;
  return false;
}

function isOfficialHost(host: string, officialHosts: string[]): boolean {
  return officialHosts.some((oh) => host === oh || host.endsWith(`.${oh}`));
}

async function querySafeBrowsing(urls: string[]): Promise<Set<string>> {
  const apiKey = process.env.SAFE_BROWSING_API_KEY?.trim();
  const matched = new Set<string>();
  if (!apiKey || urls.length === 0) return matched;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          client: { clientId: "scamshield", clientVersion: "1.0.0" },
          threatInfo: {
            threatTypes: [
              "MALWARE",
              "SOCIAL_ENGINEERING",
              "UNWANTED_SOFTWARE",
              "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: urls.slice(0, 10).map((url) => ({ url })),
          },
        }),
      }
    );
    clearTimeout(timer);

    if (!res.ok) return matched;
    const data = (await res.json()) as {
      matches?: Array<{ threat?: { url?: string } }>;
    };
    for (const m of data.matches || []) {
      if (m.threat?.url) matched.add(m.threat.url);
    }
  } catch {
    // Graceful fallback if Safe Browsing is unreachable
  }
  return matched;
}

/**
 * Pure text inspection of URLs & domains — NEVER opens or fetches untrusted user URLs (SSRF-safe).
 */
export async function checkLinks(urls: string[], domains: string[]): Promise<LinkCheckSummary> {
  const safeBrowsingConfigured = Boolean(process.env.SAFE_BROWSING_API_KEY?.trim());
  const sbMatches = safeBrowsingConfigured ? await querySafeBrowsing(urls) : new Set<string>();

  const domainMap = new Map<string, LinkFinding>();

  const ensureDomain = (host: string, url?: string): LinkFinding => {
    const normalized = host.toLowerCase();
    const existing = domainMap.get(normalized);
    if (existing) {
      if (url && !existing.url) existing.url = url;
      return existing;
    }
    const entry: LinkFinding = {
      domain: normalized,
      url,
      isShortener: false,
      isRawIp: false,
      isLookalike: false,
      isKnownThreat: false,
      safeBrowsingMatched: false,
      reasons: [],
    };
    domainMap.set(normalized, entry);
    return entry;
  };

  for (const url of urls) {
    try {
      const parsed = new URL(url);
      const entry = ensureDomain(parsed.hostname, url);
      if (sbMatches.has(url)) {
        entry.safeBrowsingMatched = true;
        entry.isKnownThreat = true;
        entry.reasons.push("Flagged as possibly unsafe by Google Safe Browsing (check can be wrong)");
      }
    } catch {
      // Ignore invalid URL syntax
    }
  }

  for (const dom of domains) {
    ensureDomain(dom);
  }

  for (const finding of domainMap.values()) {
    const host = finding.domain;

    if (SHORTENER_DOMAINS.has(host)) {
      finding.isShortener = true;
      finding.reasons.push(`Shortened link (${host}) hides the real destination website`);
    }

    if (isRawIpHost(host)) {
      finding.isRawIp = true;
      finding.reasons.push(`Uses a raw IP address (${host}) instead of a registered official domain`);
    }

    if (host.startsWith("xn--") || host.includes(".xn--")) {
      finding.isLookalike = true;
      finding.reasons.push(`Uses internationalized punycode characters (${host}) often used for lookalike domains`);
    }

    for (const { brand, officialHosts } of OFFICIAL_BRAND_DOMAINS) {
      if (host.includes(brand) && !isOfficialHost(host, officialHosts)) {
        finding.isLookalike = true;
        finding.reasons.push(
          `Lookalike domain (${host}) imitates '${brand}' — official domains are ${officialHosts.join(", ")}`
        );
        break;
      }
    }

    const tld = host.split(".").pop() || "";
    if (RISKY_TLDS.has(tld)) {
      finding.isLookalike = true;
      finding.reasons.push(`Uses a high-abuse top-level domain (.${tld})`);
    }

    const targetStr = finding.url || host;
    if (KNOWN_THREAT_PATTERNS.some((re) => re.test(targetStr))) {
      finding.isKnownThreat = true;
      finding.reasons.push(`Matches known phishing URL/APK pattern (${host})`);
    }
  }

  const findings = Array.from(domainMap.values());
  return {
    findings,
    hasShortener: findings.some((f) => f.isShortener),
    hasRawIp: findings.some((f) => f.isRawIp),
    hasLookalike: findings.some((f) => f.isLookalike),
    hasKnownThreat: findings.some((f) => f.isKnownThreat),
    safeBrowsingChecked: safeBrowsingConfigured && urls.length > 0,
    safeBrowsingMatched: findings.some((f) => f.safeBrowsingMatched),
  };
}
