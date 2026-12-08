export interface ExtractedIndicators {
  urls: string[];
  domains: string[];
  upis: string[];
  phones: string[];
}

export interface ServerMaskResult {
  maskedText: string;
  maskedOtpCount: number;
  maskedPhoneCount: number;
  maskedEmailCount: number;
  maskedNumberCount: number;
  totalMasked: number;
  indicators: ExtractedIndicators;
}

const KNOWN_UPI_HANDLES = new Set([
  "okaxis",
  "okhdfcbank",
  "okicici",
  "oksbi",
  "ybl",
  "ibl",
  "axl",
  "paytm",
  "pthdfc",
  "ptsbi",
  "ptaxis",
  "ptyes",
  "upi",
  "apl",
  "abfspay",
  "icici",
  "sbi",
  "hdfcbank",
  "axisbank",
  "kotak",
  "indus",
  "barodampay",
  "fbl",
  "jupiteraxis",
  "sliceaxis",
  "waicici",
  "wahdfcbank",
  "wasbi",
  "waaxis",
  "pingpay",
  "ikwik",
  "naviaxis",
  "superyes",
]);

export function maskDisplayUpi(upi: string): string {
  const [local, bank] = upi.split("@");
  if (!local || !bank) return upi;
  const visible = local.slice(0, Math.min(3, local.length));
  return `${visible}***@${bank}`;
}

export function maskDisplayPhone(phone: string): string {
  const digits = phone.replace(/\D/g, "").slice(-10);
  if (digits.length < 10) return "XX******XX";
  return `${digits.slice(0, 2)}XXXXXX${digits.slice(-2)}`;
}

export function maskAndExtractServer(rawText: string): ServerMaskResult {
  let maskedOtpCount = 0;
  let maskedPhoneCount = 0;
  let maskedEmailCount = 0;
  let maskedNumberCount = 0;

  const urlSet = new Set<string>();
  const domainSet = new Set<string>();
  const upiSet = new Set<string>();
  const phoneSet = new Set<string>();

  // Extract URLs before masking
  const urlMatches = rawText.match(/https?:\/\/[^\s<>"')]+/gi) || [];
  for (const rawUrl of urlMatches) {
    const clean = rawUrl.replace(/[.,;!?)]+$/, "");
    urlSet.add(clean);
    try {
      const parsed = new URL(clean);
      if (parsed.hostname) {
        domainSet.add(parsed.hostname.toLowerCase());
      }
    } catch {
      // Ignore unparseable URL
    }
  }

  // Extract bare domain references like bit.ly/xyz or indpost-track.in/pay
  const bareDomainMatches =
    rawText.match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:\/[^\s<>"')]*)?/gi) || [];
  for (const match of bareDomainMatches) {
    const host = match.split("/")[0]?.toLowerCase() || "";
    if (
      host.includes(".") &&
      !host.includes("@") &&
      !/^\d+\.\d+$/.test(host) &&
      /\.(in|com|org|net|co|ly|gy|gd|xyz|top|tk|ml|click|info|biz|io|me|app|site|online)$/i.test(host)
    ) {
      domainSet.add(host);
    }
  }

  // Distinguish UPI IDs vs email addresses
  const handleMatches = rawText.match(/\b[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9.-]{2,64}\b/g) || [];
  for (const handle of handleMatches) {
    const domainPart = handle.split("@")[1]?.toLowerCase() || "";
    if (KNOWN_UPI_HANDLES.has(domainPart) || !domainPart.includes(".")) {
      upiSet.add(handle.toLowerCase());
    }
  }

  let text = rawText;

  // Mask OTPs / PINs / CVVs / passcodes
  text = text.replace(
    /\b((?:otp|pin|code|passcode|cvv|mpin|verification)\s*(?:is|:|-)?\s*)(\d{4,8})\b/gi,
    (_m, prefix: string) => {
      maskedOtpCount += 1;
      return `${prefix}[OTP_HIDDEN]`;
    }
  );
  text = text.replace(
    /\b(\d{4,8})(\s+is\s+(?:your|the)\s+(?:otp|one[- ]time|verification|pin))/gi,
    (_m, _d: string, suffix: string) => {
      maskedOtpCount += 1;
      return `[OTP_HIDDEN]${suffix}`;
    }
  );

  // Mask 12-16 digit card / Aadhaar / bank account numbers
  text = text.replace(
    /(^|[\s,(])(\d{4}[\s-]?\d{4}[\s-]?\d{4}(?:[\s-]?\d{4})?)(?=$|[\s.,)!?])/g,
    (_m, lead: string) => {
      maskedNumberCount += 1;
      return `${lead}[NUMBER_HIDDEN]`;
    }
  );

  // Mask email addresses (but keep UPI handles like refund-help@okaxis intact for analysis)
  text = text.replace(
    /\b([a-zA-Z0-9._-]{1,64})@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g,
    (full, _user: string, host: string) => {
      const lowerHost = host.toLowerCase();
      if (KNOWN_UPI_HANDLES.has(lowerHost)) return full;
      maskedEmailCount += 1;
      return `[EMAIL_HIDDEN]@${lowerHost}`;
    }
  );

  // Extract & mask 10-digit Indian mobile numbers
  text = text.replace(
    /(^|[\s:,(])(\+?91[\s-]?)?([6-9]\d{9})(?=$|[\s.,)!?])/g,
    (_m, lead: string, countryCode: string | undefined, digits: string) => {
      maskedPhoneCount += 1;
      phoneSet.add(digits);
      const prefix = countryCode ? countryCode : "";
      return `${lead}${prefix}${digits.slice(0, 2)}XXXXXX${digits.slice(-2)}`;
    }
  );

  return {
    maskedText: text,
    maskedOtpCount,
    maskedPhoneCount,
    maskedEmailCount,
    maskedNumberCount,
    totalMasked: maskedOtpCount + maskedPhoneCount + maskedEmailCount + maskedNumberCount,
    indicators: {
      urls: Array.from(urlSet),
      domains: Array.from(domainSet),
      upis: Array.from(upiSet),
      phones: Array.from(phoneSet),
    },
  };
}
