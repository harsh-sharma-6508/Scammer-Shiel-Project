import type { MaskingResult } from "../types/scam";

/**
 * Masks sensitive OTPs, PINs, phone numbers, and long account/card numbers locally
 * before sending the message for scam analysis. Preserves URLs and UPI handles
 * so phishing domains and fraudster UPI IDs can still be inspected.
 */
export function maskSensitiveData(rawText: string): MaskingResult {
  let maskedOtpCount = 0;
  let maskedPhoneCount = 0;
  let maskedNumberCount = 0;

  let text = rawText;

  // 1. Mask OTPs / PINs / verification codes near relevant keywords (4 to 8 digits)
  text = text.replace(
    /\b((?:otp|pin|code|passcode|cvv|mpin|verification)\s*(?:is|:|-)?\s*)(\d{4,8})\b/gi,
    (_match, prefix: string) => {
      maskedOtpCount += 1;
      return `${prefix}[OTP_HIDDEN]`;
    }
  );

  // Also mask "123456 is your OTP/verification code"
  text = text.replace(
    /\b(\d{4,8})(\s+is\s+(?:your|the)\s+(?:otp|one[- ]time|verification|pin))/gi,
    (_match, _digits: string, suffix: string) => {
      maskedOtpCount += 1;
      return `[OTP_HIDDEN]${suffix}`;
    }
  );

  // 2. Mask 12-16+ digit card/account/Aadhaar numbers (not inside URLs)
  text = text.replace(
    /(^|[\s,(])(\d{4}[\s-]?\d{4}[\s-]?\d{4}(?:[\s-]?\d{4})?)(?=$|[\s.,)!?])/g,
    (_match, lead: string) => {
      maskedNumberCount += 1;
      return `${lead}[NUMBER_HIDDEN]`;
    }
  );

  // 3. Mask 10-digit Indian mobile numbers (e.g. +91 9876543210 or 9876543210)
  // Leaves already masked patterns like 98XXXXXX12 intact without double-counting,
  // or counts unmasked full numbers.
  text = text.replace(
    /(^|[\s:,(])(\+?91[\s-]?)?([6-9]\d{9})(?=$|[\s.,)!?])/g,
    (_match, lead: string, countryCode: string | undefined, digits: string) => {
      maskedPhoneCount += 1;
      const prefix = countryCode ? countryCode : "";
      return `${lead}${prefix}${digits.slice(0, 2)}XXXXXX${digits.slice(-2)}`;
    }
  );

  return {
    maskedText: text,
    maskedOtpCount,
    maskedPhoneCount,
    maskedNumberCount,
    totalMasked: maskedOtpCount + maskedPhoneCount + maskedNumberCount,
  };
}
