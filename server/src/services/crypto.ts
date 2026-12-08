import crypto from "node:crypto";

const ephemeralSessionSecret = crypto.randomBytes(32).toString("hex");
const ephemeralHmacSecret = crypto.randomBytes(32).toString("hex");

export function getSessionSecret(): string {
  return process.env.SESSION_SECRET || ephemeralSessionSecret;
}

export function getHmacSecret(): string {
  return process.env.HMAC_SECRET || ephemeralHmacSecret;
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(16).toString("hex");
  const derivedKey = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, key) => {
      if (err) reject(err);
      else resolve(key);
    });
  });
  return `${salt}:${derivedKey.toString("hex")}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split(":");
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const expectedBuf = Buffer.from(keyHex, "hex");
  const derivedBuf = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, key) => {
      if (err) reject(err);
      else resolve(key);
    });
  });
  if (expectedBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, derivedBuf);
}

export function hashToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

export function generateOpaqueToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("hex");
}

export function hmacIndicator(type: string, normalizedValue: string): string {
  return crypto
    .createHmac("sha256", getHmacSecret())
    .update(`${type}:${normalizedValue.toLowerCase().trim()}`)
    .digest("hex");
}

export function hashIpForLog(ip: string): string {
  return crypto
    .createHmac("sha256", getHmacSecret())
    .update(`ip:${ip}`)
    .digest("hex")
    .slice(0, 16);
}

export function signCookieValue(value: string): string {
  const sig = crypto
    .createHmac("sha256", getSessionSecret())
    .update(value)
    .digest("base64url");
  return `${value}.${sig}`;
}

export function verifySignedCookieValue(signed: string | undefined): string | null {
  if (!signed) return null;
  const dotIdx = signed.lastIndexOf(".");
  if (dotIdx <= 0) return null;
  const value = signed.slice(0, dotIdx);
  const providedSig = signed.slice(dotIdx + 1);
  const expectedSig = crypto
    .createHmac("sha256", getSessionSecret())
    .update(value)
    .digest("base64url");
  const a = Buffer.from(providedSig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length) return null;
  return crypto.timingSafeEqual(a, b) ? value : null;
}

export function safeTimingEqual(aStr: string, bStr: string): boolean {
  const a = Buffer.from(aStr);
  const b = Buffer.from(bStr);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
