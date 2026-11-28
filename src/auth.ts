import { b64urlDecode, b64urlEncode, timingSafeEqual, utf8 } from "./util";

/** How far a session request's timestamp may drift from server time. */
export const SESSION_SKEW_MS = 5 * 60 * 1000;
/** Lifetime of an issued session token. Clients re-authenticate on expiry. */
export const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

/**
 * The message a device signs with the shelf auth key to open a session.
 * Must match `core/src/protocol.rs::session_message`.
 */
export function sessionMessage(shelfId: string, deviceId: string, ts: number): string {
  return `shelf-session-v1|${shelfId}|${deviceId}|${ts}`;
}

export async function verifyEd25519(pubB64: string, message: string, sigB64: string): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey("raw", b64urlDecode(pubB64), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, b64urlDecode(sigB64), utf8(message));
  } catch {
    return false;
  }
}

async function hmac(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", utf8(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64urlEncode(await crypto.subtle.sign("HMAC", key, utf8(data)));
}

/** Token format: `v1.<shelfId>.<deviceId>.<expiresAtMs>.<hmac>`. */
export async function issueToken(secret: string, shelfId: string, deviceId: string, now = Date.now()): Promise<{ token: string; expiresAt: number }> {
  const expiresAt = now + SESSION_TTL_MS;
  const body = `v1.${shelfId}.${deviceId}.${expiresAt}`;
  return { token: `${body}.${await hmac(secret, body)}`, expiresAt };
}

export async function verifyToken(secret: string, token: string, now = Date.now()): Promise<{ shelfId: string; deviceId: string } | null> {
  const parts = token.split(".");
  if (parts.length !== 5 || parts[0] !== "v1") return null;
  const [, shelfId, deviceId, exp, mac] = parts;
  const expiresAt = Number(exp);
  if (!Number.isFinite(expiresAt) || expiresAt < now) return null;
  const expected = await hmac(secret, `v1.${shelfId}.${deviceId}.${exp}`);
  if (!timingSafeEqual(expected, mac)) return null;
  return { shelfId, deviceId };
}

export function bearer(req: Request): string | null {
  const h = req.headers.get("authorization");
  if (h?.startsWith("Bearer ")) return h.slice(7);
  return new URL(req.url).searchParams.get("token");
}
