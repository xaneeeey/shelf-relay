import { bearer, verifyToken } from "./auth";
import { sessionSecret } from "./secret";
import type { Env } from "./env";
import { PROTOCOL_VERSION } from "./shelf-room";
import { CHUNK_HASH_RE, DEVICE_ID_RE, error, json, PAIR_CODE_RE, sha256Hex, SHELF_ID_RE } from "./util";

export { PairRoom } from "./pair-room";
export { ShelfRoom } from "./shelf-room";

// Browsers (the web app at shelf.xaney.dev/web) call the relay from another
// origin. Requests carry a bearer token, never cookies, so any origin is fine.
const CORS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, HEAD, PUT, POST, OPTIONS",
  "access-control-allow-headers": "authorization, content-type",
  "access-control-expose-headers": "content-length",
  "access-control-max-age": "86400",
};

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    let res: Response;
    try {
      res = await route(req, env);
    } catch (e) {
      console.error("unhandled", e);
      res = error(500, "internal");
    }
    if (res.status === 101 || res.webSocket) return res;
    const headers = new Headers(res.headers);
    for (const [k, v] of Object.entries(CORS)) headers.set(k, v);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
  },
} satisfies ExportedHandler<Env>;

async function route(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url);
  const parts = url.pathname.split("/").filter(Boolean);
  if (parts[0] !== "v1") return error(404, "not-found");

  // GET /v1/health
  if (parts[1] === "health" && parts.length === 2) {
    return json({ ok: true, protocol: PROTOCOL_VERSION, time: Date.now() });
  }

  // GET /v1/pair/:code/ws?role=host|join
  if (parts[1] === "pair" && parts.length === 4 && parts[3] === "ws") {
    const code = parts[2];
    if (!PAIR_CODE_RE.test(code)) return error(400, "bad-code");
    return env.PAIR_ROOM.get(env.PAIR_ROOM.idFromName(`pair:${code}`)).fetch(req);
  }

  if (parts[1] !== "shelves") return error(404, "not-found");

  // POST /v1/shelves  { shelfId, authPub }
  if (parts.length === 2 && req.method === "POST") {
    const body = await readJson(req);
    if (!body || typeof body.shelfId !== "string" || !SHELF_ID_RE.test(body.shelfId) || typeof body.authPub !== "string") {
      return error(400, "bad-request");
    }
    const res = await room(env, body.shelfId).create(body.shelfId, body.authPub);
    return res.ok ? json({ ok: true }) : error(409, res.error ?? "conflict");
  }

  const shelfId = parts[2];
  if (!shelfId || !SHELF_ID_RE.test(shelfId)) return error(400, "bad-shelf");

  // POST /v1/shelves/:id/session  { deviceId, ts, sig }
  if (parts.length === 4 && parts[3] === "session" && req.method === "POST") {
    const body = await readJson(req);
    if (!body || typeof body.deviceId !== "string" || !DEVICE_ID_RE.test(body.deviceId) || typeof body.sig !== "string") {
      return error(400, "bad-request");
    }
    const res = await room(env, shelfId).session(shelfId, body.deviceId, Number(body.ts), body.sig);
    if (res.error) return error(res.error === "no-shelf" ? 404 : 401, res.error);
    return json({ token: res.token, expiresAt: res.expiresAt });
  }

  // Everything below needs a session.
  const token = bearer(req);
  const session = token ? await verifyToken(await sessionSecret(env), token) : null;
  if (!session || session.shelfId !== shelfId) return error(401, "unauthorized");

  // GET /v1/shelves/:id/ws
  if (parts.length === 4 && parts[3] === "ws") {
    const headers = new Headers(req.headers);
    headers.set("x-device-id", session.deviceId);
    return room(env, shelfId).fetch(new Request(req, { headers }));
  }

  // PUT|GET|HEAD /v1/shelves/:id/chunks/:hash — content-addressed ciphertext chunks.
  if (parts.length === 5 && parts[3] === "chunks") {
    const hash = parts[4];
    if (!CHUNK_HASH_RE.test(hash)) return error(400, "bad-hash");
    // Chunks live in the shelf's own Durable Object storage (no R2 needed).
    const shelf = room(env, shelfId);

    if (req.method === "PUT") {
      const body = await req.arrayBuffer();
      if (body.byteLength > Number(env.MAX_CHUNK_BYTES)) return error(413, "chunk-too-large");
      if ((await sha256Hex(body)) !== hash) return error(400, "hash-mismatch");
      if (!(await shelf.putChunk(hash, body))) return error(507, "shelf-full");
      return json({ ok: true });
    }
    if (req.method === "HEAD") {
      const size = await shelf.chunkSize(hash);
      return new Response(null, { status: size === null ? 404 : 200, headers: size === null ? {} : { "content-length": String(size) } });
    }
    if (req.method === "GET") {
      const body = await shelf.getChunk(hash);
      if (!body) return error(404, "not-found");
      return new Response(body, { headers: { "content-type": "application/octet-stream", "content-length": String(body.byteLength) } });
    }
    return error(405, "method-not-allowed");
  }

  return error(404, "not-found");
}

function room(env: Env, shelfId: string) {
  return env.SHELF_ROOM.get(env.SHELF_ROOM.idFromName(shelfId));
}

async function readJson(req: Request): Promise<any> {
  try {
    return await req.json();
  } catch {
    return null;
  }
}
