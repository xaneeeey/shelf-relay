import { runDurableObjectAlarm, runInDurableObject, SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { sessionMessage } from "../src/auth";
import type { ShelfRoom } from "../src/shelf-room";
import { b64urlEncode, hex, sha256Hex, utf8 } from "../src/util";

const BASE = "https://shelf.test";

function randomHex(bytes: number) {
  return hex(crypto.getRandomValues(new Uint8Array(bytes)));
}

async function newShelf() {
  const shelfId = randomHex(16);
  const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const authPub = b64urlEncode((await crypto.subtle.exportKey("raw", keys.publicKey)) as ArrayBuffer);
  const res = await SELF.fetch(`${BASE}/v1/shelves`, { method: "POST", body: JSON.stringify({ shelfId, authPub }) });
  expect(res.status).toBe(200);
  return { shelfId, keys };
}

async function session(shelf: { shelfId: string; keys: CryptoKeyPair }, deviceId = randomHex(16)) {
  const ts = Date.now();
  const sig = b64urlEncode(await crypto.subtle.sign("Ed25519", shelf.keys.privateKey, utf8(sessionMessage(shelf.shelfId, deviceId, ts))));
  const res = await SELF.fetch(`${BASE}/v1/shelves/${shelf.shelfId}/session`, {
    method: "POST",
    body: JSON.stringify({ deviceId, ts, sig }),
  });
  expect(res.status).toBe(200);
  const { token } = (await res.json()) as { token: string };
  return { deviceId, token };
}

/** A connected test client that buffers incoming messages. */
async function connect(shelfId: string, token: string) {
  const res = await SELF.fetch(`${BASE}/v1/shelves/${shelfId}/ws`, {
    headers: { upgrade: "websocket", authorization: `Bearer ${token}` },
  });
  expect(res.status).toBe(101);
  const ws = res.webSocket!;
  ws.accept();
  const inbox: any[] = [];
  const waiters: Array<() => void> = [];
  ws.addEventListener("message", (e) => {
    inbox.push(JSON.parse(e.data as string));
    waiters.splice(0).forEach((w) => w());
  });
  const next = async (pred: (m: any) => boolean, timeoutMs = 2000): Promise<any> => {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const i = inbox.findIndex(pred);
      if (i >= 0) return inbox.splice(i, 1)[0];
      if (Date.now() > deadline) throw new Error(`timed out; inbox: ${JSON.stringify(inbox)}`);
      await new Promise<void>((r) => {
        waiters.push(r);
        setTimeout(r, 50);
      });
    }
  };
  const send = (m: unknown) => ws.send(JSON.stringify(m));
  return { ws, send, next };
}

describe("shelf server", () => {
  it("reports health", async () => {
    const res = await SELF.fetch(`${BASE}/v1/health`);
    expect(await res.json()).toMatchObject({ ok: true, protocol: 1 });
  });

  it("lets browsers call it (CORS), including preflights", async () => {
    const pre = await SELF.fetch(`${BASE}/v1/shelves`, { method: "OPTIONS", headers: { origin: "https://shelf.xaney.dev", "access-control-request-method": "POST" } });
    expect(pre.status).toBe(204);
    expect(pre.headers.get("access-control-allow-origin")).toBe("*");
    expect(pre.headers.get("access-control-allow-headers")).toContain("authorization");
    const res = await SELF.fetch(`${BASE}/v1/health`);
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
    const missing = await SELF.fetch(`${BASE}/v1/nope`);
    expect(missing.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("makes and keeps its own token key when SESSION_SECRET is unset", async () => {
    const room = env.SHELF_ROOM.get(env.SHELF_ROOM.idFromName("__relay_config"));
    const first = await room.relaySecret();
    expect(first.length).toBeGreaterThan(30);
    expect(await room.relaySecret()).toBe(first);
  });

  it("rejects a session signed with the wrong key", async () => {
    const shelf = await newShelf();
    const other = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const deviceId = randomHex(16);
    const ts = Date.now();
    const sig = b64urlEncode(await crypto.subtle.sign("Ed25519", other.privateKey, utf8(sessionMessage(shelf.shelfId, deviceId, ts))));
    const res = await SELF.fetch(`${BASE}/v1/shelves/${shelf.shelfId}/session`, {
      method: "POST",
      body: JSON.stringify({ deviceId, ts, sig }),
    });
    expect(res.status).toBe(401);
  });

  it("refuses to re-register a shelf with a different key", async () => {
    const shelf = await newShelf();
    const res = await SELF.fetch(`${BASE}/v1/shelves`, {
      method: "POST",
      body: JSON.stringify({ shelfId: shelf.shelfId, authPub: "AAAA" }),
    });
    expect(res.status).toBe(409);
  });

  it("syncs add, remove, restore and pin between two devices", async () => {
    const shelf = await newShelf();
    const a = await connect(shelf.shelfId, (await session(shelf)).token);
    const bSession = await session(shelf);
    const b = await connect(shelf.shelfId, bSession.token);

    a.send({ t: "hello", protocol: 1, caps: ["shelf.v1"], since: 0 });
    await a.next((m) => m.t === "welcome");
    b.send({ t: "hello", protocol: 1, caps: ["shelf.v1"], since: 0 });
    const welcome = await b.next((m) => m.t === "welcome");
    expect(welcome.items).toEqual([]);
    expect(welcome.devices.length).toBe(2);

    a.send({ t: "add", req: 1, id: "item-1", enc: "ciphertext", chunks: [], blobBytes: 0 });
    expect(await a.next((m) => m.t === "ack" && m.req === 1)).toMatchObject({ ok: true });
    const added = await b.next((m) => m.t === "item");
    expect(added.item).toMatchObject({ id: "item-1", enc: "ciphertext", removed: false, pinned: false });
    expect(added.item.expiresAt).toBeGreaterThan(Date.now());

    b.send({ t: "remove", req: 2, id: "item-1" });
    await b.next((m) => m.t === "ack" && m.req === 2);
    expect((await a.next((m) => m.t === "item" && m.item.removed)).item).toMatchObject({ reason: "removed", restorable: true });

    a.send({ t: "restore", req: 3, id: "item-1" });
    await a.next((m) => m.t === "ack" && m.req === 3 && m.ok);
    expect((await b.next((m) => m.t === "item" && m.item.id === "item-1" && !m.item.removed)).item.removed).toBe(false);

    a.send({ t: "pin", req: 4, id: "item-1", pinned: true });
    await a.next((m) => m.t === "ack" && m.req === 4 && m.ok);
    expect((await b.next((m) => m.t === "item" && m.item.pinned)).item.expiresAt).toBeNull();

    // A device reconnecting with its last seq only gets what it missed.
    const c = await connect(shelf.shelfId, bSession.token);
    c.send({ t: "hello", protocol: 1, caps: [], since: added.seq });
    const resumed = await c.next((m) => m.t === "welcome");
    expect(resumed.reset).toBe(false);
    expect(resumed.items.map((i: any) => i.id)).toEqual(["item-1"]);
  });

  it("syncs records (tasks) and keeps them past item expiry", async () => {
    const shelf = await newShelf();
    const sa = await session(shelf);
    const a = await connect(shelf.shelfId, sa.token);
    const b = await connect(shelf.shelfId, (await session(shelf)).token);
    a.send({ t: "hello", protocol: 1, caps: [], since: 0 });
    b.send({ t: "hello", protocol: 1, caps: [], since: 0 });
    expect((await b.next((m) => m.t === "welcome")).records).toEqual([]);

    a.send({ t: "rec-put", req: 1, c: "tasks", id: "t1", enc: "v1" });
    expect(await a.next((m) => m.t === "ack" && m.req === 1)).toMatchObject({ ok: true });
    expect((await b.next((m) => m.t === "record")).record).toMatchObject({ c: "tasks", id: "t1", enc: "v1", deleted: false });

    b.send({ t: "rec-put", req: 2, c: "tasks", id: "t1", enc: "v2" });
    expect((await a.next((m) => m.t === "record" && m.record.enc === "v2")).record.id).toBe("t1");

    a.send({ t: "rec-del", req: 3, c: "tasks", id: "t1" });
    expect((await b.next((m) => m.t === "record" && m.record.deleted)).record).toMatchObject({ enc: "" });

    a.send({ t: "rec-put", req: 4, c: "Bad Name", id: "x", enc: "e" });
    expect(await a.next((m) => m.t === "ack" && m.req === 4)).toMatchObject({ ok: false, error: "bad-collection" });

    // A fresh device sees the tombstone so it can drop its own copy.
    const c = await connect(shelf.shelfId, sa.token);
    c.send({ t: "hello", protocol: 1, caps: [], since: 0 });
    expect((await c.next((m) => m.t === "welcome")).records).toMatchObject([{ id: "t1", deleted: true }]);
  });

  it("resolves task conflicts by device time, capped at the relay's clock", async () => {
    const shelf = await newShelf();
    const sa = await session(shelf);
    const a = await connect(shelf.shelfId, sa.token);
    a.send({ t: "hello", protocol: 1, caps: [], since: 0 });
    await a.next((m) => m.t === "welcome");

    // A clock a day ahead counts as now, so a later edit still wins.
    a.send({ t: "rec-put", req: 1, c: "tasks", id: "t1", enc: "fast", at: Date.now() + 86_400_000 });
    await a.next((m) => m.t === "record" && m.record.enc === "fast");
    a.send({ t: "rec-put", req: 2, c: "tasks", id: "t1", enc: "later", at: Date.now() + 10 });
    expect((await a.next((m) => m.t === "record" && m.record.enc === "later")).record.deleted).toBe(false);

    // A delete older than the last edit loses, and the sender hears what stands.
    a.send({ t: "rec-del", req: 3, c: "tasks", id: "t1", at: Date.now() - 60_000 });
    await a.next((m) => m.t === "ack" && m.req === 3);
    expect((await a.next((m) => m.t === "record" && m.record.id === "t1")).record).toMatchObject({ deleted: false, enc: "later" });
  });

  it("relays signals only to the addressed device", async () => {
    const shelf = await newShelf();
    const sa = await session(shelf);
    const sb = await session(shelf);
    const a = await connect(shelf.shelfId, sa.token);
    const b = await connect(shelf.shelfId, sb.token);
    a.send({ t: "hello", protocol: 1, caps: [], since: 0 });
    b.send({ t: "hello", protocol: 1, caps: [], since: 0 });
    await b.next((m) => m.t === "welcome");

    a.send({ t: "signal", req: 1, to: sb.deviceId, payload: "hi" });
    expect(await b.next((m) => m.t === "signal")).toMatchObject({ from: sa.deviceId, payload: "hi" });
    a.send({ t: "signal", req: 2, to: randomHex(16), payload: "hi" });
    expect(await a.next((m) => m.t === "ack" && m.req === 2)).toMatchObject({ ok: false, error: "offline" });
  });

  it("answers unknown message types without dropping the connection", async () => {
    const shelf = await newShelf();
    const a = await connect(shelf.shelfId, (await session(shelf)).token);
    a.send({ t: "mirror-start", req: 9 });
    expect(await a.next((m) => m.t === "ack" && m.req === 9)).toMatchObject({ ok: false, error: "unsupported" });
    a.send({ t: "ping", req: 10 });
    await a.next((m) => m.t === "pong");
  });

  it("stores content-addressed chunks and checks their hash", async () => {
    const shelf = await newShelf();
    const { token } = await session(shelf);
    const body = crypto.getRandomValues(new Uint8Array(1024));
    const hash = await sha256Hex(body);
    const url = `${BASE}/v1/shelves/${shelf.shelfId}/chunks/${hash}`;
    const auth = { authorization: `Bearer ${token}` };

    expect((await SELF.fetch(url, { method: "PUT", body })).status).toBe(401);
    expect((await SELF.fetch(url, { method: "PUT", body: new Uint8Array(8), headers: auth })).status).toBe(400);
    expect((await SELF.fetch(url, { method: "PUT", body, headers: auth })).status).toBe(200);
    expect((await SELF.fetch(url, { method: "HEAD", headers: auth })).status).toBe(200);
    const got = new Uint8Array(await (await SELF.fetch(url, { headers: auth })).arrayBuffer());
    expect(got).toEqual(body);
  });

  it("expires items and deletes their blobs", async () => {
    const shelf = await newShelf();
    const { token } = await session(shelf);
    const body = crypto.getRandomValues(new Uint8Array(64));
    const hash = await sha256Hex(body);
    await SELF.fetch(`${BASE}/v1/shelves/${shelf.shelfId}/chunks/${hash}`, {
      method: "PUT",
      body,
      headers: { authorization: `Bearer ${token}` },
    });

    const a = await connect(shelf.shelfId, token);
    a.send({ t: "hello", protocol: 1, caps: [], since: 0 });
    await a.next((m) => m.t === "welcome");
    a.send({ t: "add", req: 1, id: "old", enc: "x", chunks: [hash], blobBytes: 64 });
    await a.next((m) => m.t === "ack" && m.req === 1);
    a.send({ t: "add", req: 2, id: "keep", enc: "y", chunks: [], blobBytes: 0, pinned: true });
    await a.next((m) => m.t === "ack" && m.req === 2);

    const stub = env.SHELF_ROOM.get(env.SHELF_ROOM.idFromName(shelf.shelfId)) as DurableObjectStub<ShelfRoom>;
    await runInDurableObject(stub, (_instance, state) => {
      state.storage.sql.exec("UPDATE items SET expires_at = 0");
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    const expired = await a.next((m) => m.t === "item" && m.item.id === "old" && m.item.removed);
    expect(expired.item).toMatchObject({ reason: "expired", restorable: false });
    expect(await stub.chunkSize(hash)).toBeNull();

    // Pinned items ignore expiry.
    const c = await connect(shelf.shelfId, token);
    c.send({ t: "hello", protocol: 1, caps: [], since: 0 });
    const w = await c.next((m) => m.t === "welcome");
    expect(w.items.find((i: any) => i.id === "keep").removed).toBe(false);
  });

  it("rejects items over the size limit", async () => {
    const shelf = await newShelf();
    const a = await connect(shelf.shelfId, (await session(shelf)).token);
    a.send({ t: "add", req: 1, id: "huge", enc: "x", chunks: [], blobBytes: 100 * 1024 * 1024 + 1 });
    expect(await a.next((m) => m.t === "ack" && m.req === 1)).toMatchObject({ ok: false, error: "too-large" });
  });

  it("stops a shelf before it outgrows its storage", async () => {
    const shelf = await newShelf();
    const { token } = await session(shelf);
    const a = await connect(shelf.shelfId, token);
    // Nine 100 MB files fill the 900 MB allowance; a tenth doesn't fit.
    for (let i = 1; i <= 10; i++) a.send({ t: "add", req: i, id: `f${i}`, enc: "x", chunks: [], blobBytes: 100 * 1024 * 1024 });
    expect(await a.next((m) => m.t === "ack" && m.req === 9)).toMatchObject({ ok: true });
    expect(await a.next((m) => m.t === "ack" && m.req === 10)).toMatchObject({ ok: false, error: "shelf-full" });

    // Uploads stop too, whatever the items say.
    const stub = env.SHELF_ROOM.get(env.SHELF_ROOM.idFromName(shelf.shelfId)) as DurableObjectStub<ShelfRoom>;
    await runInDurableObject(stub, (_instance, state) => {
      state.storage.sql.exec("INSERT INTO chunks (hash, size, created_at) VALUES ('full', ?, ?)", 900 * 1024 * 1024, Date.now());
    });
    const body = crypto.getRandomValues(new Uint8Array(1024));
    const url = `${BASE}/v1/shelves/${shelf.shelfId}/chunks/${await sha256Hex(body)}`;
    expect((await SELF.fetch(url, { method: "PUT", body, headers: { authorization: `Bearer ${token}` } })).status).toBe(507);
  });

  it("relays a pairing handshake between host and joiner", async () => {
    const code = String(100000 + Math.floor(Math.random() * 899999));
    const open = async (role: string) => {
      const res = await SELF.fetch(`${BASE}/v1/pair/${code}/ws?role=${role}`, { headers: { upgrade: "websocket" } });
      return res;
    };
    expect((await open("join")).status).toBe(404);
    const hostRes = await open("host");
    expect(hostRes.status).toBe(101);
    expect((await open("host")).status).toBe(409);
    const host = hostRes.webSocket!;
    host.accept();
    const hostMsgs: string[] = [];
    host.addEventListener("message", (e) => {
      hostMsgs.push(e.data as string);
    });

    const joinRes = await open("join");
    const join = joinRes.webSocket!;
    join.accept();
    const joinMsgs: string[] = [];
    join.addEventListener("message", (e) => {
      joinMsgs.push(e.data as string);
    });

    join.send("spake-from-join");
    host.send("spake-from-host");
    await new Promise((r) => setTimeout(r, 200));
    expect(hostMsgs).toContain("spake-from-join");
    expect(hostMsgs.some((m) => m.includes("peer-joined"))).toBe(true);
    expect(joinMsgs).toEqual(["spake-from-host"]);
  });
});
