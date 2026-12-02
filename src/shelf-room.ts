import { DurableObject } from "cloudflare:workers";
import { issueToken, SESSION_SKEW_MS, sessionMessage, verifyEd25519 } from "./auth";
import type { Env } from "./env";
import { sessionSecret } from "./secret";
import { b64urlEncode, CHUNK_HASH_RE, DEVICE_ID_RE, ITEM_ID_RE } from "./util";

/**
 * Wire protocol version. Bump on breaking changes; clients and server negotiate
 * features through `caps` instead of version checks wherever possible.
 */
export const PROTOCOL_VERSION = 1;

/** Tombstones are kept this long so offline devices learn about removals. */
const TOMBSTONE_MS = 25 * 60 * 60 * 1000;
/** Kept under Cloudflare's 32 MiB WebSocket message: the welcome lists them all (~65 KB per photo). */
const MAX_LIVE_ITEMS = 300;
const MAX_ENC_BYTES = 256 * 1024;
const MAX_SIGNAL_BYTES = 64 * 1024;
const MAX_PRESENCE_BYTES = 16 * 1024;
const CHUNK_PLAINTEXT_BYTES = 4 * 1024 * 1024;
/** Deleted records (tasks, ...) are remembered this long for offline devices. */
const RECORD_TOMBSTONE_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_RECORDS = 5000;
const MAX_RECORD_BYTES = 64 * 1024;
const COLLECTION_RE = /^[a-z][a-z0-9.-]{0,31}$/;
const CHUNK_PART_BYTES = 1024 * 1024;
/** Uploaded chunks no item refers to are dropped after this long. */
const ORPHAN_CHUNK_MS = 48 * 60 * 60 * 1000;

type Attachment = { deviceId: string };

type ItemRecord = {
  id: string;
  seq: number;
  created_at: number;
  expires_at: number | null;
  pinned: number;
  removed_at: number | null;
  reason: string | null;
  blobs_deleted: number;
  origin: string;
  blob_bytes: number;
  chunks: string;
  enc: string;
};

/**
 * A generic encrypted document in a named collection ("tasks" now; notes,
 * handoff state and so on later). Unlike shelf items these don't expire.
 */
type RecordRow = {
  collection: string;
  id: string;
  seq: number;
  updated_at: number;
  deleted: number;
  enc: string;
};

type DeviceRecord = {
  id: string;
  last_seen: number;
  protocol: number;
  caps: string;
  enc: string | null;
};

/** One shelf: its members' live connections, item metadata and blob lifecycle. */
export class ShelfRoom extends DurableObject<Env> {
  private sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS items (
        id TEXT PRIMARY KEY,
        seq INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER,
        pinned INTEGER NOT NULL DEFAULT 0,
        removed_at INTEGER,
        reason TEXT,
        blobs_deleted INTEGER NOT NULL DEFAULT 0,
        origin TEXT NOT NULL,
        blob_bytes INTEGER NOT NULL,
        chunks TEXT NOT NULL,
        enc TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS items_seq ON items(seq);
      CREATE TABLE IF NOT EXISTS records (
        collection TEXT NOT NULL,
        id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        deleted INTEGER NOT NULL DEFAULT 0,
        enc TEXT NOT NULL,
        PRIMARY KEY (collection, id)
      );
      CREATE INDEX IF NOT EXISTS records_seq ON records(seq);
      -- Encrypted file chunks. SQLite caps a value at 2 MB, so each chunk is
      -- stored in parts.
      -- Removals that arrived before the item's add (both made offline).
      CREATE TABLE IF NOT EXISTS early_removals (id TEXT PRIMARY KEY, at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS chunks (hash TEXT PRIMARY KEY, size INTEGER NOT NULL, created_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS chunk_parts (hash TEXT NOT NULL, part INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (hash, part));
      CREATE TABLE IF NOT EXISTS devices (
        id TEXT PRIMARY KEY,
        last_seen INTEGER NOT NULL,
        protocol INTEGER NOT NULL,
        caps TEXT NOT NULL,
        enc TEXT
      );
    `);
    // Added after the first deploy: when the edit was made on the device, so
    // offline edits merge by "newest change wins" rather than arrival order.
    try {
      this.sql.exec("ALTER TABLE records ADD COLUMN client_at INTEGER NOT NULL DEFAULT 0");
    } catch {
      // Column already exists.
    }
  }

  // ---- config -------------------------------------------------------------

  private get ttlMs() {
    return Number(this.env.ITEM_TTL_SECONDS ?? "86400") * 1000;
  }
  private get graceMs() {
    return Number(this.env.UNDO_GRACE_SECONDS ?? "60") * 1000;
  }
  private get maxItemBytes() {
    return Number(this.env.MAX_ITEM_BYTES ?? String(100 * 1024 * 1024));
  }
  private get maxShelfBytes() {
    return Number(this.env.MAX_SHELF_BYTES ?? String(900 * 1024 * 1024));
  }

  // ---- meta helpers -------------------------------------------------------

  private getMeta(k: string): string | null {
    const row = this.sql.exec<{ v: string }>("SELECT v FROM meta WHERE k = ?", k).toArray()[0];
    return row?.v ?? null;
  }
  private setMeta(k: string, v: string) {
    this.sql.exec("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", k, v);
  }
  private nextSeq(): number {
    const seq = Number(this.getMeta("seq") ?? "0") + 1;
    this.setMeta("seq", String(seq));
    return seq;
  }

  // ---- RPC: shelf creation and sessions -----------------------------------

  /** Registers the shelf's auth public key. Idempotent for the same key. */
  async create(shelfId: string, authPub: string): Promise<{ ok: boolean; error?: string }> {
    const existing = this.getMeta("auth_pub");
    if (existing && existing !== authPub) return { ok: false, error: "exists" };
    if (!existing) {
      this.setMeta("auth_pub", authPub);
      this.setMeta("shelf_id", shelfId);
      this.setMeta("seq", "0");
      this.setMeta("purged_seq", "0");
    }
    return { ok: true };
  }

  /** Verifies proof of the shelf key and issues a session token. */
  async session(shelfId: string, deviceId: string, ts: number, sig: string): Promise<{ token?: string; expiresAt?: number; error?: string }> {
    const authPub = this.getMeta("auth_pub");
    if (!authPub) return { error: "no-shelf" };
    if (!DEVICE_ID_RE.test(deviceId)) return { error: "bad-device" };
    if (Math.abs(Date.now() - ts) > SESSION_SKEW_MS) return { error: "clock-skew" };
    if (!(await verifyEd25519(authPub, sessionMessage(shelfId, deviceId, ts), sig))) return { error: "bad-signature" };
    return issueToken(await sessionSecret(this.env), shelfId, deviceId);
  }

  /** The relay's own token key, kept by one well-known room (see secret.ts). */
  async relaySecret(): Promise<string> {
    let secret = this.getMeta("relay_secret");
    if (!secret) {
      secret = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
      this.setMeta("relay_secret", secret);
    }
    return secret;
  }

  // ---- WebSocket ------------------------------------------------------------

  async fetch(req: Request): Promise<Response> {
    if (req.headers.get("upgrade")?.toLowerCase() !== "websocket") return new Response("expected websocket", { status: 426 });
    if (!this.getMeta("auth_pub")) return new Response("no shelf", { status: 404 });
    const deviceId = req.headers.get("x-device-id");
    if (!deviceId || !DEVICE_ID_RE.test(deviceId)) return new Response("bad device", { status: 400 });

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server, [deviceId]);
    server.serializeAttachment({ deviceId } satisfies Attachment);
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws: WebSocket, raw: string | ArrayBuffer) {
    const { deviceId } = ws.deserializeAttachment() as Attachment;
    let msg: any;
    try {
      msg = JSON.parse(typeof raw === "string" ? raw : new TextDecoder().decode(raw));
    } catch {
      return this.send(ws, { t: "error", code: "bad-json" });
    }
    const req = typeof msg?.req === "number" || typeof msg?.req === "string" ? msg.req : undefined;
    const ack = (error?: string, extra?: object) => {
      if (req !== undefined) this.send(ws, { t: "ack", req, ok: !error, ...(error ? { error } : {}), ...extra });
    };

    switch (msg?.t) {
      case "hello":
        return this.onHello(ws, deviceId, msg);
      case "presence":
        return ack(this.onPresence(deviceId, msg));
      case "add":
        return ack(this.onAdd(deviceId, msg));
      case "remove":
        return ack(this.onRemove(msg));
      case "restore":
        return ack(this.onRestore(msg));
      case "pin":
        return ack(this.onPin(msg));
      case "rec-put":
        return ack(this.onRecordPut(msg));
      case "rec-del":
        return ack(this.onRecordDelete(msg));
      case "signal":
        return ack(this.onSignal(deviceId, msg));
      case "ping":
        return this.send(ws, { t: "pong", now: Date.now(), ...(req !== undefined ? { req } : {}) });
      default:
        // Unknown message types are rejected, never fatal: newer clients may
        // try features this server does not have yet.
        return ack("unsupported");
    }
  }

  async webSocketClose(ws: WebSocket) {
    this.onDisconnect(ws);
  }

  async webSocketError(ws: WebSocket) {
    this.onDisconnect(ws);
  }

  private onDisconnect(ws: WebSocket) {
    const { deviceId } = ws.deserializeAttachment() as Attachment;
    this.sql.exec("UPDATE devices SET last_seen = ? WHERE id = ?", Date.now(), deviceId);
    try {
      ws.close(1000, "bye");
    } catch {}
    this.broadcastDevices(ws);
  }

  // ---- message handlers ---------------------------------------------------

  private onHello(ws: WebSocket, deviceId: string, msg: any) {
    const protocol = Number(msg.protocol) || 1;
    const caps = Array.isArray(msg.caps) ? msg.caps.filter((c: unknown) => typeof c === "string").slice(0, 64) : [];
    const enc = typeof msg.enc === "string" && msg.enc.length <= MAX_PRESENCE_BYTES ? msg.enc : null;
    this.sql.exec(
      `INSERT INTO devices (id, last_seen, protocol, caps, enc) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen, protocol = excluded.protocol,
         caps = excluded.caps, enc = COALESCE(excluded.enc, devices.enc)`,
      deviceId, Date.now(), protocol, JSON.stringify(caps), enc,
    );

    const seq = Number(this.getMeta("seq") ?? "0");
    const purged = Number(this.getMeta("purged_seq") ?? "0");
    const since = Number(msg.since) || 0;
    const reset = since < purged || since > seq || since === 0;
    const rows = reset
      ? this.sql.exec<ItemRecord>("SELECT * FROM items ORDER BY seq").toArray()
      : this.sql.exec<ItemRecord>("SELECT * FROM items WHERE seq > ? ORDER BY seq", since).toArray();
    const records = reset
      ? this.sql.exec<RecordRow>("SELECT * FROM records ORDER BY seq").toArray()
      : this.sql.exec<RecordRow>("SELECT * FROM records WHERE seq > ? ORDER BY seq", since).toArray();

    this.send(ws, {
      t: "welcome",
      protocol: PROTOCOL_VERSION,
      seq,
      reset,
      now: Date.now(),
      items: rows.map(toWire),
      records: records.map(recordWire),
      devices: this.deviceList(),
    });
    this.broadcastDevices();
  }

  private onPresence(deviceId: string, msg: any): string | undefined {
    if (typeof msg.enc !== "string" || msg.enc.length > MAX_PRESENCE_BYTES) return "bad-presence";
    this.sql.exec("UPDATE devices SET enc = ?, last_seen = ? WHERE id = ?", msg.enc, Date.now(), deviceId);
    this.broadcastDevices();
  }

  private onAdd(deviceId: string, msg: any): string | undefined {
    const { id, enc } = msg;
    if (typeof id !== "string" || !ITEM_ID_RE.test(id)) return "bad-id";
    if (typeof enc !== "string" || enc.length > MAX_ENC_BYTES) return "bad-enc";
    const chunks: unknown = msg.chunks ?? [];
    if (!Array.isArray(chunks) || !chunks.every((c) => typeof c === "string" && CHUNK_HASH_RE.test(c))) return "bad-chunks";
    const blobBytes = Number(msg.blobBytes ?? 0);
    if (!Number.isFinite(blobBytes) || blobBytes < 0 || blobBytes > this.maxItemBytes) return "too-large";
    if (chunks.length > Math.ceil(this.maxItemBytes / CHUNK_PLAINTEXT_BYTES) + 1) return "too-large";

    const existing = this.sql.exec<ItemRecord>("SELECT * FROM items WHERE id = ?", id).toArray()[0];
    if (existing) {
      // Idempotent retry: re-announce what we have.
      this.broadcastItem(existing);
      return;
    }
    const live = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM items WHERE removed_at IS NULL").one().n;
    if (live >= MAX_LIVE_ITEMS) return "shelf-full";
    // Removed items count until their Undo window ends and their files go.
    const held = this.sql.exec<{ n: number }>("SELECT COALESCE(SUM(blob_bytes), 0) AS n FROM items WHERE blobs_deleted = 0").one().n;
    if (held + blobBytes > this.maxShelfBytes) return "shelf-full";

    const now = Date.now();
    const pinned = msg.pinned ? 1 : 0;
    this.sql.exec(
      `INSERT INTO items (id, seq, created_at, expires_at, pinned, origin, blob_bytes, chunks, enc)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, this.nextSeq(), now, now + this.ttlMs, pinned, deviceId, blobBytes, JSON.stringify(chunks), enc,
    );
    if (this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM early_removals WHERE id = ?", id).one().n > 0) {
      this.sql.exec("DELETE FROM early_removals WHERE id = ?", id);
      this.sql.exec("UPDATE items SET removed_at = ?, reason = 'removed', seq = ? WHERE id = ?", Date.now(), this.nextSeq(), id);
    }
    this.broadcastItem(this.item(id)!);
    this.scheduleAlarm();
  }

  private onRemove(msg: any): string | undefined {
    if (typeof msg.id !== "string" || !ITEM_ID_RE.test(msg.id)) return "bad-id";
    const item = this.item(msg.id);
    if (!item) {
      // Removed on a device that saw the item over Wi-Fi before its add reached
      // us: apply it when the add arrives.
      this.sql.exec("INSERT OR REPLACE INTO early_removals (id, at) VALUES (?, ?)", msg.id, Date.now());
      return;
    }
    if (item.removed_at !== null) return; // already gone, nothing to do
    this.sql.exec("UPDATE items SET removed_at = ?, reason = 'removed', seq = ? WHERE id = ?", Date.now(), this.nextSeq(), item.id);
    this.broadcastItem(this.item(item.id)!);
    this.scheduleAlarm();
  }

  private onRestore(msg: any): string | undefined {
    const item = typeof msg.id === "string" ? this.item(msg.id) : undefined;
    if (!item) return "not-found";
    if (item.removed_at === null) return;
    if (item.reason !== "removed" || item.blobs_deleted) return "too-late";
    const now = Date.now();
    // An item that would have expired while removed gets a short reprieve.
    const expiresAt = Math.max(item.expires_at ?? 0, now + 5 * 60 * 1000);
    this.sql.exec("UPDATE items SET removed_at = NULL, reason = NULL, expires_at = ?, seq = ? WHERE id = ?", expiresAt, this.nextSeq(), item.id);
    this.broadcastItem(this.item(item.id)!);
    this.scheduleAlarm();
  }

  private onPin(msg: any): string | undefined {
    const item = typeof msg.id === "string" ? this.item(msg.id) : undefined;
    if (!item || item.removed_at !== null) return "not-found";
    const pinned = msg.pinned ? 1 : 0;
    // Unpinning starts a fresh lifetime so the item does not vanish instantly.
    const expiresAt = pinned ? item.expires_at : Date.now() + this.ttlMs;
    this.sql.exec("UPDATE items SET pinned = ?, expires_at = ?, seq = ? WHERE id = ?", pinned, expiresAt, this.nextSeq(), item.id);
    this.broadcastItem(this.item(item.id)!);
    this.scheduleAlarm();
  }

  /** Creates or replaces a record. Last write wins, in server order. */
  private onRecordPut(msg: any): string | undefined {
    const { c, id, enc } = msg;
    if (typeof c !== "string" || !COLLECTION_RE.test(c)) return "bad-collection";
    if (typeof id !== "string" || !ITEM_ID_RE.test(id)) return "bad-id";
    if (typeof enc !== "string" || enc.length > MAX_RECORD_BYTES) return "bad-enc";
    const at = changeTime(msg.at);
    const existing = this.sql.exec<RecordRow & { client_at: number }>("SELECT * FROM records WHERE collection = ? AND id = ?", c, id).toArray()[0];
    if (existing && existing.client_at > at) {
      // A newer change (or delete) already won; tell the sender what stands.
      this.broadcastRecord(c, id);
      return;
    }
    if (!existing && this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM records WHERE deleted = 0").one().n >= MAX_RECORDS) return "too-many";
    this.sql.exec(
      `INSERT INTO records (collection, id, seq, updated_at, deleted, enc, client_at) VALUES (?, ?, ?, ?, 0, ?, ?)
       ON CONFLICT(collection, id) DO UPDATE SET seq = excluded.seq, updated_at = excluded.updated_at, deleted = 0, enc = excluded.enc, client_at = excluded.client_at`,
      c, id, this.nextSeq(), Date.now(), enc, at,
    );
    this.broadcastRecord(c, id);
  }

  private onRecordDelete(msg: any): string | undefined {
    const { c, id } = msg;
    if (typeof c !== "string" || !COLLECTION_RE.test(c) || typeof id !== "string") return "not-found";
    if (!ITEM_ID_RE.test(id)) return "bad-id";
    const at = changeTime(msg.at);
    const row = this.sql.exec<RecordRow & { client_at: number }>("SELECT * FROM records WHERE collection = ? AND id = ?", c, id).toArray()[0];
    if (row?.deleted) return;
    if (row && row.client_at > at) {
      // A newer edit won: tell the sender (it already deleted its copy).
      this.broadcastRecord(c, id);
      return;
    }
    // Keep a tombstone (without content) so offline devices learn about the
    // delete, and so a create made before it can't bring the record back.
    this.sql.exec(
      `INSERT INTO records (collection, id, seq, updated_at, deleted, enc, client_at) VALUES (?, ?, ?, ?, 1, '', ?)
       ON CONFLICT(collection, id) DO UPDATE SET deleted = 1, enc = '', seq = excluded.seq, updated_at = excluded.updated_at, client_at = excluded.client_at`,
      c, id, this.nextSeq(), Date.now(), at,
    );
    this.broadcastRecord(c, id);
    this.scheduleAlarm();
  }

  private broadcastRecord(c: string, id: string) {
    const row = this.sql.exec<RecordRow>("SELECT * FROM records WHERE collection = ? AND id = ?", c, id).toArray()[0];
    if (row) this.broadcast({ t: "record", seq: Number(this.getMeta("seq")), record: recordWire(row) });
  }

  // ---- RPC: chunk storage ------------------------------------------------------

  /** False when the shelf has no room (see MAX_SHELF_BYTES). */
  async putChunk(hash: string, body: ArrayBuffer): Promise<boolean> {
    if (this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM chunks WHERE hash = ?", hash).one().n > 0) return true;
    const stored = this.sql.exec<{ n: number }>("SELECT COALESCE(SUM(size), 0) AS n FROM chunks").one().n;
    if (stored + body.byteLength > this.maxShelfBytes) return false;
    const bytes = new Uint8Array(body);
    for (let part = 0; part * CHUNK_PART_BYTES < bytes.length || part === 0; part++) {
      const slice = bytes.subarray(part * CHUNK_PART_BYTES, (part + 1) * CHUNK_PART_BYTES);
      this.sql.exec("INSERT OR REPLACE INTO chunk_parts (hash, part, data) VALUES (?, ?, ?)", hash, part, slice);
    }
    this.sql.exec("INSERT INTO chunks (hash, size, created_at) VALUES (?, ?, ?)", hash, bytes.length, Date.now());
    this.scheduleAlarm();
    return true;
  }

  async chunkSize(hash: string): Promise<number | null> {
    return this.sql.exec<{ size: number }>("SELECT size FROM chunks WHERE hash = ?", hash).toArray()[0]?.size ?? null;
  }

  async getChunk(hash: string): Promise<ArrayBuffer | null> {
    const size = await this.chunkSize(hash);
    if (size === null) return null;
    const out = new Uint8Array(size);
    let offset = 0;
    for (const row of this.sql.exec<{ data: ArrayBuffer }>("SELECT data FROM chunk_parts WHERE hash = ? ORDER BY part", hash)) {
      const part = new Uint8Array(row.data);
      out.set(part, offset);
      offset += part.length;
    }
    return out.buffer;
  }

  private deleteChunks(hashes: string[]) {
    for (const h of hashes) {
      this.sql.exec("DELETE FROM chunk_parts WHERE hash = ?", h);
      this.sql.exec("DELETE FROM chunks WHERE hash = ?", h);
    }
  }

  /** Opaque device-to-device relay (LAN address exchange now; WebRTC signaling later). */
  private onSignal(from: string, msg: any): string | undefined {
    if (typeof msg.to !== "string" || !DEVICE_ID_RE.test(msg.to)) return "bad-target";
    if (typeof msg.payload !== "string" || msg.payload.length > MAX_SIGNAL_BYTES) return "bad-payload";
    const targets = this.ctx.getWebSockets(msg.to);
    if (targets.length === 0) return "offline";
    for (const t of targets) this.send(t, { t: "signal", from, payload: msg.payload });
  }

  // ---- expiry, undo grace, tombstones ---------------------------------------

  async alarm() {
    const now = Date.now();

    const expired = this.sql
      .exec<ItemRecord>("SELECT * FROM items WHERE removed_at IS NULL AND pinned = 0 AND expires_at <= ?", now)
      .toArray();
    for (const item of expired) {
      this.deleteChunks(JSON.parse(item.chunks));
      this.sql.exec("UPDATE items SET removed_at = ?, reason = 'expired', blobs_deleted = 1, seq = ? WHERE id = ?", now, this.nextSeq(), item.id);
      this.broadcastItem(this.item(item.id)!);
    }

    const graceOver = this.sql
      .exec<ItemRecord>("SELECT * FROM items WHERE removed_at IS NOT NULL AND blobs_deleted = 0 AND removed_at <= ?", now - this.graceMs)
      .toArray();
    for (const item of graceOver) {
      this.deleteChunks(JSON.parse(item.chunks));
      this.sql.exec("UPDATE items SET blobs_deleted = 1 WHERE id = ?", item.id);
    }

    const purgeRecords = this.sql
      .exec<{ seq: number }>("SELECT seq FROM records WHERE deleted = 1 AND updated_at <= ?", now - RECORD_TOMBSTONE_MS)
      .toArray();
    if (purgeRecords.length) {
      const maxSeq = Math.max(...purgeRecords.map((p) => p.seq), Number(this.getMeta("purged_seq") ?? "0"));
      this.sql.exec("DELETE FROM records WHERE deleted = 1 AND updated_at <= ?", now - RECORD_TOMBSTONE_MS);
      this.setMeta("purged_seq", String(maxSeq));
    }

    this.sql.exec("DELETE FROM early_removals WHERE at <= ?", now - ORPHAN_CHUNK_MS);

    // Chunks uploaded for an item that was never added (app quit mid-share).
    const orphans = this.sql
      .exec<{ hash: string }>(
        `SELECT hash FROM chunks WHERE created_at <= ? AND NOT EXISTS (
           SELECT 1 FROM items, json_each(items.chunks) WHERE json_each.value = chunks.hash AND items.blobs_deleted = 0)`,
        now - ORPHAN_CHUNK_MS,
      )
      .toArray();
    this.deleteChunks(orphans.map((o) => o.hash));

    const purge = this.sql
      .exec<{ id: string; seq: number }>("SELECT id, seq FROM items WHERE removed_at IS NOT NULL AND removed_at <= ?", now - TOMBSTONE_MS)
      .toArray();
    if (purge.length) {
      const maxSeq = Math.max(...purge.map((p) => p.seq), Number(this.getMeta("purged_seq") ?? "0"));
      for (const p of purge) this.sql.exec("DELETE FROM items WHERE id = ?", p.id);
      this.setMeta("purged_seq", String(maxSeq));
    }

    this.scheduleAlarm();
  }

  private scheduleAlarm() {
    const candidates = [
      this.sql.exec<{ t: number | null }>("SELECT MIN(expires_at) AS t FROM items WHERE removed_at IS NULL AND pinned = 0").one().t,
      this.sql.exec<{ t: number | null }>("SELECT MIN(removed_at) + ? AS t FROM items WHERE removed_at IS NOT NULL AND blobs_deleted = 0", this.graceMs).one().t,
      this.sql.exec<{ t: number | null }>("SELECT MIN(removed_at) + ? AS t FROM items WHERE removed_at IS NOT NULL", TOMBSTONE_MS).one().t,
      this.sql.exec<{ t: number | null }>("SELECT MIN(updated_at) + ? AS t FROM records WHERE deleted = 1", RECORD_TOMBSTONE_MS).one().t,
      this.sql.exec<{ t: number | null }>("SELECT MIN(created_at) + ? AS t FROM chunks", ORPHAN_CHUNK_MS).one().t,
    ].filter((t): t is number => typeof t === "number");
    if (candidates.length === 0) {
      void this.ctx.storage.deleteAlarm();
    } else {
      void this.ctx.storage.setAlarm(Math.min(...candidates));
    }
  }

  // ---- output ---------------------------------------------------------------

  private item(id: string): ItemRecord | undefined {
    return this.sql.exec<ItemRecord>("SELECT * FROM items WHERE id = ?", id).toArray()[0];
  }

  /** `closing` is a socket that is going away but may still be listed by the runtime. */
  private deviceList(closing?: WebSocket) {
    const online = new Set(
      this.ctx
        .getWebSockets()
        .filter((ws) => ws !== closing)
        .map((ws) => (ws.deserializeAttachment() as Attachment | null)?.deviceId),
    );
    return this.sql.exec<DeviceRecord>("SELECT * FROM devices ORDER BY id").toArray().map((d) => ({
      id: d.id,
      online: online.has(d.id),
      lastSeen: d.last_seen,
      protocol: d.protocol,
      caps: JSON.parse(d.caps),
      enc: d.enc,
    }));
  }

  private broadcastItem(item: ItemRecord) {
    this.broadcast({ t: "item", seq: Number(this.getMeta("seq")), item: toWire(item) });
  }

  private broadcastDevices(closing?: WebSocket) {
    this.broadcast({ t: "devices", devices: this.deviceList(closing) }, closing);
  }

  private broadcast(msg: unknown, exclude?: WebSocket) {
    const data = JSON.stringify(msg);
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === exclude) continue;
      try {
        ws.send(data);
      } catch {}
    }
  }

  private send(ws: WebSocket, msg: unknown) {
    try {
      ws.send(JSON.stringify(msg));
    } catch {}
  }
}

/** When the device made a change; a fast clock can't make it win over later edits. */
function changeTime(at: unknown): number {
  return Math.min(Number(at) || Date.now(), Date.now());
}

function recordWire(r: RecordRow) {
  return { c: r.collection, id: r.id, seq: r.seq, updatedAt: r.updated_at, deleted: !!r.deleted, enc: r.enc };
}

function toWire(i: ItemRecord) {
  return {
    id: i.id,
    seq: i.seq,
    createdAt: i.created_at,
    expiresAt: i.pinned ? null : i.expires_at,
    pinned: !!i.pinned,
    removed: i.removed_at !== null,
    removedAt: i.removed_at,
    reason: i.reason,
    restorable: i.removed_at !== null && i.reason === "removed" && !i.blobs_deleted,
    origin: i.origin,
    blobBytes: i.blob_bytes,
    chunks: JSON.parse(i.chunks) as string[],
    enc: i.enc,
  };
}
