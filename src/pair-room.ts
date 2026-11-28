import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env";

/** A pairing code is valid this long after the host opens it. */
const PAIR_WINDOW_MS = 5 * 60 * 1000;
const MAX_MESSAGE_BYTES = 64 * 1024;

type Role = "host" | "join";

/**
 * Relays a SPAKE2 handshake between a device that owns a shelf ("host") and a
 * new device ("join"), keyed by a 6-digit code. The server only ever sees the
 * SPAKE2 messages and ciphertext, so it never learns the shelf key.
 */
export class PairRoom extends DurableObject<Env> {
  async fetch(req: Request): Promise<Response> {
    if (req.headers.get("upgrade")?.toLowerCase() !== "websocket") return new Response("expected websocket", { status: 426 });
    const role = new URL(req.url).searchParams.get("role") as Role | null;
    if (role !== "host" && role !== "join") return new Response("bad role", { status: 400 });

    const hosts = this.ctx.getWebSockets("host");
    const joins = this.ctx.getWebSockets("join");
    if (role === "host" && hosts.length > 0) return new Response("code taken", { status: 409 });
    if (role === "join" && hosts.length === 0) return new Response("no such code", { status: 404 });
    if (role === "join" && joins.length > 0) return new Response("code in use", { status: 409 });

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server, [role]);
    server.serializeAttachment({ role });
    if (role === "host") {
      await this.ctx.storage.setAlarm(Date.now() + PAIR_WINDOW_MS);
    } else {
      for (const h of hosts) h.send(JSON.stringify({ t: "peer-joined" }));
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws: WebSocket, msg: string | ArrayBuffer) {
    const size = typeof msg === "string" ? msg.length : msg.byteLength;
    if (size > MAX_MESSAGE_BYTES) return ws.close(1009, "too big");
    const { role } = ws.deserializeAttachment() as { role: Role };
    for (const peer of this.ctx.getWebSockets(role === "host" ? "join" : "host")) peer.send(msg);
  }

  async webSocketClose(ws: WebSocket) {
    // Either side leaving ends the pairing attempt.
    this.closeAll(ws);
  }

  async webSocketError(ws: WebSocket) {
    this.closeAll(ws);
  }

  async alarm() {
    this.closeAll();
  }

  private closeAll(except?: WebSocket) {
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === except) continue;
      try {
        ws.close(1000, "pairing ended");
      } catch {}
    }
  }
}
