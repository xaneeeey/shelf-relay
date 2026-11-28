# Shelf relay

[Shelf](https://shelf.xaney.dev) puts a small black pill on the edge of every screen you own: drop something on one device, drag it out on another. When your devices aren't on the same network, they pass things through a relay. This is that relay, and you can run your own.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/xaneeeey/shelf-relay)

1. Click the button and sign in to Cloudflare. There's nothing to fill in.
2. Copy the address it gives you, like `https://shelf-relay.you.workers.dev`.
3. In Shelf, before you create your shelf, tap **Shelf's free relay · change** and paste it.

Devices that join by QR code or invite link use the right relay automatically. It runs comfortably on Cloudflare's free plan.

## What the relay can see

Very little. Everything your devices put on a shelf is sealed with XChaCha20-Poly1305 using a key that only your devices hold; pairing uses SPAKE2, so even the 6-digit code never gives the relay the key. The relay stores and forwards:

- ciphertext (item metadata, files in 4 MB chunks, presence, tasks),
- random ids, sizes and timestamps,
- each shelf's public key, so only its members can open a session.

Items expire after 24 hours unless pinned; their chunks are deleted with them.

## How it works

- A Worker (`src/index.ts`) handles shelf registration, sessions (Ed25519-signed), and content-addressed chunk upload/download.
- One Durable Object per shelf (`src/shelf-room.ts`) keeps the item log in SQLite, fans changes out over hibernating WebSockets, stores chunks, and expires items with alarms.
- A Durable Object per pairing code (`src/pair-room.ts`) relays the SPAKE2 handshake.
- Session tokens are HMACs. If `SESSION_SECRET` isn't set, the relay makes one on first use and keeps it in a Durable Object (`src/secret.ts`).

Settings live in `wrangler.jsonc`: item lifetime, Undo grace period, size limits.

## Develop

```sh
npm install
npm test          # vitest in workerd
npm run dev       # local relay on :8787 (copy .dev.vars.example to .dev.vars)
npm run deploy
```

MIT licensed.
