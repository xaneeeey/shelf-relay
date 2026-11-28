import type { Env } from "./env";

let cached: Promise<string> | undefined;

/**
 * The key that signs session tokens. Set SESSION_SECRET to choose it; if it's
 * missing (a one-click deploy), the relay makes one on first use and keeps it
 * in a Durable Object, so a self-hosted relay needs no setup at all.
 */
export function sessionSecret(env: Env): Promise<string> {
  if (env.SESSION_SECRET) return Promise.resolve(env.SESSION_SECRET);
  cached ??= env.SHELF_ROOM.get(env.SHELF_ROOM.idFromName("__relay_config"))
    .relaySecret()
    .catch((e) => {
      cached = undefined;
      throw e;
    });
  return cached;
}
