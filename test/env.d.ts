import type { Env as ShelfEnv } from "../src/env";

declare global {
  namespace Cloudflare {
    interface Env extends ShelfEnv {}
  }
}
