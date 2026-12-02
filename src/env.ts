import type { PairRoom } from "./pair-room";
import type { ShelfRoom } from "./shelf-room";

export interface Env {
  SHELF_ROOM: DurableObjectNamespace<ShelfRoom>;
  PAIR_ROOM: DurableObjectNamespace<PairRoom>;
  /** Optional: generated and stored on first use when unset. */
  SESSION_SECRET?: string;
  ITEM_TTL_SECONDS: string;
  UNDO_GRACE_SECONDS: string;
  MAX_ITEM_BYTES: string;
  MAX_CHUNK_BYTES: string;
  MAX_SHELF_BYTES: string;
}
