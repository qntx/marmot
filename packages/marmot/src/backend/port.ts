import type { WireError } from "./protocol.ts";

/**
 * The engine port: what a bridge backend (the mk-wasm shell, a native engine thread, or a scripted
 * fake in tests) implements. Every handle call is asynchronous and byte-oriented — the JSON
 * protocol lives on both sides of this seam — while the host callbacks stay synchronous: `load`
 * hands over a snapshot once and `commit` is a notification.
 */

/** The storage callbacks the bridge invokes while running. */
export type BridgeHost = {
  /**
   * The durable rows blob. Backends call it exactly once, synchronously, inside `create` (a
   * snapshot handed over at create).
   */
  load: () => Uint8Array;
  /**
   * One committed batch, a notification: invoked strictly in `seq` order; every commit produced
   * while servicing an `open`/`call`/`drain` is delivered before that promise settles. Durability
   * is acknowledged later through `ack_durable`.
   */
  commit: (batch: Uint8Array) => void;
  /**
   * Terminal backend poisoning notice. First-party backends invoke this once per backend lifetime,
   * synchronously when they poison, for every live session the backend serves. Engine deduplicates
   * it against poisoned call results; backends that cannot report asynchronously instead surface
   * the same terminal state as a poisoned response on the next call.
   */
  poisoned?: (error: WireError) => void;
};

/** The answer to one bridge `call`: the encoded response envelope plus the reply's payloads. */
export type BridgeReply = {
  /** The encoded `Response` envelope. */
  response: Uint8Array;
  /** The reply's binary payloads, indexed by the result's payload references. */
  payloads: Uint8Array[];
};

/** One opened bridge session. */
export type BridgeHandle = {
  /** Open with the encoded config; resolves with the encoded `OpenResponse`. */
  open: (config: Uint8Array) => Promise<Uint8Array>;
  /**
   * Run one call envelope with its binary payloads; resolves with the encoded `Response` and the
   * reply's payloads. Request payloads are handed over: a backend may transfer them to another
   * realm (detaching the caller's buffers), so callers must not reuse them after the call. Reply
   * payloads belong to the caller.
   */
  call: (request: Uint8Array, payloads: Uint8Array[]) => Promise<BridgeReply>;
  /** Drain queued session events; resolves with the encoded `DrainResponse`. */
  drain: () => Promise<Uint8Array>;
  /** Release the session. */
  close: () => Promise<void>;
};

/** A bridge backend. */
export type Backend = {
  /** Identifying label for diagnostics (never a secret). */
  readonly name: string;
  /** Create a session over `host`. */
  create: (host: BridgeHost) => BridgeHandle;
};
