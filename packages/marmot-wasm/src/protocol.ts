/**
 * The private message protocol between `workerBackend` (main realm) and the `worker` entry (worker
 * realm). Both halves ship in one package version; `PROTOCOL` is echoed by the worker in its
 * `ready` message so a stale cached worker script paired with a newer page fails fast.
 *
 * Message order is the ordering guarantee: the worker processes inbound messages serially, so a
 * `commit` produced by a `call` is posted before that call's `reply`.
 */

/** The protocol revision both halves implement. Bump on any shape change. */
export const PROTOCOL = 2;

/** The wasm source spellings `init` accepts; structured-cloned into the worker. */
export type WasmSource = string | ArrayBufferView | ArrayBuffer | WebAssembly.Module;

/** Main realm → worker realm. */
export type WorkerRequest =
  | { op: "init"; protocol: number; source?: WasmSource }
  | { op: "create"; id: number; rows: Uint8Array }
  | { op: "open"; id: number; seq: number; request: Uint8Array }
  | { op: "call"; id: number; seq: number; request: Uint8Array; payloads: Uint8Array[] }
  | { op: "drain"; id: number; seq: number }
  | { op: "close"; id: number; seq: number };

/** Worker realm → main realm. */
export type WorkerEvent =
  | { kind: "ready"; protocol: number }
  | { kind: "initFailed"; message: string }
  | { kind: "fatal"; message: string }
  | { kind: "poisoned" }
  | { kind: "commit"; id: number; batch: Uint8Array }
  | { kind: "reply"; seq: number; response: Uint8Array; payloads: Uint8Array[] };
