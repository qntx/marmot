/**
 * `@qntx/marmot-wasm` — the `mk-wasm` artifact behind a `Backend`. `load()` instantiates the module
 * once and hands out a byte `Backend` for `Engine`: the synchronous wasm glue is wrapped in
 * promises to satisfy the async port.
 */

import { utf8Encode } from "@qntx/marmot/backend";
import type { Backend, BridgeHandle, BridgeHost } from "@qntx/marmot/backend";

import init, { MarmotBridge } from "./generated/marmot_wasm.js";
import { PROTOCOL } from "./protocol.ts";
import type { WorkerEvent } from "./protocol.ts";

/** `{"type":"error","error":{"kind":"poisoned"}}` — valid for open, call and drain alike. */
const POISONED = utf8Encode('{"type":"error","error":{"kind":"poisoned"}}');

/** The `MarmotBridge` constructor surface the loader needs (satisfied by every glue build). */
export type BridgeClass = new (
  load: () => Uint8Array,
  commit: (batch: Uint8Array) => void,
) => {
  open: (config: Uint8Array) => Uint8Array;
  call: (request: Uint8Array, payloads: Uint8Array[]) => Uint8Array[];
  drain: () => Uint8Array;
  close: () => void;
  free: () => void;
};

/**
 * Wrap an instantiated bridge class as a `Backend`. `create` takes the `host.load` snapshot up
 * front and feeds it to the bridge once. A throw out of any wasm call poisons the backend: every
 * later `open`/`call`/`drain` on every handle resolves the encoded `poisoned` envelope, matching
 * the Rust-side flag checked after a trap.
 */
export function createBackend(Bridge: BridgeClass): Backend {
  let poisoned = false;
  const hosts = new Set<BridgeHost>();
  const poison = (): void => {
    if (poisoned) {
      return;
    }
    poisoned = true;
    for (const host of hosts) {
      host.poisoned?.({ kind: "poisoned" });
    }
  };
  const guard = (body: () => Uint8Array): Uint8Array => {
    if (poisoned) {
      return POISONED;
    }
    try {
      return body();
    } catch {
      poison();
      return POISONED;
    }
  };
  const guardArray = (body: () => Uint8Array[]): Uint8Array[] => {
    if (poisoned) {
      return [];
    }
    try {
      return body();
    } catch {
      poison();
      return [];
    }
  };
  return {
    name: "marmot-wasm",
    create: (host: BridgeHost): BridgeHandle => {
      hosts.add(host);
      let snapshot: Uint8Array | undefined = host.load();
      const inner = new Bridge(
        () => {
          const rows = snapshot;
          snapshot = undefined;
          if (rows === undefined) {
            throw new Error("host.load called twice");
          }
          return rows;
        },
        (batch) => {
          host.commit(batch);
        },
      );
      return {
        open: async (config) => {
          await Promise.resolve();
          return guard(() => inner.open(config));
        },
        call: async (request, payloads) => {
          await Promise.resolve();
          const out = guardArray(() => inner.call(request, payloads));
          const [response, ...rest] = out;
          if (response === undefined) {
            poison();
            return { response: POISONED, payloads: [] };
          }
          return { response, payloads: rest };
        },
        drain: async () => {
          await Promise.resolve();
          return guard(() => inner.drain());
        },
        close: async () => {
          await Promise.resolve();
          hosts.delete(host);
          if (poisoned) {
            return;
          }
          try {
            inner.close();
          } catch {
            poison();
          }
        },
      };
    },
  };
}

let initialized: Promise<unknown> | undefined;

/**
 * Instantiate the wasm module once and return its `Backend`.
 *
 * `source` feeds `wasm-bindgen`'s init directly: a `Response` (streaming fetch result), raw bytes,
 * a `WebAssembly.Module`, or a `URL`. The default resolves `marmot_wasm_bg.wasm` next to this
 * module, which suits browsers and Bun; Node callers pass the file's bytes.
 */
export async function load(
  source?: Response | ArrayBufferView | ArrayBuffer | URL,
): Promise<Backend> {
  initialized ??= init({
    module_or_path: source ?? new URL("marmot_wasm_bg.wasm", import.meta.url),
  });
  try {
    await initialized;
  } catch (error) {
    initialized = undefined;
    throw error;
  }
  return createBackend(MarmotBridge);
}

/** The poisoned envelope shape every poisoned `call` resolves. */
const poisonedReply = (): { response: Uint8Array; payloads: Uint8Array[] } => ({
  response: POISONED,
  payloads: [],
});

/** Transfer the backing buffers of non-empty views. */
const transfer = (views: Uint8Array[]): ArrayBuffer[] =>
  // oxlint-disable-next-line no-unsafe-type-assertion -- views over plain ArrayBuffers
  views.filter((v) => v.byteLength > 0).map((v) => v.buffer as ArrayBuffer);

/** Full-buffer views transfer as-is; any other view is copied into its own buffer first. */
const own = (view: Uint8Array): Uint8Array =>
  view.byteOffset === 0 && view.byteLength === view.buffer.byteLength ? view : new Uint8Array(view);

/** The wasm source spellings `workerBackend` forwards into the worker's `init`. */
export type WorkerBackendSource = string | URL | ArrayBufferView | ArrayBuffer | WebAssembly.Module;

/** The structural slice of a dedicated module `Worker` the backend drives (platform-neutral). */
export type WorkerLike = {
  postMessage: (message: unknown, transfer?: ArrayBuffer[]) => void;
  terminate: () => void;
  addEventListener: (
    type: "message" | "error" | "messageerror",
    listener: (event: never) => void,
  ) => void;
};

/** A worker `Backend`; `close` terminates the dedicated worker whose ownership it took. */
export type WorkerBackend = Backend & {
  /** Terminate the worker. Idempotent; close the client (and therefore its bridge handle) first. */
  close: () => Promise<void>;
};

/**
 * A `Backend` whose bridges live in a dedicated module Worker running `@qntx/marmot-wasm/worker`.
 * The host constructs the Worker (bundlers must see `new Worker(new URL(...), { type: "module" })`
 * at the call site); ownership passes to the returned backend, whose `close()` terminates it.
 * Resolves once the worker reports ready with a matching protocol revision; rejects when init fails
 * or the worker speaks another protocol (a stale cached worker script).
 *
 * Request payloads and the `host.load()` rows are transferred — the caller's buffers detach.
 * Commits arrive before the reply of the call that produced them, so `host.commit` runs in order
 * ahead of the call's settlement. Poisoning mirrors the inline backend: a worker error event, a
 * `fatal` report, or a reply for an unknown seq poisons the backend — every pending and later
 * `open`/`call`/`drain` resolves the encoded `poisoned` envelope and `close` resolves.
 */
export async function workerBackend(
  worker: WorkerLike,
  options?: { source?: WorkerBackendSource },
): Promise<WorkerBackend> {
  type Event = WorkerEvent;
  const pending = new Map<
    number,
    { resolve: (value: { response: Uint8Array; payloads: Uint8Array[] }) => void }
  >();
  const sessions = new Map<number, BridgeHost>();
  let nextSeq = 0;
  let nextId = 0;
  let poisoned = false;
  let terminated = false;

  /** Settle every in-flight request with the poisoned envelope; later calls short-circuit. */
  const poison = (notify = true): void => {
    if (poisoned) {
      return;
    }
    poisoned = true;
    if (notify) {
      for (const host of sessions.values()) {
        host.poisoned?.({ kind: "poisoned" });
      }
    }
    const entries = [...pending.values()];
    pending.clear();
    for (const entry of entries) {
      entry.resolve(poisonedReply());
    }
  };

  let onReady: ((event: Event & { kind: "ready" }) => void) | undefined;
  let onInitFailed: ((message: string) => void) | undefined;
  const started = new Promise<void>((resolve, reject) => {
    onReady = () => resolve();
    onInitFailed = (message) => reject(new Error(`marmot worker init failed: ${message}`));
  });

  worker.addEventListener("message", (event: never) => {
    const { data } = event as { data: Event };
    switch (data.kind) {
      case "ready":
        if (data.protocol !== PROTOCOL) {
          poison();
          onInitFailed?.(
            `protocol mismatch: page speaks ${PROTOCOL}, worker speaks ${data.protocol}`,
          );
          return;
        }
        onReady?.(data);
        return;

      case "initFailed":
        poison();
        onInitFailed?.(data.message);
        return;

      case "fatal":
        poison();
        return;

      case "poisoned":
        poison();
        return;

      case "commit":
        if (poisoned) {
          return;
        }
        sessions.get(data.id)?.commit(data.batch);
        return;

      case "reply": {
        const entry = pending.get(data.seq);
        if (entry === undefined) {
          poison();
          return;
        }
        pending.delete(data.seq);
        entry.resolve({ response: data.response, payloads: data.payloads });
      }
    }
  });
  const onError = (): void => {
    poison();
    onInitFailed?.("the worker errored before init completed");
  };
  worker.addEventListener("error", onError);
  worker.addEventListener("messageerror", onError);

  const source = options?.source;
  const sourceBytes =
    source instanceof ArrayBuffer
      ? new Uint8Array(source)
      : ArrayBuffer.isView(source)
        ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
        : undefined;
  worker.postMessage(
    {
      op: "init",
      protocol: PROTOCOL,
      source: source instanceof URL ? source.href : source,
    },
    sourceBytes === undefined ? [] : transfer([sourceBytes]),
  );
  await started;

  const rpc = async (
    message: Record<string, unknown>,
    bytes: Uint8Array[] = [],
  ): Promise<{ response: Uint8Array; payloads: Uint8Array[] }> => {
    if (poisoned) {
      return poisonedReply();
    }
    return new Promise((resolve) => {
      const seq = nextSeq;
      nextSeq += 1;
      pending.set(seq, { resolve });
      worker.postMessage({ ...message, seq }, transfer(bytes));
    });
  };

  return {
    name: "marmot-wasm-worker",
    create: (host: BridgeHost): BridgeHandle => {
      const id = nextId;
      nextId += 1;
      sessions.set(id, host);
      const loaded = host.load();
      const rows =
        loaded.byteOffset === 0 && loaded.byteLength === loaded.buffer.byteLength
          ? loaded
          : new Uint8Array(loaded);
      worker.postMessage({ op: "create", id, rows }, transfer([rows]));
      return {
        open: async (config) => {
          if (poisoned) {
            return POISONED;
          }
          const reply = await rpc({ op: "open", id, request: config });
          return reply.response;
        },
        drain: async () => {
          if (poisoned) {
            return POISONED;
          }
          const reply = await rpc({ op: "drain", id });
          return reply.response;
        },
        close: async () => {
          if (poisoned) {
            sessions.delete(id);
            return;
          }
          await rpc({ op: "close", id });
          sessions.delete(id);
        },
        call: async (request, payloads) => {
          if (poisoned) {
            return poisonedReply();
          }
          const owned = payloads.map(own);
          return rpc({ op: "call", id, request, payloads: owned }, owned);
        },
      };
    },
    close: async () => {
      await Promise.resolve();
      if (terminated) {
        return;
      }
      terminated = true;
      // Deliberate shutdown is not a poisoning notice, but in-flight calls still settle with the
      // terminal envelope instead of hanging while the worker disappears.
      poison(false);
      worker.terminate();
    },
  };
}
