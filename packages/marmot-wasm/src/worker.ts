/**
 * `@qntx/marmot-wasm/worker` — the worker half of `workerBackend`. This module is the entry of a
 * dedicated module worker; importing it installs the message handler (an intentional side effect).
 * Messages are processed serially. Commits are posted as they happen — before the reply of the call
 * that produced them — and reply bytes and payloads are transferred back. A failure while handling
 * one message posts `fatal` instead of dying silently; `init` failure posts `initFailed`.
 */

import type { Backend, BridgeHandle } from "@qntx/marmot/backend";

import init, { MarmotBridge } from "./generated/marmot_wasm.js";
import { createBackend } from "./index.ts";
import { PROTOCOL } from "./protocol.ts";
import type { WorkerEvent, WorkerRequest } from "./protocol.ts";

/** The structural slice of the worker scope the handler needs. */
export type WorkerScope = {
  postMessage: (message: WorkerEvent, transfer?: ArrayBuffer[]) => void;
  addEventListener: (type: "message", listener: (event: { data: WorkerRequest }) => void) => void;
};

/** Instantiate the shipped glue with `source`, defaulting to the wasm next to this module. */
async function loadWasm(source: unknown): Promise<Backend> {
  const input =
    typeof source === "string"
      ? new URL(source, (globalThis as { location?: { href: string } }).location?.href)
      : (source ?? new URL("marmot_wasm_bg.wasm", import.meta.url));
  await init({ module_or_path: input });
  return createBackend(MarmotBridge);
}

/**
 * Install the serial message handler on `scope`. `loadBackend` resolves the backend once at `init`;
 * the entry passes the real wasm loader, tests pass a fake. Not part of the public API.
 */
export function installMarmotWorker(
  scope: WorkerScope,
  loadBackend: (source: unknown) => Promise<Backend> = loadWasm,
): void {
  const post = (message: WorkerEvent, transfer: ArrayBuffer[] = []): void => {
    scope.postMessage(message, transfer);
  };
  const handles = new Map<number, BridgeHandle>();
  let backend: Backend | undefined;
  let queue: Promise<void> = Promise.resolve();
  // The inner backend poisons once per lifetime and notifies every live worker-side host; the
  // page needs the notice exactly once, before the poisoned replies of the calls that tripped it.
  let poisonPosted = false;
  const postPoisoned = (): void => {
    if (poisonPosted) {
      return;
    }
    poisonPosted = true;
    post({ kind: "poisoned" });
  };

  const reply = (seq: number, response: Uint8Array, payloads: Uint8Array[] = []): void => {
    // The JSON envelope is small and may be the shared poisoned singleton — copy it instead of
    // transferring. Payloads are large and freshly produced per call, so they transfer.
    const envelope = new Uint8Array(response);
    post({ kind: "reply", seq, response: envelope, payloads }, [
      envelope.buffer,
      // oxlint-disable-next-line no-unsafe-type-assertion -- views over plain ArrayBuffers
      ...payloads.map((p) => p.buffer as ArrayBuffer),
    ]);
  };

  const handle = async (message: WorkerRequest): Promise<void> => {
    if (message.op === "init") {
      if (message.protocol !== PROTOCOL) {
        post({
          kind: "initFailed",
          message: `marmot worker protocol mismatch: page speaks ${message.protocol}, worker speaks ${PROTOCOL}`,
        });
        return;
      }
      try {
        backend = await loadBackend(message.source);
      } catch (error) {
        post({
          kind: "initFailed",
          message: error instanceof Error ? error.message : String(error),
        });
        return;
      }
      post({ kind: "ready", protocol: PROTOCOL });
      return;
    }
    if (message.op === "create") {
      if (backend === undefined) {
        throw new Error("init first");
      }
      const { id, rows } = message;
      handles.set(
        id,
        backend.create({
          load: () => rows,
          commit: (batch) => {
            post({ kind: "commit", id, batch }, [
              // oxlint-disable-next-line no-unsafe-type-assertion -- a view over a plain ArrayBuffer
              batch.buffer as ArrayBuffer,
            ]);
          },
          poisoned: postPoisoned,
        }),
      );
      return;
    }
    const bridge = handles.get(message.id);
    if (bridge === undefined) {
      throw new Error("unknown handle");
    }
    switch (message.op) {
      case "open":
        reply(message.seq, await bridge.open(message.request));
        return;

      case "drain":
        reply(message.seq, await bridge.drain());
        return;

      case "close":
        await bridge.close();
        handles.delete(message.id);
        reply(message.seq, new Uint8Array());
        return;

      case "call": {
        const out = await bridge.call(message.request, message.payloads);
        reply(message.seq, out.response, out.payloads);
      }
    }
  };

  scope.addEventListener("message", (event) => {
    // Serialize: a bridge is single-threaded and `create` must land before its `open`.
    /* oxlint-disable prefer-await-to-then -- a serial chain, not an inline await */
    queue = queue
      .then(async () => handle(event.data))
      .catch((error: unknown) => {
        post({
          kind: "fatal",
          message: error instanceof Error ? error.message : String(error),
        });
      });
    /* oxlint-enable prefer-await-to-then */
  });
}

// The entry side effect: installing the handler is why this module is imported. The guard keeps
// an accidental import outside a worker realm (or in a test) from throwing at module load.
const isWorkerScope = (value: unknown): value is WorkerScope =>
  typeof value === "object" &&
  value !== null &&
  "addEventListener" in value &&
  typeof value.addEventListener === "function" &&
  "postMessage" in value &&
  typeof value.postMessage === "function";
const realm: unknown = globalThis;
if (isWorkerScope(realm)) {
  installMarmotWorker(realm);
}
