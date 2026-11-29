/// <reference lib="webworker" />
/**
 * The Worker half of the media benchmark's Worker backend: instantiates the packed loader + shipped
 * wasm in this realm and serves `create`/`open`/`call`/`drain`/`close` messages. Commits are posted
 * as they happen, i.e. before the reply of the call that produced them. Reply payloads are
 * transferred back. `legacy` drives the bytes-only 0.4 port (`call(request) → bytes`).
 */

import type { Backend, BridgeHandle } from "@qntx/marmot/backend";

import type { load } from "../../src/index.ts";

type Message =
  | { op: "init"; legacy: boolean }
  | { op: "create"; id: number; rows: Uint8Array }
  | { op: "open"; id: number; seq: number; request: Uint8Array }
  | { op: "call"; id: number; seq: number; request: Uint8Array; payloads: Uint8Array[] }
  | { op: "drain"; id: number; seq: number }
  | { op: "close"; id: number; seq: number };

// oxlint-disable-next-line no-unsafe-type-assertion -- this module only ever runs as a dedicated worker
const scope = globalThis as unknown as DedicatedWorkerGlobalScope;
const handles = new Map<number, BridgeHandle>();
let backend: Backend | undefined;
let legacy = false;
let queue: Promise<void> = Promise.resolve();

function reply(seq: number, response: Uint8Array, payloads: Uint8Array[] = []): void {
  scope.postMessage(
    { kind: "reply", seq, response, payloads },
    // oxlint-disable-next-line no-unsafe-type-assertion -- views over plain ArrayBuffers
    [response, ...payloads].map((p) => p.buffer as ArrayBuffer),
  );
}

async function handle(message: Message): Promise<void> {
  if (message.op === "init") {
    ({ legacy } = message);
    const { href } = new URL("marmot.mjs", scope.location.href);
    // oxlint-disable-next-line no-unsafe-type-assertion -- the served module is packed src/index.ts
    const module_ = (await import(href)) as { load: typeof load };
    const response = await fetch("/marmot_wasm_bg.wasm");
    const bytes = new Uint8Array(await response.arrayBuffer());
    backend = await module_.load(bytes);
    // oxlint-disable-next-line unicorn/require-post-message-target-origin -- a Worker port takes no origin
    scope.postMessage({ kind: "ready" });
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
          // oxlint-disable-next-line unicorn/require-post-message-target-origin -- a Worker port takes no origin
          scope.postMessage({ kind: "commit", id, batch });
        },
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
      // oxlint-disable-next-line no-unsafe-type-assertion -- either port shape (see `legacy`)
      const call = bridge.call as (...args: unknown[]) => Promise<unknown>;
      if (legacy) {
        // oxlint-disable-next-line no-unsafe-type-assertion -- the 0.4 port answers bytes
        reply(message.seq, (await call(message.request)) as Uint8Array);
      } else {
        // oxlint-disable-next-line no-unsafe-type-assertion -- the 0.5 port answers a reply
        const out = (await call(message.request, message.payloads)) as {
          response: Uint8Array;
          payloads: Uint8Array[];
        };
        reply(message.seq, out.response, out.payloads);
      }
    }
  }
}

scope.addEventListener("message", (event: MessageEvent<Message>) => {
  // Serialize: a bridge is single-threaded and `create` must land before its `open`.
  // oxlint-disable-next-line prefer-await-to-then -- a serial chain, not an inline await
  queue = queue.then(async () => handle(event.data));
});
