/// <reference lib="dom" />
/**
 * Attachment benchmark harness, served as `/media-harness.js` on `/media` and driven through
 * `window.__marmotMedia`. A sender seals a random attachment and sends it as a media message; a
 * receiver ingests it and opens the attachment. Each measured span is one `sealAttachment` or one
 * `openAttachment`; main-thread long tasks are collected over that span, and the time spent inside
 * the backend's `call` is recorded so the rest of the span (envelope encoding and decoding on the
 * caller's realm) is attributable. The backend runs either in this realm (`inline`) or in a
 * dedicated Worker (`worker`, payloads transferred).
 */

import { Engine } from "@qntx/marmot/backend";
import type { Backend, BridgeHandle, ReceivedMessage, RelayResult } from "@qntx/marmot/backend";
import type { RelayPort } from "@qntx/marmot/client";
import { fakeRelay, manualClock, memoryKv } from "@qntx/marmot/testing";

import type { load } from "../../src/index.ts";
import { testSigner } from "../../tests/signer.ts";
import type { MediaBenchOptions, MediaBenchSample, MediaHarness } from "../types.ts";

const RELAY = "wss://relay.example";
const BLOB = "https://blob.example/";
const MEDIA_V2 = 0x80_0b;

/** One QUIC-varint length-prefixed vector; every policy part here is under 64 bytes. */
function vector(bytes: Uint8Array): number[] {
  if (bytes.length >= 64) {
    throw new Error("policy part too long for a one-byte varint");
  }
  return [bytes.length, ...bytes];
}

/** `encrypted-media-v2` policy bytes for a `blossom-v1`-only group over `BLOB`. */
function mediaPolicy(): Uint8Array {
  const text = new TextEncoder();
  const kind = text.encode("blossom-v1");
  const allowed = vector(kind);
  const endpoints = [...vector(kind), ...vector(text.encode(BLOB))];
  return new Uint8Array([
    ...vector(text.encode("encrypted-media-v2")),
    ...vector(new Uint8Array(allowed)),
    ...vector(new Uint8Array(endpoints)),
  ]);
}

function randomBytes(size: number): Uint8Array {
  const out = new Uint8Array(size);
  for (let offset = 0; offset < size; offset += 65_536) {
    crypto.getRandomValues(out.subarray(offset, Math.min(size, offset + 65_536)));
  }
  return out;
}

type Timed = { backend: Backend; inCall: () => number; reset: () => void };

/** Accumulate wall time spent between a handle `call` and the settlement of its promise. */
function timed(inner: Backend): Timed {
  let total = 0;
  const wrap = (handle: BridgeHandle): BridgeHandle => ({
    open: async (config) => handle.open(config),
    drain: async () => handle.drain(),
    close: async () => handle.close(),
    // oxlint-disable-next-line no-unsafe-type-assertion -- serves either port shape
    call: (async (...args: unknown[]) => {
      const started = performance.now();
      try {
        // oxlint-disable-next-line no-unsafe-type-assertion -- forwarded verbatim to either port shape
        const call = handle.call as (...a: unknown[]) => Promise<unknown>;
        return await call(...args);
      } finally {
        total += performance.now() - started;
      }
    }) as BridgeHandle["call"],
  });
  return {
    backend: { name: inner.name, create: (host) => wrap(inner.create(host)) },
    inCall: () => total,
    reset: () => {
      total = 0;
    },
  };
}

/** Full-buffer views transfer as-is; any other view is copied into its own buffer first. */
function own(view: Uint8Array): Uint8Array {
  return view.byteOffset === 0 && view.byteLength === view.buffer.byteLength
    ? view
    : new Uint8Array(view);
}

type Pending = { resolve: (value: WorkerReply) => void };
type WorkerReply = { response: Uint8Array; payloads: Uint8Array[] };

/**
 * A `Backend` whose bridges live in a dedicated Worker. Request payloads are transferred (the
 * caller's buffers detach), reply payloads come back transferred; commits are posted by the worker
 * before the reply of the call that produced them, so they reach `host.commit` in order ahead of
 * the call's settlement. `legacy` speaks the bytes-only 0.4 port (`call(request) → bytes`).
 */
async function workerBackend(legacy: boolean): Promise<Backend> {
  const worker = new Worker(new URL("backend-worker.js", location.href), { type: "module" });
  const pending = new Map<number, Pending>();
  const commits = new Map<number, (batch: Uint8Array) => void>();
  let nextSeq = 0;
  let nextId = 0;
  let ready: (() => void) | undefined;
  const started = new Promise<void>((resolve) => {
    ready = resolve;
  });
  worker.addEventListener("message", (event: MessageEvent) => {
    // oxlint-disable-next-line no-unsafe-type-assertion -- the worker's own message shapes
    const data = event.data as
      | { kind: "ready" }
      | { kind: "commit"; id: number; batch: Uint8Array }
      | { kind: "reply"; seq: number; response: Uint8Array; payloads: Uint8Array[] };
    if (data.kind === "ready") {
      ready?.();
    } else if (data.kind === "commit") {
      commits.get(data.id)?.(data.batch);
    } else {
      const entry = pending.get(data.seq);
      pending.delete(data.seq);
      entry?.resolve({ response: data.response, payloads: data.payloads });
    }
  });
  // oxlint-disable-next-line unicorn/require-post-message-target-origin -- a Worker port takes no origin
  worker.postMessage({ op: "init", legacy });
  await started;
  const rpc = async (
    message: Record<string, unknown>,
    transfer: Transferable[] = [],
  ): Promise<WorkerReply> =>
    new Promise((resolve) => {
      const seq = nextSeq;
      nextSeq += 1;
      pending.set(seq, { resolve });
      worker.postMessage({ ...message, seq }, transfer);
    });
  return {
    name: "marmot-wasm-worker",
    create: (host) => {
      const id = nextId;
      nextId += 1;
      commits.set(id, host.commit);
      // oxlint-disable-next-line unicorn/require-post-message-target-origin -- a Worker port takes no origin
      worker.postMessage({ op: "create", id, rows: host.load() });
      const handle = {
        open: async (config: Uint8Array) => {
          const reply = await rpc({ op: "open", id, request: config });
          return reply.response;
        },
        drain: async () => {
          const reply = await rpc({ op: "drain", id });
          return reply.response;
        },
        close: async () => {
          await rpc({ op: "close", id });
          commits.delete(id);
        },
        call: async (request: Uint8Array, payloads: Uint8Array[] = []) => {
          const owned = payloads.map(own);
          const reply = await rpc(
            { op: "call", id, request, payloads: owned },
            // oxlint-disable-next-line no-unsafe-type-assertion -- views over plain ArrayBuffers
            owned.map((p) => p.buffer as ArrayBuffer),
          );
          return legacy ? reply.response : reply;
        },
      };
      // oxlint-disable-next-line no-unsafe-type-assertion -- serves either port shape (see `legacy`)
      return handle as unknown as BridgeHandle;
    },
  };
}

async function publishAll(engine: Engine, port: RelayPort): Promise<void> {
  for (let round = 0; round < 64; round += 1) {
    // oxlint-disable-next-line no-await-in-loop
    await engine.whenDurable();
    // oxlint-disable-next-line no-await-in-loop
    const items = await engine.takeOutbound();
    if (items.length === 0) {
      return;
    }
    for (const item of items) {
      const results: RelayResult[] = [];
      for (const relay of item.relays) {
        // oxlint-disable-next-line no-await-in-loop
        results.push({ relay, status: await port.publish(relay, item.event) });
      }
      // oxlint-disable-next-line no-await-in-loop
      await engine.reportPublish(item.id, results);
    }
  }
  throw new Error("publishAll did not settle");
}

/** Collect main-thread long tasks over `body`, then return them with its result and duration. */
async function measured<T>(
  body: () => Promise<T>,
): Promise<{ value: T; ms: number; longTasks: number[] }> {
  const longTasks: number[] = [];
  const observer = new PerformanceObserver((list) => {
    for (const entry of list.getEntries()) {
      longTasks.push(Math.round(entry.duration));
    }
  });
  observer.observe({ type: "longtask", buffered: false });
  // Start the span in a fresh task so the observer is registered before the task it measures.
  await new Promise<void>((resolve) => {
    setTimeout(resolve);
  });
  const started = performance.now();
  const value = await body();
  const ms = performance.now() - started;
  // Long-task entries are delivered after the task ends: yield one macrotask before reading.
  await new Promise<void>((resolve) => {
    setTimeout(resolve, 50);
  });
  for (const entry of observer.takeRecords()) {
    longTasks.push(Math.round(entry.duration));
  }
  observer.disconnect();
  return { value, ms, longTasks };
}

let inline: Backend | undefined;

const round = (ms: number): number => Math.round(ms * 10) / 10;

const api: MediaHarness = {
  async init() {
    const { href } = new URL("marmot.mjs", location.href);
    // oxlint-disable-next-line no-unsafe-type-assertion -- the served module is packed src/index.ts
    const module_ = (await import(href)) as { load: typeof load };
    const response = await fetch("/marmot_wasm_bg.wasm");
    const bytes = new Uint8Array(await response.arrayBuffer());
    inline = await module_.load(bytes);
  },

  async run(options: MediaBenchOptions): Promise<MediaBenchSample[]> {
    if (inline === undefined) {
      throw new Error("init first");
    }
    const base = options.backend === "worker" ? await workerBackend(options.legacy) : inline;
    const meter = timed(base);
    const network = fakeRelay();
    const port = network.port("bench");
    const senderSigner = testSigner();
    const receiverSigner = testSigner();
    const open = async (signer: ReturnType<typeof testSigner>): Promise<Engine> =>
      Engine.open({
        backend: meter.backend,
        kv: memoryKv(),
        clock: manualClock(),
        signer,
        allowLoopback: true,
      });
    const sender = await open(senderSigner);
    const receiver = await open(receiverSigner);
    await receiver.ensureKeyPackage([RELAY]);
    await publishAll(receiver, port);
    const group = await sender.createGroup({
      name: "media",
      description: "",
      relays: [RELAY],
      invitees: [{ keyPackage: network.keyPackageOf(receiverSigner.pubkey), inboxRelays: [RELAY] }],
      components: [{ componentId: MEDIA_V2, data: mediaPolicy() }],
    });
    await publishAll(sender, port);
    await receiver.ingest(network.welcomesFor(receiverSigner.pubkey));
    await receiver.tick();
    await receiver.drain();
    const snapshot = await sender.group(group.id);
    const route = snapshot?.live?.nostrGroupId;
    if (route === undefined) {
      throw new Error("route missing");
    }
    const samples: MediaBenchSample[] = [];
    for (let rep = 0; rep < options.reps; rep += 1) {
      const plaintext = randomBytes(options.size);
      meter.reset();
      // oxlint-disable-next-line no-await-in-loop
      const seal = await measured(async () =>
        sender.sealAttachment(group.id, {
          plaintext,
          mediaType: "image/png",
          filename: `bench-${rep}.png`,
          dim: undefined,
          thumbhash: undefined,
        }),
      );
      const sealInCall = meter.inCall();
      // oxlint-disable-next-line no-await-in-loop
      await sender.sendMedia(group.id, "", [
        {
          handle: seal.value.handle,
          locators: [{ kind: "blossom-v1", value: `${BLOB}${seal.value.ciphertextSha256}` }],
        },
      ]);
      // oxlint-disable-next-line no-await-in-loop
      await publishAll(sender, port);
      const backlog = network.groupEvents(route, "bench");
      // oxlint-disable-next-line no-await-in-loop
      const reports = await receiver.ingest(backlog);
      // oxlint-disable-next-line no-await-in-loop
      const events = await receiver.drain();
      const message = events
        .filter(
          (e): e is { type: "message_received"; group: string; message: ReceivedMessage } =>
            e.type === "message_received",
        )
        .map((e) => e.message)
        .find((m) => m.attachments.length > 0);
      const attachment = message?.attachments[0];
      if (message === undefined || attachment?.type !== "ok") {
        throw new Error(
          `media message not received: ${JSON.stringify({ reports, events: events.map((e) => e.type) }, (_, v: unknown) => (typeof v === "bigint" ? v.toString() : v))}`,
        );
      }
      meter.reset();
      // oxlint-disable-next-line no-await-in-loop
      const opened = await measured(async () =>
        receiver.openAttachment(
          group.id,
          message.transportId,
          attachment.reference,
          seal.value.ciphertext,
        ),
      );
      const openInCall = meter.inCall();
      if (opened.value.length !== options.size) {
        throw new Error("opened plaintext length mismatch");
      }
      samples.push({
        sealMs: round(seal.ms),
        sealBackendMs: round(sealInCall),
        sealLongTasks: seal.longTasks,
        openMs: round(opened.ms),
        openBackendMs: round(openInCall),
        openLongTasks: opened.longTasks,
      });
    }
    await sender.close();
    await receiver.close();
    return samples;
  },
};

globalThis.__marmotMedia = api;
