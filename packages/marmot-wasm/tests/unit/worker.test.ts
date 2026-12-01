/**
 * Drive `workerBackend` and `installMarmotWorker` against each other over a `MessageChannel` pair:
 * the channel's ports give real structured clone and real transfer detachment, so ordering, payload
 * hand-over and poisoning are exercised exactly as in a browser worker.
 */

import { MessageChannel } from "node:worker_threads";

import { describe, expect, test } from "vite-plus/test";

import { decodeResponse, utf8Encode } from "@qntx/marmot/backend";
import type { Backend, BridgeHost } from "@qntx/marmot/backend";

import { createBackend, workerBackend } from "../../src/index.ts";
import type { BridgeClass, WorkerBackend, WorkerLike } from "../../src/index.ts";
import type { WorkerEvent, WorkerRequest } from "../../src/protocol.ts";
import { installMarmotWorker } from "../../src/worker.ts";
import type { WorkerScope } from "../../src/worker.ts";

type Port = {
  on: (type: "message", listener: (data: unknown) => void) => void;
  postMessage: (message: unknown, transfer?: ArrayBuffer[]) => void;
  close: () => void;
};

type ControlledWorker = {
  worker: WorkerLike;
  fire: (type: "error" | "messageerror") => void;
  terminates: () => number;
};

/** Wire one end of the channel as the host-side worker, with injectable error events. */
const controlledWorker = (port: Port): ControlledWorker => {
  const listeners = new Map<string, (event: never) => void>();
  let terminates = 0;
  return {
    worker: {
      postMessage: (message, transfer) => {
        port.postMessage(message, transfer);
      },
      addEventListener: (type, listener) => {
        if (type === "message") {
          port.on("message", (data) => {
            (listener as (event: { data: unknown }) => void)({ data });
          });
          return;
        }
        listeners.set(type, listener);
      },
      terminate: () => {
        terminates += 1;
        port.close();
      },
    },
    fire: (type) => {
      const listener = listeners.get(type);
      if (listener === undefined) {
        throw new Error(`no ${type} listener`);
      }
      (listener as (event: object) => void)({});
    },
    terminates: () => terminates,
  };
};

/** Wire one end of the channel as the host-side `WorkerLike`. */
const asWorker = (port: Port): WorkerLike => controlledWorker(port).worker;

/** Wire the other end as the worker scope. */
const asScope = (port: Port): WorkerScope => ({
  postMessage: (message, transfer) => {
    port.postMessage(message, transfer);
  },
  addEventListener: (_type, listener) => {
    port.on("message", (data) => {
      listener({ data: data as WorkerRequest });
    });
  },
});

type Fake = {
  backend: Backend;
  /** Records the order commit callbacks fire, tagged by handle creation order. */
  commits: Array<{ rows: number; batch: number[] }>;
  commitLog: string[];
};

/**
 * A fake `MarmotBridge`: `load` returns the rows it was constructed over; a `call` echoes the
 * request as response, returns its payloads, and synchronously produces one commit per call when
 * the request decodes to `{"commit":true}`.
 */
const fakeBackend = (): Backend => {
  const commits: Fake["commits"] = [];
  const Bridge: BridgeClass = class {
    rows: Uint8Array;
    commit: (batch: Uint8Array) => void;
    constructor(load: () => Uint8Array, commit: (batch: Uint8Array) => void) {
      this.rows = load();
      this.commit = commit;
    }
    open = (config: Uint8Array): Uint8Array => {
      void this;
      return config;
    };
    call = (request: Uint8Array, payloads: Uint8Array[]): Uint8Array[] => {
      const text = new TextDecoder().decode(request);
      if (text === JSON.stringify({ commit: true })) {
        this.commit(new Uint8Array([9, 9]));
      }
      if (text === JSON.stringify({ trap: true })) {
        throw new Error("trap in bridge");
      }
      return [request, ...payloads];
    };
    drain = (): Uint8Array => new Uint8Array([7]);
    close = () => undefined;
    free = () => undefined;
  };
  void commits;
  return { ...createBackend(Bridge), name: "fake" };
};

/** Connect both halves; returns the host backend once ready. */
async function connect(
  options?: Parameters<typeof workerBackend>[1],
  loadBackend?: (source: unknown) => Promise<Backend>,
): Promise<{
  backend: WorkerBackend;
  channel: MessageChannel;
  commitLog: string[];
  workerControl: ControlledWorker;
}> {
  const channel = new MessageChannel();
  const commitLog: string[] = [];
  installMarmotWorker(
    asScope(channel.port2 as unknown as Port),
    loadBackend ?? (async () => Promise.resolve(fakeBackend())),
  );
  const workerControl = controlledWorker(channel.port1 as unknown as Port);
  const backend = await workerBackend(workerControl.worker, options);
  return { backend, channel, commitLog, workerControl };
}

const host = (commitLog: string[], tag: string): BridgeHost => ({
  load: () => new Uint8Array([1, 2, 3]),
  commit: (batch) => {
    commitLog.push(`${tag}:${[...batch].join(",")}`);
  },
});

describe("workerBackend", () => {
  test("call echoes request and payloads; request payloads detach on transfer", async () => {
    const { backend, channel } = await connect();
    const handle = backend.create(host([], "a"));
    const request = utf8Encode("{}");
    const payload = new Uint8Array([5, 6, 7]);
    const out = await handle.call(request, [payload]);
    expect([...out.response]).toStrictEqual([...request]);
    expect(out.payloads.map((p) => [...p])).toStrictEqual([[5, 6, 7]]);
    expect(payload.byteLength).toBe(0);
    channel.port1.close();
    channel.port2.close();
  });

  test("create transfers the host rows, detaching the host buffer", async () => {
    const { backend, channel } = await connect();
    const rows = new Uint8Array([1, 2, 3]);
    const loaded = rows;
    backend.create({
      load: () => loaded,
      commit: () => undefined,
    });
    // Give the create message one macrotask to cross the channel.
    await new Promise<void>((resolve) => {
      setTimeout(resolve, 10);
    });
    expect(rows.byteLength).toBe(0);
    channel.port1.close();
    channel.port2.close();
  });

  test("a commit reaches host.commit before the producing call settles", async () => {
    const { backend, channel, commitLog } = await connect();
    const order: string[] = [];
    const handle = backend.create({
      load: () => new Uint8Array([1]),
      commit: (batch) => {
        order.push(`commit:${[...batch].join(",")}`);
      },
    });
    const response = await handle.call(utf8Encode(JSON.stringify({ commit: true })), []);
    order.push("settled");
    void response;
    expect(order).toStrictEqual(["commit:9,9", "settled"]);
    expect(commitLog).toStrictEqual([]);
    channel.port1.close();
    channel.port2.close();
  });

  test("open/drain/close round-trip by seq", async () => {
    const { backend, channel } = await connect();
    const handle = backend.create(host([], "a"));
    const config = utf8Encode("{}");
    expect([...(await handle.open(config))]).toStrictEqual([...config]);
    expect([...(await handle.drain())]).toStrictEqual([7]);
    await handle.close();
    channel.port1.close();
    channel.port2.close();
  });

  test("init rejection: a failing loader rejects workerBackend", async () => {
    const channel = new MessageChannel();
    installMarmotWorker(asScope(channel.port2 as unknown as Port), async () =>
      Promise.reject(new Error("wasm missing")),
    );
    await expect(workerBackend(asWorker(channel.port1 as unknown as Port))).rejects.toThrow(
      /wasm missing/,
    );
    channel.port1.close();
    channel.port2.close();
  });

  test("protocol mismatch: a worker speaking another protocol rejects init", async () => {
    const channel = new MessageChannel();
    // A stale worker: answer init with a foreign protocol revision instead of the real handler.
    (channel.port2 as unknown as Port).on("message", () => {
      // The first message is always init; answering a foreign protocol must fail the host side.
      channel.port2.postMessage({ kind: "ready", protocol: 999 } satisfies WorkerEvent);
    });
    await expect(workerBackend(asWorker(channel.port1 as unknown as Port))).rejects.toThrow(
      /protocol mismatch/,
    );
    channel.port1.close();
    channel.port2.close();
  });

  test("a bridge trap surfaces as fatal and poisons pending and later calls", async () => {
    const { backend, channel } = await connect();
    const notices: string[] = [];
    const handle = backend.create({
      ...host([], "a"),
      poisoned: (error) => {
        notices.push(error.kind);
      },
    });
    const first = decodeResponse(await handle.call(utf8Encode(JSON.stringify({ trap: true })), []));
    expect(first).toStrictEqual({ type: "error", error: { kind: "poisoned" } });
    expect(notices).toStrictEqual(["poisoned"]);
    const later = decodeResponse(await handle.call(utf8Encode("{}"), []));
    expect(later).toStrictEqual({ type: "error", error: { kind: "poisoned" } });
    expect(notices).toStrictEqual(["poisoned"]);
    const drain = decodeResponse({ response: await handle.drain(), payloads: [] });
    expect(drain).toStrictEqual({ type: "error", error: { kind: "poisoned" } });
    const opened = await handle.open(utf8Encode("{}"));
    expect(decodeResponse({ response: opened, payloads: [] })).toStrictEqual({
      type: "error",
      error: { kind: "poisoned" },
    });
    await handle.close();
    channel.port1.close();
    channel.port2.close();
  });

  test("a reply for an unknown seq poisons the backend", async () => {
    const { backend, channel } = await connect();
    const handle = backend.create(host([], "a"));
    const inflight = handle.call(utf8Encode("{}"), []);
    // Inject a foreign reply while the genuine call is in flight.
    channel.port2.postMessage({
      kind: "reply",
      seq: 4242,
      response: new Uint8Array(),
      payloads: [],
    } satisfies WorkerEvent);
    const out = decodeResponse(await inflight);
    expect(out).toStrictEqual({ type: "error", error: { kind: "poisoned" } });
    channel.port1.close();
    channel.port2.close();
  });

  test.each(["error", "messageerror"] as const)(
    "a worker %s while idle poisons every live host once",
    async (eventType) => {
      const { backend, channel, workerControl } = await connect();
      const notices: string[] = [];
      const noticing = (tag: string): BridgeHost => ({
        ...host([], tag),
        poisoned: (error) => {
          notices.push(`${tag}:${error.kind}`);
        },
      });
      backend.create(noticing("first"));
      backend.create(noticing("second"));
      workerControl.fire(eventType);
      expect(notices).toStrictEqual(["first:poisoned", "second:poisoned"]);
      workerControl.fire(eventType);
      expect(notices).toHaveLength(2);
      channel.port1.close();
      channel.port2.close();
    },
  );

  test("a worker-posted poisoned notice poisons every live host once", async () => {
    const { backend, channel } = await connect();
    const notices: string[] = [];
    const noticing = (tag: string): BridgeHost => ({
      ...host([], tag),
      poisoned: (error) => {
        notices.push(`${tag}:${error.kind}`);
      },
    });
    backend.create(noticing("first"));
    backend.create(noticing("second"));
    for (let attempt = 0; attempt < 2; attempt += 1) {
      channel.port2.postMessage({ kind: "poisoned" } satisfies WorkerEvent);
    }
    await new Promise<void>((resolve) => {
      setTimeout(resolve, 10);
    });
    expect(notices).toStrictEqual(["first:poisoned", "second:poisoned"]);
    channel.port1.close();
    channel.port2.close();
  });

  test("installMarmotWorker posts one poisoned notice across two handles", async () => {
    const channel = new MessageChannel();
    const scope = asScope(channel.port2 as unknown as Port);
    let poisonPosts = 0;
    installMarmotWorker(
      {
        postMessage: (message, transfer) => {
          poisonPosts += Number(message.kind === "poisoned");
          scope.postMessage(message, transfer);
        },
        addEventListener: scope.addEventListener,
      },
      async () => Promise.resolve(fakeBackend()),
    );
    const backend = await workerBackend(asWorker(channel.port1 as unknown as Port));
    const notices: string[] = [];
    const noticing = (tag: string): BridgeHost => ({
      ...host([], tag),
      poisoned: (error) => {
        notices.push(`${tag}:${error.kind}`);
      },
    });
    const first = backend.create(noticing("first"));
    backend.create(noticing("second"));
    const trapped = decodeResponse(
      await first.call(utf8Encode(JSON.stringify({ trap: true })), []),
    );
    expect(trapped).toStrictEqual({ type: "error", error: { kind: "poisoned" } });
    expect(poisonPosts).toBe(1);
    expect(notices).toStrictEqual(["first:poisoned", "second:poisoned"]);
    channel.port1.close();
    channel.port2.close();
  });

  test("close terminates the owned worker exactly once without a poison notice", async () => {
    const { backend, channel, workerControl } = await connect();
    const notices: string[] = [];
    const handle = backend.create({
      ...host([], "a"),
      poisoned: (error) => {
        notices.push(error.kind);
      },
    });
    const inflight = handle.call(utf8Encode("{}"), []);
    await backend.close();
    await backend.close();
    expect(workerControl.terminates()).toBe(1);
    expect(notices).toStrictEqual([]);
    const out = decodeResponse(await inflight);
    expect(out).toStrictEqual({ type: "error", error: { kind: "poisoned" } });
    channel.port2.close();
  });
});
