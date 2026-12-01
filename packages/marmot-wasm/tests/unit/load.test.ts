import { describe, expect, test } from "vite-plus/test";

import { decodeOpenResponse, decodeResponse, utf8Encode } from "@qntx/marmot/backend";
import type { BridgeHost } from "@qntx/marmot/backend";

import { createBackend, load } from "../../src/index.ts";
import type { BridgeClass } from "../../src/index.ts";

const host: BridgeHost = {
  load: () => new Uint8Array([0]),
  commit: () => undefined,
};

/** A `MarmotBridge` stand-in that traps on `call`. */
const TrapBridge: BridgeClass = class {
  constructor() {}
  open = () => new Uint8Array([1]);
  call = (): Uint8Array[] => {
    throw new Error("unreachable trap");
  };
  drain = () => new Uint8Array([2]);
  close = () => undefined;
  free = () => undefined;
};

describe("createBackend", () => {
  test("a throwing call poisons the backend on every handle", async () => {
    const backend = createBackend(TrapBridge);
    const notices: string[] = [];
    const noticing = (tag: string): BridgeHost => ({
      ...host,
      poisoned: (error) => {
        notices.push(`${tag}:${error.kind}`);
      },
    });
    const first = backend.create(noticing("first"));
    const second = backend.create(noticing("second"));
    const trapped = decodeResponse(await first.call(utf8Encode("{}"), []));
    expect(trapped).toStrictEqual({ type: "error", error: { kind: "poisoned" } });
    expect(notices).toStrictEqual(["first:poisoned", "second:poisoned"]);
    const outcomes = [
      decodeResponse(await second.call(utf8Encode("{}"), [])),
      decodeResponse({ response: await first.drain(), payloads: [] }),
    ];
    expect(notices).toHaveLength(2);
    for (const response of outcomes) {
      expect(response).toStrictEqual({ type: "error", error: { kind: "poisoned" } });
    }
    const open = decodeOpenResponse(await second.open(utf8Encode("{}")));
    expect(open).toStrictEqual({ type: "error", error: { kind: "poisoned" } });
    await first.close();
    await second.close();
  });

  test("a host removed by close is not notified when a later call traps", async () => {
    const backend = createBackend(TrapBridge);
    const notices: string[] = [];
    const noticing = (tag: string): BridgeHost => ({
      ...host,
      poisoned: (error) => {
        notices.push(`${tag}:${error.kind}`);
      },
    });
    const live = backend.create(noticing("live"));
    const removed = backend.create(noticing("removed"));
    await removed.close();
    await live.call(utf8Encode("{}"), []);
    expect(notices).toStrictEqual(["live:poisoned"]);
    await live.close();
  });
});

describe("load", () => {
  test("rejects on invalid bytes", async () => {
    await expect(load(new Uint8Array([0, 97, 115, 109]))).rejects.toThrow(
      /expected|invalid|magic/i,
    );
  });
});
