import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";

import type { MediaBenchSample } from "./types.ts";

/**
 * Attachment seal/open on the main thread: 4 MiB and 20 MiB, with the bridge in the page realm
 * (`inline`) and in a dedicated Worker (`worker`). `MEDIA_BENCH_LEGACY=1` drives the bytes-only 0.4
 * port for the before/after comparison (no assertions then). Results land in
 * `target/media-bench-<label>.json`.
 */

const MIB = 1024 * 1024;
const SIZES = [4 * MIB, 20 * MIB];
const BACKENDS = ["inline", "worker"] as const;
const REPS = 3;
/** The main-thread budget for anything the caller's realm does around the backend call. */
const BUDGET_MS = 50;

const legacy = process.env["MEDIA_BENCH_LEGACY"] === "1";
const label = process.env["MEDIA_BENCH_LABEL"] ?? (legacy ? "before" : "after");

type Row = {
  backend: (typeof BACKENDS)[number];
  size: number;
  samples: MediaBenchSample[];
};

function max(values: number[]): number {
  let out = 0;
  for (const value of values) {
    out = Math.max(out, value);
  }
  return out;
}

test("chromium media: main-thread cost of attachment seal/open", async ({ page }) => {
  test.setTimeout(600_000);
  await page.goto("/media");
  await page.evaluate(async () => globalThis.__marmotMedia.init());
  const rows: Row[] = [];
  for (const backend of BACKENDS) {
    for (const size of SIZES) {
      // oxlint-disable-next-line no-await-in-loop
      const samples = await page.evaluate(
        async (options) => globalThis.__marmotMedia.run(options),
        { size, backend, legacy, reps: REPS },
      );
      rows.push({ backend, size, samples });
    }
  }
  const dir = fileURLToPath(new URL("../target/", import.meta.url));
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    `${dir}media-bench-${label}.json`,
    `${JSON.stringify({ label, legacy, userAgent: await page.evaluate(() => navigator.userAgent), rows }, undefined, 2)}\n`,
  );
  if (legacy) {
    return;
  }
  for (const { backend, size, samples } of rows) {
    for (const sample of samples) {
      const where = `${backend} ${size / MIB} MiB`;
      // Caller-realm work around the backend call: envelope encode/decode, no payload encoding.
      expect(sample.sealMs - sample.sealBackendMs, `${where} seal overhead`).toBeLessThan(
        BUDGET_MS,
      );
      expect(sample.openMs - sample.openBackendMs, `${where} open overhead`).toBeLessThan(
        BUDGET_MS,
      );
      if (backend === "worker") {
        // The crypto runs in the Worker: the main thread sees no long task at all over the span.
        expect(max(sample.sealLongTasks), `${where} seal long task`).toBeLessThan(BUDGET_MS);
        expect(max(sample.openLongTasks), `${where} open long task`).toBeLessThan(BUDGET_MS);
      }
    }
  }
});
