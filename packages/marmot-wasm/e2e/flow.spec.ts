import { randomBytes } from "node:crypto";

import { expect, test } from "@playwright/test";
import { generateSecretKey } from "nostr-tools";

for (const backend of ["inline", "worker"] as const) {
  test(`runFlow over IndexedDB-backed members [${backend}]`, async ({ page }) => {
    test.setTimeout(300_000);
    const key = randomBytes(32).toString("base64");
    const secret = Buffer.from(generateSecretKey()).toString("base64");
    await page.goto("/");
    await page.evaluate(
      async (a: { k: string; s: string; b: "inline" | "worker" }) =>
        globalThis.__marmot.init(a.k, a.s, a.b),
      { k: key, s: secret, b: backend },
    );
    const timings = await page.evaluate(
      async (messages) => globalThis.__marmot.flow(messages),
      500,
    );
    // oxlint-disable-next-line no-console
    console.log(`chromium flow timings: ${JSON.stringify(timings)}`);
    expect(timings.send).toBeGreaterThan(0);
    expect(timings.ingest).toBeGreaterThanOrEqual(0);
  });
}
