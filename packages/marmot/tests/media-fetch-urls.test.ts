import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, test } from "vite-plus/test";

import type { EncryptedMediaPolicy, MediaReference } from "../src/backend/protocol.ts";
import { mediaFetchUrls } from "../src/media/index.ts";

type VectorPolicy = {
  allowed_locator_kinds: string[];
  endpoints: Array<{ locator_kind: string; base_url: string }>;
};

type VectorCase = {
  name: string;
  ciphertext_sha256: string;
  locators: Array<{ kind: string; value: string }>;
  policy: VectorPolicy | null;
  allow_loopback: boolean;
  expect: string[];
};

const vectors = JSON.parse(
  readFileSync(
    join(import.meta.dirname, "..", "..", "..", "vectors", "encrypted-media", "fetch-urls.json"),
    "utf8",
  ),
) as { cases: VectorCase[] };

function policyOf(policy: VectorPolicy | null): EncryptedMediaPolicy | undefined {
  return policy === null
    ? undefined
    : {
        allowedLocatorKinds: policy.allowed_locator_kinds,
        endpoints: policy.endpoints.map((endpoint) => ({
          locatorKind: endpoint.locator_kind,
          baseUrl: endpoint.base_url,
        })),
      };
}

function referenceOf(testcase: VectorCase): MediaReference {
  return {
    locators: testcase.locators,
    ciphertextSha256: testcase.ciphertext_sha256,
    plaintextSha256: "0".repeat(64),
    nonce: "010101010101010101010101",
    mediaType: "image/png",
    filename: "pic.png",
    dim: undefined,
    thumbhash: undefined,
  };
}

describe("mediaFetchUrls recorded vectors", () => {
  test.each(vectors.cases)("$name", (testcase) => {
    expect(
      mediaFetchUrls(referenceOf(testcase), policyOf(testcase.policy), {
        allowLoopback: testcase.allow_loopback,
      }),
    ).toStrictEqual(testcase.expect);
  });

  test("invalid ciphertext hex emits no endpoint fallback", () => {
    expect(
      mediaFetchUrls(
        referenceOf({ ...vectors.cases[0]!, ciphertext_sha256: "not-hex" }),
        policyOf(vectors.cases[0]!.policy),
      ),
    ).toStrictEqual(["https://cdn.example/blob"]);
  });
});
