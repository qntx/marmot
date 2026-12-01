/**
 * `media` — pure media helpers shared by hosts. `mediaFetchUrls` mirrors mk-core's media locator
 * policy and `BlobEndpoint::fetch_url` construction while applying the same destination-safety gate
 * as `safeMediaUrl`.
 */

import type { EncryptedMediaPolicy, MediaReference } from "../backend/protocol.ts";
import { safeMediaUrl } from "../transport/url.ts";

const HEX32 = /^[0-9a-f]{64}$/;

/** The only locator kind this client supports; fallback construction is defined only for it. */
const BLOSSOM_LOCATOR_KIND_V1 = "blossom-v1";

/**
 * The ordered fetch candidates for one validated media reference.
 *
 * `blossom-v1` is the only locator kind this client supports, and it must also be allowed by the
 * group's current policy: with no policy (`undefined`), or a policy that does not allow
 * `blossom-v1`, the reference is unfetchable and the answer is empty. Explicit `blossom-v1`
 * locators come first in reference order; fallback URLs constructed from the policy's `blossom-v1`
 * endpoints follow in endpoint order. Exact duplicate URLs keep their first position. Every
 * candidate must pass `safeMediaUrl` with `allowLoopback`; malformed, private, non-loopback-`http`,
 * fragment/userinfo-carrying, or otherwise unsafe values are omitted. Fallback construction follows
 * `BlobEndpoint::fetch_url`: all trailing `/` bytes are removed from the endpoint base URL before
 * `/` plus the lowercase ciphertext hash is appended.
 */
export function mediaFetchUrls(
  reference: MediaReference,
  policy: EncryptedMediaPolicy | undefined,
  options?: { allowLoopback?: boolean },
): string[] {
  const allowLoopback = options?.allowLoopback ?? false;
  const urls: string[] = [];
  const seen = new Set<string>();
  const push = (url: string): void => {
    if (!seen.has(url) && safeMediaUrl(url, allowLoopback)) {
      seen.add(url);
      urls.push(url);
    }
  };

  if (policy === undefined || !policy.allowedLocatorKinds.includes(BLOSSOM_LOCATOR_KIND_V1)) {
    return [];
  }
  for (const locator of reference.locators) {
    if (locator.kind === BLOSSOM_LOCATOR_KIND_V1) {
      push(locator.value);
    }
  }

  if (HEX32.test(reference.ciphertextSha256)) {
    for (const endpoint of policy.endpoints) {
      if (endpoint.locatorKind === BLOSSOM_LOCATOR_KIND_V1) {
        push(`${endpoint.baseUrl.replace(/\/+$/, "")}/${reference.ciphertextSha256}`);
      }
    }
  }
  return urls;
}
