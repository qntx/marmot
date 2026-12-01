# @qntx/marmot

Marmot (MLS over Nostr) SDK for web, iOS and Android.

**Status: pre-alpha.** The package ships the typed engine surface plus its
storage and testing support under dedicated subpaths:

- `@qntx/marmot` / `@qntx/marmot/core` — spec registries and the shared
  result vocabulary.
- `@qntx/marmot/backend` — the `Backend` port (byte-oriented bridge calls),
  wire codecs, and `Engine`, the typed facade over it:

  ```ts
  import { Engine } from "@qntx/marmot/backend";

  const engine = await Engine.open({ backend, kv, signer, clock });
  ```

- `@qntx/marmot/storage` — the durable KV drivers `indexedDbKv`
  (browsers) and `sqliteKv` (an injected `SqlitePort`; op-sqlite's `DB`
  or a `node:sqlite`/`bun:sqlite` adapter satisfies it). Both **require**
  an injected `cipher` (encrypts every stored value, authenticating the
  row key as associated data so sealed values cannot be swapped between
  rows) and `lock` (`webLocks(navigator.locks)` or the process-local
  `localLocks()`) — a driver that cannot take the exclusive lock reports
  `StorageError` kind `locked`, and a driver is terminal after a failed
  `commit`. `sqliteKv` never closes the host-owned database.
- `@qntx/marmot/testing` — `memoryKv`, `manualClock`, `fakeRelay` and
  `runFlow` for engine-level suites without a browser.

All `src/` code is platform-neutral and Hermes V1-safe (no Node- or
browser-only globals, no `node:*` imports, no ES2023+ array methods);
platform capabilities arrive through the injected ports.

## Multi-device

Each Marmot installation is a device with its own `KeyPackage` slot (the
`d` tag), and an account's membership is per leaf: inviters — this SDK
and White Noise alike — add every fresh slot they are shown. A new
device sees a group only after an admin invites the account again, or
when the group is founded with `createGroup`'s default
`includeOwnDevices`, which adds the account's sibling slots as
`own_devices` (a MAY — lookup failures found without them).

`GroupSnapshot.access` names how this device's copy stands — it alone
decides send-permission and row state: `active`; `stalled` when a stall
suspicion survives one full refetch; `unrecoverable` when the copy lost
its key schedule; `removed_device` when this device left or was dropped
while the account stays on its other leaves; `removed` for a
whole-account removal; `disbanded` for a terminal disband;
`quarantined` when hydration refused the copy at open. `id` through
`members` are durable record facts; `live` carries the facts only a
loaded MLS state answers and is `undefined` for a disbanded or
quarantined copy — a live snapshot's `nostrGroupId` is `undefined` when
the group has no routing component, never a placeholder. `members`
carries one entry per account with `devices`, its leaf count — a
sibling leaf leaving fires no member event, so hosts re-read the
snapshot on `epoch_changed`. A stalled, removed-device or unrecoverable copy is
replaced by an admin re-invite: the client surfaces `rejoin_offered`,
the host shows it, and `confirmRejoin` installs the new local copy while
delivered history stays; messages between the stall and the rejoin
epoch are not recoverable. `declineRejoin` drops the offer. An admin
heals a stuck member with `readdMember`, which removes and re-invites
the account's leaves exactly once. `open` also audits the device's own
`KeyPackage` slot daily, outranking any foreign publication of the same
slot.

## Invites

`onInvite` reports `joined` when a Welcome installs and `pending` when the
signer refused or failed to open a gift wrap. The client stores no wraps,
only a per-inbox-relay floor in its cursor state, so a refused invite
re-surfaces as `pending` after any restart or `retryInvites()` until it is
opened, permanently rejected, or its `createdAt` is 30 days old — after
that it is given up on this device. Nothing retries on its own: call
`retryInvites()` once the signer is available again (an unlocked
extension, an approved remote signer).

### Host-owned inbox

`MarmotClient.open` takes a required `inbox` — who unwraps this account's
NIP-17 gift wraps. `inbox: "client"` (the usual choice) opens the kind-1059
subscription itself. `inbox: "host"` is for a host that already runs its
own NIP-17 inbox (for example one inbox covering several accounts or
devices): the client opens no kind-1059 subscription, keeps no inbox
cursor or floor, and the host's own kind-10050 — which the client's
`publishInboxRelays` would overwrite — stays authoritative. In host mode
`retryInvites()` and `publishInboxRelays()` reject with
`wrong_inbox_owner`.

In host mode the host unwraps each kind-1059 wrap itself; when the rumor
is kind 444 it forwards the untouched wrap to `ingestWrap`, which verifies
the event id and signature, then peels and validates it through the same
engine path a subscription-delivered wrap takes — `joined`,
`message_received` and the other session events dispatch after the ingest
is durable. There is no gift-wrap budget and no retry state on this side:
delivery is entirely the host's forwarding.

- Forwarding a Welcome costs one NIP-59 unwrap — two signer NIP-44
  decrypts (outer wrap, then seal) — per forwarded wrap, not per message.
- Re-feeding the same wrap is answered by the ingress dedup ring as
  `rejected{duplicate}` — no signer calls, no second join.
- A non-Welcome wrap must not be forwarded; if it is, the outcome is
  `rejected{invalid_encoding}` — one unwrap, no state change — and the
  wrap is still dedup-marked, so a re-feed is `rejected{duplicate}`.
- A signer refusal or failure reports `unavailable{signer_refused}` /
  `unavailable{signer_failed}` and emits `pending` — with no floor on this
  device: re-delivery is the host re-forwarding the wrap.

The mode is recorded in the cursor blob at open; reopening in the other
mode is `wrong_inbox_owner`. Switching deliberately means clearing the
`CursorStore` — one full refetch and one signer probe — while an
undecodable blob adopts the option's mode.

A White Noise device of the same account lists each Meowl device as an
unrecognized sign-in; tell users to answer "Not now" there — "This
wasn't me" makes White Noise warn that the account's key may be
compromised. The protocol cannot fix this (a draft device-group
limitation).

## Groups and encrypted media

`createGroup` installs a group's initial encrypted-media policy as typed
data — never raw component bytes:

```ts
const policy = {
  allowedLocatorKinds: ["blossom-v1"],
  endpoints: [{ locatorKind: "blossom-v1", baseUrl: "https://media.example" }],
};

const group = await client.createGroup({
  name: "photos",
  description: "",
  relays: ["wss://relay.example"],
  encryptedMedia: policy,
});
```

An admin replaces the policy with
`client.setEncryptedMediaPolicy(group.id, policy)`. The bridge validates
and encodes the `0x800b` component; endpoint base URLs must be normalized
`http`/`https` URLs without credentials, query or fragment, every endpoint
kind must be allowed, and the policy must allow at least one locator kind.

`client.sendMedia(group.id, media, upload)` seals every attachment inside
the serialized engine queue, runs `upload` outside it, then sends the
returned locators back inside it. It resolves a `SentMedia`:

```ts
const sent = await client.sendMedia(
  group.id,
  {
    caption: "a pic",
    attachments: [
      {
        plaintext: bytes,
        mediaType: "image/png",
        filename: "pic.png",
      },
    ],
  },
  async (blob) => [{ kind: "blossom-v1", value: await uploadBlob(blob) }],
);

sent.outcome; // what the send produced
sent.message; // the sender's inner event
sent.attachments; // the exact MediaReference[] serialized as imeta tags
```

`attachments` is ordered with the message's `imeta` tags; hosts use those
references for rendering, fetch and `openAttachment` instead of
re-deriving them. Plaintext buffers handed to `sendMedia` — and ciphertext
buffers handed to `openAttachment` — may be transferred by a backend and
must not be reused. An upload failure discards the sealed handles and
rejects `upload_failed`.

`mediaFetchUrls(reference, policy, { allowLoopback })` is the pure helper
for choosing fetch candidates. `blossom-v1` is the only locator kind this
client supports and it must also be allowed by the group's current policy:
`undefined` policy (a group without `0x800b`) or a policy without
`blossom-v1` returns an empty list. Explicit `blossom-v1` locators come
first in reference order, then fallback URLs for each `blossom-v1` endpoint
in endpoint order — the base URL with all trailing slashes stripped, `/`,
then the lowercase ciphertext hash. Exact duplicates keep their first
position, and malformed or unsafe destinations fail the same
`safeMediaUrl` gate as every peer-supplied media URL (`allowLoopback`
admits loopback only).

The raw component surface is intentionally not on `MarmotClient`:
`updateAppComponents` and `createGroup({ components })` are removed. Use
`encryptedMedia` and `setEncryptedMediaPolicy` plus the typed profile,
avatar, retention, admin and lifecycle setters. The lower-level
`Engine.updateAppComponents` remains only for conformance tests that must
move raw component bytes.

## Terminal backend poisoning

A bridge backend is terminal once it poisons. The first observation —
a host callback while idle, a background pump pass, or a client call —
emits exactly one `onError` notice: a `MarmotError` of kind `engine`,
code `poisoned`. Later client calls reject with that same typed error and
do not emit another notice. `close()` remains safe and idempotent after
poisoning; discard the backend and reopen from durable rows to continue.

## License

Licensed under either of Apache-2.0 or MIT, at your option.
