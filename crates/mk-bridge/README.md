# mk-bridge

Marmot kit bridge: a pure-Rust, byte-oriented host protocol that surfaces the
`mk-core` session API to wasm and JavaScript hosts.

```text
mk-core -> mk-bridge -> mk-wasm -> @qntx/marmot-wasm
```

A host owns storage, the clock and the account signer; the bridge owns a
`mk_core::Session`. Every entry point on `Bridge` is bytes-in/bytes-out JSON
and never returns `Result` or panics:

- `open(config)` — decode the open config (`protocol_version`, `account`,
  `now`, `allow_loopback`, `client_name`), load durable rows through
  `Host::load`, and answer `ready`, `needs_account_proof` or `error`.
- `call(request, payloads)` — `{now, request}` envelopes plus the call's
  binary payloads; one request variant per `Session` surface. Engine work
  that awaits an `AccountSigner` operation suspends mid-call: the response
  is `signer_pending` listing numbered `SignerRequest`s, and the host
  resumes with `signer_reply`. The answer is a `Reply`: the encoded
  response envelope plus the reply's binary payloads.
- `drain()` — the queued session events (`message_received`,
  `group_state_changed`, `publish_resolved`, ...).
- `close()` — release the session.

## Host contract

```rust
pub trait Host {
    fn load(&mut self) -> Result<Vec<u8>, HostError>;
    fn commit(&mut self, batch: &[u8]) -> Result<(), HostError>;
}
```

`load` returns every durable row encoded by `encode_rows`/`decode_rows`
(version byte, `u32` count, then `[key len][key][value len][value]` per row).
`commit` receives one `KvBatch::encode` payload at a time, strictly in
sequence order, after every session poll and before every response. The host
acknowledges durability through `ack_durable { seq }`; staged outbound items
only appear in `take_outbound` once their gating batch is acknowledged.

A `HostError` from `load` or `commit` poisons the bridge (`host_failed` on
the failing call, `poisoned` after): the session is over and must be
reopened from durable rows.

## Protocol

`PROTOCOL_VERSION = 14`. Requests over `MAX_REQUEST_BYTES` (64 MiB) are
refused with `too_large`. Encoding rules: UTF-8 JSON; bytes as lowercase hex;
`u64` as decimal strings; `u8`/`u16`/`u32` as JSON numbers; options always
emitted with `null` for absent values; internally-tagged enums with snake_case
variant names; `deny_unknown_fields`. Serde error messages are never
surfaced — decode failures map to `invalid_request` with a fixed reason
label. Any change to an existing message's shape bumps `PROTOCOL_VERSION`;
every protocol variant has a canonical encoding in `vectors/bridge` (see
`vectors/bridge/README.md`), replayed by `tests/vectors.rs`.

Only `send_message` accepts `expected_members`. An unchecked send encodes
it as `null`. Both decoders also accept omission. For a checked send, pass
an array of 32-byte account pubkeys in lowercase hex, including the sender.
Order and duplicates do not affect the comparison.

A roster mismatch returns `membership_changed` before encryption. Even
with matching accounts, a pending commit can return `group_busy` instead
of queuing the send. If the epoch or branch changes during preparation,
the pin check returns `engine` with detail `app_message_epoch_mismatch`.
That failure alone does not imply a membership change.

## Binary payloads

Bulk byte fields never hex-encode into the envelope. Exactly four fields
are **payload references** — a JSON number indexing the call's or the
reply's payload list:

| Message                    | Field                  | Direction     |
| -------------------------- | ---------------------- | ------------- |
| `seal_attachment` request  | `attachment.plaintext` | host → bridge |
| `open_attachment` request  | `ciphertext`           | host → bridge |
| `sealed_attachment` result | `ciphertext`           | bridge → host |
| `attachment` result        | `plaintext`            | bridge → host |

Rules:

- Every request payload is referenced exactly once. An index out of range,
  a second reference to the same index, an unreferenced payload, or any
  payload on a request type without payload fields is
  `invalid_request { reason: "payload" }` — checked before the request
  touches session state.
- At most `MAX_PAYLOADS = 8` payloads per call; more is
  `invalid_request { reason: "payload" }`.
- The sum of a call's request payload bytes is bounded by
  `MAX_PAYLOAD_BYTES` (64 MiB) — `too_large` — checked from the lengths
  alone before any copy. `payload_bounds_error(lengths)` is exported so
  shells (`mk-wasm`, `mk-ffi`) reject oversized calls before copying a
  single payload byte.
- `seal_attachment` refuses a plaintext whose ciphertext (plaintext plus
  the 16-byte tag) would exceed `MAX_PAYLOAD_BYTES`, so every sealed blob
  fits a peer's `open_attachment`.
- Result payloads are indexed in order from 0; error and `signer_pending`
  responses carry no payloads, and `open`/`drain` carry none.

`monotonic_ms` may never regress across calls (`clock_regressed`). Signer
operations are numbered per bridge and answered exactly once each
(`unknown_signer_request` otherwise; a result kind that does not fit the
operation is `invalid_request { reason: "value" }`).

Result payloads that carry more than their request implies:

| Request        | Result          | Note                                                                                                                                                                              |
| -------------- | --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `create_group` | `group_created` | The full `GroupSnapshot`, not just the group id — hosts need `live.nostr_group_id`, the 32-byte transport route publishes carry (`null` when the group has no routing component). |
| `send_media`   | `media_sent`    | The exact `MediaReference`s serialized into the message's `imeta` tags, so hosts can hand them to upload bookkeeping and fetch helpers without re-deriving them.                  |

The group encrypted-media policy crosses the bridge typed only:
`create_group.encrypted_media` and `set_encrypted_media_policy` carry the
decoded `EncryptedMediaPolicy` (`allowed_locator_kinds`, `endpoints`); the
bridge encodes and validates the `0x800b` component bytes internally.
`update_app_components` remains the generic raw-component escape hatch for
components without a typed surface.

## Timing

Engine futures register timers through the surrounding async runtime: on
native, calls that drive engine work must run inside a runtime context with
a time driver (the same requirement `mk-core` documents, exercised here via
`#[tokio::test]`); on wasm the engine uses gloo timers. The crate itself
takes no runtime dependency.
