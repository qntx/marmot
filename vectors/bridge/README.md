# `vectors/bridge/` — mk-bridge wire vectors

Canonical JSON encodings for the `mk-bridge` host protocol (crate
`crates/mk-bridge`). One file per wire enum: a JSON object mapping each
variant tag to one canonical encoding. `config.json` is one open config and
`call.json` one call envelope.

Encoding rules: UTF-8 JSON; byte arrays are lowercase hex strings; `u64`
values are decimal strings; `u8`/`u16`/`u32` are JSON numbers; options are
always present (`null` when absent — a report semantics `category: null`
is the client layer's `unmapped` category). Data-carrying enums are internally
tagged `"type"` (the error enum uses `"kind"`), fieldless enums are plain
`snake_case` strings.

Bulk byte fields are payload references: a JSON number indexing the call's
or the reply's binary payload list. Exactly four fields are references —
`seal_attachment`'s `attachment.plaintext`, `open_attachment`'s
`ciphertext`, `sealed_attachment`'s `ciphertext` and `attachment`'s
`plaintext` — every other byte field stays hex. A call carries at most 8
payloads whose sizes sum to at most 67108864 bytes (64 MiB); every request
payload is referenced exactly once, and a request type without payload
fields carries none. `payloads.json` documents the limits and the error
cases (`invalid_request`/`"payload"`, `too_large`).

| File | Type |
| --- | --- |
| `request.json` | `Request` |
| `result.json` | `OpResult` |
| `response.json` | `Response` |
| `open_response.json` | `OpenResponse` |
| `event.json` | `SessionEvent` |
| `error.json` | `BridgeError` |
| `signer_op.json` | `SignerOp` |
| `signer_result.json` | `SignerResult` |
| `send_outcome.json` | `SendOutcome` |
| `message_intent.json` | `MessageIntent` |
| `semantics.json` | `Semantics` |
| `report_category.json` | `ReportCategory` |
| `drop_reason.json` | `DropReason` |
| `publish_resolution.json` | `PublishResolution` |
| `input_outcome.json` | `InputOutcome` |
| `availability_category.json` | `AvailabilityCategory` |
| `group_change.json` | `GroupChange` |
| `relay_status.json` | `RelayStatus` |
| `outbound_purpose.json` | `OutboundPurpose` |
| `group_state.json` | `GroupState` |
| `group_access.json` | `GroupAccess` |
| `local_state.json` | `LocalState` |
| `attachment_result.json` | `AttachmentResult` |
| `config.json` | `Config` |
| `call.json` | `CallEnvelope` |
| `payloads.json` | payload limits and error cases |

`crates/mk-bridge/tests/vectors.rs` decodes every entry, re-encodes it,
asserts `serde_json::Value` equality, checks the key equals the decoded
variant's tag, and checks the key set equals the enum's full serde-derived
variant set.
