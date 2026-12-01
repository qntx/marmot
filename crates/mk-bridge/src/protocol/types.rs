//! Plain data wire types mirroring `mk-core` public values field-for-field,
//! plus the `From` conversions between them.
//!
//! `mk-core` enums are `#[non_exhaustive]`: a future variant has no honest
//! wire encoding, so output-side wire enums carry a final `unmapped`
//! variant that wildcard arms produce. Input-side enums mirror only what
//! `mk-core` accepts today — anything else fails strict decode.

use mk_core as core;
use serde::{Deserialize, Serialize};

use super::ser::{hex_bytes, hex_str, hex_str_seq, opt_hex32, opt_u64_str, u64_str};

/// One reading of the injected clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Time {
    /// Milliseconds since the Unix epoch (decimal string).
    #[serde(with = "u64_str")]
    pub unix_ms: u64,
    /// Milliseconds on a monotonic scale (decimal string).
    #[serde(with = "u64_str")]
    pub monotonic_ms: u64,
}

impl From<core::Time> for Time {
    fn from(time: core::Time) -> Self {
        Self {
            unix_ms: time.unix_ms,
            monotonic_ms: time.monotonic_ms,
        }
    }
}

impl From<Time> for core::Time {
    fn from(time: Time) -> Self {
        Self {
            unix_ms: time.unix_ms,
            monotonic_ms: time.monotonic_ms,
        }
    }
}

/// A signed NIP-01 event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Event id (SHA-256 of the NIP-01 serialization), 32-byte hex.
    #[serde(with = "hex_str")]
    pub id: [u8; 32],
    /// Signer's account key, 32-byte hex.
    #[serde(with = "hex_str")]
    pub pubkey: [u8; 32],
    /// Unix seconds (decimal string).
    #[serde(with = "u64_str")]
    pub created_at: u64,
    /// Nostr kind.
    pub kind: u16,
    /// Tag list: each entry is an array of strings.
    pub tags: Vec<Vec<String>>,
    /// Content string.
    pub content: String,
    /// BIP-340 schnorr signature over `id`, 64-byte hex.
    #[serde(with = "hex_str")]
    pub sig: [u8; 64],
}

impl From<Event> for core::Event {
    fn from(event: Event) -> Self {
        Self {
            id: core::EventId(event.id),
            pubkey: core::AccountId(event.pubkey),
            created_at: event.created_at,
            kind: event.kind,
            tags: event.tags,
            content: event.content,
            sig: event.sig,
        }
    }
}

impl From<core::Event> for Event {
    fn from(event: core::Event) -> Self {
        Self {
            id: event.id.0,
            pubkey: event.pubkey.0,
            created_at: event.created_at,
            kind: event.kind,
            tags: event.tags,
            content: event.content,
            sig: event.sig,
        }
    }
}

/// An unsigned NIP-01 event: everything except `id` and `sig`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedEvent {
    /// Signer's account key, 32-byte hex.
    #[serde(with = "hex_str")]
    pub pubkey: [u8; 32],
    /// Unix seconds (decimal string).
    #[serde(with = "u64_str")]
    pub created_at: u64,
    /// Nostr kind.
    pub kind: u16,
    /// Tag list.
    pub tags: Vec<Vec<String>>,
    /// Content string.
    pub content: String,
}

impl From<UnsignedEvent> for core::UnsignedEvent {
    fn from(event: UnsignedEvent) -> Self {
        Self {
            pubkey: core::AccountId(event.pubkey),
            created_at: event.created_at,
            kind: event.kind,
            tags: event.tags,
            content: event.content,
        }
    }
}

impl From<core::UnsignedEvent> for UnsignedEvent {
    fn from(event: core::UnsignedEvent) -> Self {
        Self {
            pubkey: event.pubkey.0,
            created_at: event.created_at,
            kind: event.kind,
            tags: event.tags,
            content: event.content,
        }
    }
}

/// One way to fetch an attachment: a `locator <kind> <value>` field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Locator {
    /// The locator scheme.
    pub kind: String,
    /// The locator value (a URL).
    pub value: String,
}

impl From<Locator> for core::media::Locator {
    fn from(locator: Locator) -> Self {
        Self {
            kind: locator.kind,
            value: locator.value,
        }
    }
}

impl From<core::media::Locator> for Locator {
    fn from(locator: core::media::Locator) -> Self {
        Self {
            kind: locator.kind,
            value: locator.value,
        }
    }
}

/// A validated `encrypted-media-v2` attachment reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaReference {
    /// Locators in tag order.
    pub locators: Vec<Locator>,
    /// SHA-256 of the ciphertext blob, hex.
    #[serde(with = "hex_str")]
    pub ciphertext_sha256: [u8; 32],
    /// SHA-256 of the plaintext, hex.
    #[serde(with = "hex_str")]
    pub plaintext_sha256: [u8; 32],
    /// The 12-byte AEAD nonce, hex.
    #[serde(with = "hex_str")]
    pub nonce: [u8; 12],
    /// The canonical media type.
    pub media_type: String,
    /// The filename.
    pub filename: String,
    /// Optional `WxH` dimensions.
    pub dim: Option<String>,
    /// Optional thumbhash.
    pub thumbhash: Option<String>,
}

impl From<MediaReference> for core::media::MediaReference {
    fn from(reference: MediaReference) -> Self {
        Self {
            locators: reference
                .locators
                .into_iter()
                .map(core::media::Locator::from)
                .collect(),
            ciphertext_sha256: reference.ciphertext_sha256,
            plaintext_sha256: reference.plaintext_sha256,
            nonce: reference.nonce,
            media_type: reference.media_type,
            filename: reference.filename,
            dim: reference.dim,
            thumbhash: reference.thumbhash,
        }
    }
}

impl From<core::media::MediaReference> for MediaReference {
    fn from(reference: core::media::MediaReference) -> Self {
        Self {
            locators: reference.locators.into_iter().map(Locator::from).collect(),
            ciphertext_sha256: reference.ciphertext_sha256,
            plaintext_sha256: reference.plaintext_sha256,
            nonce: reference.nonce,
            media_type: reference.media_type,
            filename: reference.filename,
            dim: reference.dim,
            thumbhash: reference.thumbhash,
        }
    }
}

/// The stable category of one rejected `imeta` attachment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentRejection {
    /// Not a decodable `imeta` tag.
    InvalidStructure,
    /// The `v` field names an unimplemented format.
    UnsupportedFormat,
    /// A required field is absent or empty.
    MissingField,
    /// A single-occurrence field appears more than once.
    DuplicateField,
    /// A present field has an invalid value.
    MalformedField,
    /// An `mk-core` rejection kind this wire version does not know.
    Unmapped,
}

impl From<core::media::AttachmentRejection> for AttachmentRejection {
    fn from(rejection: core::media::AttachmentRejection) -> Self {
        match rejection {
            core::media::AttachmentRejection::InvalidStructure => Self::InvalidStructure,
            core::media::AttachmentRejection::UnsupportedFormat => Self::UnsupportedFormat,
            core::media::AttachmentRejection::MissingField => Self::MissingField,
            core::media::AttachmentRejection::DuplicateField => Self::DuplicateField,
            core::media::AttachmentRejection::MalformedField => Self::MalformedField,
            // `AttachmentRejection` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// One `imeta` attachment entry on a received message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AttachmentResult {
    /// A valid reference.
    Ok {
        /// The attachment reference.
        reference: MediaReference,
    },
    /// The `imeta` tag was rejected.
    Rejected {
        /// The stable rejection category.
        reason: AttachmentRejection,
    },
}

/// One default blob-store endpoint of the group's media policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobEndpoint {
    /// The locator kind this endpoint serves.
    pub locator_kind: String,
    /// The server's base URL.
    pub base_url: String,
}

impl From<core::media::BlobEndpoint> for BlobEndpoint {
    fn from(endpoint: core::media::BlobEndpoint) -> Self {
        Self {
            locator_kind: endpoint.locator_kind,
            base_url: endpoint.base_url,
        }
    }
}

/// The group's `encrypted-media-v2` policy (`0x800b` component), decoded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedMediaPolicy {
    /// Locator kinds a sender may emit and receivers may fetch.
    pub allowed_locator_kinds: Vec<String>,
    /// Default blob endpoints, in policy order.
    pub endpoints: Vec<BlobEndpoint>,
}

impl From<core::media::EncryptedMediaPolicy> for EncryptedMediaPolicy {
    fn from(policy: core::media::EncryptedMediaPolicy) -> Self {
        Self {
            allowed_locator_kinds: policy.allowed_locator_kinds,
            endpoints: policy
                .endpoints
                .into_iter()
                .map(BlobEndpoint::from)
                .collect(),
        }
    }
}

impl From<EncryptedMediaPolicy> for core::media::EncryptedMediaPolicy {
    fn from(policy: EncryptedMediaPolicy) -> Self {
        Self {
            allowed_locator_kinds: policy.allowed_locator_kinds,
            endpoints: policy
                .endpoints
                .into_iter()
                .map(|endpoint| core::media::BlobEndpoint {
                    locator_kind: endpoint.locator_kind,
                    base_url: endpoint.base_url,
                })
                .collect(),
        }
    }
}

/// The group's `0x8006` agent text stream policy. `StreamRoles` carries a
/// private mask in `mk-core`; the wire exposes the raw role bitmasks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentStreamPolicy {
    /// Roles every member must advertise (bitmask).
    pub required_roles: u8,
    /// Roles members may hold (bitmask).
    pub allowed_roles: u8,
    /// Maximum plaintext bytes per stream frame.
    pub max_plaintext_frame_len: u32,
    /// Replay-protection time-to-live in seconds.
    pub replay_ttl_secs: u32,
}

impl From<core::agent_stream::AgentStreamPolicy> for AgentStreamPolicy {
    fn from(policy: core::agent_stream::AgentStreamPolicy) -> Self {
        // `StreamRoles`' mask is private in `mk-core`; the canonical `0x8006`
        // component encoding (`required u8, allowed u8` in the first two
        // bytes) exposes it without guessing bits.
        let (required_roles, allowed_roles) = match policy.to_component() {
            Ok(update) => match update.data.as_slice() {
                [required, allowed, ..] => (*required, *allowed),
                _ => (
                    roles_mask(policy.required_roles),
                    roles_mask(policy.allowed_roles),
                ),
            },
            Err(_) => (
                roles_mask(policy.required_roles),
                roles_mask(policy.allowed_roles),
            ),
        };
        Self {
            required_roles,
            allowed_roles,
            max_plaintext_frame_len: policy.max_plaintext_frame_len,
            replay_ttl_secs: policy.replay_ttl_secs,
        }
    }
}

/// Rebuild the mask from the three public role constants when the canonical
/// component encoding is unavailable.
fn roles_mask(roles: core::agent_stream::StreamRoles) -> u8 {
    u8::from(roles.contains(core::agent_stream::StreamRoles::RECEIVE))
        | u8::from(roles.contains(core::agent_stream::StreamRoles::SEND)) << 1
        | u8::from(roles.contains(core::agent_stream::StreamRoles::FANOUT)) << 2
}

/// A reference to one of the call's (or reply's) binary payloads by
/// index. Bulk byte fields are carried as payloads, never hex-encoded in
/// the envelope; on the wire this is a plain JSON number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Payload(pub u32);

/// One attachment to seal: plaintext payload reference plus `imeta`
/// metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentInput {
    /// Index of the payload holding the file bytes to encrypt.
    pub plaintext: Payload,
    /// The media type; canonicalized before sealing.
    pub media_type: String,
    /// The filename (1..=255 UTF-8 bytes, no NUL).
    pub filename: String,
    /// Optional `WxH` dimensions, verbatim.
    pub dim: Option<String>,
    /// Optional thumbhash, verbatim.
    pub thumbhash: Option<String>,
}

impl AttachmentInput {
    /// Build the engine input with the resolved plaintext payload (moved,
    /// no copy).
    #[must_use]
    pub fn into_core(self, plaintext: Vec<u8>) -> core::AttachmentInput {
        core::AttachmentInput {
            plaintext,
            media_type: self.media_type,
            filename: self.filename,
            dim: self.dim,
            thumbhash: self.thumbhash,
        }
    }
}

/// One invitee of a group creation or invite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invitee {
    /// The invitee's kind-30443 `KeyPackage` event.
    pub key_package: Event,
    /// The invitee's inbox relays (its kind-10050 set).
    pub inbox_relays: Vec<String>,
}

impl From<Invitee> for core::Invitee {
    fn from(invitee: Invitee) -> Self {
        Self {
            key_package: invitee.key_package.into(),
            inbox_relays: invitee.inbox_relays,
        }
    }
}

/// An app-component update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentUpdate {
    /// The app-component id.
    pub component_id: u16,
    /// The replacement component bytes, hex.
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

impl From<ComponentUpdate> for core::ComponentUpdate {
    fn from(update: ComponentUpdate) -> Self {
        Self {
            component_id: update.component_id,
            data: update.data,
        }
    }
}

/// An outbound application message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppMessage {
    /// The inner Marmot app-event kind.
    pub kind: u16,
    /// Inner tags.
    pub tags: Vec<Vec<String>>,
    /// Inner content.
    pub content: String,
}

impl From<AppMessage> for core::AppMessage {
    fn from(message: AppMessage) -> Self {
        Self {
            kind: message.kind,
            tags: message.tags,
            content: message.content,
        }
    }
}

/// The group's `0x8007` avatar-url component fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupAvatar {
    /// The avatar URL.
    pub url: String,
    /// Optional `WxH` hint.
    pub dim: Option<String>,
    /// Optional thumbhash hint.
    pub thumbhash: Option<String>,
}

impl From<GroupAvatar> for core::GroupAvatar {
    fn from(avatar: GroupAvatar) -> Self {
        Self {
            url: avatar.url,
            dim: avatar.dim,
            thumbhash: avatar.thumbhash,
        }
    }
}

impl From<core::GroupAvatar> for GroupAvatar {
    fn from(avatar: core::GroupAvatar) -> Self {
        Self {
            url: avatar.url,
            dim: avatar.dim,
            thumbhash: avatar.thumbhash,
        }
    }
}

/// A NIP-56 report category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportCategory {
    /// Nudity or sexual content.
    Nudity,
    /// Malware or harmful software.
    Malware,
    /// Profanity or hateful speech.
    Profanity,
    /// Illegal content.
    Illegal,
    /// Spam.
    Spam,
    /// Impersonation.
    Impersonation,
    /// Another `other` report.
    Other,
}

impl From<ReportCategory> for core::ReportCategory {
    fn from(category: ReportCategory) -> Self {
        match category {
            ReportCategory::Nudity => Self::Nudity,
            ReportCategory::Malware => Self::Malware,
            ReportCategory::Profanity => Self::Profanity,
            ReportCategory::Illegal => Self::Illegal,
            ReportCategory::Spam => Self::Spam,
            ReportCategory::Impersonation => Self::Impersonation,
            ReportCategory::Other => Self::Other,
        }
    }
}

impl From<core::ReportCategory> for ReportCategory {
    fn from(category: core::ReportCategory) -> Self {
        match category {
            core::ReportCategory::Nudity => Self::Nudity,
            core::ReportCategory::Malware => Self::Malware,
            core::ReportCategory::Profanity => Self::Profanity,
            core::ReportCategory::Illegal => Self::Illegal,
            core::ReportCategory::Spam => Self::Spam,
            core::ReportCategory::Impersonation => Self::Impersonation,
            core::ReportCategory::Other => Self::Other,
        }
    }
}

/// A typed application-message intent (`send_intent`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum MessageIntent {
    /// A chat message; `reply_to` adds the `e`/`q` reply pair.
    Chat {
        /// Message body.
        content: String,
        /// The replied-to inner event id, hex or `null`.
        #[serde(with = "opt_hex32")]
        reply_to: Option<[u8; 32]>,
    },
    /// A reaction on `target`.
    Reaction {
        /// The reacted-to inner event id, hex.
        #[serde(with = "hex_str")]
        target: [u8; 32],
        /// The emoji.
        emoji: String,
    },
    /// Withdraw own reactions.
    Unreact {
        /// Reaction event ids, hex each.
        #[serde(with = "hex_str_seq")]
        reactions: Vec<[u8; 32]>,
    },
    /// Replace `target`'s content.
    Edit {
        /// The message this edit replaces, hex.
        #[serde(with = "hex_str")]
        target: [u8; 32],
        /// The replacement body.
        content: String,
    },
    /// Delete `target` (admin removal shape when the sender is an admin).
    Delete {
        /// The message to delete, hex.
        #[serde(with = "hex_str")]
        target: [u8; 32],
    },
    /// Admin removal of `target`.
    Remove {
        /// The message to remove, hex.
        #[serde(with = "hex_str")]
        target: [u8; 32],
    },
}

impl From<MessageIntent> for core::MessageIntent {
    fn from(intent: MessageIntent) -> Self {
        match intent {
            MessageIntent::Chat { content, reply_to } => Self::Chat {
                content,
                reply_to: reply_to.map(core::EventId),
            },
            MessageIntent::Reaction { target, emoji } => Self::Reaction {
                target: core::EventId(target),
                emoji,
            },
            MessageIntent::Unreact { reactions } => Self::Unreact {
                reactions: reactions.into_iter().map(core::EventId).collect(),
            },
            MessageIntent::Edit { target, content } => Self::Edit {
                target: core::EventId(target),
                content,
            },
            MessageIntent::Delete { target } => Self::Delete {
                target: core::EventId(target),
            },
            MessageIntent::Remove { target } => Self::Remove {
                target: core::EventId(target),
            },
        }
    }
}

/// The inner app event a send produced, including its canonical id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentEvent {
    /// Canonical inner event id, hex.
    pub id: String,
    /// Signer's account key, 32-byte hex.
    #[serde(with = "hex_str")]
    pub pubkey: [u8; 32],
    /// Unix seconds (decimal string).
    #[serde(with = "u64_str")]
    pub created_at: u64,
    /// Nostr kind.
    pub kind: u16,
    /// Tag list.
    pub tags: Vec<Vec<String>>,
    /// Content string.
    pub content: String,
}

impl From<core::UnsignedEvent> for SentEvent {
    fn from(event: core::UnsignedEvent) -> Self {
        Self {
            id: event.id().to_hex(),
            pubkey: event.pubkey.0,
            created_at: event.created_at,
            kind: event.kind,
            tags: event.tags,
            content: event.content,
        }
    }
}

/// The typed meaning of a received application message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Semantics {
    /// A chat message; `reply_to` is the resolved reply reference.
    Chat {
        /// The replied-to inner event id, hex or `null`.
        #[serde(with = "opt_hex32")]
        reply_to: Option<[u8; 32]>,
    },
    /// A reaction on `target` carrying `emoji`.
    Reaction {
        /// The reacted-to inner event id, hex.
        #[serde(with = "hex_str")]
        target: [u8; 32],
        /// The reaction emoji.
        emoji: String,
    },
    /// An admin removal of `target`.
    Removal {
        /// The removed message's inner event id, hex.
        #[serde(with = "hex_str")]
        target: [u8; 32],
    },
    /// A group-internal report of `target`. `category: null` means the
    /// wire category was not recognized (`unmapped` at the client layer).
    Report {
        /// The reported application event's inner id, hex.
        #[serde(with = "hex_str")]
        target: [u8; 32],
        /// The reported event's author, hex.
        #[serde(with = "hex_str")]
        author: [u8; 32],
        /// The recognized category, or `null` for an unmapped category.
        category: Option<ReportCategory>,
        /// Optional explanatory content.
        reason: Option<String>,
    },
    /// An authorized admin dismissal of report events.
    ReportDismissed {
        /// The dismissed reports' inner event ids, hex each.
        #[serde(with = "hex_str_seq")]
        reports: Vec<[u8; 32]>,
    },
    /// A kind-1009 edit the index authorized: `content` replaces
    /// `target`'s body.
    Edit {
        /// The edited message's inner event id, hex.
        #[serde(with = "hex_str")]
        target: [u8; 32],
        /// The replacement body.
        content: String,
    },
    /// A kind-5 delete the index authorized whose honoured targets are
    /// not all reactions.
    Deletion {
        /// The honoured targets' inner event ids, hex each, tag order.
        #[serde(with = "hex_str_seq")]
        targets: Vec<[u8; 32]>,
    },
    /// A kind-5 delete the index authorized whose honoured targets are
    /// all reactions — a withdraw-own-reactions.
    Unreact {
        /// The honoured reaction ids, hex each, tag order.
        #[serde(with = "hex_str_seq")]
        reactions: Vec<[u8; 32]>,
    },
    /// Every other kind, delivered untyped.
    Other,
    /// An `mk-core` semantics this wire version does not know.
    Unmapped,
}

impl From<core::Semantics> for Semantics {
    fn from(semantics: core::Semantics) -> Self {
        match semantics {
            core::Semantics::Chat { reply_to } => Self::Chat {
                reply_to: reply_to.map(|id| id.0),
            },
            core::Semantics::Reaction { target, emoji } => Self::Reaction {
                target: target.0,
                emoji,
            },
            core::Semantics::Removal { target } => Self::Removal { target: target.0 },
            core::Semantics::Report {
                target,
                author,
                category,
                reason,
            } => Self::Report {
                target: target.0,
                author: author.0,
                category: category.map(ReportCategory::from),
                reason,
            },
            core::Semantics::ReportDismissed { reports } => Self::ReportDismissed {
                reports: reports.into_iter().map(|id| id.0).collect(),
            },
            core::Semantics::Edit { target, content } => Self::Edit {
                target: target.0,
                content,
            },
            core::Semantics::Deletion { targets } => Self::Deletion {
                targets: targets.into_iter().map(|id| id.0).collect(),
            },
            core::Semantics::Unreact { reactions } => Self::Unreact {
                reactions: reactions.into_iter().map(|id| id.0).collect(),
            },
            core::Semantics::Other => Self::Other,
            // `Semantics` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// Why a received application event was dropped instead of delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// The message's source-epoch retention elapsed before drain.
    Expired,
    /// Kind 1985 or 4891 without granted moderation authority.
    Unauthorized,
    /// Kind 5, 1009, 1984 or 1985: unverifiable on receive.
    Unverifiable,
    /// The event's tags or payload failed validation.
    Malformed,
    /// A device-group pairing kind (452–477) arrived in a chat.
    Reserved,
    /// An `mk-core` drop reason this wire version does not know.
    Unmapped,
}

impl From<core::DropReason> for DropReason {
    fn from(reason: core::DropReason) -> Self {
        match reason {
            core::DropReason::Expired => Self::Expired,
            core::DropReason::Unauthorized => Self::Unauthorized,
            core::DropReason::Unverifiable => Self::Unverifiable,
            core::DropReason::Malformed => Self::Malformed,
            core::DropReason::Reserved => Self::Reserved,
            // `DropReason` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// A sealed attachment referenced by `send_media`: its bridge handle plus
/// the locators the host's uploads produced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaAttachmentRef {
    /// The handle `seal_attachment` returned.
    pub handle: u32,
    /// Where the ciphertext blob can be fetched.
    pub locators: Vec<Locator>,
}

/// What a send produced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SendOutcome {
    /// Artifacts were staged to the outbox and wait on the durability gate.
    Staged {
        /// The staged outbound ids, 32-byte hex each.
        ids: Vec<String>,
    },
    /// The intent was accepted but retained behind convergence or an
    /// earlier send; it regenerates on a later `tick`.
    Queued,
    /// The change was already canonical; nothing to publish.
    NoChange,
    /// The leave request is durable.
    LeaveRequested,
    /// The disband request is durable; the terminal Commit follows.
    DisbandRequested,
    /// An `mk-core` send outcome this wire version does not know.
    Unmapped,
}

impl From<core::SendOutcome> for SendOutcome {
    fn from(outcome: core::SendOutcome) -> Self {
        match outcome {
            core::SendOutcome::Staged(ids) => Self::Staged {
                ids: ids.iter().map(|id| hex::encode(id.0)).collect(),
            },
            core::SendOutcome::Queued => Self::Queued,
            core::SendOutcome::NoChange => Self::NoChange,
            core::SendOutcome::LeaveRequested => Self::LeaveRequested,
            core::SendOutcome::DisbandRequested => Self::DisbandRequested,
            // `SendOutcome` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// One relay's publish verdict from the host transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayResult {
    /// The relay URL exactly as the outbound item listed it.
    pub relay: String,
    /// What the relay did with the event.
    pub status: RelayStatus,
}

/// Per-relay publish status the host reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayStatus {
    /// The relay accepted the event.
    Accepted,
    /// The relay definitively refused the event.
    Rejected,
    /// The relay could not be reached or did not answer.
    Unavailable,
    /// The event was not transmitted to this relay; no exposure recorded.
    NotSent,
    /// The outcome is ambiguous; the event may have been exposed.
    Unknown,
}

impl From<RelayStatus> for core::RelayStatus {
    fn from(status: RelayStatus) -> Self {
        match status {
            RelayStatus::Accepted => Self::Accepted,
            RelayStatus::Rejected => Self::Rejected,
            RelayStatus::Unavailable => Self::Unavailable,
            RelayStatus::NotSent => Self::NotSent,
            RelayStatus::Unknown => Self::Unknown,
        }
    }
}

/// Terminal or in-progress verdict of a `report_publish` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishResolution {
    /// Targets remain outstanding.
    Pending,
    /// A pending MLS commit was confirmed on first acceptance.
    Confirmed,
    /// A pending MLS commit was rolled back after every target failed with
    /// no possible exposure.
    RolledBack,
    /// All targets are terminal with no pending MLS work.
    Complete,
    /// An `mk-core` resolution this wire version does not know.
    Unmapped,
}

impl From<core::PublishResolution> for PublishResolution {
    fn from(resolution: core::PublishResolution) -> Self {
        match resolution {
            core::PublishResolution::Pending => Self::Pending,
            core::PublishResolution::Confirmed => Self::Confirmed,
            core::PublishResolution::RolledBack => Self::RolledBack,
            core::PublishResolution::Complete => Self::Complete,
            // `PublishResolution` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// One outbound obligation handed to the host transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    /// Identity of the obligation (the frozen event's id), hex.
    #[serde(with = "hex_str")]
    pub id: [u8; 32],
    /// The exact signed event to publish.
    pub event: Event,
    /// Relay URLs to publish to, in target order.
    pub relays: Vec<String>,
    /// Why this artifact exists.
    pub purpose: OutboundPurpose,
}

impl From<core::Outbound> for Outbound {
    fn from(outbound: core::Outbound) -> Self {
        Self {
            id: outbound.id.0,
            event: outbound.event.into(),
            relays: outbound.relays,
            purpose: outbound.purpose.into(),
        }
    }
}

/// What kind of artifact an [`Outbound`] carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundPurpose {
    /// An encrypted group application message (kind 445).
    ApplicationMessage,
    /// An MLS proposal broadcast (kind 445).
    Proposal,
    /// An MLS commit / group evolution (kind 445).
    Commit,
    /// A NIP-59 gift-wrapped Welcome (kind 1059).
    Welcome,
    /// The account's `KeyPackage` (kind 30443).
    KeyPackage,
    /// A re-send of the same signed `KeyPackage` event to a relay that
    /// newly joined the write set.
    KeyPackageRepublish,
    /// The kind-5 slot deletion a sign-out publishes.
    KeyPackageDeletion,
    /// The account's inbox relay list (kind 10050).
    InboxRelays,
    /// An `mk-core` purpose this wire version does not know.
    Unmapped,
}

impl From<core::OutboundPurpose> for OutboundPurpose {
    fn from(purpose: core::OutboundPurpose) -> Self {
        match purpose {
            core::OutboundPurpose::ApplicationMessage => Self::ApplicationMessage,
            core::OutboundPurpose::Proposal => Self::Proposal,
            core::OutboundPurpose::Commit => Self::Commit,
            core::OutboundPurpose::Welcome => Self::Welcome,
            core::OutboundPurpose::KeyPackage => Self::KeyPackage,
            core::OutboundPurpose::KeyPackageRepublish => Self::KeyPackageRepublish,
            core::OutboundPurpose::KeyPackageDeletion => Self::KeyPackageDeletion,
            core::OutboundPurpose::InboxRelays => Self::InboxRelays,
            // `OutboundPurpose` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// A live group's lifecycle bucket for UI projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupState {
    /// Canonical and ingestible.
    Stable,
    /// An own commit awaits its publish resolution.
    PendingPublish,
    /// Convergence is selecting between forks.
    Recovering,
    /// Frozen pending a verified repair path.
    Unrecoverable,
    /// An `mk-core` state this wire version does not know.
    Unmapped,
}

impl From<core::GroupState> for GroupState {
    fn from(state: core::GroupState) -> Self {
        match state {
            core::GroupState::Stable => Self::Stable,
            core::GroupState::PendingPublish => Self::PendingPublish,
            core::GroupState::Recovering => Self::Recovering,
            core::GroupState::Unrecoverable => Self::Unrecoverable,
            // `GroupState` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// How this device's local copy of a group stands: send-permission and
/// row state in one vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupAccess {
    /// The local copy reads and writes normally.
    Active,
    /// The stall detector flagged the copy as behind.
    Stalled,
    /// The copy cannot select a canonical branch.
    Unrecoverable,
    /// This device's leaf was removed; the account still has a leaf.
    RemovedDevice,
    /// The account no longer has any leaf in the group.
    Removed,
    /// Terminally disbanded.
    Disbanded,
    /// Hydration refused the copy at open; it is listed record-only.
    Quarantined,
    /// An `mk-core` access this wire version does not know.
    Unmapped,
}

impl From<core::GroupAccess> for GroupAccess {
    fn from(access: core::GroupAccess) -> Self {
        match access {
            core::GroupAccess::Active => Self::Active,
            core::GroupAccess::Stalled => Self::Stalled,
            core::GroupAccess::Unrecoverable => Self::Unrecoverable,
            core::GroupAccess::RemovedDevice => Self::RemovedDevice,
            core::GroupAccess::Removed => Self::Removed,
            core::GroupAccess::Disbanded => Self::Disbanded,
            core::GroupAccess::Quarantined => Self::Quarantined,
            // `GroupAccess` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// A stored replacement-Welcome offer awaiting the recipient's consent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejoinOffer {
    /// The kind-1059 wrap id carrying the offer, hex.
    #[serde(with = "hex_str")]
    pub offer: [u8; 32],
    /// The admin who authored the re-invite, 32-byte hex.
    #[serde(with = "hex_str")]
    pub author: [u8; 32],
    /// The group epoch the Welcome installs, decimal string.
    #[serde(with = "u64_str")]
    pub epoch: u64,
    /// The consent token, hex.
    #[serde(with = "hex_str")]
    pub token: [u8; 32],
}

impl From<core::RejoinOffer> for RejoinOffer {
    fn from(offer: core::RejoinOffer) -> Self {
        Self {
            offer: offer.offer.0,
            author: offer.author.0,
            epoch: offer.epoch,
            token: offer.token,
        }
    }
}

/// What `readd_member` staged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReaddOutcome {
    /// The account held a leaf: `RemoveMembers` staged; the Invite
    /// follows once it confirms.
    Removed,
    /// The account held no leaf: the Invite staged directly.
    Invited,
    /// An `mk-core` outcome this wire version does not know.
    Unmapped,
}

impl From<core::ReaddOutcome> for ReaddOutcome {
    fn from(outcome: core::ReaddOutcome) -> Self {
        match outcome {
            core::ReaddOutcome::Removed => Self::Removed,
            core::ReaddOutcome::Invited => Self::Invited,
            // `ReaddOutcome` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// A convergence disposition (spec `foundation/errors.md` vocabulary).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// Accepted.
    Accepted,
    /// Deferred.
    Deferred,
    /// Stale.
    Stale,
    /// Invalidated.
    Invalidated,
    /// An `mk-core` disposition this wire version does not know.
    Unmapped,
}

/// A spec input category (spec `foundation/errors.md` vocabulary).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputCategory {
    /// Duplicate input.
    Duplicate,
    /// Own echo.
    OwnEcho,
    /// Wrong recipient.
    WrongRecipient,
    /// Unknown group.
    UnknownGroup,
    /// Stale epoch.
    StaleEpoch,
    /// Invalid encoding.
    InvalidEncoding,
    /// Invalid signature.
    InvalidSignature,
    /// Unsupported required feature.
    UnsupportedRequiredFeature,
    /// Authorization failed.
    AuthorizationFailed,
    /// Missing history.
    MissingHistory,
    /// Transport deferred.
    TransportDeferred,
    /// Resource refused.
    ResourceRefused,
    /// Transport rejected.
    TransportRejected,
    /// An `mk-core` category this wire version does not know.
    Unmapped,
}

impl From<core::InputCategory> for InputCategory {
    fn from(category: core::InputCategory) -> Self {
        match category {
            core::InputCategory::Duplicate => Self::Duplicate,
            core::InputCategory::OwnEcho => Self::OwnEcho,
            core::InputCategory::WrongRecipient => Self::WrongRecipient,
            core::InputCategory::UnknownGroup => Self::UnknownGroup,
            core::InputCategory::StaleEpoch => Self::StaleEpoch,
            core::InputCategory::InvalidEncoding => Self::InvalidEncoding,
            core::InputCategory::InvalidSignature => Self::InvalidSignature,
            core::InputCategory::UnsupportedRequiredFeature => Self::UnsupportedRequiredFeature,
            core::InputCategory::AuthorizationFailed => Self::AuthorizationFailed,
            core::InputCategory::MissingHistory => Self::MissingHistory,
            core::InputCategory::TransportDeferred => Self::TransportDeferred,
            core::InputCategory::ResourceRefused => Self::ResourceRefused,
            core::InputCategory::TransportRejected => Self::TransportRejected,
            // `InputCategory` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// The availability cause behind `InputOutcome::Unavailable`: the spec's
/// transport categories plus the session-local signer causes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvailabilityCategory {
    /// Undecodable now, recoverable later.
    TransportDeferred,
    /// A deferred kind-445 stamped before this copy's Welcome (+300 s skew
    /// margin) — retained for re-peel, but not evidence the copy trails.
    PredatesLocalCopy,
    /// A local bound refused it.
    ResourceRefused,
    /// The account signer declined the unwrap.
    SignerRefused,
    /// The account signer failed the unwrap.
    SignerFailed,
    /// An `mk-core` availability cause this wire version does not know.
    Unmapped,
}

impl From<core::Availability> for AvailabilityCategory {
    fn from(category: core::Availability) -> Self {
        match category {
            core::Availability::TransportDeferred => Self::TransportDeferred,
            core::Availability::PredatesLocalCopy => Self::PredatesLocalCopy,
            core::Availability::ResourceRefused => Self::ResourceRefused,
            core::Availability::SignerRefused => Self::SignerRefused,
            core::Availability::SignerFailed => Self::SignerFailed,
            // `Availability` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// A canonical local ingest condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalState {
    /// A replacement Welcome awaits explicit local consent.
    RejoinConfirmationRequired,
    /// Authenticated state recorded this device removed.
    Removed,
    /// The local copy is frozen pending repair.
    Quarantined,
    /// An `mk-core` local state this wire version does not know.
    Unmapped,
}

impl From<core::LocalState> for LocalState {
    fn from(state: core::LocalState) -> Self {
        match state {
            core::LocalState::RejoinConfirmationRequired => Self::RejoinConfirmationRequired,
            core::LocalState::Removed => Self::Removed,
            core::LocalState::Quarantined => Self::Quarantined,
            // `LocalState` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// The typed outcome of one admitted input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InputOutcome {
    /// Applied to the selected canonical branch.
    Accepted,
    /// Parked; reconsidered when its precondition arrives.
    Deferred {
        /// Why it is deferred, when a spec category applies.
        category: Option<InputCategory>,
    },
    /// Can no longer affect the group.
    Stale {
        /// Why it is stale.
        category: InputCategory,
    },
    /// Rejected before convergence with a protocol category.
    Rejected {
        /// Why it was rejected.
        category: InputCategory,
    },
    /// Not currently processable for an availability reason.
    Unavailable {
        /// Why it is unavailable.
        category: AvailabilityCategory,
    },
    /// A canonical local condition blocked processing.
    Local {
        /// The local condition.
        state: LocalState,
    },
    /// An authenticated recovery offer arrived.
    RecoveryOffered,
    /// An `mk-core` outcome this wire version does not know.
    Unmapped,
}

impl From<core::InputOutcome> for InputOutcome {
    fn from(outcome: core::InputOutcome) -> Self {
        match outcome {
            core::InputOutcome::Accepted => Self::Accepted,
            core::InputOutcome::Deferred { category } => Self::Deferred {
                category: category.map(InputCategory::from),
            },
            core::InputOutcome::Stale { category } => Self::Stale {
                category: category.into(),
            },
            core::InputOutcome::Rejected { category } => Self::Rejected {
                category: category.into(),
            },
            core::InputOutcome::Unavailable { category } => Self::Unavailable {
                category: category.into(),
            },
            core::InputOutcome::Local(state) => Self::Local {
                state: state.into(),
            },
            core::InputOutcome::RecoveryOffered => Self::RecoveryOffered,
            // `InputOutcome` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// Per-input report of `ingest`/`ingest_batch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputReport {
    /// The transport event that was processed, hex.
    #[serde(with = "hex_str")]
    pub event: [u8; 32],
    /// Its classification.
    pub outcome: InputOutcome,
}

impl From<core::InputReport> for InputReport {
    fn from(report: core::InputReport) -> Self {
        Self {
            event: report.event.0,
            outcome: report.outcome.into(),
        }
    }
}

/// The four anchors of a delivered agent text stream final.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamFinal {
    /// The stream this finalizes, hex.
    #[serde(with = "hex_str")]
    pub stream_id: [u8; 32],
    /// The kind-1200 start event's inner id, hex.
    #[serde(with = "hex_str")]
    pub start_event_id: [u8; 32],
    /// The sender's transcript hash, hex.
    #[serde(with = "hex_str")]
    pub transcript_hash: [u8; 32],
    /// How many QUIC chunks the transcript spanned (decimal string).
    #[serde(with = "u64_str")]
    pub chunk_count: u64,
}

impl From<core::agent_stream::StreamFinal> for StreamFinal {
    fn from(final_: core::agent_stream::StreamFinal) -> Self {
        Self {
            stream_id: final_.stream_id,
            start_event_id: final_.start_event_id,
            transcript_hash: final_.transcript_hash,
            chunk_count: final_.chunk_count,
        }
    }
}

/// A decoded group application message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceivedMessage {
    /// Canonical inner id (hex string).
    pub id: String,
    /// Sender account, hex.
    #[serde(with = "hex_str")]
    pub sender: [u8; 32],
    /// Inner `created_at` (decimal string).
    #[serde(with = "u64_str")]
    pub created_at: u64,
    /// Inner kind (decimal string).
    #[serde(with = "u64_str")]
    pub kind: u64,
    /// Inner tags.
    pub tags: Vec<Vec<String>>,
    /// Inner content.
    pub content: String,
    /// MLS epoch the message was sent under (decimal string).
    #[serde(with = "u64_str")]
    pub epoch: u64,
    /// The transport event that carried it, hex.
    #[serde(with = "hex_str")]
    pub transport_id: [u8; 32],
    /// One entry per `imeta` tag, in tag order.
    pub attachments: Vec<AttachmentResult>,
    /// The agent-stream final anchor, when carried.
    pub stream_final: Option<StreamFinal>,
    /// The typed meaning of the inner event.
    pub semantics: Semantics,
    /// Source-epoch retention expiry, decimal string or `null`.
    #[serde(with = "opt_u64_str")]
    pub expires_at: Option<u64>,
}

impl From<core::ReceivedMessage> for ReceivedMessage {
    fn from(message: core::ReceivedMessage) -> Self {
        Self {
            id: message.id,
            sender: message.sender.0,
            created_at: message.created_at,
            kind: message.kind,
            tags: message.tags,
            content: message.content,
            epoch: message.epoch,
            transport_id: message.transport_id.0,
            attachments: message
                .attachments
                .into_iter()
                .map(|result| match result {
                    Ok(reference) => AttachmentResult::Ok {
                        reference: reference.into(),
                    },
                    Err(reason) => AttachmentResult::Rejected {
                        reason: reason.into(),
                    },
                })
                .collect(),
            stream_final: message.stream_final.map(StreamFinal::from),
            semantics: message.semantics.into(),
            expires_at: message.expires_at,
        }
    }
}

/// The anchors of a delivered agent text stream start (kind 1200).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentStreamAnchor {
    /// Canonical inner id of the kind-1200 event.
    pub id: String,
    /// Sender account, hex.
    #[serde(with = "hex_str")]
    pub sender: [u8; 32],
    /// Inner `created_at` (decimal string).
    #[serde(with = "u64_str")]
    pub created_at: u64,
    /// MLS epoch the start was sent under (decimal string).
    #[serde(with = "u64_str")]
    pub epoch: u64,
    /// The transport event that carried it, hex.
    #[serde(with = "hex_str")]
    pub transport_id: [u8; 32],
    /// The 32-byte stream id, hex.
    #[serde(with = "hex_str")]
    pub stream_id: [u8; 32],
    /// The prompt message this stream answers, when tagged, hex.
    #[serde(with = "opt_hex32")]
    pub parent: Option<[u8; 32]>,
    /// Source-epoch retention expiry, decimal string or `null`.
    #[serde(with = "opt_u64_str")]
    pub expires_at: Option<u64>,
}

/// The state delta a `GroupStateChanged` event carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GroupChange {
    /// A member account was added.
    MemberAdded {
        /// The account, hex.
        #[serde(with = "hex_str")]
        account: [u8; 32],
    },
    /// A member account was removed.
    MemberRemoved {
        /// The account, hex.
        #[serde(with = "hex_str")]
        account: [u8; 32],
    },
    /// A member account left.
    MemberLeft {
        /// The account, hex.
        #[serde(with = "hex_str")]
        account: [u8; 32],
    },
    /// A member gained admin.
    AdminAdded {
        /// The account, hex.
        #[serde(with = "hex_str")]
        account: [u8; 32],
    },
    /// A member lost admin.
    AdminRemoved {
        /// The account, hex.
        #[serde(with = "hex_str")]
        account: [u8; 32],
    },
    /// The group profile changed.
    Renamed {
        /// Previous name.
        old_name: String,
        /// New name.
        new_name: String,
    },
    /// The group avatar component changed.
    AvatarChanged,
    /// The message retention policy changed.
    RetentionChanged {
        /// Previous retention in seconds (decimal string).
        #[serde(with = "u64_str")]
        old_seconds: u64,
        /// New retention in seconds (decimal string).
        #[serde(with = "u64_str")]
        new_seconds: u64,
    },
    /// The group was disbanded.
    Disbanded,
    /// An `mk-core` change this wire version does not know.
    Unmapped,
}

impl From<core::GroupChange> for GroupChange {
    fn from(change: core::GroupChange) -> Self {
        match change {
            core::GroupChange::MemberAdded { account } => Self::MemberAdded { account: account.0 },
            core::GroupChange::MemberRemoved { account } => {
                Self::MemberRemoved { account: account.0 }
            }
            core::GroupChange::MemberLeft { account } => Self::MemberLeft { account: account.0 },
            core::GroupChange::AdminAdded { account } => Self::AdminAdded { account: account.0 },
            core::GroupChange::AdminRemoved { account } => {
                Self::AdminRemoved { account: account.0 }
            }
            core::GroupChange::Renamed { old_name, new_name } => {
                Self::Renamed { old_name, new_name }
            }
            core::GroupChange::AvatarChanged => Self::AvatarChanged,
            core::GroupChange::RetentionChanged {
                old_seconds,
                new_seconds,
            } => Self::RetentionChanged {
                old_seconds,
                new_seconds,
            },
            core::GroupChange::Disbanded => Self::Disbanded,
            // `GroupChange` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// Events the session surfaces to the host.
#[allow(
    clippy::large_enum_variant,
    reason = "one wire event enum; the large message record is the common payload, not a hot-path size optimization target"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionEvent {
    /// A group application message decrypted on the canonical branch.
    MessageReceived {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// The decoded message.
        message: ReceivedMessage,
    },
    /// An agent text stream start event (kind 1200).
    AgentStreamStarted {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// The decoded anchors.
        start: AgentStreamAnchor,
    },
    /// A previously delivered message decrypted only on a losing branch.
    MessageInvalidated {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// Transport event id of the invalidated message, hex.
        #[serde(with = "hex_str")]
        message: [u8; 32],
        /// Source epoch (decimal string).
        #[serde(with = "u64_str")]
        epoch: u64,
    },
    /// A delivered message's retention expiry fired inside `tick`; the
    /// host should retire its copy.
    MessageExpired {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// Inner event id of the expired message, hex.
        #[serde(with = "hex_str")]
        message: [u8; 32],
        /// Transport event id of the expired message, hex.
        #[serde(with = "hex_str")]
        transport_id: [u8; 32],
    },
    /// This device created a group.
    GroupCreated {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
    },
    /// This device joined a group via Welcome.
    GroupJoined {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
    },
    /// The group's canonical epoch advanced.
    EpochChanged {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// Previous epoch (decimal string).
        #[serde(with = "u64_str")]
        from: u64,
        /// New epoch (decimal string).
        #[serde(with = "u64_str")]
        to: u64,
    },
    /// An MLS-authenticated group-state change was applied.
    GroupStateChanged {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// Epoch reached (decimal string).
        #[serde(with = "u64_str")]
        epoch: u64,
        /// The authenticated actor, when attributable, hex.
        #[serde(with = "opt_hex32")]
        actor: Option<[u8; 32]>,
        /// What changed.
        change: GroupChange,
        /// The commit that produced the change, hex.
        #[serde(with = "opt_hex32")]
        origin_commit: Option<[u8; 32]>,
        /// Canonical system-row id, deterministic across members.
        row_id: String,
    },
    /// A commit's state notifications were withdrawn.
    GroupStateInvalidated {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// The fork's source epoch (decimal string).
        #[serde(with = "u64_str")]
        epoch: u64,
        /// The superseded commit's transport id, hex.
        #[serde(with = "hex_str")]
        commit: [u8; 32],
    },
    /// A withdrawn commit's state notifications are canonical again.
    GroupStateRevalidated {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// The fork's source epoch (decimal string).
        #[serde(with = "u64_str")]
        epoch: u64,
        /// The re-adopted commit's transport id, hex.
        #[serde(with = "hex_str")]
        commit: [u8; 32],
    },
    /// This device's local group copy ended.
    LocalCopyTerminated {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// Whether the departure was voluntary.
        voluntary: bool,
    },
    /// The device's participation was restored by branch selection.
    LocalCopyRestored {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
    },
    /// A queued send was refused once the group settled.
    QueuedIntentRefused {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// The queued intent's id, hex.
        #[serde(with = "hex_str")]
        intent: [u8; 32],
        /// Stable name of the intent kind.
        intent_kind: String,
        /// Stable privacy-safe refusal name.
        reason: String,
    },
    /// A persisted group failed hydration at open and is quarantined.
    HydrationQuarantined {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
    },
    /// A quarantined group hydrated successfully on retry.
    HydrationRecovered {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// Epoch recovered at (decimal string).
        #[serde(with = "u64_str")]
        epoch: u64,
    },
    /// A staged commit orphaned by a crash was cleared at open.
    PendingCommitRecovered {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// Epoch recovered at (decimal string).
        #[serde(with = "u64_str")]
        epoch: u64,
    },
    /// The group needs a verified repair path.
    GroupUnrecoverable {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
    },
    /// The stall detector suspects the group is behind; the host should
    /// refetch it once.
    GroupStallSuspected {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
    },
    /// The group's refetch left the deferred count full — the copy is
    /// flagged stalled.
    GroupStalled {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
    },
    /// A stored replacement Welcome for the group needs the recipient's
    /// consent — `rejoin_offers` names the pending offers.
    RejoinOffered {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
    },
    /// An outbound obligation reached a resolution checkpoint.
    PublishResolved {
        /// The outbound item, hex.
        #[serde(with = "hex_str")]
        outbound: [u8; 32],
        /// The verdict.
        resolution: PublishResolution,
    },
    /// A decrypted application event was dropped instead of delivered.
    AppEventDropped {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
        /// Why it was dropped.
        reason: DropReason,
    },
    /// The account `KeyPackage` slot rotated to a new publication.
    KeyPackageRotated,
    /// This device's leaf completed a maintenance self-update rotation.
    SelfUpdated {
        /// The group, hex.
        #[serde(with = "hex_bytes")]
        group: Vec<u8>,
    },
    /// An `mk-core` session event this wire version does not know.
    Unmapped,
}

impl From<core::SessionEvent> for SessionEvent {
    fn from(event: core::SessionEvent) -> Self {
        match event {
            core::SessionEvent::MessageReceived { group, message } => Self::MessageReceived {
                group: group.0,
                message: message.into(),
            },
            core::SessionEvent::AgentStreamStarted { group, start } => Self::AgentStreamStarted {
                group: group.0,
                // `mk-core`'s anchor type lives in a private module (reachable
                // only as the `AgentStreamStarted` payload), so the conversion
                // is field-based rather than a named `From` impl.
                start: AgentStreamAnchor {
                    id: start.id,
                    sender: start.sender.0,
                    created_at: start.created_at,
                    epoch: start.epoch,
                    transport_id: start.transport_id.0,
                    stream_id: start.stream_id,
                    parent: start.parent.map(|id| id.0),
                    expires_at: start.expires_at,
                },
            },
            core::SessionEvent::MessageInvalidated {
                group,
                message,
                epoch,
            } => Self::MessageInvalidated {
                group: group.0,
                message: message.0,
                epoch,
            },
            core::SessionEvent::MessageExpired {
                group,
                message,
                transport_id,
            } => Self::MessageExpired {
                group: group.0,
                message: message.0,
                transport_id: transport_id.0,
            },
            core::SessionEvent::GroupCreated { group } => Self::GroupCreated { group: group.0 },
            core::SessionEvent::GroupJoined { group } => Self::GroupJoined { group: group.0 },
            core::SessionEvent::EpochChanged { group, from, to } => Self::EpochChanged {
                group: group.0,
                from,
                to,
            },
            core::SessionEvent::GroupStateChanged {
                group,
                epoch,
                actor,
                change,
                origin_commit,
                row_id,
            } => Self::GroupStateChanged {
                group: group.0,
                epoch,
                actor: actor.map(|account| account.0),
                change: change.into(),
                origin_commit: origin_commit.map(|id| id.0),
                row_id,
            },
            core::SessionEvent::GroupStateInvalidated {
                group,
                epoch,
                commit,
            } => Self::GroupStateInvalidated {
                group: group.0,
                epoch,
                commit: commit.0,
            },
            core::SessionEvent::GroupStateRevalidated {
                group,
                epoch,
                commit,
            } => Self::GroupStateRevalidated {
                group: group.0,
                epoch,
                commit: commit.0,
            },
            core::SessionEvent::LocalCopyTerminated { group, voluntary } => {
                Self::LocalCopyTerminated {
                    group: group.0,
                    voluntary,
                }
            }
            core::SessionEvent::LocalCopyRestored { group } => {
                Self::LocalCopyRestored { group: group.0 }
            }
            core::SessionEvent::QueuedIntentRefused {
                group,
                intent,
                intent_kind,
                reason,
            } => Self::QueuedIntentRefused {
                group: group.0,
                intent: intent.0,
                intent_kind,
                reason,
            },
            other => Self::from_recovery(other),
        }
    }
}

impl SessionEvent {
    /// The recovery/lifecycle half of the `core::SessionEvent` mapping, split
    /// out of `From::from` to keep each match under the line limit.
    fn from_recovery(event: core::SessionEvent) -> Self {
        match event {
            core::SessionEvent::HydrationQuarantined { group } => {
                Self::HydrationQuarantined { group: group.0 }
            }
            core::SessionEvent::HydrationRecovered { group, epoch } => Self::HydrationRecovered {
                group: group.0,
                epoch,
            },
            core::SessionEvent::PendingCommitRecovered { group, epoch } => {
                Self::PendingCommitRecovered {
                    group: group.0,
                    epoch,
                }
            }
            core::SessionEvent::GroupUnrecoverable { group } => {
                Self::GroupUnrecoverable { group: group.0 }
            }
            core::SessionEvent::GroupStallSuspected { group } => {
                Self::GroupStallSuspected { group: group.0 }
            }
            core::SessionEvent::GroupStalled { group } => Self::GroupStalled { group: group.0 },
            core::SessionEvent::RejoinOffered { group } => Self::RejoinOffered { group: group.0 },
            core::SessionEvent::PublishResolved {
                outbound,
                resolution,
            } => Self::PublishResolved {
                outbound: outbound.0,
                resolution: resolution.into(),
            },
            core::SessionEvent::AppEventDropped { group, reason } => Self::AppEventDropped {
                group: group.0,
                reason: reason.into(),
            },
            core::SessionEvent::KeyPackageRotated => Self::KeyPackageRotated,
            core::SessionEvent::SelfUpdated { group } => Self::SelfUpdated { group: group.0 },
            // `SessionEvent` is `#[non_exhaustive]`.
            _ => Self::Unmapped,
        }
    }
}

/// A published `KeyPackage`'s identity, as reported by `key_package_status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageInfo {
    /// Raw `KeyPackage` bytes, hex.
    #[serde(with = "hex_bytes")]
    pub key_package: Vec<u8>,
    /// `KeyPackageRef` (hex) as asserted by the `i` tag.
    pub key_package_ref: String,
    /// The event id that published it, hex.
    #[serde(with = "hex_str")]
    pub event_id: [u8; 32],
    /// The publisher's account, hex.
    #[serde(with = "hex_str")]
    pub account: [u8; 32],
}

impl From<core::key_package::KeyPackageInfo> for KeyPackageInfo {
    fn from(info: core::key_package::KeyPackageInfo) -> Self {
        Self {
            key_package: info.key_package,
            key_package_ref: info.key_package_ref,
            event_id: info.event_id.0,
            account: info.account.0,
        }
    }
}

/// One member in a [`GroupSnapshot`]: one entry per account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberSnapshot {
    /// The member's account, hex.
    #[serde(with = "hex_str")]
    pub account: [u8; 32],
    /// The account's leaf count — how many devices it holds.
    pub devices: u32,
}

/// A UI-facing snapshot of one group. `id` through `members` are durable
/// record facts; `live` is the facts only a loaded MLS state answers —
/// `null` for a disbanded or quarantined copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSnapshot {
    /// The MLS group id, hex.
    #[serde(with = "hex_bytes")]
    pub id: Vec<u8>,
    /// How this device's copy stands — send-permission and row state.
    pub access: GroupAccess,
    /// Profile name.
    pub name: String,
    /// Profile description.
    pub description: String,
    /// Current epoch (decimal string).
    #[serde(with = "u64_str")]
    pub epoch: u64,
    /// Members, one entry per account.
    pub members: Vec<MemberSnapshot>,
    /// Present iff the copy's MLS state is loaded; `null` for disbanded
    /// and quarantined copies.
    pub live: Option<LiveGroupSnapshot>,
}

/// The snapshot facts only a loaded MLS state can answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveGroupSnapshot {
    /// Lifecycle bucket.
    pub state: GroupState,
    /// The admin-policy set (hex accounts, byte order).
    #[serde(with = "hex_str_seq")]
    pub admins: Vec<[u8; 32]>,
    /// Whether this account is an admin.
    pub own_account_admin: bool,
    /// The group's Nostr routing relays.
    pub relays: Vec<String>,
    /// The 32-byte Nostr route id (`#h` filter value), hex; `null` when
    /// the group has no routing component.
    #[serde(with = "opt_hex32")]
    pub nostr_group_id: Option<[u8; 32]>,
    /// The group's `0x800b` encrypted-media policy, when present.
    pub encrypted_media: Option<EncryptedMediaPolicy>,
    /// The group's `0x8006` agent text stream policy, when present.
    pub agent_text_stream: Option<AgentStreamPolicy>,
    /// The group's avatar component, when set.
    pub avatar: Option<GroupAvatar>,
    /// Message retention seconds (`0` = disabled), decimal string.
    #[serde(with = "u64_str")]
    pub retention_seconds: u64,
    /// Whether the group requires the `0x800c` lifecycle component.
    pub disband_enabled: bool,
    /// Whether a disband is in progress.
    pub disbanding: bool,
}

impl From<core::GroupSnapshot> for GroupSnapshot {
    fn from(snapshot: core::GroupSnapshot) -> Self {
        Self {
            id: snapshot.id.0,
            access: snapshot.access.into(),
            name: snapshot.name,
            description: snapshot.description,
            epoch: snapshot.epoch,
            members: snapshot
                .members
                .into_iter()
                .map(|member| MemberSnapshot {
                    account: member.account.0,
                    devices: member.devices,
                })
                .collect(),
            live: snapshot.live.map(|live| LiveGroupSnapshot {
                state: live.state.into(),
                admins: live.admins.into_iter().map(|admin| admin.0).collect(),
                own_account_admin: live.own_account_admin,
                relays: live.relays,
                nostr_group_id: live.nostr_group_id,
                encrypted_media: live.encrypted_media.map(EncryptedMediaPolicy::from),
                agent_text_stream: live.agent_text_stream.map(AgentStreamPolicy::from),
                avatar: live.avatar.map(GroupAvatar::from),
                retention_seconds: live.retention_seconds,
                disband_enabled: live.disband_enabled,
                disbanding: live.disbanding,
            }),
        }
    }
}

/// One deferred account-signer operation surfaced to the host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerRequest {
    /// Request id (monotonic per bridge).
    pub id: u32,
    /// The operation to run.
    pub op: SignerOp,
}

/// An account-signer operation the host must perform.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignerOp {
    /// Sign `unsigned` and return the complete event.
    SignEvent {
        /// The unsigned event to sign.
        unsigned: UnsignedEvent,
    },
    /// NIP-44 seal `plaintext` for `peer`'s key.
    Nip44Encrypt {
        /// The peer account, hex.
        #[serde(with = "hex_str")]
        peer: [u8; 32],
        /// The plaintext.
        plaintext: String,
    },
    /// NIP-44 open `ciphertext` from `peer`.
    Nip44Decrypt {
        /// The peer account, hex.
        #[serde(with = "hex_str")]
        peer: [u8; 32],
        /// The ciphertext.
        ciphertext: String,
    },
}

/// One host answer to a [`SignerRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerReply {
    /// The request id being answered.
    pub id: u32,
    /// The operation's result.
    pub result: SignerResult,
}

/// The result the host reports for a signer operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignerResult {
    /// A `sign_event` answer.
    Signed {
        /// The completed signed event.
        event: Event,
    },
    /// A `nip44_*` answer.
    Text {
        /// The produced plaintext or ciphertext.
        text: String,
    },
    /// The signer declined the operation.
    Refused,
    /// The signer failed the operation.
    Failed,
    /// The signer ran and a `nip44_decrypt` payload does not decrypt or
    /// authenticate: the wrap is permanently undecryptable.
    InvalidPayload,
}
