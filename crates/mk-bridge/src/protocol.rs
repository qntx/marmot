//! The wire protocol: JSON messages between the host and the bridge.
//!
//! Encoding rules: UTF-8 JSON; bytes are lowercase hex strings; `u64`
//! values are decimal strings; `u8`/`u16`/`u32` are JSON numbers; no
//! floats; options are always emitted and decode to `null`. Enums carrying
//! data are internally tagged by `"type"` with `snake_case` variant names;
//! fieldless enums are plain `snake_case` strings. Bulk byte fields
//! (attachment plaintext/ciphertext) are payload references: a JSON number
//! indexing the call's or reply's payload list, never hex-encoded in the
//! envelope. Serde error messages are never surfaced — decode failures map
//! to [`BridgeError::InvalidRequest`] with a fixed reason label.

mod request;
mod result;
pub(crate) mod ser;
mod types;

pub use request::{
    AckDurableRequest, AcknowledgeMessagesRequest, AuditKeyPackageSlotRequest,
    ConfirmRejoinRequest, CreateGroupRequest, DeclineRejoinRequest, DisbandRequest,
    DiscardAttachmentRequest, DismissReportsRequest, EnableDisbandingRequest,
    EnsureKeyPackageRequest, ForgetGroupRequest, GroupRequest, HistoryFetchedRequest,
    IngestRequest, InviteRequest, LeaveRequest, NoArgs, OpenAttachmentRequest,
    PublishInboxRelaysRequest, ReaddMemberRequest, RejoinOffersRequest, RemoveMembersRequest,
    ReportPublishRequest, ReportRequest, Request, ReviewedMembers, SealAttachmentRequest,
    SelectKeyPackagesRequest, SelfUpdateRequest, SendIntentRequest, SendMediaRequest,
    SendMessageRequest, SetAdminRequest, SetEncryptedMediaPolicyRequest, SetGroupAvatarRequest,
    SetRetentionRequest, SignOutRequest, SignerReplyRequest, SubmitProofRequest,
    UpdateAppComponentsRequest, UpdateGroupProfileRequest,
};
pub use result::{
    AttachmentData, AwaitingDurabilityResult, GroupCreatedResult, GroupResult, GroupsResult,
    InboxRelaysResult, IngestedResult, KeyPackageStatusResult, KeyPackagesResult, MediaSentResult,
    MessageSentResult, OpResult, OutboundResult, PublishResolutionResult, ReaddResult, ReadyResult,
    RejoinOffersResult, SealedAttachmentResult, SendOutcomeResult, SignOutResult, TickedResult,
};
pub use types::*;

use serde::{Deserialize, Serialize};

use crate::error::{BridgeError, invalid_reason};

/// Wire protocol version. Bumped on any breaking schema change.
pub const PROTOCOL_VERSION: u32 = 14;

/// Maximum accepted request/config byte length.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of binary payloads one call may carry.
pub const MAX_PAYLOADS: usize = 8;

/// Maximum total request payload bytes one call may carry.
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Every `request.type` this build implements, in canonical order. Checked
/// before full decode: an unknown type answers [`BridgeError::Unsupported`]
/// even when the rest of the body is malformed.
pub const REQUEST_TYPES: &[&str] = &[
    "ack_durable",
    "acknowledge_messages",
    "audit_key_package_slot",
    "awaiting_durability",
    "confirm_rejoin",
    "create_group",
    "decline_rejoin",
    "disband",
    "discard_attachment",
    "dismiss_reports",
    "enable_disbanding",
    "ensure_key_package",
    "forget_group",
    "group",
    "groups",
    "history_fetched",
    "ingest",
    "invite",
    "key_package_status",
    "leave",
    "open_attachment",
    "publish_inbox_relays",
    "readd_member",
    "rejoin_offers",
    "remove_members",
    "report",
    "report_publish",
    "seal_attachment",
    "select_key_packages",
    "self_update",
    "send_intent",
    "send_media",
    "send_message",
    "set_admin",
    "set_encrypted_media_policy",
    "set_group_avatar",
    "set_retention",
    "sign_out",
    "signer_reply",
    "submit_proof",
    "take_outbound",
    "tick",
    "update_app_components",
    "update_group_profile",
];

/// The `open` config: account binding, first clock reading and policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Must equal [`PROTOCOL_VERSION`].
    pub protocol_version: u32,
    /// The account this session signs for, 32-byte hex.
    #[serde(with = "ser::hex_str")]
    pub account: [u8; 32],
    /// The host's clock reading at open.
    pub now: Time,
    /// Permit loopback/private relay endpoints (tests and local relays).
    pub allow_loopback: bool,
    /// Optional NIP-89 client tag on `KeyPackage` publications.
    pub client_name: Option<String>,
}

/// Lenient version probe decoded before the full config, so a mismatched
/// `protocol_version` answers `protocol_version_mismatch` regardless of the
/// rest of the config's shape.
#[derive(Debug, Deserialize)]
pub(crate) struct ConfigProbe {
    /// The version field, when present and numeric.
    pub(crate) protocol_version: u32,
}

/// A `call` envelope: the host's clock reading plus the request. The
/// request stays a raw [`serde_json::Value`] so its `type` can be checked
/// against [`REQUEST_TYPES`] before the strict decode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallEnvelope {
    /// The host's clock reading for this call.
    pub now: Time,
    /// The request object.
    pub request: serde_json::Value,
}

/// The `open` response envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OpenResponse {
    /// The session is usable.
    Ready {
        /// The session's account, 32-byte hex.
        #[serde(with = "ser::hex_str")]
        account: [u8; 32],
    },
    /// The account must sign the returned proof before the open completes.
    NeedsAccountProof {
        /// The unsigned proof the account signer must sign.
        unsigned: UnsignedEvent,
    },
    /// The open failed.
    Error {
        /// Why it failed.
        error: Box<BridgeError>,
    },
}

/// The `call` response envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    /// The operation finished.
    Ok {
        /// Its typed result.
        result: Box<OpResult>,
    },
    /// The operation suspended on account-signer operations.
    SignerPending {
        /// Every unanswered signer request, in registration order.
        requests: Vec<SignerRequest>,
    },
    /// The call failed.
    Error {
        /// Why it failed.
        error: Box<BridgeError>,
    },
}

/// The `drain` response envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DrainResponse {
    /// Session events queued since the last drain.
    Events {
        /// The drained events.
        events: Vec<SessionEvent>,
    },
    /// The drain failed.
    Error {
        /// Why it failed.
        error: Box<BridgeError>,
    },
}

/// Encode a response envelope as JSON bytes. Serialization of the wire
/// types is infallible in practice; a failure still answers the fixed
/// internal-error envelope rather than panicking.
pub(crate) fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_else(|_| {
        br#"{"type":"error","error":{"kind":"internal","site":"encode"}}"#.to_vec()
    })
}

/// Decode JSON bytes into `T`, mapping every failure to
/// [`BridgeError::InvalidRequest`] with a fixed reason label.
pub(crate) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, BridgeError> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid(invalid_reason::UTF8))?;
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| invalid(invalid_reason::JSON))?;
    serde_json::from_value(value).map_err(|error| invalid(reason_label(&error)))
}

/// Build an `invalid_request` error.
pub(crate) fn invalid(reason: &str) -> BridgeError {
    BridgeError::InvalidRequest {
        reason: reason.to_owned(),
    }
}

/// The encoded error [`Response`] for a call whose payload lengths violate
/// the protocol bounds, or `None` when they fit.
///
/// More than [`MAX_PAYLOADS`] payloads is `invalid_request`/`"payload"`, a
/// total over [`MAX_PAYLOAD_BYTES`] is `too_large`. Shells run this on the
/// lengths alone, before copying any payload bytes.
#[must_use]
pub fn payload_bounds_error(lengths: impl IntoIterator<Item = usize>) -> Option<Vec<u8>> {
    let mut count = 0usize;
    let mut total = 0usize;
    for length in lengths {
        count += 1;
        total = total.saturating_add(length);
    }
    if count > MAX_PAYLOADS {
        return Some(encode(&Response::Error {
            error: Box::new(BridgeError::InvalidRequest {
                reason: invalid_reason::PAYLOAD.to_owned(),
            }),
        }));
    }
    if total > MAX_PAYLOAD_BYTES {
        return Some(encode(&Response::Error {
            error: Box::new(BridgeError::TooLarge {
                limit: MAX_PAYLOAD_BYTES as u64,
            }),
        }));
    }
    None
}

/// Classify a serde decode error into the fixed reason vocabulary without
/// surfacing the message (which echoes input).
pub(crate) fn reason_label(error: &serde_json::Error) -> &'static str {
    let message = error.to_string();
    if message.starts_with(invalid_reason::HEX) {
        invalid_reason::HEX
    } else if message.starts_with(invalid_reason::NUMBER) {
        invalid_reason::NUMBER
    } else if message.contains("unknown variant")
        || message.starts_with("invalid value")
        || message.starts_with("invalid length")
    {
        invalid_reason::VALUE
    } else {
        invalid_reason::SHAPE
    }
}
