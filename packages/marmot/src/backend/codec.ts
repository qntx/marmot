/**
 * Hand-written JSON narrowers and encoders for the mk-bridge wire protocol. No `any`, no assertions
 * on decoded data: every value is checked by a narrower that throws `DecodeError` with a fixed
 * `path`/`reason` and never echoes the offending input.
 */

import { DecodeError } from "./errors.ts";
import { hexDecode, hexEncode } from "./hex.ts";
import { match } from "./match.ts";
import type {
  AgentStreamAnchor,
  AgentStreamPolicy,
  AppMessage,
  AttachmentInput,
  AttachmentRejection,
  AttachmentResult,
  BlobEndpoint,
  BridgeConfig,
  BridgeRequest,
  BridgeResponse,
  CallEnvelope,
  ClockReading,
  ComponentUpdate,
  DrainResponse,
  DropReason,
  EncryptedMediaPolicy,
  GroupAvatar,
  GroupAccess,
  GroupChange,
  GroupSnapshot,
  GroupState,
  InputOutcome,
  InputReport,
  Invitee,
  KeyPackageInfo,
  LiveGroupSnapshot,
  LocalState,
  Locator,
  MediaAttachmentRef,
  MediaReference,
  MemberSnapshot,
  MessageIntent,
  NostrEvent,
  OpResult,
  OpenResponse,
  Outbound,
  OutboundPurpose,
  PublishResolution,
  ReaddOutcome,
  ReceivedMessage,
  RejoinOffer,
  RelayResult,
  RelayStatus,
  ReportCategory,
  Semantics,
  SendOutcome,
  SentEvent,
  SessionEvent,
  SignerOp,
  SignerReply,
  SignerRequest,
  SignerResult,
  StreamFinal,
  UnsignedEvent,
  WireAvailability,
  WireError,
  WireInputCategory,
} from "./protocol.ts";
import {
  ATTACHMENT_REJECTIONS,
  AVAILABILITY_VALUES,
  DROP_REASONS,
  ERROR_KINDS,
  GROUP_ACCESSES,
  GROUP_STATES,
  INPUT_CATEGORY_VALUES,
  LOCAL_STATES,
  MAX_PAYLOADS,
  MAX_PAYLOAD_BYTES,
  OUTBOUND_PURPOSES,
  PUBLISH_RESOLUTIONS,
  RELAY_STATUSES,
} from "./protocol.ts";
import { utf8Decode, utf8Encode } from "./utf8.ts";

/** A plain JSON value: what encoders produce before `JSON.stringify` — `null` is a wire value. */
// oxlint-disable-next-line no-restricted-types
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

function fail(path: string, reason: string): never {
  throw new DecodeError(path, reason);
}

/**
 * The encode side of a payload-carrying message: `push` hands one bulk byte field over as the next
 * payload and answers its index — what the envelope field encodes to.
 */
export type PayloadWriter = {
  push: (bytes: Uint8Array) => number;
};

/**
 * The decode side of a payload-carrying message: `take` resolves one payload reference exactly
 * once, `finish` rejects unconsumed payloads. Both throw `DecodeError(path, "payload")`.
 */
export type PayloadReader = {
  take: (index: number, path: string) => Uint8Array;
  finish: (path: string) => void;
};

/** A `PayloadWriter` collecting into a fresh list. */
export function createPayloadWriter(): { writer: PayloadWriter; payloads: Uint8Array[] } {
  const payloads: Uint8Array[] = [];
  return {
    writer: {
      push: (bytes) => {
        payloads.push(bytes);
        return payloads.length - 1;
      },
    },
    payloads,
  };
}

/** A `PayloadReader` over the call's or reply's payloads, enforcing the exactly-once rule. */
export function createPayloadReader(payloads: Uint8Array[]): PayloadReader {
  const taken = new Set<number>();
  return {
    take: (index, path) => {
      const payload = payloads[index];
      if (payload === undefined || taken.has(index)) {
        fail(path, "payload");
      }
      taken.add(index);
      return payload;
    },
    finish: (path) => {
      if (taken.size !== payloads.length) {
        fail(path, "payload");
      }
    },
  };
}

function payloadIndex(value: unknown, path: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    fail(path, "payload");
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function rec(value: unknown, path: string, keys: ReadonlyArray<string>): Record<string, unknown> {
  if (!isRecord(value)) {
    fail(path, "object");
  }
  for (const key of Object.keys(value)) {
    if (!keys.includes(key)) {
      fail(`${path}.${key}`, "unknown_field");
    }
  }
  return value;
}

function field(object: Record<string, unknown>, key: string, path: string): unknown {
  if (!(key in object)) {
    fail(`${path}.${key}`, "missing");
  }
  return object[key];
}

function str(value: unknown, path: string): string {
  if (typeof value !== "string") {
    fail(path, "string");
  }
  return value;
}

function bool(value: unknown, path: string): boolean {
  if (typeof value !== "boolean") {
    fail(path, "boolean");
  }
  return value;
}

function uint(value: unknown, path: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    fail(path, "number");
  }
  return value;
}

const DECIMAL = /^[0-9]+$/;

/** `u64_str`: a decimal string with no sign or padding characters. */
function u64(value: unknown, path: string): bigint {
  if (typeof value !== "string" || !DECIMAL.test(value)) {
    fail(path, "number");
  }
  return BigInt(value);
}

function optU64(value: unknown, path: string): bigint | undefined {
  if (value === null || value === undefined) {
    return undefined;
  }
  return u64(value, path);
}

function hex(value: unknown, path: string): Uint8Array {
  if (typeof value !== "string") {
    fail(path, "hex");
  }
  return hexDecode(value, path);
}

/** A fixed-length hex identifier kept as a validated lowercase string. */
function hexN(value: unknown, path: string, bytes: number): string {
  const text = str(value, path);
  if (text.length !== bytes * 2) {
    fail(path, "hex");
  }
  hexDecode(text, path);
  return text;
}

function hex32(value: unknown, path: string): string {
  return hexN(value, path, 32);
}

function hex64(value: unknown, path: string): string {
  return hexN(value, path, 64);
}

function optHex32(value: unknown, path: string): string | undefined {
  if (value === null || value === undefined) {
    return undefined;
  }
  return hex32(value, path);
}

function optStr(value: unknown, path: string): string | undefined {
  if (value === null || value === undefined) {
    return undefined;
  }
  return str(value, path);
}

function arr<T>(value: unknown, path: string, narrow: (item: unknown, itemPath: string) => T): T[] {
  if (!Array.isArray(value)) {
    fail(path, "array");
  }
  return value.map((item, index) => narrow(item, `${path}[${index}]`));
}

function strList(value: unknown, path: string): string[] {
  return arr(value, path, str);
}

function tags(value: unknown, path: string): string[][] {
  return arr(value, path, (item, itemPath) => strList(item, itemPath));
}

function oneOf<T extends string>(value: unknown, path: string, names: ReadonlyArray<T>): T {
  const text = str(value, path);
  const hit = names.find((name) => name === text);
  if (hit === undefined) {
    fail(path, "value");
  }
  return hit;
}

function tag(object: Record<string, unknown>, path: string): string {
  return str(field(object, "type", path), `${path}.type`);
}

/* ---- shared value types ---- */

const TIME_KEYS = ["unix_ms", "monotonic_ms"];

export function decodeTime(value: unknown, path = "now"): ClockReading {
  const o = rec(value, path, TIME_KEYS);
  return {
    unixMs: u64(field(o, "unix_ms", path), `${path}.unix_ms`),
    monotonicMs: u64(field(o, "monotonic_ms", path), `${path}.monotonic_ms`),
  };
}

export function encodeTime(reading: ClockReading): Json {
  return { unix_ms: reading.unixMs.toString(), monotonic_ms: reading.monotonicMs.toString() };
}

const EVENT_KEYS = ["id", "pubkey", "created_at", "kind", "tags", "content", "sig"];

export function decodeEvent(value: unknown, path = "event"): NostrEvent {
  const o = rec(value, path, EVENT_KEYS);
  return {
    id: hex32(field(o, "id", path), `${path}.id`),
    pubkey: hex32(field(o, "pubkey", path), `${path}.pubkey`),
    createdAt: u64(field(o, "created_at", path), `${path}.created_at`),
    kind: uint(field(o, "kind", path), `${path}.kind`),
    tags: tags(field(o, "tags", path), `${path}.tags`),
    content: str(field(o, "content", path), `${path}.content`),
    sig: hex64(field(o, "sig", path), `${path}.sig`),
  };
}

export function encodeEvent(event: NostrEvent): Json {
  return {
    id: event.id,
    pubkey: event.pubkey,
    created_at: event.createdAt.toString(),
    kind: event.kind,
    tags: event.tags,
    content: event.content,
    sig: event.sig,
  };
}

const UNSIGNED_KEYS = ["pubkey", "created_at", "kind", "tags", "content"];

export function decodeUnsignedEvent(value: unknown, path = "unsigned"): UnsignedEvent {
  const o = rec(value, path, UNSIGNED_KEYS);
  return {
    pubkey: hex32(field(o, "pubkey", path), `${path}.pubkey`),
    createdAt: u64(field(o, "created_at", path), `${path}.created_at`),
    kind: uint(field(o, "kind", path), `${path}.kind`),
    tags: tags(field(o, "tags", path), `${path}.tags`),
    content: str(field(o, "content", path), `${path}.content`),
  };
}

export function encodeUnsignedEvent(event: UnsignedEvent): Json {
  return {
    pubkey: event.pubkey,
    created_at: event.createdAt.toString(),
    kind: event.kind,
    tags: event.tags,
    content: event.content,
  };
}

const LOCATOR_KEYS = ["kind", "value"];

function decodeLocator(value: unknown, path: string): Locator {
  const o = rec(value, path, LOCATOR_KEYS);
  return {
    kind: str(field(o, "kind", path), `${path}.kind`),
    value: str(field(o, "value", path), `${path}.value`),
  };
}

function encodeLocator(locator: Locator): Json {
  return { kind: locator.kind, value: locator.value };
}

const REFERENCE_KEYS = [
  "locators",
  "ciphertext_sha256",
  "plaintext_sha256",
  "nonce",
  "media_type",
  "filename",
  "dim",
  "thumbhash",
];

export function decodeMediaReference(value: unknown, path = "reference"): MediaReference {
  const o = rec(value, path, REFERENCE_KEYS);
  return {
    locators: arr(field(o, "locators", path), `${path}.locators`, decodeLocator),
    ciphertextSha256: hex32(field(o, "ciphertext_sha256", path), `${path}.ciphertext_sha256`),
    plaintextSha256: hex32(field(o, "plaintext_sha256", path), `${path}.plaintext_sha256`),
    nonce: hexN(field(o, "nonce", path), `${path}.nonce`, 12),
    mediaType: str(field(o, "media_type", path), `${path}.media_type`),
    filename: str(field(o, "filename", path), `${path}.filename`),
    dim: optStr(o["dim"], `${path}.dim`),
    thumbhash: optStr(o["thumbhash"], `${path}.thumbhash`),
  };
}

export function encodeMediaReference(reference: MediaReference): Json {
  return {
    locators: reference.locators.map(encodeLocator),
    ciphertext_sha256: reference.ciphertextSha256,
    plaintext_sha256: reference.plaintextSha256,
    nonce: reference.nonce,
    media_type: reference.mediaType,
    filename: reference.filename,
    dim: reference.dim ?? null,
    thumbhash: reference.thumbhash ?? null,
  };
}

export function decodeAttachmentRejection(value: unknown, path = "reason"): AttachmentRejection {
  return oneOf(value, path, ATTACHMENT_REJECTIONS);
}

export function decodeAttachmentResult(value: unknown, path = "attachment"): AttachmentResult {
  const o = rec(value, path, ["type", "reference", "reason"]);
  switch (tag(o, path)) {
    case "ok":
      return {
        type: "ok",
        reference: decodeMediaReference(field(o, "reference", path), `${path}.reference`),
      };
    case "rejected":
      return {
        type: "rejected",
        reason: decodeAttachmentRejection(field(o, "reason", path), `${path}.reason`),
      };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeAttachmentResult(result: AttachmentResult): Json {
  return match(result, {
    ok: (result) => ({ type: "ok", reference: encodeMediaReference(result.reference) }),
    rejected: (result) => ({ type: "rejected", reason: result.reason }),
  });
}

const ENDPOINT_KEYS = ["locator_kind", "base_url"];

function decodeBlobEndpoint(value: unknown, path: string): BlobEndpoint {
  const o = rec(value, path, ENDPOINT_KEYS);
  return {
    locatorKind: str(field(o, "locator_kind", path), `${path}.locator_kind`),
    baseUrl: str(field(o, "base_url", path), `${path}.base_url`),
  };
}

function encodeBlobEndpoint(endpoint: BlobEndpoint): Json {
  return { locator_kind: endpoint.locatorKind, base_url: endpoint.baseUrl };
}

const MEDIA_POLICY_KEYS = ["allowed_locator_kinds", "endpoints"];

function decodeMediaPolicy(value: unknown, path: string): EncryptedMediaPolicy {
  const o = rec(value, path, MEDIA_POLICY_KEYS);
  return {
    allowedLocatorKinds: strList(
      field(o, "allowed_locator_kinds", path),
      `${path}.allowed_locator_kinds`,
    ),
    endpoints: arr(field(o, "endpoints", path), `${path}.endpoints`, decodeBlobEndpoint),
  };
}

function encodeMediaPolicy(policy: EncryptedMediaPolicy): Json {
  return {
    allowed_locator_kinds: policy.allowedLocatorKinds,
    endpoints: policy.endpoints.map(encodeBlobEndpoint),
  };
}

const STREAM_POLICY_KEYS = [
  "required_roles",
  "allowed_roles",
  "max_plaintext_frame_len",
  "replay_ttl_secs",
];

function decodeStreamPolicy(value: unknown, path: string): AgentStreamPolicy {
  const o = rec(value, path, STREAM_POLICY_KEYS);
  return {
    requiredRoles: uint(field(o, "required_roles", path), `${path}.required_roles`),
    allowedRoles: uint(field(o, "allowed_roles", path), `${path}.allowed_roles`),
    maxPlaintextFrameLen: uint(
      field(o, "max_plaintext_frame_len", path),
      `${path}.max_plaintext_frame_len`,
    ),
    replayTtlSecs: uint(field(o, "replay_ttl_secs", path), `${path}.replay_ttl_secs`),
  };
}

function encodeStreamPolicy(policy: AgentStreamPolicy): Json {
  return {
    required_roles: policy.requiredRoles,
    allowed_roles: policy.allowedRoles,
    max_plaintext_frame_len: policy.maxPlaintextFrameLen,
    replay_ttl_secs: policy.replayTtlSecs,
  };
}

const ATTACHMENT_INPUT_KEYS = ["plaintext", "media_type", "filename", "dim", "thumbhash"];

export function decodeAttachmentInput(
  value: unknown,
  path: string,
  reader: PayloadReader,
): AttachmentInput {
  const o = rec(value, path, ATTACHMENT_INPUT_KEYS);
  return {
    plaintext: reader.take(
      payloadIndex(field(o, "plaintext", path), `${path}.plaintext`),
      `${path}.plaintext`,
    ),
    mediaType: str(field(o, "media_type", path), `${path}.media_type`),
    filename: str(field(o, "filename", path), `${path}.filename`),
    dim: optStr(o["dim"], `${path}.dim`),
    thumbhash: optStr(o["thumbhash"], `${path}.thumbhash`),
  };
}

export function encodeAttachmentInput(input: AttachmentInput, writer: PayloadWriter): Json {
  return {
    plaintext: writer.push(input.plaintext),
    media_type: input.mediaType,
    filename: input.filename,
    dim: input.dim ?? null,
    thumbhash: input.thumbhash ?? null,
  };
}

const INVITEE_KEYS = ["key_package", "inbox_relays"];

export function decodeInvitee(value: unknown, path = "invitee"): Invitee {
  const o = rec(value, path, INVITEE_KEYS);
  return {
    keyPackage: decodeEvent(field(o, "key_package", path), `${path}.key_package`),
    inboxRelays: strList(field(o, "inbox_relays", path), `${path}.inbox_relays`),
  };
}

export function encodeInvitee(invitee: Invitee): Json {
  return {
    key_package: encodeEvent(invitee.keyPackage),
    inbox_relays: invitee.inboxRelays,
  };
}

const COMPONENT_KEYS = ["component_id", "data"];

const REJOIN_OFFER_KEYS = ["offer", "author", "epoch", "token"];

function decodeRejoinOffer(value: unknown, path: string): RejoinOffer {
  const o = rec(value, path, REJOIN_OFFER_KEYS);
  return {
    offer: hex32(field(o, "offer", path), `${path}.offer`),
    author: hex32(field(o, "author", path), `${path}.author`),
    epoch: u64(field(o, "epoch", path), `${path}.epoch`),
    token: hex32(field(o, "token", path), `${path}.token`),
  };
}

function encodeRejoinOffer(offer: RejoinOffer): Json {
  return {
    offer: offer.offer,
    author: offer.author,
    epoch: offer.epoch.toString(),
    token: offer.token,
  };
}

export function decodeReaddOutcome(value: unknown, path = "readd_outcome"): ReaddOutcome {
  const outcome = str(value, path);
  if (outcome === "removed" || outcome === "invited" || outcome === "unmapped") {
    return outcome;
  }
  return fail(path, "value");
}

export function decodeComponentUpdate(value: unknown, path = "update"): ComponentUpdate {
  const o = rec(value, path, COMPONENT_KEYS);
  return {
    componentId: uint(field(o, "component_id", path), `${path}.component_id`),
    data: hex(field(o, "data", path), `${path}.data`),
  };
}

export function encodeComponentUpdate(update: ComponentUpdate): Json {
  return { component_id: update.componentId, data: hexEncode(update.data) };
}

const APP_MESSAGE_KEYS = ["kind", "tags", "content"];

export function decodeAppMessage(value: unknown, path = "message"): AppMessage {
  const o = rec(value, path, APP_MESSAGE_KEYS);
  return {
    kind: uint(field(o, "kind", path), `${path}.kind`),
    tags: tags(field(o, "tags", path), `${path}.tags`),
    content: str(field(o, "content", path), `${path}.content`),
  };
}

export function encodeAppMessage(message: AppMessage): Json {
  return { kind: message.kind, tags: message.tags, content: message.content };
}

const MEDIA_REF_KEYS = ["handle", "locators"];

export function decodeMediaAttachmentRef(value: unknown, path = "attachment"): MediaAttachmentRef {
  const o = rec(value, path, MEDIA_REF_KEYS);
  return {
    handle: uint(field(o, "handle", path), `${path}.handle`),
    locators: arr(field(o, "locators", path), `${path}.locators`, decodeLocator),
  };
}

export function encodeMediaAttachmentRef(ref: MediaAttachmentRef): Json {
  return { handle: ref.handle, locators: ref.locators.map(encodeLocator) };
}

const RELAY_RESULT_KEYS = ["relay", "status"];

const AVATAR_KEYS = ["url", "dim", "thumbhash"];

export function decodeGroupAvatar(value: unknown, path = "avatar"): GroupAvatar {
  const o = rec(value, path, AVATAR_KEYS);
  return {
    url: str(field(o, "url", path), `${path}.url`),
    dim: optStr(o["dim"], `${path}.dim`),
    thumbhash: optStr(o["thumbhash"], `${path}.thumbhash`),
  };
}

export function encodeGroupAvatar(avatar: GroupAvatar): Json {
  return {
    url: avatar.url,
    dim: avatar.dim ?? null,
    thumbhash: avatar.thumbhash ?? null,
  };
}

const INTENT_KEYS = ["type", "content", "reply_to", "target", "emoji", "reactions"];

export function decodeMessageIntent(value: unknown, path = "intent"): MessageIntent {
  const o = rec(value, path, INTENT_KEYS);
  const type = tag(o, path);
  switch (type) {
    case "chat":
      return {
        type,
        content: str(field(o, "content", path), `${path}.content`),
        replyTo: optHex32(o["reply_to"], `${path}.reply_to`),
      };
    case "reaction":
      return {
        type,
        target: hex32(field(o, "target", path), `${path}.target`),
        emoji: str(field(o, "emoji", path), `${path}.emoji`),
      };
    case "unreact":
      return {
        type,
        reactions: arr(field(o, "reactions", path), `${path}.reactions`, (item, p) =>
          hex32(item, p),
        ),
      };
    case "edit":
      return {
        type,
        target: hex32(field(o, "target", path), `${path}.target`),
        content: str(field(o, "content", path), `${path}.content`),
      };
    case "delete":
    case "remove":
      return { type, target: hex32(field(o, "target", path), `${path}.target`) };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeMessageIntent(intent: MessageIntent): Json {
  return match(intent, {
    chat: (intent) => ({
      type: "chat",
      content: intent.content,
      reply_to: intent.replyTo ?? null,
    }),
    reaction: (intent) => ({ type: "reaction", target: intent.target, emoji: intent.emoji }),
    unreact: (intent) => ({ type: "unreact", reactions: intent.reactions }),
    edit: (intent) => ({ type: "edit", target: intent.target, content: intent.content }),
    delete: (intent) => ({ type: "delete", target: intent.target }),
    remove: (intent) => ({ type: "remove", target: intent.target }),
  });
}

const SENT_EVENT_KEYS = ["id", "pubkey", "created_at", "kind", "tags", "content"];

export function decodeSentEvent(value: unknown, path = "message"): SentEvent {
  const o = rec(value, path, SENT_EVENT_KEYS);
  return {
    id: str(field(o, "id", path), `${path}.id`),
    pubkey: hex32(field(o, "pubkey", path), `${path}.pubkey`),
    createdAt: u64(field(o, "created_at", path), `${path}.created_at`),
    kind: uint(field(o, "kind", path), `${path}.kind`),
    tags: tags(field(o, "tags", path), `${path}.tags`),
    content: str(field(o, "content", path), `${path}.content`),
  };
}

export function encodeSentEvent(event: SentEvent): Json {
  return {
    id: event.id,
    pubkey: event.pubkey,
    created_at: event.createdAt.toString(),
    kind: event.kind,
    tags: event.tags,
    content: event.content,
  };
}

const SEMANTICS_KEYS = [
  "type",
  "reply_to",
  "target",
  "emoji",
  "content",
  "targets",
  "reactions",
  "author",
  "category",
  "reason",
  "reports",
];

function isReportCategory(value: string): value is ReportCategory {
  switch (value) {
    case "nudity":
    case "malware":
    case "profanity":
    case "illegal":
    case "spam":
    case "impersonation":
    case "other":
      return true;
    default:
      return false;
  }
}

export function decodeReportCategory(value: unknown, path = "category"): ReportCategory {
  const text = str(value, path);
  if (isReportCategory(text)) {
    return text;
  }
  return fail(path, "value");
}

export function encodeReportCategory(category: ReportCategory): Json {
  return category;
}

export function decodeSemantics(value: unknown, path = "semantics"): Semantics {
  const o = rec(value, path, SEMANTICS_KEYS);
  const type = tag(o, path);
  switch (type) {
    case "chat":
      return { type, replyTo: optHex32(o["reply_to"], `${path}.reply_to`) };
    case "reaction":
      return {
        type,
        target: hex32(field(o, "target", path), `${path}.target`),
        emoji: str(field(o, "emoji", path), `${path}.emoji`),
      };
    case "removal":
      return { type, target: hex32(field(o, "target", path), `${path}.target`) };
    case "report": {
      const category = field(o, "category", path);
      return {
        type,
        target: hex32(field(o, "target", path), `${path}.target`),
        author: hex32(field(o, "author", path), `${path}.author`),
        category:
          category === null ? "unmapped" : decodeReportCategory(category, `${path}.category`),
        reason: optStr(o["reason"], `${path}.reason`),
      };
    }
    case "report_dismissed":
      return {
        type,
        reports: arr(field(o, "reports", path), `${path}.reports`, hex32),
      };
    case "edit":
      return {
        type,
        target: hex32(field(o, "target", path), `${path}.target`),
        content: str(field(o, "content", path), `${path}.content`),
      };
    case "deletion":
      return {
        type,
        targets: arr(field(o, "targets", path), `${path}.targets`, hex32),
      };
    case "unreact":
      return {
        type,
        reactions: arr(field(o, "reactions", path), `${path}.reactions`, hex32),
      };
    case "other":
    case "unmapped":
      return { type };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeSemantics(semantics: Semantics): Json {
  return match(semantics, {
    chat: (semantics) => ({ type: "chat", reply_to: semantics.replyTo ?? null }),
    reaction: (semantics) => ({
      type: "reaction",
      target: semantics.target,
      emoji: semantics.emoji,
    }),
    removal: (semantics) => ({ type: "removal", target: semantics.target }),
    report: (semantics) => ({
      type: "report",
      target: semantics.target,
      author: semantics.author,
      category: semantics.category === "unmapped" ? null : semantics.category,
      reason: semantics.reason ?? null,
    }),
    report_dismissed: (semantics) => ({ type: "report_dismissed", reports: semantics.reports }),
    edit: (semantics) => ({
      type: "edit",
      target: semantics.target,
      content: semantics.content,
    }),
    deletion: (semantics) => ({ type: "deletion", targets: semantics.targets }),
    unreact: (semantics) => ({ type: "unreact", reactions: semantics.reactions }),
    other: (semantics) => ({ type: semantics.type }),
    unmapped: (semantics) => ({ type: semantics.type }),
  });
}

export function decodeDropReason(value: unknown, path = "reason"): DropReason {
  return oneOf(value, path, DROP_REASONS);
}

export function decodeRelayResult(value: unknown, path = "result"): RelayResult {
  const o = rec(value, path, RELAY_RESULT_KEYS);
  return {
    relay: str(field(o, "relay", path), `${path}.relay`),
    status: oneOf(field(o, "status", path), `${path}.status`, RELAY_STATUSES),
  };
}

export function encodeRelayResult(result: RelayResult): Json {
  return { relay: result.relay, status: result.status };
}

export function decodeRelayStatus(value: unknown, path = "status"): RelayStatus {
  return oneOf(value, path, RELAY_STATUSES);
}

export function decodePublishResolution(value: unknown, path = "resolution"): PublishResolution {
  return oneOf(value, path, PUBLISH_RESOLUTIONS);
}

export function decodeOutboundPurpose(value: unknown, path = "purpose"): OutboundPurpose {
  return oneOf(value, path, OUTBOUND_PURPOSES);
}

const OUTBOUND_KEYS = ["id", "event", "relays", "purpose"];

export function decodeOutbound(value: unknown, path = "outbound"): Outbound {
  const o = rec(value, path, OUTBOUND_KEYS);
  return {
    id: hex32(field(o, "id", path), `${path}.id`),
    event: decodeEvent(field(o, "event", path), `${path}.event`),
    relays: strList(field(o, "relays", path), `${path}.relays`),
    purpose: decodeOutboundPurpose(field(o, "purpose", path), `${path}.purpose`),
  };
}

export function encodeOutbound(outbound: Outbound): Json {
  return {
    id: outbound.id,
    event: encodeEvent(outbound.event),
    relays: outbound.relays,
    purpose: outbound.purpose,
  };
}

export function decodeGroupState(value: unknown, path = "state"): GroupState {
  return oneOf(value, path, GROUP_STATES);
}

export function decodeGroupAccess(value: unknown, path = "access"): GroupAccess {
  return oneOf(value, path, GROUP_ACCESSES);
}

export function decodeLocalState(value: unknown, path = "state"): LocalState {
  return oneOf(value, path, LOCAL_STATES);
}

export function decodeInputCategory(value: unknown, path = "category"): WireInputCategory {
  return oneOf(value, path, INPUT_CATEGORY_VALUES);
}

export function decodeAvailability(value: unknown, path = "category"): WireAvailability {
  return oneOf(value, path, AVAILABILITY_VALUES);
}

export function decodeInputOutcome(value: unknown, path = "outcome"): InputOutcome {
  const o = rec(value, path, ["type", "category", "state"]);
  const type = tag(o, path);
  switch (type) {
    case "deferred": {
      const raw = field(o, "category", path);
      return {
        type,
        category:
          raw === null || raw === undefined
            ? undefined
            : decodeInputCategory(raw, `${path}.category`),
      };
    }
    case "stale":
      return {
        type,
        category: decodeInputCategory(field(o, "category", path), `${path}.category`),
      };
    case "rejected":
      return {
        type,
        category: decodeInputCategory(field(o, "category", path), `${path}.category`),
      };
    case "unavailable":
      return {
        type,
        category: decodeAvailability(field(o, "category", path), `${path}.category`),
      };
    case "local":
      return {
        type: "local",
        state: decodeLocalState(field(o, "state", path), `${path}.state`),
      };
    case "accepted":
    case "recovery_offered":
    case "unmapped":
      return { type };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeInputOutcome(outcome: InputOutcome): Json {
  return match(outcome, {
    deferred: (outcome) => ({ type: "deferred", category: outcome.category ?? null }),
    stale: (outcome) => ({ type: outcome.type, category: outcome.category }),
    rejected: (outcome) => ({ type: outcome.type, category: outcome.category }),
    unavailable: (outcome) => ({ type: outcome.type, category: outcome.category }),
    local: (outcome) => ({ type: "local", state: outcome.state }),
    accepted: (outcome) => ({ type: outcome.type }),
    recovery_offered: (outcome) => ({ type: outcome.type }),
    unmapped: (outcome) => ({ type: outcome.type }),
  });
}

const INPUT_REPORT_KEYS = ["event", "outcome"];

export function decodeInputReport(value: unknown, path = "report"): InputReport {
  const o = rec(value, path, INPUT_REPORT_KEYS);
  return {
    event: hex32(field(o, "event", path), `${path}.event`),
    outcome: decodeInputOutcome(field(o, "outcome", path), `${path}.outcome`),
  };
}

export function encodeInputReport(report: InputReport): Json {
  return { event: report.event, outcome: encodeInputOutcome(report.outcome) };
}

const STREAM_FINAL_KEYS = ["stream_id", "start_event_id", "transcript_hash", "chunk_count"];

function decodeStreamFinal(value: unknown, path: string): StreamFinal {
  const o = rec(value, path, STREAM_FINAL_KEYS);
  return {
    streamId: hex32(field(o, "stream_id", path), `${path}.stream_id`),
    startEventId: hex32(field(o, "start_event_id", path), `${path}.start_event_id`),
    transcriptHash: hex32(field(o, "transcript_hash", path), `${path}.transcript_hash`),
    chunkCount: u64(field(o, "chunk_count", path), `${path}.chunk_count`),
  };
}

function encodeStreamFinal(final: StreamFinal): Json {
  return {
    stream_id: final.streamId,
    start_event_id: final.startEventId,
    transcript_hash: final.transcriptHash,
    chunk_count: final.chunkCount.toString(),
  };
}

const MESSAGE_KEYS = [
  "id",
  "sender",
  "created_at",
  "kind",
  "tags",
  "content",
  "epoch",
  "transport_id",
  "attachments",
  "stream_final",
  "semantics",
  "expires_at",
];

export function decodeReceivedMessage(value: unknown, path = "message"): ReceivedMessage {
  const o = rec(value, path, MESSAGE_KEYS);
  const streamFinal = field(o, "stream_final", path);
  return {
    id: str(field(o, "id", path), `${path}.id`),
    sender: hex32(field(o, "sender", path), `${path}.sender`),
    createdAt: u64(field(o, "created_at", path), `${path}.created_at`),
    kind: u64(field(o, "kind", path), `${path}.kind`),
    tags: tags(field(o, "tags", path), `${path}.tags`),
    content: str(field(o, "content", path), `${path}.content`),
    epoch: u64(field(o, "epoch", path), `${path}.epoch`),
    transportId: hex32(field(o, "transport_id", path), `${path}.transport_id`),
    attachments: arr(field(o, "attachments", path), `${path}.attachments`, decodeAttachmentResult),
    streamFinal:
      streamFinal === null || streamFinal === undefined
        ? undefined
        : decodeStreamFinal(streamFinal, `${path}.stream_final`),
    semantics: decodeSemantics(field(o, "semantics", path), `${path}.semantics`),
    expiresAt: optU64(o["expires_at"], `${path}.expires_at`),
  };
}

export function encodeReceivedMessage(message: ReceivedMessage): Json {
  return {
    id: message.id,
    sender: message.sender,
    created_at: message.createdAt.toString(),
    kind: message.kind.toString(),
    tags: message.tags,
    content: message.content,
    epoch: message.epoch.toString(),
    transport_id: message.transportId,
    attachments: message.attachments.map(encodeAttachmentResult),
    stream_final: message.streamFinal === undefined ? null : encodeStreamFinal(message.streamFinal),
    semantics: encodeSemantics(message.semantics),
    expires_at: message.expiresAt === undefined ? null : message.expiresAt.toString(),
  };
}

const ANCHOR_KEYS = [
  "id",
  "sender",
  "created_at",
  "epoch",
  "transport_id",
  "stream_id",
  "parent",
  "expires_at",
];

export function decodeAgentStreamAnchor(value: unknown, path = "start"): AgentStreamAnchor {
  const o = rec(value, path, ANCHOR_KEYS);
  return {
    id: str(field(o, "id", path), `${path}.id`),
    sender: hex32(field(o, "sender", path), `${path}.sender`),
    createdAt: u64(field(o, "created_at", path), `${path}.created_at`),
    epoch: u64(field(o, "epoch", path), `${path}.epoch`),
    transportId: hex32(field(o, "transport_id", path), `${path}.transport_id`),
    streamId: hex32(field(o, "stream_id", path), `${path}.stream_id`),
    parent: optHex32(o["parent"], `${path}.parent`),
    expiresAt: optU64(o["expires_at"], `${path}.expires_at`),
  };
}

export function encodeAgentStreamAnchor(anchor: AgentStreamAnchor): Json {
  return {
    id: anchor.id,
    sender: anchor.sender,
    created_at: anchor.createdAt.toString(),
    epoch: anchor.epoch.toString(),
    transport_id: anchor.transportId,
    stream_id: anchor.streamId,
    parent: anchor.parent ?? null,
    expires_at: anchor.expiresAt === undefined ? null : anchor.expiresAt.toString(),
  };
}

export function decodeGroupChange(value: unknown, path = "change"): GroupChange {
  const o = rec(value, path, [
    "type",
    "account",
    "old_name",
    "new_name",
    "old_seconds",
    "new_seconds",
  ]);
  const type = tag(o, path);
  switch (type) {
    case "member_added":
    case "member_removed":
    case "member_left":
    case "admin_added":
    case "admin_removed":
      return { type, account: hex32(field(o, "account", path), `${path}.account`) };
    case "renamed":
      return {
        type,
        oldName: str(field(o, "old_name", path), `${path}.old_name`),
        newName: str(field(o, "new_name", path), `${path}.new_name`),
      };
    case "retention_changed":
      return {
        type,
        oldSeconds: u64(field(o, "old_seconds", path), `${path}.old_seconds`),
        newSeconds: u64(field(o, "new_seconds", path), `${path}.new_seconds`),
      };
    case "avatar_changed":
    case "disbanded":
    case "unmapped":
      return { type };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeGroupChange(change: GroupChange): Json {
  return match(change, {
    member_added: (change) => ({ type: change.type, account: change.account }),
    member_removed: (change) => ({ type: change.type, account: change.account }),
    member_left: (change) => ({ type: change.type, account: change.account }),
    admin_added: (change) => ({ type: change.type, account: change.account }),
    admin_removed: (change) => ({ type: change.type, account: change.account }),
    renamed: (change) => ({ type: "renamed", old_name: change.oldName, new_name: change.newName }),
    retention_changed: (change) => ({
      type: "retention_changed",
      old_seconds: change.oldSeconds.toString(),
      new_seconds: change.newSeconds.toString(),
    }),
    avatar_changed: (change) => ({ type: change.type }),
    disbanded: (change) => ({ type: change.type }),
    unmapped: (change) => ({ type: change.type }),
  });
}

const SESSION_EVENT_KEYS = [
  "type",
  "group",
  "message",
  "start",
  "epoch",
  "from",
  "to",
  "actor",
  "change",
  "origin_commit",
  "commit",
  "voluntary",
  "intent",
  "intent_kind",
  "reason",
  "outbound",
  "resolution",
  "row_id",
  "transport_id",
];

export function decodeSessionEvent(value: unknown, path = "event"): SessionEvent {
  const o = rec(value, path, SESSION_EVENT_KEYS);
  const group = (p: string) => hexEncode(hex(field(o, "group", p), `${p}.group`));
  const type = tag(o, path);
  switch (type) {
    case "message_received":
      return {
        type,
        group: group(path),
        message: decodeReceivedMessage(field(o, "message", path), `${path}.message`),
      };
    case "agent_stream_started":
      return {
        type,
        group: group(path),
        start: decodeAgentStreamAnchor(field(o, "start", path), `${path}.start`),
      };
    case "message_invalidated":
      return {
        type,
        group: group(path),
        message: hex32(field(o, "message", path), `${path}.message`),
        epoch: u64(field(o, "epoch", path), `${path}.epoch`),
      };
    case "message_expired":
      return {
        type,
        group: group(path),
        message: hex32(field(o, "message", path), `${path}.message`),
        transportId: hex32(field(o, "transport_id", path), `${path}.transport_id`),
      };
    case "group_created":
    case "group_joined":
    case "local_copy_restored":
    case "hydration_quarantined":
    case "group_unrecoverable":
    case "group_stall_suspected":
    case "group_stalled":
    case "rejoin_offered":
    case "self_updated":
      return { type, group: group(path) };
    case "epoch_changed":
      return {
        type,
        group: group(path),
        from: u64(field(o, "from", path), `${path}.from`),
        to: u64(field(o, "to", path), `${path}.to`),
      };
    case "group_state_changed":
      return {
        type,
        group: group(path),
        epoch: u64(field(o, "epoch", path), `${path}.epoch`),
        actor: optHex32(o["actor"], `${path}.actor`),
        change: decodeGroupChange(field(o, "change", path), `${path}.change`),
        originCommit: optHex32(o["origin_commit"], `${path}.origin_commit`),
        rowId: str(field(o, "row_id", path), `${path}.row_id`),
      };
    case "group_state_invalidated":
    case "group_state_revalidated":
      return {
        type,
        group: group(path),
        epoch: u64(field(o, "epoch", path), `${path}.epoch`),
        commit: hex32(field(o, "commit", path), `${path}.commit`),
      };
    case "local_copy_terminated":
      return {
        type,
        group: group(path),
        voluntary: bool(field(o, "voluntary", path), `${path}.voluntary`),
      };
    case "queued_intent_refused":
      return {
        type,
        group: group(path),
        intent: hex32(field(o, "intent", path), `${path}.intent`),
        intentKind: str(field(o, "intent_kind", path), `${path}.intent_kind`),
        reason: str(field(o, "reason", path), `${path}.reason`),
      };
    case "hydration_recovered":
    case "pending_commit_recovered":
      return {
        type,
        group: group(path),
        epoch: u64(field(o, "epoch", path), `${path}.epoch`),
      };
    case "publish_resolved":
      return {
        type,
        outbound: hex32(field(o, "outbound", path), `${path}.outbound`),
        resolution: decodePublishResolution(field(o, "resolution", path), `${path}.resolution`),
      };
    case "app_event_dropped":
      return {
        type,
        group: group(path),
        reason: decodeDropReason(field(o, "reason", path), `${path}.reason`),
      };
    case "key_package_rotated":
    case "unmapped":
      return { type };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeSessionEvent(event: SessionEvent): Json {
  return match(event, {
    message_received: (event) => ({
      type: "message_received",
      group: event.group,
      message: encodeReceivedMessage(event.message),
    }),
    agent_stream_started: (event) => ({
      type: "agent_stream_started",
      group: event.group,
      start: encodeAgentStreamAnchor(event.start),
    }),
    message_invalidated: (event) => ({
      type: "message_invalidated",
      group: event.group,
      message: event.message,
      epoch: event.epoch.toString(),
    }),
    message_expired: (event) => ({
      type: "message_expired",
      group: event.group,
      message: event.message,
      transport_id: event.transportId,
    }),
    group_created: (event) => ({ type: event.type, group: event.group }),
    group_joined: (event) => ({ type: event.type, group: event.group }),
    local_copy_restored: (event) => ({ type: event.type, group: event.group }),
    hydration_quarantined: (event) => ({ type: event.type, group: event.group }),
    group_unrecoverable: (event) => ({ type: event.type, group: event.group }),
    group_stall_suspected: (event) => ({ type: event.type, group: event.group }),
    group_stalled: (event) => ({ type: event.type, group: event.group }),
    rejoin_offered: (event) => ({ type: event.type, group: event.group }),
    self_updated: (event) => ({ type: event.type, group: event.group }),
    epoch_changed: (event) => ({
      type: "epoch_changed",
      group: event.group,
      from: event.from.toString(),
      to: event.to.toString(),
    }),
    group_state_changed: (event) => ({
      type: "group_state_changed",
      group: event.group,
      epoch: event.epoch.toString(),
      actor: event.actor ?? null,
      change: encodeGroupChange(event.change),
      origin_commit: event.originCommit ?? null,
      row_id: event.rowId,
    }),
    group_state_invalidated: (event) => ({
      type: event.type,
      group: event.group,
      epoch: event.epoch.toString(),
      commit: event.commit,
    }),
    group_state_revalidated: (event) => ({
      type: event.type,
      group: event.group,
      epoch: event.epoch.toString(),
      commit: event.commit,
    }),
    local_copy_terminated: (event) => ({
      type: "local_copy_terminated",
      group: event.group,
      voluntary: event.voluntary,
    }),
    queued_intent_refused: (event) => ({
      type: "queued_intent_refused",
      group: event.group,
      intent: event.intent,
      intent_kind: event.intentKind,
      reason: event.reason,
    }),
    hydration_recovered: (event) => ({
      type: event.type,
      group: event.group,
      epoch: event.epoch.toString(),
    }),
    pending_commit_recovered: (event) => ({
      type: event.type,
      group: event.group,
      epoch: event.epoch.toString(),
    }),
    publish_resolved: (event) => ({
      type: "publish_resolved",
      outbound: event.outbound,
      resolution: event.resolution,
    }),
    app_event_dropped: (event) => ({
      type: "app_event_dropped",
      group: event.group,
      reason: event.reason,
    }),
    key_package_rotated: () => ({ type: "key_package_rotated" }),
    unmapped: () => ({ type: "unmapped" }),
  });
}

const MEMBER_KEYS = ["account", "devices"];

function decodeMember(value: unknown, path: string): MemberSnapshot {
  const o = rec(value, path, MEMBER_KEYS);
  return {
    account: hex32(field(o, "account", path), `${path}.account`),
    devices: uint(field(o, "devices", path), `${path}.devices`),
  };
}

function encodeMember(member: MemberSnapshot): Json {
  return { account: member.account, devices: member.devices };
}

const SNAPSHOT_KEYS = ["id", "access", "name", "description", "epoch", "members", "live"];

const LIVE_KEYS = [
  "state",
  "admins",
  "own_account_admin",
  "relays",
  "nostr_group_id",
  "encrypted_media",
  "agent_text_stream",
  "avatar",
  "retention_seconds",
  "disband_enabled",
  "disbanding",
];

export function decodeKeyPackageInfo(value: unknown, path = "current"): KeyPackageInfo {
  const o = rec(value, path, ["key_package", "key_package_ref", "event_id", "account"]);
  return {
    keyPackage: hex(field(o, "key_package", path), `${path}.key_package`),
    keyPackageRef: str(field(o, "key_package_ref", path), `${path}.key_package_ref`),
    eventId: hex32(field(o, "event_id", path), `${path}.event_id`),
    account: hex32(field(o, "account", path), `${path}.account`),
  };
}

export function encodeKeyPackageInfo(info: KeyPackageInfo): Json {
  return {
    key_package: hexEncode(info.keyPackage),
    key_package_ref: info.keyPackageRef,
    event_id: info.eventId,
    account: info.account,
  };
}

function decodeLiveGroupSnapshot(value: unknown, path: string): LiveGroupSnapshot {
  const o = rec(value, path, LIVE_KEYS);
  const media = field(o, "encrypted_media", path);
  const stream = field(o, "agent_text_stream", path);
  const avatar = field(o, "avatar", path);
  const route = field(o, "nostr_group_id", path);
  return {
    state: decodeGroupState(field(o, "state", path), `${path}.state`),
    admins: strList(field(o, "admins", path), `${path}.admins`),
    ownAccountAdmin: bool(field(o, "own_account_admin", path), `${path}.own_account_admin`),
    relays: strList(field(o, "relays", path), `${path}.relays`),
    nostrGroupId:
      route === null || route === undefined ? undefined : hex32(route, `${path}.nostr_group_id`),
    encryptedMedia:
      media === null || media === undefined
        ? undefined
        : decodeMediaPolicy(media, `${path}.encrypted_media`),
    agentTextStream:
      stream === null || stream === undefined
        ? undefined
        : decodeStreamPolicy(stream, `${path}.agent_text_stream`),
    avatar:
      avatar === null || avatar === undefined
        ? undefined
        : decodeGroupAvatar(avatar, `${path}.avatar`),
    retentionSeconds: u64(field(o, "retention_seconds", path), `${path}.retention_seconds`),
    disbandEnabled: bool(field(o, "disband_enabled", path), `${path}.disband_enabled`),
    disbanding: bool(field(o, "disbanding", path), `${path}.disbanding`),
  };
}

function encodeLiveGroupSnapshot(live: LiveGroupSnapshot): Json {
  return {
    state: live.state,
    admins: live.admins,
    own_account_admin: live.ownAccountAdmin,
    relays: live.relays,
    nostr_group_id: live.nostrGroupId ?? null,
    encrypted_media:
      live.encryptedMedia === undefined ? null : encodeMediaPolicy(live.encryptedMedia),
    agent_text_stream:
      live.agentTextStream === undefined ? null : encodeStreamPolicy(live.agentTextStream),
    avatar: live.avatar === undefined ? null : encodeGroupAvatar(live.avatar),
    retention_seconds: live.retentionSeconds.toString(),
    disband_enabled: live.disbandEnabled,
    disbanding: live.disbanding,
  };
}

export function decodeGroupSnapshot(value: unknown, path = "group"): GroupSnapshot {
  const o = rec(value, path, SNAPSHOT_KEYS);
  const live = field(o, "live", path);
  return {
    id: hexEncode(hex(field(o, "id", path), `${path}.id`)),
    access: decodeGroupAccess(field(o, "access", path), `${path}.access`),
    name: str(field(o, "name", path), `${path}.name`),
    description: str(field(o, "description", path), `${path}.description`),
    epoch: u64(field(o, "epoch", path), `${path}.epoch`),
    members: arr(field(o, "members", path), `${path}.members`, decodeMember),
    live:
      live === null || live === undefined
        ? undefined
        : decodeLiveGroupSnapshot(live, `${path}.live`),
  };
}

export function encodeGroupSnapshot(snapshot: GroupSnapshot): Json {
  return {
    id: snapshot.id,
    access: snapshot.access,
    name: snapshot.name,
    description: snapshot.description,
    epoch: snapshot.epoch.toString(),
    members: snapshot.members.map(encodeMember),
    live: snapshot.live === undefined ? null : encodeLiveGroupSnapshot(snapshot.live),
  };
}

export function decodeSignerOp(value: unknown, path = "op"): SignerOp {
  const o = rec(value, path, ["type", "unsigned", "peer", "plaintext", "ciphertext"]);
  const type = tag(o, path);
  switch (type) {
    case "sign_event":
      return {
        type,
        unsigned: decodeUnsignedEvent(field(o, "unsigned", path), `${path}.unsigned`),
      };
    case "nip44_encrypt":
      return {
        type,
        peer: hex32(field(o, "peer", path), `${path}.peer`),
        plaintext: str(field(o, "plaintext", path), `${path}.plaintext`),
      };
    case "nip44_decrypt":
      return {
        type,
        peer: hex32(field(o, "peer", path), `${path}.peer`),
        ciphertext: str(field(o, "ciphertext", path), `${path}.ciphertext`),
      };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeSignerOp(op: SignerOp): Json {
  return match(op, {
    sign_event: (op) => ({ type: "sign_event", unsigned: encodeUnsignedEvent(op.unsigned) }),
    nip44_encrypt: (op) => ({ type: "nip44_encrypt", peer: op.peer, plaintext: op.plaintext }),
    nip44_decrypt: (op) => ({
      type: "nip44_decrypt",
      peer: op.peer,
      ciphertext: op.ciphertext,
    }),
  });
}

const SIGNER_REQUEST_KEYS = ["id", "op"];

export function decodeSignerRequest(value: unknown, path = "request"): SignerRequest {
  const o = rec(value, path, SIGNER_REQUEST_KEYS);
  return {
    id: uint(field(o, "id", path), `${path}.id`),
    op: decodeSignerOp(field(o, "op", path), `${path}.op`),
  };
}

export function encodeSignerRequest(request: SignerRequest): Json {
  return { id: request.id, op: encodeSignerOp(request.op) };
}

export function decodeSignerResult(value: unknown, path = "result"): SignerResult {
  const o = rec(value, path, ["type", "event", "text"]);
  const type = tag(o, path);
  switch (type) {
    case "signed":
      return { type, event: decodeEvent(field(o, "event", path), `${path}.event`) };
    case "text":
      return { type, text: str(field(o, "text", path), `${path}.text`) };
    case "refused":
    case "failed":
    case "invalid_payload":
      return { type };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeSignerResult(result: SignerResult): Json {
  return match(result, {
    signed: (result) => ({ type: "signed", event: encodeEvent(result.event) }),
    text: (result) => ({ type: "text", text: result.text }),
    refused: (result) => ({ type: result.type }),
    failed: (result) => ({ type: result.type }),
    invalid_payload: (result) => ({ type: result.type }),
  });
}

const SIGNER_REPLY_KEYS = ["id", "result"];

export function decodeSignerReply(value: unknown, path = "reply"): SignerReply {
  const o = rec(value, path, SIGNER_REPLY_KEYS);
  return {
    id: uint(field(o, "id", path), `${path}.id`),
    result: decodeSignerResult(field(o, "result", path), `${path}.result`),
  };
}

export function encodeSignerReply(reply: SignerReply): Json {
  return { id: reply.id, result: encodeSignerResult(reply.result) };
}

export function decodeSendOutcome(value: unknown, path = "outcome"): SendOutcome {
  const o = rec(value, path, ["type", "ids"]);
  const type = tag(o, path);
  switch (type) {
    case "staged":
      return {
        type,
        ids: arr(field(o, "ids", path), `${path}.ids`, (item, p) => hex32(item, p)),
      };
    case "queued":
    case "no_change":
    case "leave_requested":
    case "disband_requested":
    case "unmapped":
      return { type };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeSendOutcome(outcome: SendOutcome): Json {
  return match(outcome, {
    staged: (outcome) => ({ type: "staged", ids: outcome.ids }),
    queued: (outcome) => ({ type: outcome.type }),
    no_change: (outcome) => ({ type: outcome.type }),
    leave_requested: (outcome) => ({ type: outcome.type }),
    disband_requested: (outcome) => ({ type: outcome.type }),
    unmapped: (outcome) => ({ type: outcome.type }),
  });
}

export function decodeWireError(value: unknown, path = "error"): WireError {
  const o = rec(value, path, [
    "kind",
    "detail",
    "site",
    "field",
    "reason",
    "expected",
    "got",
    "required",
    "limit",
  ]);
  const kind = oneOf(field(o, "kind", path), `${path}.kind`, ERROR_KINDS);
  switch (kind) {
    case "engine":
      return { kind, detail: str(field(o, "detail", path), `${path}.detail`) };
    case "internal":
      return { kind, site: str(field(o, "site", path), `${path}.site`) };
    case "invalid_input":
      return { kind, field: str(field(o, "field", path), `${path}.field`) };
    case "invalid_request":
    case "media":
    case "proof_rejected":
    case "signer":
      return { kind, reason: str(field(o, "reason", path), `${path}.reason`) };
    case "open_failed":
      return {
        kind,
        reason: str(field(o, "reason", path), `${path}.reason`),
        detail: str(field(o, "detail", path), `${path}.detail`),
      };
    case "protocol_version_mismatch":
      return {
        kind,
        expected: uint(field(o, "expected", path), `${path}.expected`),
        got: uint(field(o, "got", path), `${path}.got`),
      };
    case "unsupported_ciphersuite":
      return {
        kind,
        required: uint(field(o, "required", path), `${path}.required`),
        got: uint(field(o, "got", path), `${path}.got`),
      };
    case "too_large":
      return { kind, limit: u64(field(o, "limit", path), `${path}.limit`) };
    default:
      return { kind };
  }
}

export function encodeWireError(error: WireError): Json {
  switch (error.kind) {
    case "engine":
      return { kind: "engine", detail: error.detail };
    case "internal":
      return { kind: "internal", site: error.site };
    case "invalid_input":
      return { kind: "invalid_input", field: error.field };
    case "invalid_request":
    case "media":
    case "proof_rejected":
    case "signer":
      return { kind: error.kind, reason: error.reason };
    case "open_failed":
      return { kind: "open_failed", reason: error.reason, detail: error.detail };
    case "protocol_version_mismatch":
      return {
        kind: "protocol_version_mismatch",
        expected: error.expected,
        got: error.got,
      };
    case "unsupported_ciphersuite":
      return {
        kind: "unsupported_ciphersuite",
        required: error.required,
        got: error.got,
      };
    case "too_large":
      return { kind: "too_large", limit: error.limit.toString() };
    default:
      return { kind: error.kind };
  }
}

export function decodeRequest(value: unknown, path: string, reader: PayloadReader): BridgeRequest {
  const o = rec(value, path, [
    "type",
    ...(isRecord(value) && value["type"] === "send_message" ? ["expected_members"] : []),
    "event",
    "seq",
    "id",
    "results",
    "relays",
    "name",
    "description",
    "invitees",
    "own_devices",
    "admins",
    "encrypted_media",
    "policy",
    "group",
    "members",
    "updates",
    "message",
    "target",
    "category",
    "reason",
    "reports",
    "attachment",
    "caption",
    "attachments",
    "tags",
    "handle",
    "reference",
    "ciphertext",
    "events",
    "ids",
    "replies",
    "write_relays",
    "empty_relays",
    "intent",
    "account",
    "admin",
    "avatar",
    "seconds",
    "offer",
    "token",
  ]);
  const type = tag(o, path);
  const group = (p: string) => hexEncode(hex(field(o, "group", p), `${p}.group`));
  switch (type) {
    case "submit_proof":
      return { type, event: decodeEvent(field(o, "event", path), `${path}.event`) };
    case "ack_durable":
      return { type, seq: u64(field(o, "seq", path), `${path}.seq`) };
    case "report_publish":
      return {
        type,
        id: hex32(field(o, "id", path), `${path}.id`),
        results: arr(field(o, "results", path), `${path}.results`, decodeRelayResult),
      };
    case "ensure_key_package":
      return {
        type,
        writeRelays: strList(field(o, "write_relays", path), `${path}.write_relays`),
      };
    case "audit_key_package_slot":
      return {
        type,
        events: arr(field(o, "events", path), `${path}.events`, decodeEvent),
        emptyRelays: strList(field(o, "empty_relays", path), `${path}.empty_relays`),
      };
    case "key_package_status":
      return { type };
    case "sign_out":
      return {
        type,
        writeRelays: strList(field(o, "write_relays", path), `${path}.write_relays`),
      };
    case "publish_inbox_relays":
      return { type, relays: strList(field(o, "relays", path), `${path}.relays`) };
    case "create_group":
      return {
        type,
        name: str(field(o, "name", path), `${path}.name`),
        description: str(field(o, "description", path), `${path}.description`),
        relays: strList(field(o, "relays", path), `${path}.relays`),
        invitees: arr(field(o, "invitees", path), `${path}.invitees`, decodeInvitee),
        own_devices: arr(field(o, "own_devices", path), `${path}.own_devices`, decodeInvitee),
        admins: arr(field(o, "admins", path), `${path}.admins`, (item, p) => hex32(item, p)),
        encryptedMedia: (() => {
          const media = field(o, "encrypted_media", path);
          return media === null || media === undefined
            ? undefined
            : decodeMediaPolicy(media, `${path}.encrypted_media`);
        })(),
      };
    case "invite":
      return {
        type,
        group: group(path),
        invitees: arr(field(o, "invitees", path), `${path}.invitees`, decodeInvitee),
      };
    case "remove_members":
      return {
        type,
        group: group(path),
        members: arr(field(o, "members", path), `${path}.members`, (item, p) => hex32(item, p)),
      };
    case "leave":
    case "self_update":
    case "history_fetched":
    case "group":
    case "rejoin_offers":
      return { type, group: group(path) };
    case "confirm_rejoin":
      return {
        type,
        group: group(path),
        offer: hex32(field(o, "offer", path), `${path}.offer`),
        token: hex32(field(o, "token", path), `${path}.token`),
      };
    case "decline_rejoin":
      return { type, offer: hex32(field(o, "offer", path), `${path}.offer`) };
    case "readd_member":
      return {
        type,
        group: group(path),
        account: hex32(field(o, "account", path), `${path}.account`),
        invitees: arr(field(o, "invitees", path), `${path}.invitees`, decodeInvitee),
      };
    case "update_group_profile":
      return {
        type,
        group: group(path),
        name: optStr(o["name"], `${path}.name`),
        description: optStr(o["description"], `${path}.description`),
      };
    case "update_app_components":
      return {
        type,
        group: group(path),
        updates: arr(field(o, "updates", path), `${path}.updates`, decodeComponentUpdate),
      };
    case "send_message": {
      const members = o["expected_members"];
      return {
        expectedMembers:
          members === null || members === undefined
            ? undefined
            : arr(members, `${path}.expected_members`, hex32),
        type,
        group: group(path),
        message: decodeAppMessage(field(o, "message", path), `${path}.message`),
      };
    }
    case "send_intent":
      return {
        type,
        group: group(path),
        intent: decodeMessageIntent(field(o, "intent", path), `${path}.intent`),
      };
    case "report":
      return {
        type,
        group: group(path),
        target: hex32(field(o, "target", path), `${path}.target`),
        category: decodeReportCategory(field(o, "category", path), `${path}.category`),
        reason: optStr(o["reason"], `${path}.reason`),
      };
    case "dismiss_reports":
      return {
        type,
        group: group(path),
        reports: arr(field(o, "reports", path), `${path}.reports`, hex32),
        reason: optStr(o["reason"], `${path}.reason`),
      };
    case "set_admin":
      return {
        type,
        group: group(path),
        account: hex32(field(o, "account", path), `${path}.account`),
        admin: bool(field(o, "admin", path), `${path}.admin`),
      };
    case "set_group_avatar": {
      const avatar = field(o, "avatar", path);
      return {
        type,
        group: group(path),
        avatar:
          avatar === null || avatar === undefined
            ? undefined
            : decodeGroupAvatar(avatar, `${path}.avatar`),
      };
    }
    case "set_retention":
      return {
        type,
        group: group(path),
        seconds: u64(field(o, "seconds", path), `${path}.seconds`),
      };
    case "set_encrypted_media_policy":
      return {
        type,
        group: group(path),
        policy: decodeMediaPolicy(field(o, "policy", path), `${path}.policy`),
      };
    case "disband":
    case "enable_disbanding":
    case "forget_group":
      return { type, group: group(path) };
    case "seal_attachment":
      return {
        type,
        group: group(path),
        attachment: decodeAttachmentInput(
          field(o, "attachment", path),
          `${path}.attachment`,
          reader,
        ),
      };
    case "send_media":
      return {
        type,
        group: group(path),
        caption: str(field(o, "caption", path), `${path}.caption`),
        attachments: arr(
          field(o, "attachments", path),
          `${path}.attachments`,
          decodeMediaAttachmentRef,
        ),
        tags: tags(field(o, "tags", path), `${path}.tags`),
      };
    case "discard_attachment":
      return { type, handle: uint(field(o, "handle", path), `${path}.handle`) };
    case "open_attachment":
      return {
        type,
        group: group(path),
        message: hex32(field(o, "message", path), `${path}.message`),
        reference: decodeMediaReference(field(o, "reference", path), `${path}.reference`),
        ciphertext: reader.take(
          payloadIndex(field(o, "ciphertext", path), `${path}.ciphertext`),
          `${path}.ciphertext`,
        ),
      };
    case "ingest":
      return {
        type,
        events: arr(field(o, "events", path), `${path}.events`, decodeEvent),
      };
    case "select_key_packages": {
      const gid = field(o, "group", path);
      return {
        type,
        account: hex32(field(o, "account", path), `${path}.account`),
        events: arr(field(o, "events", path), `${path}.events`, decodeEvent),
        group: gid === null ? undefined : hexEncode(hex(gid, `${path}.group`)),
      };
    }
    case "acknowledge_messages":
      return {
        type,
        ids: arr(field(o, "ids", path), `${path}.ids`, (item, p) => hex32(item, p)),
      };
    case "signer_reply":
      return {
        type,
        replies: arr(field(o, "replies", path), `${path}.replies`, decodeSignerReply),
      };
    case "awaiting_durability":
    case "take_outbound":
    case "tick":
    case "groups":
      return { type };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeRequest(request: BridgeRequest, writer: PayloadWriter): Json {
  return match(request, {
    submit_proof: (request) => ({ type: "submit_proof", event: encodeEvent(request.event) }),
    ack_durable: (request) => ({ type: "ack_durable", seq: request.seq.toString() }),
    report_publish: (request) => ({
      type: "report_publish",
      id: request.id,
      results: request.results.map(encodeRelayResult),
    }),
    ensure_key_package: (request) => ({
      type: "ensure_key_package",
      write_relays: request.writeRelays,
    }),
    audit_key_package_slot: (request) => ({
      type: "audit_key_package_slot",
      events: request.events.map(encodeEvent),
      empty_relays: request.emptyRelays,
    }),
    key_package_status: () => ({ type: "key_package_status" }),
    sign_out: (request) => ({ type: "sign_out", write_relays: request.writeRelays }),
    publish_inbox_relays: (request) => ({ type: request.type, relays: request.relays }),
    create_group: (request) => ({
      type: "create_group",
      name: request.name ?? null,
      description: request.description ?? null,
      relays: request.relays,
      invitees: request.invitees.map(encodeInvitee),
      own_devices: request.own_devices.map(encodeInvitee),
      admins: request.admins,
      encrypted_media:
        request.encryptedMedia === undefined ? null : encodeMediaPolicy(request.encryptedMedia),
    }),
    invite: (request) => ({
      type: "invite",
      group: request.group,
      invitees: request.invitees.map(encodeInvitee),
    }),
    remove_members: (request) => ({
      type: "remove_members",
      group: request.group,
      members: request.members,
    }),
    leave: (request) => ({ type: request.type, group: request.group }),
    self_update: (request) => ({ type: request.type, group: request.group }),
    history_fetched: (request) => ({ type: request.type, group: request.group }),
    group: (request) => ({ type: request.type, group: request.group }),
    update_group_profile: (request) => ({
      type: "update_group_profile",
      group: request.group,
      name: request.name ?? null,
      description: request.description ?? null,
    }),
    update_app_components: (request) => ({
      type: "update_app_components",
      group: request.group,
      updates: request.updates.map(encodeComponentUpdate),
    }),
    send_message: (request) => ({
      type: "send_message",
      group: request.group,
      message: encodeAppMessage(request.message),
      expected_members:
        request.expectedMembers?.map((key) => hex32(key.toLowerCase(), "expectedMembers")) ?? null,
    }),
    send_intent: (request) => ({
      type: "send_intent",
      group: request.group,
      intent: encodeMessageIntent(request.intent),
    }),
    report: (request) => ({
      type: "report",
      group: request.group,
      target: request.target,
      category: request.category,
      reason: request.reason ?? null,
    }),
    dismiss_reports: (request) => ({
      type: "dismiss_reports",
      group: request.group,
      reports: request.reports,
      reason: request.reason ?? null,
    }),
    set_admin: (request) => ({
      type: "set_admin",
      group: request.group,
      account: request.account,
      admin: request.admin,
    }),
    set_group_avatar: (request) => ({
      type: "set_group_avatar",
      group: request.group,
      avatar: request.avatar === undefined ? null : encodeGroupAvatar(request.avatar),
    }),
    set_retention: (request) => ({
      type: "set_retention",
      group: request.group,
      seconds: request.seconds.toString(),
    }),
    set_encrypted_media_policy: (request) => ({
      type: "set_encrypted_media_policy",
      group: request.group,
      policy: encodeMediaPolicy(request.policy),
    }),
    disband: (request) => ({ type: request.type, group: request.group }),
    enable_disbanding: (request) => ({ type: request.type, group: request.group }),
    forget_group: (request) => ({ type: request.type, group: request.group }),
    seal_attachment: (request) => ({
      type: "seal_attachment",
      group: request.group,
      attachment: encodeAttachmentInput(request.attachment, writer),
    }),
    send_media: (request) => ({
      type: "send_media",
      group: request.group,
      caption: request.caption,
      attachments: request.attachments.map(encodeMediaAttachmentRef),
      tags: request.tags,
    }),
    discard_attachment: (request) => ({ type: "discard_attachment", handle: request.handle }),
    open_attachment: (request) => ({
      type: "open_attachment",
      group: request.group,
      message: request.message,
      reference: encodeMediaReference(request.reference),
      ciphertext: writer.push(request.ciphertext),
    }),
    ingest: (request) => ({ type: "ingest", events: request.events.map(encodeEvent) }),
    select_key_packages: (request) => ({
      type: "select_key_packages",
      account: request.account,
      events: request.events.map(encodeEvent),
      group: request.group ?? null,
    }),
    rejoin_offers: (request) => ({ type: request.type, group: request.group }),
    confirm_rejoin: (request) => ({
      type: "confirm_rejoin",
      group: request.group,
      offer: request.offer,
      token: request.token,
    }),
    decline_rejoin: (request) => ({ type: "decline_rejoin", offer: request.offer }),
    readd_member: (request) => ({
      type: "readd_member",
      group: request.group,
      account: request.account,
      invitees: request.invitees.map(encodeInvitee),
    }),
    acknowledge_messages: (request) => ({ type: "acknowledge_messages", ids: request.ids }),
    signer_reply: (request) => ({
      type: "signer_reply",
      replies: request.replies.map(encodeSignerReply),
    }),
    awaiting_durability: (request) => ({ type: request.type }),
    take_outbound: (request) => ({ type: request.type }),
    tick: (request) => ({ type: request.type }),
    groups: (request) => ({ type: request.type }),
  });
}

export function decodeOpResult(value: unknown, path: string, reader: PayloadReader): OpResult {
  const o = rec(value, path, [
    "type",
    "account",
    "seq",
    "items",
    "resolution",
    "slot",
    "current",
    "pending",
    "retained",
    "next_due_ms",
    "left",
    "kept_admin_leaves",
    "outbound_id",
    "group",
    "groups",
    "outcome",
    "ciphertext",
    "ciphertext_sha256",
    "handle",
    "plaintext",
    "reports",
    "next_wake_ms",
    "message",
    "attachments",
    "events",
    "offers",
  ]);
  const type = tag(o, path);
  switch (type) {
    case "ready":
      return { type, account: hex32(field(o, "account", path), `${path}.account`) };
    case "done":
      return { type };
    case "awaiting_durability":
      return { type, seq: optU64(o["seq"], `${path}.seq`) };
    case "outbound":
      return {
        type,
        items: arr(field(o, "items", path), `${path}.items`, decodeOutbound),
      };
    case "publish_resolution":
      return {
        type,
        resolution: decodePublishResolution(field(o, "resolution", path), `${path}.resolution`),
      };
    case "key_package_status": {
      const current = field(o, "current", path);
      return {
        type,
        slot: hex32(field(o, "slot", path), `${path}.slot`),
        current:
          current === null || current === undefined
            ? undefined
            : decodeKeyPackageInfo(current, `${path}.current`),
        pending: bool(field(o, "pending", path), `${path}.pending`),
        retained: uint(field(o, "retained", path), `${path}.retained`),
        nextDueMs: optU64(o["next_due_ms"], `${path}.next_due_ms`),
      };
    }
    case "sign_out":
      return {
        type,
        left: arr(field(o, "left", path), `${path}.left`, (item, p) => hexEncode(hex(item, p))),
        keptAdminLeaves: arr(
          field(o, "kept_admin_leaves", path),
          `${path}.kept_admin_leaves`,
          (item, p) => hexEncode(hex(item, p)),
        ),
      };
    case "inbox_relays":
      return {
        type,
        outboundId: hex32(field(o, "outbound_id", path), `${path}.outbound_id`),
      };
    case "group_created":
      return {
        type,
        group: decodeGroupSnapshot(field(o, "group", path), `${path}.group`),
      };
    case "send_outcome":
      return {
        type,
        outcome: decodeSendOutcome(field(o, "outcome", path), `${path}.outcome`),
      };
    case "message_sent":
      return {
        type,
        outcome: decodeSendOutcome(field(o, "outcome", path), `${path}.outcome`),
        message: decodeSentEvent(field(o, "message", path), `${path}.message`),
      };
    case "media_sent":
      return {
        type,
        outcome: decodeSendOutcome(field(o, "outcome", path), `${path}.outcome`),
        message: decodeSentEvent(field(o, "message", path), `${path}.message`),
        attachments: arr(
          field(o, "attachments", path),
          `${path}.attachments`,
          decodeMediaReference,
        ),
      };
    case "sealed_attachment":
      return {
        type,
        ciphertext: reader.take(
          payloadIndex(field(o, "ciphertext", path), `${path}.ciphertext`),
          `${path}.ciphertext`,
        ),
        ciphertextSha256: hex32(field(o, "ciphertext_sha256", path), `${path}.ciphertext_sha256`),
        handle: uint(field(o, "handle", path), `${path}.handle`),
      };
    case "attachment":
      return {
        type,
        plaintext: reader.take(
          payloadIndex(field(o, "plaintext", path), `${path}.plaintext`),
          `${path}.plaintext`,
        ),
      };
    case "ingested":
      return {
        type,
        reports: arr(field(o, "reports", path), `${path}.reports`, decodeInputReport),
      };
    case "ticked":
      return {
        type,
        nextWakeMs: optU64(o["next_wake_ms"], `${path}.next_wake_ms`),
      };
    case "groups":
      return {
        type,
        groups: arr(field(o, "groups", path), `${path}.groups`, decodeGroupSnapshot),
      };
    case "group": {
      const snapshot = field(o, "group", path);
      return {
        type,
        group:
          snapshot === null || snapshot === undefined
            ? undefined
            : decodeGroupSnapshot(snapshot, `${path}.group`),
      };
    }
    case "key_packages":
      return {
        type,
        events: arr(field(o, "events", path), `${path}.events`, decodeEvent),
      };
    case "rejoin_offers":
      return {
        type,
        offers: arr(field(o, "offers", path), `${path}.offers`, decodeRejoinOffer),
      };
    case "readd":
      return {
        type,
        outcome: decodeReaddOutcome(field(o, "outcome", path), `${path}.outcome`),
      };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeOpResult(result: OpResult, writer: PayloadWriter): Json {
  return match(result, {
    ready: (result) => ({ type: "ready", account: result.account }),
    done: () => ({ type: "done" }),
    awaiting_durability: (result) => ({
      type: "awaiting_durability",
      seq: result.seq === undefined ? null : result.seq.toString(),
    }),
    outbound: (result) => ({ type: "outbound", items: result.items.map(encodeOutbound) }),
    publish_resolution: (result) => ({ type: "publish_resolution", resolution: result.resolution }),
    key_package_status: (result) => ({
      type: "key_package_status",
      slot: result.slot,
      current: result.current === undefined ? null : encodeKeyPackageInfo(result.current),
      pending: result.pending,
      retained: result.retained,
      next_due_ms: result.nextDueMs === undefined ? null : result.nextDueMs.toString(),
    }),
    sign_out: (result) => ({
      type: "sign_out",
      left: result.left,
      kept_admin_leaves: result.keptAdminLeaves,
    }),
    inbox_relays: (result) => ({ type: "inbox_relays", outbound_id: result.outboundId }),
    group_created: (result) => ({
      type: "group_created",
      group: encodeGroupSnapshot(result.group),
    }),
    send_outcome: (result) => ({
      type: "send_outcome",
      outcome: encodeSendOutcome(result.outcome),
    }),
    message_sent: (result) => ({
      type: "message_sent",
      outcome: encodeSendOutcome(result.outcome),
      message: encodeSentEvent(result.message),
    }),
    media_sent: (result) => ({
      type: "media_sent",
      outcome: encodeSendOutcome(result.outcome),
      message: encodeSentEvent(result.message),
      attachments: result.attachments.map(encodeMediaReference),
    }),
    sealed_attachment: (result) => ({
      type: "sealed_attachment",
      ciphertext: writer.push(result.ciphertext),
      ciphertext_sha256: result.ciphertextSha256,
      handle: result.handle,
    }),
    attachment: (result) => ({ type: "attachment", plaintext: writer.push(result.plaintext) }),
    ingested: (result) => ({ type: "ingested", reports: result.reports.map(encodeInputReport) }),
    ticked: (result) => ({
      type: "ticked",
      next_wake_ms: result.nextWakeMs === undefined ? null : result.nextWakeMs.toString(),
    }),
    groups: (result) => ({ type: "groups", groups: result.groups.map(encodeGroupSnapshot) }),
    group: (result) => ({
      type: "group",
      group: result.group === undefined ? null : encodeGroupSnapshot(result.group),
    }),
    key_packages: (result) => ({
      type: "key_packages",
      events: result.events.map(encodeEvent),
    }),
    rejoin_offers: (result) => ({
      type: "rejoin_offers",
      offers: result.offers.map(encodeRejoinOffer),
    }),
    readd: (result) => ({ type: "readd", outcome: result.outcome }),
  });
}

export function decodeOpenResponseValue(value: unknown, path = "open"): OpenResponse {
  const o = rec(value, path, ["type", "account", "unsigned", "error"]);
  const type = tag(o, path);
  switch (type) {
    case "ready":
      return { type, account: hex32(field(o, "account", path), `${path}.account`) };
    case "needs_account_proof":
      return {
        type,
        unsigned: decodeUnsignedEvent(field(o, "unsigned", path), `${path}.unsigned`),
      };
    case "error":
      return { type, error: decodeWireError(field(o, "error", path), `${path}.error`) };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeOpenResponse(response: OpenResponse): Json {
  return match(response, {
    ready: (response) => ({ type: "ready", account: response.account }),
    needs_account_proof: (response) => ({
      type: "needs_account_proof",
      unsigned: encodeUnsignedEvent(response.unsigned),
    }),
    error: (response) => ({ type: "error", error: encodeWireError(response.error) }),
  });
}

export function decodeResponseValue(
  value: unknown,
  path: string,
  reader: PayloadReader,
): BridgeResponse {
  const o = rec(value, path, ["type", "result", "requests", "error"]);
  const type = tag(o, path);
  switch (type) {
    case "ok":
      return { type, result: decodeOpResult(field(o, "result", path), `${path}.result`, reader) };
    case "signer_pending":
      return {
        type,
        requests: arr(field(o, "requests", path), `${path}.requests`, decodeSignerRequest),
      };
    case "error":
      return { type, error: decodeWireError(field(o, "error", path), `${path}.error`) };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeResponseValue(response: BridgeResponse, writer: PayloadWriter): Json {
  return match(response, {
    ok: (response) => ({ type: "ok", result: encodeOpResult(response.result, writer) }),
    signer_pending: (response) => ({
      type: "signer_pending",
      requests: response.requests.map(encodeSignerRequest),
    }),
    error: (response) => ({ type: "error", error: encodeWireError(response.error) }),
  });
}

export function decodeDrainValue(value: unknown, path = "drain"): DrainResponse {
  const o = rec(value, path, ["type", "events", "error"]);
  const type = tag(o, path);
  switch (type) {
    case "events":
      return {
        type,
        events: arr(field(o, "events", path), `${path}.events`, decodeSessionEvent),
      };
    case "error":
      return { type, error: decodeWireError(field(o, "error", path), `${path}.error`) };
    default:
      return fail(`${path}.type`, "value");
  }
}

export function encodeDrainResponse(response: DrainResponse): Json {
  return match(response, {
    events: (response) => ({ type: "events", events: response.events.map(encodeSessionEvent) }),
    error: (response) => ({ type: "error", error: encodeWireError(response.error) }),
  });
}

const CONFIG_KEYS = ["protocol_version", "account", "now", "allow_loopback", "client_name"];

export function decodeConfigValue(value: unknown, path = "config"): BridgeConfig {
  const o = rec(value, path, CONFIG_KEYS);
  return {
    protocolVersion: uint(field(o, "protocol_version", path), `${path}.protocol_version`),
    account: hex32(field(o, "account", path), `${path}.account`),
    now: decodeTime(field(o, "now", path), `${path}.now`),
    allowLoopback: bool(field(o, "allow_loopback", path), `${path}.allow_loopback`),
    clientName: optStr(o["client_name"], `${path}.client_name`),
  };
}

export function encodeConfigValue(config: BridgeConfig): Json {
  return {
    protocol_version: config.protocolVersion,
    account: config.account,
    now: encodeTime(config.now),
    allow_loopback: config.allowLoopback,
    client_name: config.clientName ?? null,
  };
}

const CALL_KEYS = ["now", "request"];

export function decodeCallValue(value: unknown, path: string, reader: PayloadReader): CallEnvelope {
  const o = rec(value, path, CALL_KEYS);
  return {
    now: decodeTime(field(o, "now", path), `${path}.now`),
    request: decodeRequest(field(o, "request", path), `${path}.request`, reader),
  };
}

export function encodeCallValue(envelope: CallEnvelope, writer: PayloadWriter): Json {
  return { now: encodeTime(envelope.now), request: encodeRequest(envelope.request, writer) };
}

function parseJson(bytes: Uint8Array, path: string): unknown {
  const text = utf8Decode(bytes);
  try {
    return JSON.parse(text);
  } catch {
    throw new DecodeError(path, "json");
  }
}

function encodeJson(value: Json): Uint8Array {
  return utf8Encode(JSON.stringify(value));
}

/** Encode the `open` config to wire bytes. */
export function encodeConfig(config: BridgeConfig): Uint8Array {
  return encodeJson(encodeConfigValue(config));
}

/** Encode one `call` envelope to wire bytes plus its binary payloads. */
export function encodeCall(
  now: ClockReading,
  request: BridgeRequest,
): { bytes: Uint8Array; payloads: Uint8Array[] } {
  const { writer, payloads } = createPayloadWriter();
  return { bytes: encodeJson(encodeCallValue({ now, request }, writer)), payloads };
}

/** Decode the `open` response envelope from wire bytes. */
export function decodeOpenResponse(bytes: Uint8Array): OpenResponse {
  return decodeOpenResponseValue(parseJson(bytes, "open"), "open");
}

/** Decode the `call` response envelope plus its payloads, enforcing the exactly-once rule. */
export function decodeResponse(reply: {
  response: Uint8Array;
  payloads: Uint8Array[];
}): BridgeResponse {
  const reader = createPayloadReader(reply.payloads);
  const response = decodeResponseValue(parseJson(reply.response, "response"), "response", reader);
  reader.finish("response");
  return response;
}

/** Fake-side mirror of the bridge's decode: one `call` envelope plus its payloads. */
export function decodeCall(bytes: Uint8Array, payloads: Uint8Array[]): CallEnvelope {
  if (payloads.length > MAX_PAYLOADS) {
    throw new DecodeError("call", "payload");
  }
  let total = 0;
  for (const payload of payloads) {
    total += payload.byteLength;
  }
  if (total > MAX_PAYLOAD_BYTES) {
    throw new DecodeError("call", "payload");
  }
  const reader = createPayloadReader(payloads);
  const envelope = decodeCallValue(parseJson(bytes, "call"), "call", reader);
  reader.finish("call");
  return envelope;
}

/** Fake-side mirror of the bridge's encode: a response plus its payloads. */
export function encodeResponse(response: BridgeResponse): {
  response: Uint8Array;
  payloads: Uint8Array[];
} {
  const { writer, payloads } = createPayloadWriter();
  return { response: encodeJson(encodeResponseValue(response, writer)), payloads };
}

/** Decode the `drain` response envelope from wire bytes. */
export function decodeDrain(bytes: Uint8Array): DrainResponse {
  return decodeDrainValue(parseJson(bytes, "drain"), "drain");
}
