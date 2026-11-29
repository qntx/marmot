//! Fuzz the payload protocol: well-formed `seal_attachment` /
//! `open_attachment` envelopes whose payload indices, counts and sizes
//! come from the fuzz input, plus arbitrary payloads on a payload-less
//! request. Every response must decode, and a payload-shape violation
//! must answer `invalid_request` with reason `payload` — never panic,
//! never poison the bridge.

#![no_main]

use std::sync::{Mutex, OnceLock};

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use mk_bridge::protocol::{
    Config, OpResult, OpenResponse, PROTOCOL_VERSION, Request, Response, SignerOp,
    SignerReply, SignerReplyRequest, SignerResult, SubmitProofRequest, Time,
};
use mk_bridge::{Bridge, Host, HostError};
use mk_core::testing::LocalSigner;
use mk_core::{AccountId, AccountSigner};
use serde_json::{Value, json};
use tokio::runtime::Runtime;

struct MemHost;

impl Host for MemHost {
    fn load(&mut self) -> Result<Vec<u8>, HostError> {
        Ok(mk_bridge::encode_rows(&[]))
    }

    fn commit(&mut self, _batch: &[u8]) -> Result<(), HostError> {
        Ok(())
    }
}

fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
    })
}

async fn answer(signer: &LocalSigner, op: &SignerOp) -> SignerResult {
    match op {
        SignerOp::SignEvent { unsigned } => signer
            .sign_event(unsigned.clone().into())
            .await
            .map(|event| SignerResult::Signed {
                event: event.into(),
            })
            .unwrap_or(SignerResult::Refused),
        SignerOp::Nip44Encrypt { peer, plaintext } => signer
            .nip44_encrypt(&AccountId(*peer), plaintext)
            .await
            .map(|text| SignerResult::Text { text })
            .unwrap_or(SignerResult::Refused),
        SignerOp::Nip44Decrypt { peer, ciphertext } => signer
            .nip44_decrypt(&AccountId(*peer), ciphertext)
            .await
            .map(|text| SignerResult::Text { text })
            .unwrap_or(SignerResult::Refused),
    }
}

fn envelope(now: u64, request: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "now": {
            "unix_ms": (1_700_000_000_000u64 + now).to_string(),
            "monotonic_ms": now.to_string(),
        },
        "request": request,
    }))
    .expect("envelope encodes")
}

async fn pump(
    bridge: &mut Bridge<MemHost>,
    signer: &LocalSigner,
    now: &mut u64,
    request: Request,
) -> Response {
    let typed = serde_json::to_value(&request).expect("request encodes");
    let mut response: Response = serde_json::from_slice(
        &bridge
            .call(&envelope(*now, typed.clone()), Vec::new())
            .response,
    )
    .expect("response decodes");
    for _ in 0..16 {
        let Response::SignerPending { requests } = &response else {
            return response;
        };
        let mut replies = Vec::with_capacity(requests.len());
        for request in requests {
            replies.push(SignerReply {
                id: request.id,
                result: answer(signer, &request.op).await,
            });
        }
        *now += 1;
        let typed = serde_json::to_value(Request::SignerReply(SignerReplyRequest { replies }))
            .expect("request encodes");
        response =
            serde_json::from_slice(&bridge.call(&envelope(*now, typed), Vec::new()).response)
                .expect("response decodes");
    }
    panic!("signer loop did not settle")
}

/// The shared state: one opened bridge holding a media-enabled group.
struct Shared {
    bridge: Bridge<MemHost>,
    group_hex: String,
    now: u64,
}

// SAFETY: the bridge is `!Send` only through its suspended-operation
// future; libFuzzer drives the target sequentially on one thread, so the
// shared state never crosses threads.
unsafe impl Send for Shared {}

async fn open_shared() -> Shared {
    use mk_bridge::protocol::{ComponentUpdate, CreateGroupRequest};
    let signer = LocalSigner::from_secret([0x42; 32]).expect("fixed secret");
    let mut bridge = Bridge::new(MemHost);
    let config = serde_json::to_vec(&Config {
        protocol_version: PROTOCOL_VERSION,
        account: signer.account().0,
        now: Time {
            unix_ms: 1_700_000_000_000,
            monotonic_ms: 0,
        },
        allow_loopback: true,
        client_name: None,
    })
    .expect("config encodes");
    let mut now = 1u64;
    if let OpenResponse::NeedsAccountProof { unsigned } =
        serde_json::from_slice(&bridge.open(&config)).expect("open decodes")
    {
        let signed = signer
            .sign_event(unsigned.into())
            .await
            .expect("sign proof");
        pump(
            &mut bridge,
            &signer,
            &mut now,
            Request::SubmitProof(SubmitProofRequest {
                event: signed.into(),
            }),
        )
        .await;
    }
    let policy =
        mk_core::media::EncryptedMediaPolicy::blossom(&["https://blob.example/".to_owned()]);
    let update = policy.to_component().expect("component encodes");
    let response = pump(
        &mut bridge,
        &signer,
        &mut now,
        Request::CreateGroup(CreateGroupRequest {
            name: "fuzz".to_owned(),
            description: String::new(),
            relays: vec!["ws://localhost:7777".to_owned()],
            invitees: Vec::new(),
            own_devices: Vec::new(),
            admins: Vec::new(),
            components: vec![ComponentUpdate {
                component_id: update.component_id,
                data: update.data,
            }],
        }),
    )
    .await;
    let Response::Ok { result } = response else {
        panic!("create_group must succeed")
    };
    let OpResult::GroupCreated(created) = *result else {
        panic!("create_group result")
    };
    Shared {
        bridge,
        group_hex: hex_encode(&created.group.id),
        now,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The fuzz input: which request shape, the payload index the reference
/// field carries, and the payload sizes.
#[derive(Arbitrary, Debug)]
struct Input {
    kind: u8,
    index: u8,
    sizes: Vec<u8>,
}

fn seal_request(group: &str, index: u32) -> Value {
    json!({
        "type": "seal_attachment",
        "group": group,
        "attachment": {
            "plaintext": index,
            "media_type": "image/png",
            "filename": "a.png",
            "dim": null,
            "thumbhash": null,
        },
    })
}

fn open_request(group: &str, index: u32) -> Value {
    json!({
        "type": "open_attachment",
        "group": group,
        "message": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "reference": {
            "ciphertext_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "dim": "10x10",
            "filename": "a.png",
            "locators": [{"kind": "https", "value": "https://blob.example/aa"}],
            "media_type": "image/png",
            "nonce": "010101010101010101010101",
            "plaintext_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "thumbhash": "AA==",
        },
        "ciphertext": index,
    })
}

fuzz_target!(|input: Input| {
    static SHARED: OnceLock<Mutex<Shared>> = OnceLock::new();
    runtime().block_on(async move {
        if SHARED.get().is_none() {
            // Single-threaded fuzzing: the race window cannot open.
            let opened = open_shared().await;
            let _set = SHARED.set(Mutex::new(opened));
        }
        let shared = SHARED.get().expect("shared initialized");
        let mut shared = shared.lock().unwrap_or_else(|error| error.into_inner());
        shared.now += 1;
        let sizes: Vec<u8> = input.sizes.iter().take(12).copied().collect();
        let payloads: Vec<Vec<u8>> = sizes.iter().map(|size| vec![0u8; *size as usize]).collect();
        let index = u32::from(input.index % 16);
        let (request, payloadless) = match input.kind % 3 {
            0 => (seal_request(&shared.group_hex, index), false),
            1 => (open_request(&shared.group_hex, index), false),
            _ => (json!({"type": "groups"}), true),
        };
        let bytes = envelope(shared.now, request);
        let reply = shared.bridge.call(&bytes, payloads.clone());
        let response: Response =
            serde_json::from_slice(&reply.response).expect("call response must decode");
        // Exactly-once validity, mirrored from the protocol: a payloadful
        // request takes exactly one payload at index 0; a payload-less
        // request takes none; the count cap always applies.
        let valid = if sizes.len() > mk_bridge::MAX_PAYLOADS {
            false
        } else if payloadless {
            sizes.is_empty()
        } else {
            sizes.len() == 1 && index == 0
        };
        if !valid {
            let Response::Error { error } = &response else {
                panic!("invalid payload shape must error: {response:?}")
            };
            let encoded = serde_json::to_value(error).expect("error encodes");
            assert_eq!(
                encoded.get("kind").and_then(Value::as_str),
                Some("invalid_request"),
                "invalid payload shape is invalid_request: {response:?}"
            );
            assert_eq!(
                encoded.get("reason").and_then(Value::as_str),
                Some("payload"),
                "invalid payload shape reasons payload: {response:?}"
            );
            assert!(
                reply.payloads.is_empty(),
                "error responses carry no payloads"
            );
        }
    });
});
