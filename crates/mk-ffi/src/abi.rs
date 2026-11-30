//! The C ABI: exported `mk_bridge_*` functions, the `MkHostVtable`
//! callbacks and the engine thread body. This module is the crate's only
//! `unsafe` site; every other module is safe Rust.
//!
//! Caller contract (also written into `include/marmot_ffi.h`): a handle
//! comes from `mk_bridge_new`, any thread may call the API (calls
//! serialize), input pointers stay valid for the call's duration, `out`
//! may be null, and `mk_bridge_free` may run while calls are in flight
//! — they hold their own engine `Arc` and finish on the detached
//! engine's state. `free` may also run more than once: a second `free`
//! is a no-op, and every call on a freed, unknown or forged handle
//! answers `not_open` like null does. Host callbacks must not reenter
//! the API for the same handle — the engine thread is busy inside the
//! callback, so a reentrant call would deadlock.
#![allow(
    unsafe_code,
    reason = "the C ABI boundary: raw pointers, host callback invocations and owned buffers cross here"
)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use mk_bridge::{Bridge, BridgeError, Host, HostError, MAX_REQUEST_BYTES, encode_error};

use crate::engine::{self, Engine, Job, Phase};

/// The engine thread's stack. The poll model keeps `Box`ed operation
/// futures on the heap, but a single poll still descends the whole
/// `Session`/`cgka-engine`/`OpenMLS` poll chain; 4 MiB measured comfortable
/// for a create→invite→join→send flow (2 MiB overflows in debug builds),
/// so 8 MiB leaves the same headroom as a platform main-thread stack.
const ENGINE_STACK_BYTES: usize = 8 * 1024 * 1024;

/// A Rust-owned byte buffer handed to C.
///
/// The buffer is heap-allocated by this library; release it exactly once
/// with `mk_bytes_free`. `ptr` may be a non-null dangling value when
/// `len` is 0 — passing it to `mk_bytes_free` remains correct.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MkBytes {
    /// Buffer start.
    pub ptr: *mut u8,
    /// Buffer length in bytes.
    pub len: usize,
}

/// Maximum number of binary payloads one `mk_bridge_call` carries;
/// mirrors `mk_bridge::MAX_PAYLOADS` (compile-time checked below).
pub const MK_MAX_PAYLOADS: usize = 8;

const _: () = assert!(
    MK_MAX_PAYLOADS == mk_bridge::MAX_PAYLOADS,
    "MK_MAX_PAYLOADS mirrors mk_bridge::MAX_PAYLOADS"
);

/// A caller-owned input byte slice: one binary payload of a
/// `mk_bridge_call`.
///
/// Follows the `input_slice` contract: `ptr` must name a readable buffer
/// of `len` bytes for the call's duration, and may be null only when
/// `len` is 0.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MkSlice {
    /// Buffer start.
    pub ptr: *const u8,
    /// Buffer length in bytes.
    pub len: usize,
}

/// The `mk_bridge_call` reply: the encoded response envelope plus the
/// reply's binary payloads.
///
/// Only the first `payload_count` entries of `payloads` are valid; the
/// rest are zeroed. Every valid `MkBytes` — the response and each
/// payload — is owned by the caller and released exactly once with
/// `mk_bytes_free`. On error responses `payload_count` is 0.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MkReply {
    /// The encoded response envelope.
    pub response: MkBytes,
    /// How many `payloads` entries are valid.
    pub payload_count: usize,
    /// The reply's binary payloads; only `[0, payload_count)` is valid.
    pub payloads: [MkBytes; MK_MAX_PAYLOADS],
}

/// The host storage callbacks every handle drives on its engine thread.
///
/// `mk_bridge_new` copies the vtable; `ctx` is passed back verbatim to
/// every callback. All callbacks run synchronously on the engine thread
/// inside the `mk_bridge_*` call that triggered them, so a `commit`
/// produced by a call is always delivered before that call returns.
/// `load`/`commit` return 0 on success; any other value fails the bridge
/// (`host_failed`, then `poisoned`). A null `load`/`commit` fails the
/// same way; a null `release` is skipped.
///
/// `load` writes a buffer the bridge copies synchronously: it must stay
/// valid until the `mk_bridge_open` call that triggered it returns.
/// `commit` bytes are valid only during the callback. `release` runs
/// exactly once, on the engine thread, after the bridge was dropped —
/// except when `mk_bridge_new` itself failed, where it never runs.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MkHostVtable {
    /// Serve the durable rows blob; see the type docs.
    pub load:
        Option<unsafe extern "C" fn(ctx: *mut c_void, ptr: *mut *const u8, len: *mut usize) -> i32>,
    /// Accept one committed batch; see the type docs.
    pub commit: Option<unsafe extern "C" fn(ctx: *mut c_void, ptr: *const u8, len: usize) -> i32>,
    /// Release `ctx`; see the type docs.
    pub release: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// One account-device bridge behind the C ABI. Opaque; create with
/// `mk_bridge_new`, destroy with `mk_bridge_free`.
///
/// Handles are registry tokens, not pointers into anything dereferenceable:
/// `open`/`call`/`drain` may be called from any thread — they serialize on
/// the engine's job channel. `mk_bridge_free` may run while calls are in
/// flight: every entry clones the engine `Arc` under the registry lock
/// before doing any work, so a concurrent free cannot race it. A freed,
/// unknown or double-freed handle answers `not_open` like null does;
/// `close`/`free` on one are no-ops.
#[derive(Clone, Copy, Debug)]
pub struct MkBridge {
    /// Keeps cbindgen emitting `MkBridge` as an opaque typedef: neither
    /// struct is `repr(C)`. The type only ever exists as a registry
    /// token behind a never-dereferenced pointer.
    _private: MkBridgeOpaque,
}

#[derive(Clone, Copy, Debug)]
struct MkBridgeOpaque {
    _private: usize,
}

/// Token → live engine. Every ABI call resolves its handle through this
/// map under the lock, so a freed or never-issued token is just a missing
/// entry. `next` starts at 1 so a token can never alias the null handle.
struct Registry {
    next: usize,
    engines: HashMap<usize, Arc<Engine>>,
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| {
    Mutex::new(Registry {
        next: 1,
        engines: HashMap::new(),
    })
});

/// Lock the registry, ignoring poisoning — the map is only ever mutated
/// between consistent states, so a poisoned lock still serves reads.
fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The host parts moved onto the engine thread: the copied vtable plus
/// the opaque context the callbacks receive.
#[derive(Clone, Copy)]
struct HostParts {
    vtable: MkHostVtable,
    ctx: *mut c_void,
}

// SAFETY: `ctx` is host-owned state the contract keeps valid until
// `release` runs; every callback — including `release` — fires on the
// one engine thread that owns `HostParts`, so no data crosses threads
// concurrently.
unsafe impl Send for HostParts {}

/// The `Host` impl the engine thread runs: forwards `load`/`commit`
/// into the host vtable on that thread.
struct FfiHost {
    vtable: MkHostVtable,
    ctx: *mut c_void,
}

impl Host for FfiHost {
    fn load(&mut self) -> Result<Vec<u8>, HostError> {
        let Some(load) = self.vtable.load else {
            return Err(HostError::new());
        };
        let mut ptr: *const u8 = ptr::null();
        let mut len = 0usize;
        // SAFETY: `load` is a live host callback and both out-pointers
        // name valid locals. The contract keeps the returned buffer
        // readable until the `mk_bridge_open` that triggered this call
        // returns; it is copied before that.
        let result = unsafe { load(self.ctx, &raw mut ptr, &raw mut len) };
        if result != 0 {
            return Err(HostError::new());
        }
        if ptr.is_null() {
            return if len == 0 {
                Ok(Vec::new())
            } else {
                Err(HostError::new())
            };
        }
        // SAFETY: per the contract above, [ptr, ptr+len) is a readable
        // host buffer for this call's duration.
        Ok(unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec())
    }

    fn commit(&mut self, batch: &[u8]) -> Result<(), HostError> {
        let Some(commit) = self.vtable.commit else {
            return Err(HostError::new());
        };
        // SAFETY: `commit` is a live host callback; the batch slice stays
        // readable for the call's duration, which is all the contract
        // grants the host.
        let result = unsafe { commit(self.ctx, batch.as_ptr(), batch.len()) };
        if result == 0 {
            Ok(())
        } else {
            Err(HostError::new())
        }
    }
}

/// The engine thread body: build the runtime, report init, run jobs
/// FIFO, then close out the bridge and `release` the host context.
fn engine_main(
    rx: Receiver<Job>,
    phase: &AtomicU8,
    host: HostParts,
    init: &Sender<Result<(), ()>>,
) {
    // The bridge polls its futures with a noop waker; a `current_thread`
    // runtime in context supplies the timer registration MDK's deferred
    // work needs, and one driver turn per job (below) lets an elapsed
    // deadline fire on the next poll — the native parity of the wasm
    // shell's gloo timers firing between calls.
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    else {
        let _sent = init.send(Err(()));
        return;
    };
    let _init_sent = init.send(Ok(()));
    let mut bridge = Some(Bridge::new(FfiHost {
        vtable: host.vtable,
        ctx: host.ctx,
    }));
    for job in rx {
        match job {
            Job::Shutdown { reply } => {
                close_and_drop(&mut bridge);
                if let Some(reply) = reply {
                    let _shutdown_sent = reply.send(());
                }
                break;
            }
            Job::Call {
                request,
                payloads,
                reply,
            } => {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    execute_call(&runtime, &mut bridge, &request, payloads)
                }));
                let value = outcome.unwrap_or_else(|_| mk_bridge::Reply {
                    response: poison_job(&mut bridge, phase),
                    payloads: Vec::new(),
                });
                let _reply_sent = reply.send(value);
            }
            job => {
                let reply = job.reply_sender();
                let outcome =
                    catch_unwind(AssertUnwindSafe(|| execute(&runtime, &mut bridge, &job)));
                let bytes = outcome.unwrap_or_else(|_| poison_job(&mut bridge, phase));
                if let Some(reply) = reply {
                    let _reply_sent = reply.send(bytes);
                }
            }
        }
    }
    if let Some(release) = host.vtable.release {
        // SAFETY: the contract — exactly once, on this engine thread,
        // after the bridge was dropped.
        unsafe { release(host.ctx) }
    }
}

/// `Bridge::close` then drop, each under its own `catch_unwind` so a
/// failing close still lets the drop (and `release`) run.
fn close_and_drop(bridge: &mut Option<Bridge<FfiHost>>) {
    let Some(mut taken) = bridge.take() else {
        return;
    };
    let _closed = catch_unwind(AssertUnwindSafe(|| taken.close()));
    let _dropped = catch_unwind(AssertUnwindSafe(|| drop(taken)));
}

/// A panicking job leaves the bridge in an unknown state: drop it,
/// poison the handle and answer `poisoned`.
fn poison_job(bridge: &mut Option<Bridge<FfiHost>>, phase: &AtomicU8) -> Vec<u8> {
    if let Some(bridge) = bridge.take() {
        let _dropped = catch_unwind(AssertUnwindSafe(|| drop(bridge)));
    }
    phase.store(engine::PHASE_POISONED, Ordering::Release);
    encode_error(&BridgeError::Poisoned)
}

/// Run one request job inside the runtime: `block_on` puts the bridge's
/// polls in runtime context, and the leading `yield_now` turns the time
/// driver once so a deadline that elapsed while the job was queued fires
/// on the first poll below.
#[cfg_attr(
    feature = "test-panic",
    allow(
        clippy::panic,
        reason = "the test-panic job exists to panic on the engine thread"
    )
)]
fn execute(
    runtime: &tokio::runtime::Runtime,
    bridge: &mut Option<Bridge<FfiHost>>,
    job: &Job,
) -> Vec<u8> {
    runtime.block_on(async {
        tokio::task::yield_now().await;
        match (bridge.as_mut(), job) {
            (Some(bridge), Job::Open { request, .. }) => bridge.open(request),
            (Some(bridge), Job::Drain { .. }) => bridge.drain(),
            #[cfg(feature = "test-panic")]
            (Some(_), Job::Panic { .. }) => {
                panic!("mk-ffi test-panic job")
            }
            // Bridge already dropped (poisoned): answer at this layer.
            (None, _) => encode_error(&BridgeError::Poisoned),
            // Only `Shutdown` remains; the loop answers it directly.
            (Some(_), _) => encode_error(&BridgeError::Internal {
                site: "job".to_owned(),
            }),
        }
    })
}

/// Run one `mk_bridge_call` job inside the runtime: the payloads move
/// into the bridge unmodified and the reply's payloads come back out.
fn execute_call(
    runtime: &tokio::runtime::Runtime,
    bridge: &mut Option<Bridge<FfiHost>>,
    request: &[u8],
    payloads: Vec<Vec<u8>>,
) -> mk_bridge::Reply {
    runtime.block_on(async {
        tokio::task::yield_now().await;
        bridge.as_mut().map_or_else(
            || mk_bridge::Reply {
                response: encode_error(&BridgeError::Poisoned),
                payloads: Vec::new(),
            },
            |bridge| bridge.call(request, payloads),
        )
    })
}

/// The ABI-side answer when the catch-all unwinding guard caught a
/// panic: poison the handle when there is one, then encode `poisoned`.
fn poison_outside(engine: Option<&Arc<Engine>>) -> Vec<u8> {
    if let Some(engine) = engine {
        engine.poison();
    }
    encode_error(&BridgeError::Poisoned)
}

/// Clone the engine `Arc` registered for a handle token, keeping the
/// engine state alive for the whole call even when `free` detaches the
/// thread. A null, freed or never-issued handle resolves to `None`, which
/// every entry maps to `not_open` (or a no-op for `close`/`free`). The
/// pointer is never dereferenced.
fn engine_of(handle: *mut MkBridge) -> Option<Arc<Engine>> {
    if handle.is_null() {
        return None;
    }
    registry().engines.get(&handle.addr()).map(Arc::clone)
}

/// Validate a request pointer/length pair without touching the bridge.
/// Oversized inputs are refused before the pointer is ever read.
fn input_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], BridgeError> {
    if len > MAX_REQUEST_BYTES {
        return Err(BridgeError::TooLarge {
            limit: MAX_REQUEST_BYTES as u64,
        });
    }
    if ptr.is_null() {
        return if len == 0 {
            Ok(&[])
        } else {
            Err(BridgeError::InvalidRequest {
                reason: "shape".to_owned(),
            })
        };
    }
    // SAFETY: caller contract — a non-null input pointer names a
    // readable buffer of `len` bytes for the call's duration; `len` was
    // capped above so absurd sizes never reach here.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// Leak `bytes` into an owned `MkBytes` the caller releases with
/// `mk_bytes_free`.
fn leak_bytes(bytes: Vec<u8>) -> MkBytes {
    let mut boxed = std::mem::ManuallyDrop::new(bytes.into_boxed_slice());
    MkBytes {
        ptr: boxed.as_mut_ptr(),
        len: boxed.len(),
    }
}

/// Hand `bytes` to the caller as an owned `MkBytes`; a null `out` drops
/// the result.
fn write_out(out: *mut MkBytes, bytes: Vec<u8>) {
    if out.is_null() {
        return;
    }
    let leaked = leak_bytes(bytes);
    // SAFETY: caller contract — `out` names writable `MkBytes` storage.
    unsafe { ptr::write(out, leaked) }
}

/// Hand a call `Reply` to the caller as an owned `MkReply`; a null `out`
/// drops the whole reply.
fn write_out_reply(out: *mut MkReply, reply: mk_bridge::Reply) {
    if out.is_null() {
        return;
    }
    let empty = MkBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    let mut payloads = [empty; MK_MAX_PAYLOADS];
    let mut count = 0usize;
    for (index, payload) in reply.payloads.into_iter().enumerate() {
        // Reply payloads are protocol-bounded well below MK_MAX_PAYLOADS;
        // an excess entry is dropped rather than leaked.
        let Some(slot) = payloads.get_mut(index) else {
            break;
        };
        *slot = leak_bytes(payload);
        count += 1;
    }
    let leaked = MkReply {
        response: leak_bytes(reply.response),
        payload_count: count,
        payloads,
    };
    // SAFETY: caller contract — `out` names writable `MkReply` storage.
    unsafe { ptr::write(out, leaked) }
}

/// The shared open path: validate, dispatch, map the outcome to an
/// encoded envelope.
fn request_bytes(engine: Option<Arc<Engine>>, ptr: *const u8, len: usize) -> Vec<u8> {
    let Some(engine) = engine else {
        return encode_error(&BridgeError::NotOpen);
    };
    let request = match input_slice(ptr, len) {
        Ok(slice) => slice.to_vec(),
        Err(error) => return encode_error(&error),
    };
    match engine.submit(|reply: Sender<Vec<u8>>| Job::Open { request, reply }) {
        Ok(bytes) => bytes,
        Err(Phase::Poisoned) => encode_error(&BridgeError::Poisoned),
        Err(_) => encode_error(&BridgeError::Closed),
    }
}

/// Create a bridge handle and its engine thread; NULL on a null vtable,
/// a failed spawn or a failed runtime build (`release` never runs then).
///
/// # Safety
///
/// `vtable`, when non-null, must name a readable `MkHostVtable`. The
/// callbacks it carries and the `ctx` ownership follow the
/// `MkHostVtable` contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_bridge_new(
    vtable: *const MkHostVtable,
    ctx: *mut c_void,
) -> *mut MkBridge {
    catch_unwind(AssertUnwindSafe(|| {
        if vtable.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: caller contract — `vtable` names a readable
        // `MkHostVtable`; copying it is what the ABI specifies.
        let vtable = unsafe { ptr::read(vtable) };
        let host = HostParts { vtable, ctx };
        let (init, wait) = channel();
        let Ok(engine) = Engine::spawn("mk-engine", ENGINE_STACK_BYTES, move |rx, phase| {
            engine_main(rx, &phase, host, &init);
        }) else {
            return ptr::null_mut();
        };
        if !matches!(wait.recv(), Ok(Ok(()))) {
            // Init failed (or the thread died): `release` must not run —
            // the engine main returned before the loop.
            engine.close();
            return ptr::null_mut();
        }
        let mut registry = registry();
        let token = registry.next;
        let Some(next) = token.checked_add(1) else {
            // Token space exhausted: do not leak the engine thread.
            drop(registry);
            engine.close();
            return ptr::null_mut();
        };
        registry.next = next;
        registry.engines.insert(token, Arc::new(engine));
        drop(registry);
        ptr::without_provenance_mut::<MkBridge>(token)
    }))
    .unwrap_or(ptr::null_mut())
}

/// `open` the session; writes the encoded open response to `out`.
///
/// # Safety
///
/// `handle` must come from `mk_bridge_new` (null answers `not_open`),
/// the input must follow the `input_slice` contract, and `out`, when
/// non-null, must name writable `MkBytes` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_bridge_open(
    handle: *mut MkBridge,
    ptr: *const u8,
    len: usize,
    out: *mut MkBytes,
) {
    let engine = engine_of(handle);
    let bytes = catch_unwind(AssertUnwindSafe(|| request_bytes(engine.clone(), ptr, len)))
        .unwrap_or_else(|_| poison_outside(engine.as_ref()));
    write_out(out, bytes);
}

/// A `mk_bridge_call` answer with no payloads, for every error path.
fn error_reply(error: &BridgeError) -> mk_bridge::Reply {
    mk_bridge::Reply {
        response: encode_error(error),
        payloads: Vec::new(),
    }
}

/// The `mk_bridge_call` body: validate the inputs, check payload bounds
/// on the lengths before copying anything, copy, dispatch.
fn call_reply(
    engine: Option<Arc<Engine>>,
    ptr: *const u8,
    len: usize,
    payloads: *const MkSlice,
    payload_count: usize,
) -> mk_bridge::Reply {
    let Some(engine) = engine else {
        return error_reply(&BridgeError::NotOpen);
    };
    // Over-count calls are refused before the slice array is ever read.
    if payload_count > MK_MAX_PAYLOADS {
        return error_reply(&BridgeError::InvalidRequest {
            reason: "payload".to_owned(),
        });
    }
    if payload_count > 0 && payloads.is_null() {
        return error_reply(&BridgeError::InvalidRequest {
            reason: "payload".to_owned(),
        });
    }
    let slices: &[MkSlice] = if payload_count == 0 {
        &[]
    } else {
        // SAFETY: caller contract — a non-null `payloads` names
        // `payload_count` readable `MkSlice` entries for the call's duration.
        unsafe { std::slice::from_raw_parts(payloads, payload_count) }
    };
    if let Some(error) = mk_bridge::payload_bounds_error(slices.iter().map(|slice| slice.len)) {
        return mk_bridge::Reply {
            response: error,
            payloads: Vec::new(),
        };
    }
    let request = match input_slice(ptr, len) {
        Ok(slice) => slice.to_vec(),
        Err(error) => return error_reply(&error),
    };
    let mut copied = Vec::with_capacity(slices.len());
    for slice in slices {
        match input_slice(slice.ptr, slice.len) {
            Ok(bytes) => copied.push(bytes.to_vec()),
            Err(error) => return error_reply(&error),
        }
    }
    match engine.submit_call(|reply| Job::Call {
        request,
        payloads: copied,
        reply,
    }) {
        Ok(reply) => reply,
        Err(Phase::Poisoned) => error_reply(&BridgeError::Poisoned),
        Err(_) => error_reply(&BridgeError::Closed),
    }
}

/// Dispatch one `call` envelope with its binary payloads; writes the
/// response envelope and the reply's payloads to `out`.
///
/// `payloads` may be null only when `payload_count` is 0; each slice
/// follows the `input_slice` contract. When `payload_count` exceeds
/// `MK_MAX_PAYLOADS` the slices are not read and the encoded payload
/// error is returned. On every path `out` receives a valid response and
/// payload count (0 on errors); only `[0, payload_count)` entries are
/// valid and each valid `MkBytes` is released with `mk_bytes_free`.
///
/// # Safety
///
/// Same contract as `mk_bridge_open`, plus the payload contract above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_bridge_call(
    handle: *mut MkBridge,
    ptr: *const u8,
    len: usize,
    payloads: *const MkSlice,
    payload_count: usize,
    out: *mut MkReply,
) {
    let engine = engine_of(handle);
    let reply = catch_unwind(AssertUnwindSafe(|| {
        call_reply(engine.clone(), ptr, len, payloads, payload_count)
    }))
    .unwrap_or_else(|_| mk_bridge::Reply {
        response: poison_outside(engine.as_ref()),
        payloads: Vec::new(),
    });
    write_out_reply(out, reply);
}

/// Drain queued session events; writes the encoded drain response to
/// `out`.
///
/// # Safety
///
/// Same handle/`out` contract as `mk_bridge_open`; takes no input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_bridge_drain(handle: *mut MkBridge, out: *mut MkBytes) {
    let engine = engine_of(handle);
    let bytes = catch_unwind(AssertUnwindSafe(|| {
        let Some(engine) = engine.clone() else {
            return encode_error(&BridgeError::NotOpen);
        };
        match engine.submit(|reply| Job::Drain { reply }) {
            Ok(bytes) => bytes,
            Err(Phase::Poisoned) => encode_error(&BridgeError::Poisoned),
            Err(_) => encode_error(&BridgeError::Closed),
        }
    }))
    .unwrap_or_else(|_| poison_outside(engine.as_ref()));
    write_out(out, bytes);
}

/// Close the session: blocks until the engine thread ran `Bridge::close`
/// and exited. Idempotent; a dead handle is a no-op. Afterwards
/// `open`/`call`/`drain` answer `closed` (or `poisoned`).
///
/// # Safety
///
/// `handle` is never dereferenced; any value answers safely.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_bridge_close(handle: *mut MkBridge) {
    let _outcome = catch_unwind(AssertUnwindSafe(|| {
        if let Some(engine) = engine_of(handle) {
            engine.close();
        }
    }));
}

/// Destroy the handle. Never blocks; null, freed and unknown handles are
/// no-ops — `free` may run any number of times.
///
/// Without a prior `mk_bridge_close` it enqueues close+shutdown and
/// detaches the engine thread, which still runs `release` once. Calls
/// already in flight keep the engine state alive through their own `Arc`
/// and finish (or answer `poisoned` if their job lands behind the
/// shutdown); calls on the freed handle afterwards answer `not_open`.
///
/// # Safety
///
/// `handle` is never dereferenced; any value frees safely at most once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_bridge_free(handle: *mut MkBridge) {
    let _outcome = catch_unwind(AssertUnwindSafe(|| {
        let engine = if handle.is_null() {
            None
        } else {
            registry().engines.remove(&handle.addr())
        };
        // Detach outside the lock: the in-flight-call count stays on the
        // removed Arc, and registry waiters are never held by shutdown.
        if let Some(engine) = engine {
            engine.detach();
        }
    }));
}

/// Release an `MkBytes` produced by this library. `{NULL, 0}` and any
/// zero-length buffer are safe; freeing a buffer not produced here is a
/// caller error.
///
/// # Safety
///
/// `bytes` must have been produced by this library and not freed before.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_bytes_free(bytes: MkBytes) {
    let _outcome = catch_unwind(AssertUnwindSafe(|| {
        if !bytes.ptr.is_null() {
            // SAFETY: `write_out` leaks a `Box<[u8]>` and hands out its
            // `ptr`/`len`; reconstructing that same `Box<[u8]>` is the
            // exact inverse.
            drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(bytes.ptr, bytes.len)) });
        }
    }));
}

/// Feature `test-panic` only: run a panicking job on the engine thread
/// so tests can prove panic containment. Never in shipped builds.
///
/// # Safety
///
/// Same handle/`out` contract as `mk_bridge_drain`.
#[cfg(feature = "test-panic")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_bridge_test_panic(handle: *mut MkBridge, out: *mut MkBytes) {
    let engine = engine_of(handle);
    let bytes = catch_unwind(AssertUnwindSafe(|| {
        let Some(engine) = engine.clone() else {
            return encode_error(&BridgeError::NotOpen);
        };
        match engine.submit(|reply| Job::Panic { reply }) {
            Ok(bytes) => bytes,
            Err(Phase::Poisoned) => encode_error(&BridgeError::Poisoned),
            Err(_) => encode_error(&BridgeError::Closed),
        }
    }))
    .unwrap_or_else(|_| poison_outside(engine.as_ref()));
    write_out(out, bytes);
}
