# @qntx/marmot-wasm

WASM build of the marmot bridge. `load()` instantiates the module and
returns a `Backend` for `@qntx/marmot`'s `Engine`.

```ts
import { load } from "@qntx/marmot-wasm";
import { Engine } from "@qntx/marmot/backend";

const backend = await load(); // browsers/Bun: default URL next to the module
// Node: pass bytes — await load(readFileSync(...))
const engine = await Engine.open({ backend, kv, signer, clock });
```

## Running the engine in a Worker

MLS group crypto and attachment encryption block the thread they run on
(a 20 MB attachment is ~200 ms). `workerBackend` moves the bridge into a
dedicated module worker: request payloads are transferred in, replies
transfer back, and `host.commit` batches arrive in order ahead of the
settlement of the call that produced them — the `Backend` port is
unchanged, so `Engine`/`MarmotClient` need no other change.

The host constructs the Worker itself (bundlers must see the
`new Worker(new URL(...), { type: "module" })` call site), then hands
ownership to `workerBackend`: the returned backend's `close()` terminates
it. Close the client first so its bridge handle closes inside the worker,
then close the backend; `close()` is idempotent. Hosts must not terminate
the worker themselves or keep a side table of worker ownership. Write a
thin entry in your app so the bundler can resolve it:

```ts
// marmot-worker.ts — one line, re-exporting the shipped worker entry
import "@qntx/marmot-wasm/worker";
```

```ts
import { workerBackend } from "@qntx/marmot-wasm";

const worker = new Worker(new URL("./marmot-worker.ts", import.meta.url), {
  type: "module",
});
const backend = await workerBackend(worker);
// engine use as usual; on teardown: await client.close(), then await backend.close()
```

`workerBackend` resolves once the worker has instantiated the wasm (the
`.wasm` next to the worker module by default; pass
`{ source }` — URL string, bytes or a `WebAssembly.Module` — to override)
and rejects when init fails or the worker script speaks another protocol
revision, e.g. a stale cached worker paired with a newer page. Failure
semantics mirror the inline backend: a worker error or an exception
inside the worker poisons the backend, and every pending and later
`open`/`call`/`drain` resolves the encoded `poisoned` envelope. The first
poisoning also invokes the optional `BridgeHost.poisoned` callback once
per backend lifetime for every live session — including a worker error
while no call is in flight — so the client can emit its single terminal
notice without wrapping every method.

Buffer hand-over rule: plaintext/ciphertext buffers passed as payloads
(e.g. into `sendMedia`/`openAttachment`) are transferred, not copied —
the caller's `Uint8Array` detaches and reads as length 0 afterwards.
Compute previews (thumbnails, dimensions, hashes) before the call, or
`slice()` a copy when the bytes are still needed.

After a trap, the backend poisons: every later `open`/`call`/`drain` on
every handle returns the encoded `{"type":"error","error":{"kind":"poisoned"}}`
envelope, after the once-only `BridgeHost.poisoned` callback has fired for
every live session. `close` removes a session from that live set and stays
safe on a poisoned backend.

The shipped release build (`opt-level = "z"` + `wasm-opt -Oz`) measured
5,514,485 bytes raw and 2,821,596 bytes gzipped (gzip -9, 2026-11);
`check:size` enforces the 3,000,000-byte gzip gate and asserts the release
artifact does not export the `test-panic` feature's `triggerPanic`.

Regenerate with `bun run build:wasm` (requires Rust + the pinned
wasm-bindgen CLI). `src/generated/` holds the committed wasm-bindgen
`--target web` glue; the `.wasm` next to it is gitignored — CI builds
it — and `stage-wasm` copies it into `dist/` as `prepack`, refusing a
tarball whose glue and wasm do not come from one build.
`check:generated` diffs the committed glue against fresh output
(generated into `target/wasm-glue`, leaving `src/generated` untouched),
normalizing the per-build `wasm_bindgen_<16 hex>` shim hash — it is not
reproducible across machines (the `.wasm` is not byte-identical either,
e.g. secp256k1 C objects differ per host clang), while every other
difference still fails.
