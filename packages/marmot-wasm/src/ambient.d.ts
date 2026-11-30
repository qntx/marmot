/**
 * Type spellings the es2022 lib lacks, declared narrowly so `src` stays platform-neutral. Every
 * target realm (browser, worker, Node, Bun) provides these globals; only the types are missing from
 * the compile-time lib.
 */
declare namespace WebAssembly {
  type Module = unknown;
}
