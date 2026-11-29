# authvon-wasm

WebAssembly bindings for `authvon-core`, the network-agnostic verification core of
the [Authvon](https://trexolab.com/products/authvon) licensing engine.

**You probably do not need this crate.** Rust applications use the `authvon` crate (the
SDK); JavaScript applications use the `@trexolab-solution/authvon-sdk` npm package,
which already bundles the compiled output of this crate. It is a thin `wasm-bindgen`
wrapper and nothing else; it is not published to crates.io; it is built from this repository. It exists so the same verification
code that runs natively also runs in a browser or in Node without a second
implementation to keep in step — `@trexolab-solution/authvon-sdk`, the TypeScript SDK, delegates all
of its cryptography here rather than hand-rolling it.

`authvon-core` itself never depends on `wasm-bindgen`; this crate is the only
WASM-specific surface in the workspace, which is what keeps the core embeddable on
targets that have no notion of JavaScript.

Every verify export rejects with a structured `{ code, message }` value rather than
a bare string, so a JavaScript caller can branch on the failure instead of matching
on prose.

Built with `wasm-pack` for both the `web` and `nodejs` targets; the build script is
`build-wasm.sh` script in the TypeScript SDK's `scripts/` directory.

## License

Apache-2.0.
