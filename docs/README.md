# Authvon Rust SDK — documentation

The crate READMEs are the short version. These are the details.

| Page | What it answers |
|---|---|
| [Getting started](getting-started.md) | A first integration, and what each step is for |
| [API reference](api.md) | Every method: parameters, returns, errors |
| [Offline behaviour](offline.md) | The cache, the signed token, revocation, clocks |
| [`authvon-core`](core.md) | Verifying without the SDK — embedding, wasm, FFI |

## Which crate do I want

| You need | Take |
|---|---|
| Activation, validation, seats, usage, downloads | `authvon` |
| To verify a token you already have, with no network | `authvon-core` |
| The same verification from JavaScript | `authvon-wasm` — or just use the [TypeScript SDK](../../sdk-ts/), which wraps it |

## A note on parity

The TypeScript SDK is not a reimplementation. It loads `authvon-core` compiled to
WebAssembly, so both SDKs run the same verification code. Where this
documentation and the [TypeScript documentation](../../sdk-ts/docs/) describe the
same behaviour, that is not duplication by accident — it is the same code
described twice, and if the two ever disagree, one of them is a bug.
