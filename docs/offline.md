# Offline behaviour

What happens when the network does not cooperate. The behaviour matches the
[TypeScript SDK](../../sdk-ts/docs/offline.md) because both delegate verification
to `authvon-core` — that is the reason the core has no I/O of its own.

## What is cached

`activate()` stores the activation (its id and the device fingerprint). The **signed
activation token** (Ed25519, issued by the Authvon server) comes with the first
successful online `validate()` (when the policy allows offline use) and is stored next
to it; a later valid `validate()` that returns a fresh one replaces it. The
**revocation list**, which is signed too, is stored by `start()` and by any successful
online `validate()`.

Both are encrypted at rest with a key derived from the licence key, so a cache
written under one licence cannot be read under another. An entry that will not
decrypt is treated as a miss and discarded — which is why the cache sometimes
looks empty after a licence is re-issued or renewed.

## Handing the token to your own verifier

`activation_token()` returns that cached token, exactly as the server issued it
(`Option<String>`), so an application can pass it, unopened, to a verifier of its own
(a web view running `authvon-core` in wasm, say) and check the signature against a key
and issuer it pins itself; it is the token `authvon_core::verify_activation_token`
takes. It reads the cache only: no request, no new token (the server limits how often
one is issued per device and licence), nothing written. `None` means there is no token
yet: the device is not activated, or no `validate()` has succeeded since. An expired
token is returned as it is; the verifier decides.

## Starting offline without the wait

A device with no network used to wait about 14 seconds before `validate()` fell back to
its cached token. Every request is tried again after a network error, three times, with
pauses of 1 s, 2 s and 4 s (about 7 s), and `validate()` makes two requests in a row (it
looks the licence up, then asks about it), so both give up before the cached token is used.

`with_max_retries` is how many times a request is retried. Set it to `0` and the fallback
is immediate:

```rust,no_run
use authvon::ClientConfig;

let config = ClientConfig::new("https://licensing.example.com", "AFP5-DGLX-478S-UZU2")
    .with_public_key(r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"..."}]}"#) // pin it: see below
    .with_max_retries(0); // one attempt, no waiting
```

| `with_max_retries` | A request that never gets through | `validate()` with no network |
|---|---|---|
| `3` (default) | about 7 s of pauses | about 14 s, then the cached token |
| `0` | one attempt | the cached token at once |

It applies to every request the client makes, not only `validate()`: with `0`, one dropped
packet on a poor connection fails `activate()` or a usage report at the first attempt
instead of the fourth. Retry those yourself if you need it.

**Pin the public key when you start offline.** To check the cached token the client needs
the server's public key. Without `with_public_key` it fetches the key set from the server
(`/v1/.well-known/jwks.json`) and keeps it **in memory only**, not on disk, and an offline
check never goes to the network: a process that starts with no network and no pinned key
cannot verify its cached token, and the check fails with `NO_PUBLIC_KEY` instead of
answering `OFFLINE_VALID`. Pin the key and the offline start works with no network at
all; it also means the client trusts that key rather than whatever a server answers with.

## What `validate()` falls back to

Local verification runs when anything in the network path fails: the request
itself, `ensure_license_id()`, or **response attestation**. The last is
deliberate — an exchange whose attestation does not verify cannot be trusted, so
it is treated as if it had not happened rather than as a licence answer.

The local check verifies, with no network:

1. **Signature** — Ed25519, against the pinned key or the cached JWKS
2. **Time claims** — issued-at and expiry, against this machine's clock
3. **Scope** — that this is an activation token and not another kind; then, only
   when `ClientConfig::with_expected_issuer` is set, the **issuer** (`iss`): another one
   is `AuthvonError::IssuerMismatch` (`ISSUER_MISMATCH`)
4. **Clock** — the clock against the stored high-water mark (see Clocks): more than
   300 seconds behind it is `CLOCK_ROLLED_BACK`, checked before freshness
5. **Freshness** — when the token carries `rev_max_age` and `first_conn_by`: never
   fetched the list and past `first_conn_by` is `FIRST_CONNECTION_REQUIRED`; newest
   verified fetch older than `rev_max_age` is `REVOCATION_LIST_STALE` (not to be
   confused with `STALE_REVOCATION_LIST`, the age of the signed list itself). The
   check never fetches. Floating lease tokens carry neither
   claim, and older activation tokens behave as before.
6. **Device** — the token's device fingerprint against this device's, when the SDK derived the
   cached fingerprint or you passed one explicitly
7. **Revocation** — the licence id against the list the client last fetched

## Revocation needs a fetched list

A revoked licence's token is still signed, still unexpired, still in scope. The
server does not re-sign or shorten it when an operator revokes, so the signature
checks alone cannot tell a revoked licence from a good one.

The revocation list closes that gap. `start()` fetches it and schedules a
refresh, and every successful online `validate()` also refreshes it in the
background when none is cached or it is older than the check interval, so
`start()` is not required for the list to exist.

**With no list the revocation check cannot run.** `is_revoked()` returns `false`
because there is no list — not "verified clean", *not checked*. Such a client is
not waved through forever, though: once the token's first-connection deadline
(`first_conn_by`) has passed with no verified fetch, offline validation fails with
`FIRST_CONNECTION_REQUIRED`, and a list fetched long ago fails with
`REVOCATION_LIST_STALE`. Only a token issued without these claims still validates
with no list at all.

## Clocks

Offline verification reads this machine's clock, and machines are wrong about the
time more often than anyone expects. A clock far enough behind makes a valid
token look not-yet-valid; far enough ahead makes it look expired.

`get_clock_skew_ms()` reports the difference measured against the server while it
was still reachable. A large value there usually explains an offline failure that
makes no other sense.

The SDK does not silently correct for skew — accepting a token because the clock
"is probably wrong" is how an expired licence keeps working.

### Clock high-water mark

Setting the clock back would otherwise keep a cached token working, because every
offline deadline is measured against the device clock. So the SDK stores a
`clock-high-water` time in its cache, next to `revocation-fetched-at`.

- **What sets it.** After a verified online exchange the mark is the signed time (`iat`) of
  the response attestation, the server's own clock, even when that lowers the mark. The
  HTTP `Date` header is not used for it, so a man in the middle can no longer lower the
  mark by serving a `Date` header. This holds with a pinned public key (`with_public_key`); an unpinned client trusts the JWKS it fetched over TLS. Every offline validate that passes moves it forward to
  `max(stored, now)`, never back.
- **What it does.** Offline `validate()` returns an `AuthvonError::License` with code
  `CLOCK_ROLLED_BACK` when the clock is more than 300 seconds behind the mark. This
  is "unknown", not "denied". A clock that was too far ahead is fixed by one online
  call, which replaces the mark with the server's signed time. A clock that runs behind (more than
  5 minutes behind real time) is only fixed by setting the clock right: after a
  restart the skew correction is 0, so every offline validate would fail again.
  Online `validate()` never raises it.
- **What it does not cover.** Domain tokens and floating offline tokens are not checked. The mark lives in the same cache the user controls, so
  deleting the cache entry or the whole cache removes it. This is a hardening against
  casual rollback, not tamper-proofing.

## What does not work offline

- `get_usage()` — live state, nothing cached to fall back to
- `report_usage()` — buffers, sends when there is a network; `stop()` drains what
  it can and loses the rest if there is none
- `check_for_update()` / `download_artifact()` — both need the server
- `acquire_seat()` without `offline: true` — an online lease needs a heartbeat

## Testing it

Pulling the cable is the real test. Two cheaper ones that catch most mistakes:

- Point the endpoint at a port nothing listens on. Every call should degrade the
  way you expect rather than hang on a timeout you forgot to configure.
- Activate, revoke the licence in the dashboard, then go offline **without**
  ever having validated online or called `start()`. Past the first-connection
  deadline the app should stop with `FIRST_CONNECTION_REQUIRED`; if it keeps
  running, you have found the gap this page is about.
