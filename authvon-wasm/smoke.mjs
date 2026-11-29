// Functional smoke test for the `authvon-wasm` Node build (`pkg-node/`).
//
// This is the real gate proving
// `authvon-core`'s FULL verification surface behaves correctly once
// compiled to WebAssembly, not just that it links. It loads the same
// golden-vector fixtures the native Rust tests check against
// (fixtures/) and exercises every export — domain-token
// verification (matching/wildcard/non-matching host), activation/floating-
// lease token verification, revocation-list membership,
// host-matching, fingerprinting, clock-skew, and the nonce +
// response-attestation primitives — all through the wasm-bindgen bindings,
// so a JS host embedding this WASM module gets byte-for-byte the same
// verification result the native Rust core produces.
//
// Run: `node authvon-wasm/smoke.mjs`

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  verify_domain_token,
  verify_activation_token,
  verify_floating_lease_token,
  check_revocation,
  host_matches,
  compute_fingerprint,
  clock_skew_ms,
  clock_skew_is_significant,
  verify_attestation,
  generate_nonce,
  version,
} from "./pkg-node/authvon_wasm.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, "..", "fixtures");

const read = (name) => readFileSync(join(fixtures, name), "utf8").trim();

const jwksJson = read("jwks.json");
const rawPublicKeyB64url = read("public_key.b64url.txt");
const domainToken = read("domain_token.jwt");
const domainPayload = JSON.parse(read("domain_token.payload.json"));
const revocationJson = read("revocation_list.json");
const activationToken = read("activation_token.jwt");
const activationPayload = JSON.parse(read("activation_token.payload.json"));
const floatingLeaseToken = read("floating_lease_token.jwt");
const floatingLeasePayload = JSON.parse(read("floating_lease_token.payload.json"));
const fingerprintVector = JSON.parse(read("fingerprint_vector.json"));
const attestationJwt = read("attestation.jwt");
const attestationData = read("attestation_data.json");
const attestationPayload = JSON.parse(read("attestation.payload.json"));

// Fixed "now" inside the fixture's pinned iat/nbf/exp window — see
// fixtures/manifest.json (`timestamps`) and
// authvon-core/src/lib.rs's own `NOW_UNIX` test constant.
const NOW_UNIX = 1_800_000_000;

let failures = 0;
function assertEq(actual, expected, label) {
  const ok = actual === expected;
  console.log(`${ok ? "PASS" : "FAIL"} ${label} (expected=${expected}, actual=${actual})`);
  if (!ok) failures += 1;
}
function assertTrue(cond, label) {
  console.log(`${cond ? "PASS" : "FAIL"} ${label}`);
  if (!cond) failures += 1;
}
function assertThrows(fn, label) {
  try {
    fn();
    console.log(`FAIL ${label} (expected a throw, got no error)`);
    failures += 1;
  } catch (err) {
    console.log(`PASS ${label} (threw: ${err && err.message ? err.message : err})`);
  }
}

console.log(`authvon-wasm version: ${version()}`);

// ── 1. Domain token, matching host → licensed: true ─────────────────────────
const matchingHost = domainPayload.bind.hosts[0]; // "app.example.com"
const matchResult = verify_domain_token(domainToken, jwksJson, matchingHost, undefined, NOW_UNIX);
console.log("verify_domain_token (matching host):", matchResult);
assertEq(matchResult.licensed, true, "matching host: licensed === true");
assertTrue(matchResult.reason == null, "matching host: reason is null/undefined");
assertEq(matchResult.status, "active", "matching host: status === active");

// Wildcard entry (`*.example.org`) should also match a subdomain.
const wildcardHost = "sub.example.org";
const wildcardResult = verify_domain_token(domainToken, jwksJson, wildcardHost, undefined, NOW_UNIX);
assertEq(wildcardResult.licensed, true, "wildcard subdomain host: licensed === true");

// Same domain token, but resolved via the RAW base64url public key instead
// of a JWKS document — proves `resolve_public_key`'s raw-key branch (the
// shape the TypeScript SDK's jwt module / the TypeScript SDK's domain module already take as
// `opts.publicKey`) works identically to the JWKS-document path.
const rawKeyResult = verify_domain_token(domainToken, rawPublicKeyB64url, matchingHost, undefined, NOW_UNIX);
assertEq(rawKeyResult.licensed, true, "raw base64url public key: licensed === true (same as JWKS)");

// ── 2. Domain token, non-matching host → degraded, licensed: false ──────────
const nonMatchingHost = "not-allowed.example.net";
const degradedResult = verify_domain_token(domainToken, jwksJson, nonMatchingHost, undefined, NOW_UNIX);
console.log("verify_domain_token (non-matching host):", degradedResult);
assertEq(degradedResult.licensed, false, "non-matching host: licensed === false");
assertEq(degradedResult.reason, "DOMAIN_NOT_ALLOWED", "non-matching host: reason === DOMAIN_NOT_ALLOWED");

// ── 3. host_matches (pure host-matching, no token involved) ─────────────────
assertTrue(host_matches("app.example.com", domainPayload.bind.hosts, false), "host_matches: exact host allowed");
assertTrue(host_matches("deep.sub.example.org", domainPayload.bind.hosts, false), "host_matches: wildcard subdomain allowed");
assertTrue(!host_matches("evil.com", domainPayload.bind.hosts, false), "host_matches: unrelated host rejected");

// ── 4. Revocation list: revoked id → true, unknown id → false ──────────────
const revokedId = "e1111111-1111-4111-8111-111111111111"; // fixtures/revocation_list.json
const unknownId = "not-a-revoked-license-id";
assertTrue(check_revocation(revocationJson, jwksJson, revokedId) === true, "check_revocation: known revoked id → true");
assertTrue(check_revocation(revocationJson, jwksJson, unknownId) === false, "check_revocation: unknown id → false");

// ── 5. verify_activation_token: full payload incl. `wmk` ────────────────────
const activationResult = verify_activation_token(activationToken, jwksJson, NOW_UNIX);
console.log("verify_activation_token:", activationResult);
assertEq(activationResult.sub, activationPayload.sub, "verify_activation_token: sub matches fixture");
assertEq(activationResult.wmk, activationPayload.wmk, "verify_activation_token: wmk matches fixture");
assertEq(activationResult.fpr, activationPayload.fpr, "verify_activation_token: fpr matches fixture");
assertEq(activationResult.immut.id, activationPayload.immut.id, "verify_activation_token: immut.id matches fixture");

// ── 6. verify_floating_lease_token (NEW) ─────────────────────────────────────
const floatingResult = verify_floating_lease_token(floatingLeaseToken, jwksJson, NOW_UNIX);
console.log("verify_floating_lease_token:", floatingResult);
assertEq(floatingResult.sub, floatingLeasePayload.sub, "verify_floating_lease_token: sub matches fixture");
assertEq(floatingResult.wmk, floatingLeasePayload.wmk, "verify_floating_lease_token: wmk matches fixture");
assertEq(floatingResult.pol.max_concurrent, floatingLeasePayload.pol.max_concurrent, "verify_floating_lease_token: pol.max_concurrent matches fixture");
assertEq(floatingResult.scope, "floating_offline", "verify_floating_lease_token: scope === floating_offline");

// ── 8. compute_fingerprint (NEW) — matches the real TS golden vector ────────
const fingerprintResult = compute_fingerprint(JSON.stringify(fingerprintVector.input));
assertEq(fingerprintResult, fingerprintVector.expected_sha256, "compute_fingerprint: matches golden vector expected_sha256");
assertEq(fingerprintResult, compute_fingerprint(JSON.stringify(fingerprintVector.input)), "compute_fingerprint: deterministic");

// ── 9. clock_skew_ms / clock_skew_is_significant (NEW) ───────────────────────
assertEq(clock_skew_ms(1_000_000, 1_001_000), 1_000, "clock_skew_ms: local ahead of server by 1000ms");
assertEq(clock_skew_ms(1_001_000, 1_000_000), -1_000, "clock_skew_ms: local behind server by 1000ms");
assertTrue(!clock_skew_is_significant(4 * 60 * 1000), "clock_skew_is_significant: 4min drift is not significant");
assertTrue(clock_skew_is_significant(10 * 60 * 1000), "clock_skew_is_significant: 10min drift is significant");

// ── 10. verify_attestation (NEW) ────────────────────────────────────
// Matching nonce (the manifest's pinned fixture nonce, which is also the
// payload's own echoed `nonce` claim) → passes.
verify_attestation(attestationJwt, jwksJson, attestationData, attestationPayload.nonce, NOW_UNIX);
console.log("PASS verify_attestation: matching nonce did not throw");

// Wrong nonce → throws (NonceMismatch).
assertThrows(
  () => verify_attestation(attestationJwt, jwksJson, attestationData, "wrong-nonce-not-the-one-sent", NOW_UNIX),
  "verify_attestation: wrong nonce throws",
);

// Tampered data → throws (AttestationDigestMismatch) — the `rdg` claim was
// computed over the untouched fixture bytes, so any change to `data` must
// invalidate the digest.
const tamperedData = JSON.stringify({ ...JSON.parse(attestationData), valid: false });
assertThrows(
  () => verify_attestation(attestationJwt, jwksJson, tamperedData, attestationPayload.nonce, NOW_UNIX),
  "verify_attestation: tampered data throws",
);

// No sent nonce at all → still passes (nonce-check is skipped entirely when
// the caller's request didn't send one.1 backward-compat).
verify_attestation(attestationJwt, jwksJson, attestationData, undefined, NOW_UNIX);
console.log("PASS verify_attestation: no sent_nonce (undefined) did not throw");

// ── 11. generate_nonce (NEW) — distinct, unpadded base64url ─────────────────
const nonceA = generate_nonce();
const nonceB = generate_nonce();
assertTrue(typeof nonceA === "string" && nonceA.length > 0, "generate_nonce: returns a non-empty string");
assertTrue(nonceA !== nonceB, "generate_nonce: two calls produce distinct values");
assertTrue(!/[+/=]/.test(nonceA) && !/[+/=]/.test(nonceB), "generate_nonce: unpadded base64url (no +, /, =)");

console.log("---");
if (failures > 0) {
  console.error(`${failures} assertion(s) FAILED`);
  process.exit(1);
}
console.log("All assertions passed — authvon-core verifies correctly when compiled to WASM (Node target).");
