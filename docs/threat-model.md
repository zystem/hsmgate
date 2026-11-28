# Threat model (draft, P1)

Asset: the master private key on the token (it never leaves it) and the plaintext of what is unwrapped. The service holds neither the key nor, at rest, any plaintext; it holds the PIN in memory while unlocked.
Rule one: **a compromised client can do exactly what its policy allows and no more, and every use is written down.**

| Attacker | Can | Mitigation | Residual |
|---|---|---|---|
| Compromised client (stolen client key) | `wrap`/`unwrap` what its policy allows, at its rate limit | deny by default; per client+key ops, context rules, rate and size limits; audit of allowed and refused; revoke by config reload; short-lived certs | until revoked it can unwrap what policy lets it; limit bounds the speed of bulk decryption |
| Network attacker | observe, replay, impersonate the server | TLS 1.3 with mandatory client cert; service terminates TLS itself, believes no header; server cert pinned by clients | TLS stack bugs |
| Unauthenticated peer | connect, probe | handshake fails before any handler; `/healthz` and `status` touch no card; no oracle for unauthenticated | handshake-level DoS |
| Stolen token, no PIN | try PINs | card blocks after 3 tries; service tries the PIN once and stays `locked` after a refusal | physical attacks on the card |
| Stolen PIN, no token | nothing | token is required for any private operation | — |
| Host compromise (root on the service host) | read PIN from memory, drive the token while it is unlocked, forge audit | PIN only in memory, `unlock` over admin socket; systemd sandboxing; the audit log shipped off the host as it is written (a hash chain of the lines is planned, not built: a cut in the log is not visible, [review.md](review.md)); spare token and rotation limit the window | root on an unlocked host is full use of the token for the time it is unlocked; not defended |
| Operator error | wrong key, wrong context, lost card | named keys with state; `rewrap`; multi-recipient format (spare card); written recovery procedure | lost sole card = lost data |
| Client exhausting the token | many ECDH operations | per-client and per-key rate limits, global budget, `busy` with `retryable` | shared global budget lets one client starve others unless per-client limits are set |
| Malicious ciphertext | off-curve ephemeral point, oversize body | point validated before the token is asked; size limits; fuzz targets for parsers | token-side bugs |
| Wrapped text moved to another context | open a DEK sealed for tenant A in tenant B | context map canonicalised into AEAD additional data; policy restricts contexts | policy must be written correctly |
| KMS-JSON face: client with a stolen signing secret | everything its grants allow, from its allowed addresses | the client also needs its certificate (unless `no_cert`); `allow_from` is judged by the TCP peer address, never a header; secrets of 20 bytes or more (32 for `no_cert`), read from files of mode 0600, replaced by reload; every call is in the audit | with `no_cert` the secret is the **only** proof: a leak plus an address on the list is full use of that client's rights (sealing, signing and MAC keys it is granted, never `derive`: with `no_cert` a leak lets the thief sign or make MACs from a listed address until the secret is replaced; the limits per minute bound the speed, the audit holds the digest prefix of what was signed); behind a proxy or NAT the address list is as wide as the proxy |
| KMS-JSON face: peer without a certificate | send requests, guess secrets | only credentials marked `no_cert` are accepted without a certificate; refused signatures are counted by address and block that address for a minute after 20; the signature verifier, the blob and the bodies are fuzzed | the TLS handshake and the parsers are reachable without a certificate when any client has `no_cert`; no replay cache (TLS protects the capture; a front that logs requests could replay within 5 minutes); `/v1/sys/health` of the Transit face is static and answers anyone; every refused request is one audit line (with fixed names: the path and operation of a peer that nobody knows are logged as `unknown`), so a flood is a flood of short lines |
| KMS-JSON face: two names on one private key | a client that may derive on one name computes what is sealed, signed or authenticated under the other, and the MAC key of a derived-key MAC | with the face in use the configuration refuses two keys on one private key (same file, same module/token/CKA_ID, one pinned fingerprint), and the service compares the public keys when the tokens answer, at start and at reload; blobs bind the key name and version into the AEAD | a copy of a key on a token that is not present at start is seen only at the next reload (pin the fingerprint to see it at once) |
| KMS-JSON face: `derive` | a client that may derive can open anything sealed to that key | `derive` only on `key_agreement` keys in fixed mode, dedicated to it; a key has one usage, so sealing keys with contexts are not exposed to it | whoever may derive on a key opens everything sealed to it, with no context check |
| Reader of the metrics | learns when secrets are opened, the rate of refusals, whether the token is locked or absent, the load on the token | off by default; on the admin socket only (mode 0600); `basic` detail counts by face and outcome class; no client, key or address as a label; bounded series | whoever scrapes sees activity patterns: give the dashboards the access of the audit log; a published exporter without authentication would leak the same (the exposed-exporter findings of 2024) |
| Reader of the profiles (`debug.pprof`) | a heap profile holds memory of the process: keys derived for an operation, plaintext, the PIN of an unlocked token | off by default; on the admin socket only (mode 0600), never on the network; needs a restart to turn on or off; documented as sensitive ([long-running-checks.md](long-running-checks.md)) | whoever holds the socket or the profile file reads memory of the process: keep the file as a secret |
| KMS-JSON face: MAC key | the MAC key is derived on the token and used by the service, so it is in memory while it works (and for `mac_cache_seconds`) | derived from the token's key with a point of unknown logarithm; not stored; the token key is dedicated to it; the cache is off by default | host memory reveals the MAC key (not the token key) for the time it is there |
| KMS-JSON face: the service seals | sees the plaintext while it seals or opens (as the Transit face) | not logged; the audit holds the key, client and context only; plaintext wiped after use | memory of the host while the request runs |

## Timing of a MAC check that names no version

A MAC carries no key version. When a `VerifyMac` call names none (the KMS-JSON, gRPC and REST faces), the service tries the latest version and then the earlier ones, and stops at the first that matches. Each comparison is `hmac.Equal`, but the number of versions tried is visible in the time: a valid MAC takes longer the older its version is, and a refused one tries them all. Each version tried is one key derivation on the token when `mac_cache_seconds` is 0 (the default), so on a card the difference is tens of milliseconds a version, and a refused call costs as many card operations as the key has versions. This tells how old the version of a valid MAC is; it tells nothing about the key or about the right MAC. If that must not be seen, name the version in the call (`name@N` on the KMS-JSON face, the version in the resource name or path on the others). Changing it would cost every successful check the derivations of all versions.

Measured on 2026-11-28 with `go test -run '^$' -bench MacVerifyByVersion -benchtime 3000x -count=3 ./internal/kmsops`: one MAC key of five versions (v5 the latest), a 256-byte message, a software token, an i9-13900HX, the call inside the process (no network, no TLS, no card). The p50 of three runs:

| The call | Matches | `mac_cache_seconds: 0` | cache on, key already derived |
|---|---|---|---|
| names no version | v5 | 48–51 µs | 1.2–1.5 µs |
| names no version | v4 | 93–96 µs | 2.4–2.7 µs |
| names no version | v3 | 145–148 µs | 3.6–3.9 µs |
| names no version | v2 | 186–203 µs | 4.7–4.9 µs |
| names no version | v1 | 232–246 µs | 5.3–6.3 µs |
| names no version | none (refused) | 244–251 µs | 5.8–6.1 µs |
| names the version | v5, v1 or none | 48–57 µs | 1.1–1.5 µs |

So without the cache each older version adds about 48 µs, one derivation, and the position of the match can be read from the time; the oldest version and a refusal look alike. With the cache the steps are about 1 µs. A call that names the version takes the same time whatever it matches. Not measured: through the network (where one call's step is smaller than the noise, which many calls can average out), and on a card, where by the 37 ms of one derivation ([tokens/smartcard-hsm.md](tokens/smartcard-hsm.md)) the five versions would be about 37 to 185 ms: computed, not run.

## Secrets in the memory of the process: what is wiped and what is not

Written after the review of 2026-11-21 (finding 3); the code is the reference, the test of each line is named. A process that holds a secret for a moment cannot promise that no copy of it is left anywhere; this says which copies the service controls.

| Secret | Wiped by the service | Not in its reach |
|---|---|---|
| The PIN of a card, on the admin socket | the request body and the PIN cut out of it are never a Go string and are zeroed when the request is done; the PIN kept for a new login is zeroed when the token refuses it and when the token is closed (`TestAdminUnlockWipesThePIN`, `TestRefusedPINIsWipedFromMemory`) | the PKCS#11 binding takes the PIN as a Go string (`C_Login`), so the binding and the module make their own copies; the PIN kept to log in again lives for as long as the token is unlocked |
| The ECDH shared secret and the key made from it (ECIES wrap and unwrap) | both are zeroed when the text is sealed or opened, on success and on refusal (`TestUnwrapWipesTheSharedSecret`) | the key schedule inside the AEAD, the ephemeral private key and the curve code of the Go library keep their own copies until the garbage collector reuses the memory |
| A derived MAC key in the cache (`kmsjson.mac_cache_seconds`) | wiped when its time is up, by the cache itself, and at a reload; the previous generation cannot put one back (`TestMacCacheWipesTheExpiredByItself`, `TestMacKeyOfThePreviousGenerationIsNotCachedAfterAReload`) | the copy a request is using while it runs; the default is no cache |
| A secret read from a file: the PIN file, a SigV4 secret, a REST client secret, a software key | the file is read into one buffer, which is zeroed on a read error and once the secret is taken from it, also when the secret is refused (`TestReadSecretClearsItsBufferOnAnError`, `TestSecretDigestClearsTheFileContent`, `TestSigningSecretClearsTheFileContent`, `TestDecodeKeyClearsTheText`) | what is kept on purpose: the SigV4 secret and the software keys live as long as the configuration does (a replaced one is not zeroed), a REST client secret only as its SHA-256 |
| Plaintext in transit through the service | not kept or logged. Every face zeroes the plaintext it opened (and a data key) when the answer is made; the gRPC face also zeroes its reply message and the frame it hands to the writer, and the request buffer it read (`TestDecryptReplyFrameIsWipedAfterTheWrite`) | a plaintext that goes through a JSON string (the Transit, KMS-JSON and REST faces: a Go string cannot be wiped), the buffers that the HTTP library and a growing `ReadAll` leave behind, and the buffers of the HTTP/2 stack |

`LimitCORE=0` is set in both systemd units, so a crash does not write the memory to a file; a root user on an unlocked host can still read the process. None of this replaces the rule that a heap profile (`debug.pprof`) and a core dump are treated as if they held the secrets.

## Attack surface (reviewed for release 0.4.0)

| Entry | Who can reach it | Parsers and checks | Notes |
|---|---|---|---|
| The listener (TLS 1.3, one port): the Transit face (`/v1/…`), the KMS-JSON face (`/` with a target header), the gRPC face (`application/grpc`, the token endpoint), the REST face (`/keys`, `/rng`, the token endpoint of the tenant) | any peer that completes a TLS handshake; the client certificate is checked per request, and a call without one needs a credential marked `no_cert` from a listed address | strict parsers with size limits, fuzzed (Transit request, KMS-JSON request, ecies text, SigV4, configuration); the key must exist, be on the face and be granted; one answer for "no such key" and "not allowed" | the faces share one policy, one gate to the token and one audit log |
| The token endpoints (gRPC face, REST face) | any peer | form body limited to 16 KiB; RS256 JWT only (PS256 also on the REST face); refused credentials counted by address | access tokens are random, in memory, ten minutes |
| The admin socket (unix, mode 0600) | local users with the right to the socket | unlock the token, status, metrics | not on the network |
| The PKCS#11 module and the token | the service only | ECDH point validated before the token sees it; a finite gate to the token | a malicious module is out of scope |
| The configuration and the secret files | the operator | checked at start and at reload (all or nothing); owner and mode of secret files | a reload cannot change the listener or the enabled faces |
| The supply chain | build and release | pinned actions and base images, Dependabot, Dependency Review, govulncheck, signed releases with provenance and SBOM ([verifying-releases.md](verifying-releases.md)) | the release is built by one workflow |

Critical code paths: the policy check, the audit write before the answer, the opening of a sealed text (`internal/kmsops`, `internal/scheme/ecies`, `internal/keyops`), and the authentication of the faces (`internal/oauth`, `internal/sigv4`, `internal/authn`); each is covered by tests and, for parsers, by fuzz targets.

Out of scope: availability of the token fleet, side channels inside the token, a malicious vendor PKCS#11 module.
To do in P1: attacker "operator with admin socket", log-injection via context values, timing of the unwrap path (P8).
