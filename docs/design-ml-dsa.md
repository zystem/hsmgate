# ML-DSA-65 signatures with the software token: a design

**Status: a proposal, written 2026-12-05. Nothing of it is implemented.** The page explains what would be built and why; it is not a reference for the program. What it says about the program of today and about Go and the client libraries was read in their source on that date.

## What it gives, and what it does not

A key with `Sign`, `Verify` and `GetPublicKey` of **ML-DSA-65** (FIPS 204) on the KMS-JSON face ([specs/kms-json.md](specs/kms-json.md)). A signature made with it is meant to stay unforgeable by an attacker with a large quantum computer.

It does **not** give:

- **A key that stays in hardware.** The private key is a file, and signing happens in the memory of hsmgate. This is the trust level of the software token ([threat-model.md](threat-model.md)), not of the card. No ML-DSA support was found for the SmartCard-HSM or in OpenSC (a web search of 2026-12-05; the card's own mechanism list was not read).
- **Quantum safety of sealed data.** Sealing is ECDH P-256 ([specs/ecies2.md](specs/ecies2.md)). Data recorded today and opened later is the larger risk, and needs its own design (a hybrid with ML-KEM and a new format).
- **Anything on the other faces.** Not on Transit, the gRPC face or the REST face, and not in `hsmgate ca`.
- ML-DSA-44 and ML-DSA-87, the context string of FIPS 204 (it is empty), HashML-DSA.

## Facts the design rests on

| Fact | Consequence |
|---|---|
| `crypto/mldsa` is in the standard library of Go 1.27.4 and not of 1.26.11 | Go goes up first; no new dependency |
| The private key is a seed of 32 bytes; the public key is 1952 bytes, a signature 3309 | New key files, new size limits |
| `x509.MarshalPKIXPublicKey` takes an ML-DSA public key (1.27.4) | `GetPublicKey` answers DER SubjectPublicKeyInfo as now |
| The library signs a message or a 64-byte μ (`crypto.MLDSAMu`), but verifies **a message only**: verification from μ is internal to the module | `Verify` with `EXTERNAL_MU` cannot be offered |
| The client library `aws-sdk-go-v2/service/kms` 1.63.0 has `ML_DSA_65`, `ML_DSA_SHAKE_256`, and the message types `RAW` and `EXTERNAL_MU` | These are the wire names |
| FIPS 140-3 module v1.0.0 has no ML-DSA; v1.26.0 has it and is listed by Go as in process, not certified | The `-fips` build refuses such a key |
| `go.step.sm/crypto` 0.45.0: no ML-DSA found in its two cloud key packages | Do not promise that a tool built on it works; try it |

## Configuration

```yaml
tokens:
  - name: soft
    type: soft
    keys: {audit-sig: /etc/hsmgate/keys/audit-sig.key}     # P-256, as today
    mldsa65_keys: {release-pq: /etc/hsmgate/keys/release-pq.seed}   # new: seed, 64 hex digits

keys:
  release-pq:
    kmsjson: true
    kmsjson_usage: sign_verify
    algorithm: ml-dsa-65          # new; default: ecdsa-p256
    versions:
      - {token: soft, label: release-pq}
```

This fragment is not a whole configuration, and no program accepts it today.

| Setting | Default | Rule | Change |
|---|---|---|---|
| `tokens[].mldsa65_keys` | none | type `soft` only; a label is in `keys` or here, not both | reload |
| `keys.<name>.algorithm` | `ecdsa-p256` | `ml-dsa-65` needs `kmsjson: true`, `kmsjson_usage: sign_verify`, and neither `kmsgrpc` nor `kmsrest` | reload |

Refused when the configuration is checked, at start and at reload:

- a version of an `ml-dsa-65` key on a `pkcs11` token, as holder or replica;
- a label that is not in the map its key's algorithm needs;
- **the same secret in both maps**: the same file, or two files with the same 32 bytes. One secret must not serve two algorithms. The check of the file name is in `config`, the check of the bytes where the files are read;
- an `ml-dsa-65` key in a process whose crypto module has no ML-DSA (the message names the key and says to use the ordinary build);
- two versions of one key with different algorithms cannot be written, because `algorithm` is per key.

Moving from ECDSA to ML-DSA is therefore a **new key name**, with its own grants. Old ECDSA signatures keep verifying under the old name.

The seed is made outside the program, the way a P-256 soft key is:

```bash
(umask 077; openssl rand -hex 32 > release-pq.seed)
```

It prints nothing. Whoever has this file can sign; losing it loses the key.

## The calls

| Call | For an `ml-dsa-65` key |
|---|---|
| `GetPublicKey` | `KeySpec` `ML_DSA_65`, `KeyUsage` `SIGN_VERIFY`, `SigningAlgorithms` `["ML_DSA_SHAKE_256"]`, DER SubjectPublicKeyInfo |
| `DescribeKey` | the same `KeySpec` and algorithms |
| `Sign` | `SigningAlgorithm` `ML_DSA_SHAKE_256`; `MessageType` `RAW` (1 to 4096 bytes, signed as they are, **not** hashed first) or `EXTERNAL_MU` (exactly 64 bytes); `DIGEST` is refused |
| `Verify` | `RAW` only; a signature of another length than 3309 bytes is refused; `EXTERNAL_MU` answers `UnsupportedOperationException` and says why |
| anything else | as for a signing key today |

An ECDSA key refuses `ML_DSA_SHAKE_256` and `EXTERNAL_MU`; an ML-DSA key refuses `ECDSA_SHA_256`. What the cloud service itself answers in these refusals was **not checked**; the error names above are the ones this face already uses.

Unchanged: the right (`sign`, `verify`), rate limits, the request body limit (64 KiB), the audit fields. With `kmsjson.audit_message_prefix` the line holds a prefix of SHA-256 of the message, or of μ for `EXTERNAL_MU`; the page [audit-log.md](audit-log.md) must say so.

Signatures are randomised (the library's default), so two signatures of one message differ.

## In the code

| Place | Change |
|---|---|
| `internal/backend` | `Soft` reads the seeds (same file rules as today). A **second, optional interface** next to `Token` (public key, sign a message, sign μ), implemented by `Soft` only; `PKCS11` is not touched |
| `internal/keyops` | public key and signature for ML-DSA, with the same walk over holders and the same fingerprint pin |
| fingerprint | today SHA-256 over a fixed P-256 prefix and the point; for ML-DSA, SHA-256 over the DER SubjectPublicKeyInfo |
| `internal/config` | the two settings and the rules above; `physicalKey` knows the second map, so that "one private key, one name" still holds |
| `internal/server` | `VerifyDistinct`, `VerifyReplicas` and `Describe` (`hsmgate check`) read the public key by the key's algorithm; today they call `Point` for every version |
| `internal/face/kmsjson` | the calls above |
| `internal/kmsops` | `Sign` and `Verify` are used by the gRPC and REST faces and stay ECDSA; they must refuse an ML-DSA key even if the configuration rules were ever wrong |

`Server.Describe`, `VerifyDistinct` and the other places that treat a public key as "65 bytes" are the likely source of mistakes. Each needs a test with both algorithms in one configuration.

## FIPS

| Build and mode | ML-DSA key |
|---|---|
| ordinary build | works; not a validated module |
| ordinary build with `GODEBUG=fips140=on` | expected to work; **not run** |
| `-fips` build (`GOFIPS140=v1.0.0`) | refused at start and at reload |

`require_fips: true` stays what it is: it says the module runs in FIPS 140-3 mode, not that every algorithm in use is inside a validated one. [compliance.md](compliance.md) must say this about ML-DSA in plain words.

## Order of work

Each step is its own pull request.

1. **Go 1.27**: `go.mod`, the CI, nightly and soak images, the test modules. Today the Docker image is built with 1.27.4 and the CI and release binaries with 1.26.11. Read the Go 1.27 release notes for changes of TLS and `x509` defaults first (**not read yet**). The `-fips` build stays on module v1.0.0.
2. **Keys**: the two settings, the rules, reading seeds, the public key in `hsmgate check`.
3. **Calls**: `GetPublicKey`, `DescribeKey`, `Sign`, `Verify`; the client test.
4. **Pages**: [configuration.md](configuration.md), [specs/kms-json.md](specs/kms-json.md), [key-management.md](key-management.md) (it says today that post-quantum algorithms do not exist), [compliance.md](compliance.md), [threat-model.md](threat-model.md), [troubleshooting.md](troubleshooting.md), [audit-log.md](audit-log.md), the changelog.

## How it is shown to work

- Unit tests of each refusal above.
- `test/kmsjson-sdk` with the official client library: `GetPublicKey`, `Sign` in both message types, `Verify`.
- A check **by another implementation**: OpenSSL 3.5 or later verifies a signature and the public key that the service gave. Without it, Go signing and Go verifying only agree with themselves.
- The `-fips` binary refuses the key, in CI.
- A fuzz target for the new request fields, and the soak run with an ML-DSA key.
- Measure the time of a signature under load before saying anything about rate limits.

## To decide before step 2

1. **The names** `algorithm` and `mldsa65_keys`. The alternative is a prefix inside the key file; two maps were chosen so that a file's content is never guessed.
2. **`Verify` without `EXTERNAL_MU`**: accept that (proposed), or take a third-party library for it.
3. **Whether a software-only post-quantum key is wanted at all**, given that the point of this program is a key in a token. If the answer is "only in hardware", stop here and wait for a token with ML-DSA through PKCS#11 3.2.

## Later, not part of this

The gRPC face (its client library has `PQ_SIGN_ML_DSA_65` and `PQ_SIGN_ML_DSA_65_EXTERNAL_MU`), the setup tool making seeds, `hsmgate dev` with such a key, ML-DSA on a hardware token.
