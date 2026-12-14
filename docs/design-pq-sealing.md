# Sealing that withstands a quantum computer: a design

**Status: a proposal, written 2026-12-05; variant A chosen by the maintainer on 2026-12-14. Nothing of it is implemented.** The page explains what would be built and why. The format of today is [specs/ecies2.md](specs/ecies2.md).

## The problem

A text sealed today is opened with the key of one ECDH on P-256. Someone who records the text now and has a large quantum computer later computes the private key from the public one and opens it. The public key is not a secret (anyone who has it can seal). AES-256-GCM is not the weak part; the key agreement is.

Re-sealing helps the data you keep. It does **not** help against copies that someone already holds: a long-lived secret inside such a copy has to be changed.

## The idea

Make opening need **both** the ECDH on the card, as today, and a second secret that a quantum computer cannot compute. The card, OpenSC and the Go version stay as they are. **No construction of our own**: the way of combining the two is taken from a published specification, HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)).

| | **A. HPKE with the hybrid KEM `MLKEM768-P256`** | **B. HPKE in `mode_psk`** with DHKEM(P-256) |
|---|---|---|
| The second secret | an ML-KEM-768 key (seed of 64 bytes) | a pre-shared key of 32 bytes |
| To seal | the public keys only | the pre-shared key |
| To open | the card and the seed | the card and the pre-shared key |
| Where it is specified | RFC 9180; the KEM in [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/), **still a draft** (revision 05, July 2026) | RFC 9180, published |
| Ready code that takes an ECDH key held by a token | **yes**: `crypto/hpke` of the Go in use | **none found** (see below) |
| Text for a 32-byte data key through Transit | about 3.3 KB (today 441 bytes) | 441 bytes |
| Kubernetes KMS v2 (ciphertext under 1 kB, [specs/kubernetes-kms-v2.md](specs/kubernetes-kms-v2.md)) | **does not fit** | fits |
| `hsmgate ca init` with a sealed CA key, which seals with the public key and no login | works | needs the key at that moment |

What RFC 9180 says about B (§9.1.1): when a KEM that does not resist quantum computers is broken by one, the security properties are preserved, as long as the pre-shared key was not compromised. §9.1.3 limits this: the analysis of the mode assumes classical attackers, and the quantum property rests on a further argument, in the random oracle model. The key MUST have at least 32 bytes of entropy (§9.5).

## What was looked at (2026-12-05)

| Ready-made | Finding |
|---|---|
| `crypto/hpke`, Go 1.26.11 | has `MLKEM768P256` and takes the P-256 key as an `ecdh.KeyExchanger` ("for example, an ECDH key kept in a hardware module"). **Base mode only**: no `mode_psk` |
| `github.com/cloudflare/circl` 1.6.4, `hpke` | has `mode_psk`, but its P-256 KEM accepts only its own private key type: a card cannot be put behind it |
| the age file format, `mlkem768p256tag` ([specification](https://c2sp.org/age)) | made for hardware keys, but it has **no additional data**, which hsmgate needs to bind a text to its place; and age 1.4.0 changed its stanza format ([releases](https://github.com/FiloSottile/age/releases)) |

Other libraries were not looked at.

**Prototype of A** (Go 1.26.11, a software P-256 key behind `ecdh.KeyExchanger` in place of the card): sealed and opened with one ECDH call; refused another ML-KEM key and other additional data; did the same with `GODEBUG=fips140=on` and in a build with `GOFIPS140=v1.0.0` (that it runs there does not say it is approved). The encapsulated key is 1153 bytes; 32 bytes of data make 1201 bytes. **Not tried with a card.**

## Recommendation

**A, with `crypto/hpke`.** It is ready, it is in the standard library, and it needs no cryptographic code of ours. Its weak point is the draft: if the final KEM differs, texts already stored must still open. A test with a text sealed once and kept in the repository catches such a change when Go is updated; keeping the old behaviour would then be our work.

**A does not serve Kubernetes KMS v2.** If that key must be protected too, B is the way: a published RFC, but its key schedule would be written here (`crypto/hpke` has the same schedule with an empty pre-shared key) and checked against the published test vectors. Build B only when that need is real.

## The two formats

The envelope stays as in `ecies2` (four parts, lowercase hexadecimal); what is inside it is HPKE. The AEAD is AES-256-GCM and the KDF HKDF-SHA256 in both. The additional data of the request is the additional data of HPKE.

```
ecies5.<fingerprint>.<encapsulated key>.<ciphertext>      A: 1153 bytes of encapsulated key
ecies6.<fingerprint>.<encapsulated key>.<ciphertext>      B: 65 bytes (the ephemeral point)
```

| | A, `ecies5` | B, `ecies6` |
|---|---|---|
| fingerprint | SHA-256 over the HPKE public key (ML-KEM and P-256 parts) | SHA-256 over the P-256 public key and an identifier of the pre-shared key (an HMAC of a fixed label under it) |
| `info` of HPKE | `"hsmgate/ecies5\|"` and the fingerprint | `"hsmgate/ecies6\|"` and the fingerprint |

The identifier lets a wrong pre-shared key be reported as **wrong key**, not as a damaged text. The envelope is ours; **it still needs a review by someone who did not write it** before data that matters is sealed.

## Configuration

```yaml
keys:
  app-secrets:
    seal_suite: ecies5                 # new: per key; the global seal_suite stays the default
    refuse_older_suites: false         # new: set true when nothing old is left
    versions:
      - token: card
        label: app-2027
        pq_secret: /etc/hsmgate/keys/app-2027.pq     # new: 128 hex digits for ecies5 (ML-KEM seed), 64 for ecies6
```

This fragment is not a whole configuration, and no program accepts it today.

| Setting | Default | Meaning | Change |
|---|---|---|---|
| `keys.<name>.seal_suite` | the global `seal_suite` | what new texts of this key are written with. Per key, because a Kubernetes key cannot take a long text | reload |
| `keys.<name>.versions[].pq_secret` | none | the file of the second secret of this version; read as soft keys are | reload |
| `keys.<name>.refuse_older_suites` | `false` | **dangerous**: a text in `ecies2`–`ecies4` is not opened any more | reload |

The secret belongs to a **version**, not to a token: a replica card of the same version uses the same file.

Refused at start and at reload:

- `ecies5` or `ecies6` for a key whose latest version has no `pq_secret`, or a secret of the wrong length;
- the same secret (the same file or the same bytes) under two key names;
- such a key with `kmsjson_usage` other than `encrypt_decrypt`, or with a grant of `derive`: `DeriveSharedSecret` hands out the classical secret only, and the client seals without the second one.

`refuse_older_suites` matters because someone who has computed the private key can also **make** texts in `ecies2` that open.

## Where the second secret lives

First step: **a file**, mode 0400, owned by the service, as a soft key is.

```bash
(umask 077; openssl rand -hex 64 > app-2027.pq)
```

It prints nothing (32 bytes instead of 64 for `ecies6`).

- **Losing it loses everything sealed under that version.** It needs a backup, kept apart from the sealed data.
- Someone who takes the sealed data **and** this file needs, besides, the card or a quantum computer. Without the file a quantum computer is not enough.
- Root on the service host can read it. That is no worse than today: without the card it opens nothing on an ordinary computer.

Later: the same bytes as a data object on the card, read under the PIN, so that a disk or a backup of the host does not hold them. **Not tried**; the DKEK backup of the card is not expected to carry such an object (not checked).

## What it does not cover

| Still resting on an elliptic curve or RSA | Note |
|---|---|
| MAC keys (`generate_verify_mac`) | derived from an ECDH with a public point ([specs/kms-json.md](specs/kms-json.md)): whoever computes the private key computes the MAC key. Mixing the second secret into the derivation would mend it, as a new key; no ready specification was looked for |
| `DeriveSharedSecret` | the client builds on the classical secret |
| Signatures, certificates, the CA | forging needs the quantum computer to exist at the time of use ([design-ml-dsa.md](design-ml-dsa.md)) |
| TLS | the service of today agrees on `X25519MLKEM768` with a client that offers it, and **also** accepts a client with `X25519` or P-256 only (tried with `hsmgate dev`, 2026-12-05). The plaintext of a data key travels in this channel: the audit says what each connection agreed (`tls_group`) and `tls.require_post_quantum` refuses the rest (released in 0.12.0). The certificates stay ECDSA |

## In the code

| Place | Change |
|---|---|
| `internal/scheme/ecies` | the new suite over `crypto/hpke`; `Wrap` and `Unwrap` take the second key; vectors in `testdata` |
| `internal/keyops` | `Open` passes the secret of the version; the fingerprint pin of the configuration stays that of the EC key |
| `internal/config`, `internal/server` | the settings and the rules; reading and wiping the secrets; `hsmgate check` prints both fingerprints |
| the faces and `internal/kmsops` | seal with the suite of the key |
| `internal/face/transit` | a ciphertext is refused today when longer than `3 × max_bytes + 1024`: too small for `ecies5` |
| the KMS-JSON blob | with `ecies5` a plaintext above roughly 1800 bytes gives a blob over the 6144 bytes that the cloud API names as the largest (with `ecies2` the same happens above roughly 2900); what its client libraries do then is **not checked** |
| `internal/ca` | seals with the public key only: can use `ecies5`, which needs no secret to seal |

## Order of work

1. TLS: the audit field and the setting that requires the hybrid group (written 2026-12-05, released in 0.12.0).
2. `ecies5` (A): format, vectors, per-key `seal_suite`, `pq_secret`, the refusals, `rewrap` from `ecies2`, the size limits.
3. The pages: [specs/ecies2.md](specs/ecies2.md) (or a page beside it), [configuration.md](configuration.md), [key-management.md](key-management.md), [production.md](production.md) (backup of the secret), [threat-model.md](threat-model.md), [troubleshooting.md](troubleshooting.md), the changelog.
4. The secret on the card.
5. `ecies6` (B), only if a Kubernetes key needs it.

## How it is shown to work

- Vectors that stay in the repository: a text sealed once must open in every later version.
- A wrong secret answers **wrong key** and the card is not asked; a changed byte does not open.
- With a recorded ECDH result alone the body does not open (the test that states the purpose).
- An `ecies2` text under `refuse_older_suites` is refused; `rewrap` before that moves it.
- Round trip with the card, through Transit and `vault-kubernetes-kms`.
- Restore from backup: a second machine with the spare card and the copy of the secret opens the texts.

## Decisions

Made by the maintainer on 2026-12-14:

1. **A, HPKE with the hybrid KEM `MLKEM768-P256` of the Go standard library, is the way.** The draft is accepted for stored data, with the safeguard written under "Recommendation": a text sealed once is kept in the repository and must open in every later version, so a change of the final KEM shows in the tests when Go is updated.
2. **The Kubernetes key is not protected by this** (A does not fit its 1 kB limit). B (`ecies6`) is **not** built; it is revisited only if that need becomes real.
3. The doubt about the NIST process was weighed: the exchange is a hybrid, so opening a text needs **both** P-256 and ML-KEM to fall. A second independent implementation of the same format is planned as a separate project (`nim-hsm`, hsmgate written again in Nim, not started); it opens the same texts, and each implementation checks the other.

Still open:

1. **The names** `ecies5`, `pq_secret`, `refuse_older_suites` (`ecies6` is not needed now).
2. **Who reviews** the envelope before data that matters is sealed.
3. **Whether a European certification** that applies to a deployment names a key exchange it requires; the joint statement of several European agencies of November 2024 was read only through summaries, not as a primary text (2026-12-14).
