# Cryptographic audit of hsmgate

Date: 21 October 2026. Snapshot: `e766cb79916a5d0095be7ae1f6f1fa0fb9bd6c5c`.
The review was done by an assistant at the request of the project's author. The object is the implementation and the protocol boundaries; hardware key generation, the card's RNG, side channels and a formal proof of security were not checked.

(This is an English translation of the report as delivered, which was written in Russian. The delivered text referred to a main report with the detailed findings; that report was not delivered to this repository.)

## Conclusion

**No violation of the basic properties of ECDH/HKDF/AEAD was found in the ECIES operations that were checked. However, reproducible violations of key separation and of the binding of the ciphertext to the logical key were found in the code around them.** They make it possible to obtain the MAC key or to decrypt the ciphertext of another logical key if a configuration reuses one private key under different permissions. Such a configuration passes Validate.

There is also a race on the memory of the derived MAC key when the cache is on, and a possibility to accept a SigV4 request whose signature does not cover the body. These are problems of the implementation and of the protocol binding, not a break of P-256 or XChaCha20-Poly1305. With independent physical keys and the MAC cache off, the conditions for the corresponding attacks are absent; that these conditions are absent in a real deployment has not been established here.

Detailed findings, recommendations and logs: the main report (not included in this repository).

## 1. What the service protects

In ECIES the master private key stays in PKCS#11; the ECDH shared secret is returned to the process, where the KDF and the AEAD run. The plaintext is also in the memory of the service. In KMS key_agreement the shared secret is deliberately passed to the client. In MAC mode the derived symmetric key is in the heap of the service and, with the cache on, is kept until the TTL. In Sign mode the signature is made by the token, but the correctness of the hardware nonce depends on the card and its driver.

These roles must not be merged only because the original private key is "not exported": access to ECDH with a chosen point can reveal the material of other protocols on the same private key. This is exactly what the PoC of the MAC key showed. In the threat model the derive role is stronger than an ordinary context-scoped decrypt.

## 2. ECIES and the KDF

Checked: `internal/scheme/ecies/ecies.go`, both server faces and `internal/keyops`.

```text
Q = dG                 master public key
E = eG                 fresh ephemeral P-256 key
Z = ECDH(e, Q)         when opening: ECDH(d, E)
fp = SHA256(DER-SPKI(Q))
salt = "cinim/kek/v1"
info = "cinim/kek/v1|" || fp_hex || "|" || E_hex
K = HKDF-SHA256(Z, salt, info, 32)
C = XChaCha20-Poly1305(K, nonce24, plaintext, AAD)
```

The hand-written `deriveKey` does HKDF-Extract as HMAC(salt, Z) and the first Expand block as HMAC(PRK, info || 0x01). For a 32-byte result of SHA-256 one block is enough. **128 random differential cases matched `crypto/hkdf.Key`**. This checks that the implementation is equivalent; it is not a proof of the whole scheme. The construction was compared with [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869).

The salt does not have to be secret or random for each message; in this implementation it serves as a constant separator. The uniqueness of the working context is provided by the fresh ephemeral key and by the info with the public keys. The info does not now contain the logical name or version of the key, which matters for the cross-key binding.

The fingerprint was checked independently: the hash of the result of `x509.MarshalPKIXPublicKey` matches the hand-made SPKI prefix. The fingerprint is an identifier of the public key, not a secret and not the owner's signature. Its presence in the ciphertext does not by itself confirm where the message came from.

P-256 public keys are made and checked through `crypto/ecdh`. In Unwrap the ephemeral point is checked before it is passed to Derive; in KMS DeriveSharedSecret the DER SPKI is parsed and limited to P-256. This curve has cofactor 1, so after a correct check of the point no separate protection against a small subgroup is needed. What was checked is the use of the corresponding [Go ECDH API](https://pkg.go.dev/crypto/ecdh), not the assembly or the curve implementation inside the toolchain.

PKCS11 `Point` checks the size and the prefix of the representation, but it does not prove the attributes and the provenance of the real master key. Checking the expected fingerprint and the provisioning remain a mandatory part of trust in the holder.

## 3. AEAD, randomness and the format

`chacha20poly1305.NewX` is used: a 32-byte key, a 24-byte nonce, a 16-byte tag. The ephemeral key and the nonce come from `crypto/rand`; there is no fixed nonce and no counter that resets on restart in the code. The choice of a large random nonce matches the purpose of [NewX](https://pkg.go.dev/golang.org/x/crypto/chacha20poly1305#NewX).

In an additional test 256 encryptions gave different ephemeral points and nonces. For each encryption, a change of every byte of the nonce, ciphertext or tag was rejected on opening. In all, 13,568 single-bit mutations of the body were checked. The existing Nim vectors and the regular round-trip and negative tests also passed. This is not a statistical certification of the entropy source.

For a random 192-bit nonce the probability of a collision among n independent nonces is about n(n−1)/2^193. In ECIES the ephemeral-derived key also changes. Still, security must rest on a working OS RNG and on the uniqueness of the key/nonce pair, not on the absence of coincidences in a sample.

The ecies1 format holds the format tag, fp, the ephemeral point and nonce/ciphertext/tag. The public fields take part in the choice and derivation of the key, and the data is protected by the AEAD. But the outer KMS blob fields `HGK1 + name + version` are not included in the AEAD AAD or the KDF. In context mode the AAD consists only of the canonicalised EncryptionContext. **A substitution of the name between logical keys with the same material and the same AAD was reproduced** (CR-02).

The format reveals the length of the plaintext (with constant overhead), the fingerprint and the link between key versions. It gives no authentication of the sender: any owner of the public key can make a new valid ciphertext. This is a normal property of public-key encryption and must not be replaced by the claim "the ciphertext was made by an authorised client".

The scheme gives no forward secrecy against a later compromise of the master private key: saved ephemeral public keys make it possible to open old ciphertexts with that key. For long-term envelope storage this is expected; protecting old data needs rotation or deletion and a separate model for storing key versions.

## 4. AAD and the separation of tenants

Fixed mode uses the configured fixed string or `openbao/seal/v1|<name>`; Transit context mode takes the exact decoded bytes, and KMS serialises the map as sorted `name=value` strings. KMS rejects '=' and a newline in the name and a newline in the value, so the accepted map has no obvious ambiguity of separators. Sorting gives the same AAD for a different order of fields.

Prefixes remain prefixes: `tenant=a` also permits `tenant=alice` if it is one string. A separator or an exact comparison is needed, according to the policy of the application. KMS key-level and grant-level restrictions can be satisfied by different strings of the map; this is useful for conditions like `purpose=dek` AND `tenant=alice`, but it is not an arbitrary IAM condition language. The report does not declare this a tenant bypass of its own.

The cryptographic isolation of logical keys in context mode now depends on the private key not being reused. Different names and grants alone do not create it. For a new wire version it is recommended to bind in the AEAD the serialised domain, algorithm, logical key id, key version and context. For the legacy ecies1 an explicit compatibility path should stay: a silent change of the AAD would break existing ciphertexts and the Nim vectors.

## 5. The derived MAC key

```text
P = deterministic point from SHA256("hsmgate/mac/v1/point" || counter)
Z = ECDH(master_private, P)
Kmac = HKDF-SHA256(Z, "hsmgate/mac/v1", "mac|" || fp, 32)
tag = HMAC-SHA256(Kmac, message)
```

The point is built by try-and-increment of x, the square root of the P-256 equation and the choice of an even y. An independent calculation in Python (SHA-256 and field arithmetic) reproduced the committed point; the counter is 0. The result: [mac-point-reference.json](raw/mac-point-reference.json). Public variables do not need constant-time arithmetic to hide a secret: the master scalar is not in this function.

It is critical that P was not obtained as a publicly known scalar × G: otherwise the shared secret could be computed from the master public key. In this procedure no such scalar is set. However, the check "P != G" does not by itself prove that the discrete log is unknown, and reproducing the seed is not a formal proof of a NUMS point or of the security of the construction.

This is a derivation construction of its own, not an implementation of a hash-to-curve suite from [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380.html). For a new format a standardised mapping with domain separation and a separate review are preferred. Variable-time try-and-increment with a public fixed string does not reveal the master key here; the warning about secret-dependent timing must not be carried over mechanically to this case.

HMAC-SHA256 is used with the full 32-byte tag, and VerifyMac compares with `hmac.Equal`. Cryptographically these are sound primitives if Kmac is secret. **CR-01 breaks the premise that Kmac is secret** when another alias of the same physical key allows DeriveSharedSecret(P). The cache also returns the mutable backing slice outside the mutex; a separate race test confirmed CR-03.

The MAC cache is off by default, but when it is on it turns the on-token root into a software MAC secret that can be extracted, for the TTL. This is a deliberate performance trade-off; even a correct implementation of the cache does not keep the property "every MAC needs the card".

## 6. ECDSA

KMS Sign accepts RAW (SHA-256 inside the service) or a DIGEST of exactly 32 bytes, limits the algorithm to ECDSA_SHA_256 and checks the sign grant. PKCS11 uses CKM_ECDSA over the digest and converts the raw 64-byte r||s into ASN.1 DER; no double SHA-256 was found in the PKCS11 path. Verify uses Go `ecdsa.VerifyASN1` and checks the agreed digest. The RAW/DIGEST semantics were compared with [AWS Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html).

The correctness of hardware ECDSA depends on the nonce k: a repeated or predictable k can reveal the private key. The test soft backend uses Go SignASN1, and the fake PKCS11 checks the format and the result, but these tests **do not check the RNG of a real card**. No series of hardware signatures, no check for a repeated r, no fault injection and no timing analysis were done here. ECDSA low-S normalisation is absent; this does not make an ordinary check wrong, but the signature must not be used as a unique identifier of an event.

In the application one key usage is marked as signing-only; the real separation by physical key is incomplete (CR-01). Separate master keys and the hardware attributes CKA_SIGN/CKA_DERIVE for the purpose are preferred. Checking the attributes and the non-extractability of real keys was not part of the audit.

## 7. SigV4 and TLS

Checked: the credential scope, the timestamp and skew, the mandatory host/date/target, the canonical query and headers, the HMAC derivation and the constant-time comparison of the signature. The regular known-answer test and a black-box official Go SDK passed. In the ordinary hashed-payload mode a change of the body breaks the signature.

But `X-Amz-Content-Sha256: UNSIGNED-PAYLOAD` is allowed by the verifier. For a request signed in this way on purpose, the PoC replaced the body without changing Authorization, and both bodies passed Verify (CR-04). KMS Sign/Decrypt/MAC do not need this possibility, and it must be rejected. That a similar mode exists in some AWS services does not mean it is safe for any API. The algorithm was compared with [AWS SigV4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html).

TLS protects the request on the network; CR-04 is not a proven bypass of TLS or a generation of SigV4 without the secret. The attack needs access to an already correctly signed unsigned-payload request and a way to present it from a permitted source. In no_cert mode the limits on presenting are weaker, because a client certificate is not required. An ordinary full-payload AWS SDK request was not turned into an unsigned one by this PoC.

The SigV4 time window allows a replay within 5 minutes; the absence of a replay cache is documented. So Sign/GenerateMac must not be taken as operations that are sure to happen once. A nonce or idempotency mechanism, if the application needs one, must be separate.

The server uses TLS 1.3 and checks the client chain again on the requests. When no_cert is present, the TLS client certificate becomes optional for the whole listener, and the rights are checked by each face. The old generalisation "all requests are protected by mTLS" is no longer true for the current project. Genuine no_cert credentials and allow_from are a separate access boundary; a source IP behind NAT or a proxy is not the identity of the client.

## 8. Secrets, the log and the outside environment

Neither Go heap zeroing nor an mlock/core policy in one unit guarantees the removal of all copies of the plaintext, the private material of the soft backend, the PIN string, the SigV4 secret and the KDF state. In ECIES Z, PRK and the derived key are not zeroed consistently. The work of the HSM protects the extraction of the root if the hardware policy is sound, but not the secrets already returned into the process.

Sign and MAC write a 48-bit prefix of the digest of the message into the audit. The hash of a message is not necessarily public: for a low-entropy dictionary the reader of the audit can test candidates. It is recommended to declare these fields explicitly as metadata of corresponding sensitivity, or to make message correlation opt-in. The audit must not describe them as unconditionally safe only because they are hashed.

The working provisioning configuration, the entropy sources of the SigV4 secrets, the PKCS11 module and firmware and the attributes of the master keys were not presented as separately checked artefacts. A finished hardware crypto review needs an inventory of the roles and fingerprints, confirmation of the RNG and the non-extractability, a ban on a cross-role alias, unplug and recovery, and a check of different card models. The experimental `tools/scard-spike` with AES-CBC/CMAC is not a production backend; its CBC with a zero IV was not wrongly attributed to the service and was not run on a real card.

## Acceptance criteria

1. Any match of a physical public key or fingerprint between incompatible roles is rejected regardless of the label, the CKA_ID, the case, the path or the token alias; for a card that is not available, a pinned inventory and a check when it appears are used.
2. A new ciphertext is cryptographically bound to the canonical logical key id, version and domain; the legacy behaviour is explicitly limited to compatibility.
3. The MAC cache returns a private copy under the mutex; the race PoC becomes green with no race warning and keeps the correct MAC across reload and expiry.
4. SigV4 UNSIGNED-PAYLOAD is rejected; the known SDK clients keep passing the tests.
5. Hardware evidence confirms that the private and public keys match, that CKA_SIGN and CKA_DERIVE are separate, and the quality of the ECDSA nonce generation. Until it exists, the result must not be read as a certification of a cryptographic module.
