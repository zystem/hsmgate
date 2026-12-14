# conformance: a black-box suite for the hsmgate contract

A program that **starts a service under test, calls it over the network, and writes what happened as JUnit XML**. It knows nothing of the Go code of hsmgate: it makes its own certificates, keys and configuration, runs `<program> serve -config FILE`, and talks HTTPS (TLS 1.3, client certificates), the admin socket and the audit file. So it can be run against hsmgate and against any other program that claims the same contract (a second implementation, `nim-hsm`, hsmgate written again in Nim, is the reason it exists; it is a separate project).

It is a module of its own (`conformance/go.mod`), with no dependency: the standard library only.

## Run it

```bash
go build -o /tmp/hsmgate ./cmd/hsmgate
cd conformance
go run . -bin /tmp/hsmgate -junit /tmp/conformance.xml
go run . -verify /tmp/conformance.xml
```

The first command prints one line per test and ends with the count:

```text
ok   tls/no-client-certificate-is-refused
ok   transit/roundtrip-fixed-key
...
60 tests, 0 failed; result in /tmp/conformance.xml
```

(Output cut: 60 lines in all, 2026-12-14.) The exit status is 0 only when every test passed; 1 for a failed test; 2 when the suite could not run (the program did not start, a file could not be read).

| Flag | Default | Meaning |
|---|---|---|
| `-bin` | **required** | the program under test. It must accept `serve -config FILE` (runs until `SIGTERM`; reloads on `SIGHUP`), `check -config FILE` (exit status 0 only for a good configuration) and `version` (printed into the result file) |
| `-junit` | `conformance.xml` | where the result goes |
| `-vectors` | `../testdata/vectors/ecies2.json` | the test vectors of the sealed format [ecies2](../docs/specs/ecies2.md) |
| `-verify FILE` | none | starts nothing: reads a result file and exits 0 only if it is well-formed, counts what it holds, has at least one test and no failure |
| `-fips` | off | the program is the FIPS build (`hsmgate-linux-amd64-fips`): the configuration gets `require_fips: true` (the usual binary then refuses to start, so the flag is also a check of the build), the vector in `ecies4` (XChaCha20-Poly1305, not approved) must be refused, and a client that offers X25519 only (not offered in FIPS mode) must fail in the handshake. Without the flag the FIPS binary fails exactly these two tests |
| `-keep` | off | keep the fixture directory (certificates, keys, configuration, `service.log`, `audit.log`) |

**Read the result with a parser, not with `grep`.** A run that stops early leaves a short or missing file and may still exit 0: `-verify` is the check that a consumer (CI, a script) runs after the suite.

## What it checks

| Group | What |
|---|---|
| `tls` | no client certificate, TLS 1.2, a certificate of another CA: the handshake fails; **no ALPN protocol** and an ALPN list with nothing the service speaks are refused, `http/1.1` and `h2` are served (the clients of the suite offer `http/1.1`); a client that offers X25519 only is served (`tls_group` `X25519`), or, with `-fips`, refused in the handshake; with `tls.require_post_quantum` (a second instance) a client with no hybrid exchange is refused and one with `X25519MLKEM768` is accepted and audited as such |
| `transit` | [the Transit API](../docs/specs/transit.md): health, lookup-self, encrypt/decrypt/rewrap, `PUT` and `POST`, fixed and context keys, the words of every error, size limits, deny by default, unsupported paths, key information, request ids, the rate limit with its headers |
| `kmsjson` | [the KMS-JSON face](../docs/specs/kms-json.md), served by a second instance of the program with its own configuration (with that face in use every key needs a private key of its own). SigV4 is signed here from the published scheme. Authentication: unsigned, unknown access key, wrong secret, malformed header, unsigned `host`, clock skew (10 minutes refused, 2 accepted), `UNSIGNED-PAYLOAD`, the certificate and the credential of two clients, a call with no certificate. Operations: `GetPublicKey` (DER, the forms of a key id, the identifier in the answer), `DescribeKey`, `ListKeys`, `ListAliases` (only what the client may use), `DeriveSharedSecret` equal to a local ECDH and every refusal (algorithm, a point off the curve, `Recipient`, `DryRun`, an unknown key looking like an ungranted one), the single usage of a key, `Encrypt`/`Decrypt`/`ReEncrypt` and the encryption context, `Sign`/`Verify` (`RAW` and `DIGEST`, checked with the public key), `GenerateMac`/`VerifyMac`, `CreateKey` unsupported, the audit line, and a client with `no_cert` (a third instance) |
| `vectors` | every valid and invalid text of `testdata/vectors/ecies2.json` through Transit, and the public key and fingerprint of the test key |
| `audit` | a line per decision (ok, refused for context, refused for permission), written before the answer, with client, face, key, operation, result, time, `tls_group`; a second instance whose audit file cannot be written (`/dev/full`) answers 503 `audit log unavailable`, retryable, with no data |
| `admin` | `/status` on the admin socket, `/metrics` absent when off |
| `config` | `check` accepts the fixture and refuses an unknown field, an unknown nested field, two clients with one identity, a context key without `allow`, a duplicate key name |
| `reload` | `SIGHUP` takes a new file whole (a client added), keeps the old one when the new file is bad, and takes the restored file; **rotation**: a second version of a key makes new texts `vault:v2:`, texts of version 1 still open, `rewrap` moves them, key information lists both |

## Where the spec is silent

For some refusals the specification gives the kind but not the exact type. Where the suite asserts a type that the page does not name, it is what hsmgate answers, and a program that differs is a question for the spec, not yet a fault: `ValidationException` for `Decrypt` without the context that a context key needs; for a signature with an unsigned `host`, a date 10 minutes off, or `UNSIGNED-PAYLOAD` the suite asserts only that the call is refused with an error type.

## What it does not check (yet)

Not run: the gRPC and REST faces; the KMS-JSON limits (`ThrottlingException`), locked token (`KeyUnavailableException`), `no_cert` from an address not in `allow_from`, the block after 20 refused signatures, `GenerateRandom`, `GenerateDataKey`, `kmsjson_usage` on a key with two versions, SIGHUP replacing a SigV4 secret; the card (PKCS#11); a locked token; the `limits` (503 `busy`: a software token is too fast to fill the line); the sealed formats `ecies3` and `ecies4` beyond the vectors; the other hybrid TLS groups (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`); audit rotation and `audit.sync`; the `encrypt`/`decrypt` command line. They are the next additions, each with its test. **A pass of this suite is not a claim that a program is conformant**, only that it keeps what is listed above.

Run against the released hsmgate v0.13.0 (2026-12-14, Linux, a software token): all 60 passed with `hsmgate-linux-amd64`, and all 60 with `hsmgate-linux-amd64-fips` and `-fips`; the usual binary with `-fips` does not start (`require_fips`), the FIPS binary without `-fips` fails the two tests above.

## Ports and files

The port is chosen at random below 32768 (20000 to 29999) and checked free before the service starts. The fixture is made in a new directory under the temporary directory and removed at the end unless `-keep` is given; the key files have mode 0400 and the configuration 0600, because the service refuses keys that others can read.
