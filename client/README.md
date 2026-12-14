# hsmgate Go client

A Go client of the [Transit face](../docs/specs/transit.md) of hsmgate: it seals a short secret with a key that stays on the token of the service, and opens it again. The standard library only: **no dependency** (CI checks that `go list -m all` names this module alone), so importing it adds nothing to your `go.sum`.

```bash
go get github.com/zystem/hsmgate/client@latest
```

It is a module of its own (`client/go.mod`), tagged `client/vX.Y.Z`, apart from the releases of the service (`vX.Y.Z`). The two numbers are unrelated, with one exception: **a service that requires ALPN** (the releases after 0.12.4, [upgrading.md](../docs/upgrading.md)) refuses a client **before v0.1.1**, which sends no ALPN protocol. Update the client before the service. From v0.1.1 the client offers `http/1.1` and works with every service that has the Transit face.

## Use

```go
c, err := client.New(client.Config{
	URL:      "https://127.0.0.1:8443",
	Key:      "demo-ctx",          // the name of the key in the configuration of the service
	CAFile:   "ca.pem",            // empty: the system's roots
	CertFile: "demo.pem",          // the client certificate: the service answers clients with one only
	KeyFile:  "demo.key",
})
if err != nil { log.Fatal(err) }
defer c.Close()

sealed, err := c.Encrypt(ctx, "demo/a", []byte("my secret"))   // "vault:v1:..."
plain, err := c.Decrypt(ctx, "demo/a", sealed)                  // "my secret"
```

Run against `hsmgate dev` (the key `demo-ctx` takes a context that begins with `demo/`), the calls of the example above (with a third one, a decrypt with another context) printed (run on 2026-12-12):

```text
sealed: vault:v1:ZWN...
opened: my secret <nil>
another context: hsmgate answered 400: invalid ciphertext: cannot be opened with this key | transient: false
```

## Reference

| Name | Meaning |
|---|---|
| `Config.URL` | `https://host:port`. Required. Plain `http` is accepted for a loopback address only. |
| `Config.Key` | The key's name in the service's configuration. Required. |
| `Config.CAFile` | PEM file of the CA that signed the service's certificate. Default: the system's roots. |
| `Config.CertFile`, `Config.KeyFile` | The client certificate and its key (PEM). Required for `https`. |
| `Config.Tries` | How many times a call that waiting can cure is made. Default 4 (`DefaultTries`). |
| `Config.Wait` | Pause before the second try, doubled for each next one; a `Retry-After` of the service (up to 60 s) is respected. Default 1 s. |
| `Config.Timeout` | Time of one call. Default 15 s. |
| `New(Config) (*Client, error)` | Checks the settings and loads the certificate. Calls nothing. |
| `(*Client).Encrypt(ctx, aad, plain) (string, error)` | Seals under the latest version of the key. `aad` is the *context* of the Transit API: it is bound into the ciphertext, and the service checks it against the prefixes the key allows. `plain` must not be empty. |
| `(*Client).Decrypt(ctx, aad, ciphertext) ([]byte, error)` | Opens a ciphertext with the same `aad`. |
| `(*Client).Rewrap(ctx, aad, ciphertext) (string, error)` | Opens a ciphertext inside the service and seals it again under the latest version of the key, with the same `aad`; the plaintext does not leave the service. The operation of a key rotation; the client needs `rewrap` in its grant. |
| `(*Client).KeyInfo(ctx) (KeyInfo, error)` | The state of the key (`GET keys/<name>`), without making the token work: `Name`, `LatestVersion` (the version new ciphertexts get: compare it with the `N` of `vault:vN:` to find those that `Rewrap` should renew), `MinDecryptionVersion`, `TokenState` (`ready`, `locked`, `absent`) and `Fingerprints` (version to the SHA-256 of the public key). Any grant on the key allows it; the service allows 120 a minute for a client and key. |
| `(*Client).Health(ctx) error` | Is the service up (`GET /v1/sys/health`): nil means it answered 200. Made once, no retries, no token touched: for a readiness check. |
| `(*Client).Close()` | Drops idle connections. May be called more than once, and the client is usable after it. |
| `*Error` | An answer that is not 200 (`Status`, `Messages`, `Retryable`); `Status` 0 means the call did not get an answer. |
| `Transient(err) bool` | True when waiting can cure the error (the service is locked, busy, down or starting). |

**Retries.** A call that waiting can cure (no answer, 502, 503, 504, 429, or any answer with the header `X-Hsmgate-Retryable: true`) is made again up to `Tries` times, and **the context of the caller ends the tries** at once. A final answer (400 such as `context not allowed for this key`, 403, 404 and the rest of the 4xx) is never repeated. `Error.Error()` reads `hsmgate answered <status>: <the service's own words>`.

**Certificates are read again.** The client certificate and its key are read again when their files change (checked at each new TLS handshake, by modification time and size), and so is the `CAFile` (checked at most once a second): a renewal by cert-manager or by `hsmgate ca client` is used by the next connection with no restart. A new file that cannot be read or holds no certificate (a replacement half written) leaves the last good one in use. A connection that is already open keeps what it was made with until it is closed (idle ones after 60 seconds).

The client is safe for use by several goroutines and has no global state. One `Config.Key` serves any number of contexts (`aad`); a program that uses several keys makes one client for each.

TLS 1.3 only. No key-exchange group is named, so the hybrid `X25519MLKEM768` that Go offers is agreed when the service takes it; a service with `tls.require_post_quantum` refuses a client that cannot. The certificate signatures are not post-quantum.

## Compatibility

From the first tag the exported names above do not change in a way that breaks a program that compiles against them, within `v0`: a new field or function may come, a name does not go. A break would be a new major version with a new import path (`.../client/v2`). The wire contract is the service's: [transit.md](../docs/specs/transit.md) and [openapi.yaml](../api/openapi.yaml).

## Tests

```bash
cd client && go test -count=1 ./...                        # against a stand-in service made in the test
go build -o /tmp/hsmgate ../cmd/hsmgate                    # the real service, `hsmgate dev`, from this checkout
HSMGATE_BIN=/tmp/hsmgate go test -tags integration -count=1 ./...
```

CI (the job `client`) runs both on every change. The tests with the tag `integration` fail when `HSMGATE_BIN` is not set: a check that cannot run did not pass.
