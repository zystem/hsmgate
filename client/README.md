# hsmgate Go client

A Go client of the [Transit face](../docs/specs/transit.md) of hsmgate: it seals a short secret with a key that stays on the token of the service, and opens it again. The standard library only: **no dependency** (CI checks that `go list -m all` names this module alone), so importing it adds nothing to your `go.sum`.

```bash
go get github.com/zystem/hsmgate/client@latest
```

It is a module of its own (`client/go.mod`), tagged `client/vX.Y.Z`, apart from the releases of the service (`vX.Y.Z`). The two numbers are unrelated: any version of the client works with any service that has the Transit face.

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
| `(*Client).Close()` | Drops idle connections. |
| `*Error` | An answer that is not 200 (`Status`, `Messages`, `Retryable`); `Status` 0 means the call did not get an answer. |
| `Transient(err) bool` | True when waiting can cure the error (the service is locked, busy, down or starting). |

The client is safe for use by several goroutines.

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
