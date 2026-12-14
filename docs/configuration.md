# Configuration reference

The configuration is one YAML file (`hsmgate.yaml`, `-config` on every command). It is checked as a whole when it loads: **an unknown field is an error** (a misspelt policy line is never silently ignored), as is anything ambiguous (a duplicate name, two clients with one identity, a limit that would read as "none" by accident). `hsmgate check -config hsmgate.yaml` runs the same check and starts nothing.

The smallest working file is the one `hsmgate dev -dir DIR` writes (`DIR/hsmgate.yaml`); a larger one for a card is [deploy/hsmgate.example.yaml](../deploy/hsmgate.example.yaml). This page lists every setting, what happens when it is left out, and whether a change needs a restart or a reload (`kill -HUP`, [operations.md](operations.md)).

**Reload or restart.** A reload (SIGHUP) takes a new file as a whole or not at all (a refused file leaves the old one running). It changes the tokens' keys, the keys, the clients, the policy and the certificates. These need a **restart**: `listen`, `admin_socket`, `audit.file`, `audit.stdout`, `audit.max_size_mb`, `audit.max_files`, `audit.sync`, `audit.write_timeout_seconds`, `limits`, `transit.mount`, `debug.pprof`, `metrics.enabled` and `metrics.detail`, `kmsjson.enabled`, `kmsgrpc.enabled` and `kmsgrpc.token_path`, `kmsrest.enabled` and `kmsrest.tenant`, and the module or slot of a `pkcs11` token. A reload that changes one of these is **refused** with a word about the restart (it is never accepted and then not applied).

## The service

| Setting | Default | Meaning |
|---|---|---|
| `listen` | **none: set it** (empty means a random port on every interface) | `host:port` to listen on, for example `0.0.0.0:8443`, or `127.0.0.1:8443` for the same machine only |
| `tls.cert`, `tls.key` | **required** | the certificate of the service and its key (TLS 1.3 is the only version offered; **a client must offer an ALPN protocol**, `http/1.1` or `h2`, or the handshake fails: [upgrading.md](upgrading.md)). The names a client connects to must be in the certificate |
| `tls.client_ca` | **required** | the CA that signed the certificates of the clients: only those get past the handshake. `hsmgate ca setup` makes all three |
| `tls.require_post_quantum` | `false` | agree only to the hybrid key exchanges `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`: **a client without ML-KEM can then not connect at all** (OpenSSL before 3.5, and with it `curl` built on it; see below). A reload applies it to new connections: connections already open keep their key exchange until they close (restart to end them). Refused together with `insecure_loopback_client` |
| `admin_socket` | none: no admin door | a unix socket (mode 0600, a short path: unix sockets allow about 108 bytes) for `hsmgate unlock` and `/status`. Needed for `metrics` and `debug.pprof` |
| `audit.file` | none: **the audit goes to standard output** (the journal, under systemd) | the audit log, one JSON line per call (a file is opened for append, mode 0640). A call is answered only after its line is written: if the log cannot be written the service answers 503 ([troubleshooting.md](troubleshooting.md), "audit log unavailable") |
| `transit.mount` | `transit` | the mount in the paths of the Transit API: `/v1/<mount>/encrypt/<key>` |
| `seal_suite` | `ecies2` (HKDF-SHA-256, AES-256-GCM) | what new ciphertexts are written with: `ecies2`, `ecies3` (SHA-512), `ecies4` (XChaCha20-Poly1305; not FIPS-approved). Every suite is always read, so a change leaves what exists openable ([key-management.md](key-management.md)) |
| `require_fips` | `false` | refuse to start unless the Go crypto module runs in FIPS 140-3 mode ([compliance.md](compliance.md)); it says nothing about the token |
| `insecure_loopback_client` | none | plain HTTP on a loopback address as this client: **tests only** (then `tls` is not needed) |

**Before you set `tls.require_post_quantum`:** read the `tls_group` of the audit lines ([audit-log.md](audit-log.md)) for long enough to have seen every client, and move the classical ones to a TLS library with ML-KEM. Without the setting hsmgate takes the hybrid exchange when the client offers it and a classical one otherwise. The setting protects what goes over the connection against being recorded now and read later. It does **not** change the certificates: the CA, the service and the clients still sign with ECDSA P-256. Do not combine it with `GODEBUG=tlsmlkem=0`, which switches the hybrid exchanges off and leaves nothing to agree to. In the Helm chart: `config.extra.tls.require_post_quantum: true`, with an image of 0.12.0 or later.

**What was run** (2026-12-07, the deb of the release 0.12.0 on a Debian 13 development host with a SmartCard-HSM, OpenSSL 3.5.7): before the setting, the audit showed `tls_group` `X25519MLKEM768` for its regular Transit client (a program on OpenSSL 3.5.7 that decrypts with a key on the card). The setting was added and applied with `systemctl reload`; then `openssl s_client -groups X25519` was refused (`handshake failure`), `-groups X25519MLKEM768` agreed on the hybrid group, and the next call of the regular client was answered (`result` `ok`, the same `tls_group`). Not run: a client on OpenSSL 3.0 against that host (refused when tried with `hsmgate dev` on 2026-12-05), clients of the other faces, the Helm chart with the setting.

### Limits (restart)

| Setting | Default | Meaning |
|---|---|---|
| `limits.max_concurrent` | 8 (0 to 1024) | operations that may run or wait for the token at once (a card serves one at a time) |
| `limits.queue_seconds` | 2 (0 to 60; 0 means the default) | how long one waits for its turn before it gets 503 `busy` |
| `limits.max_connections` | 128 (0 to 65535) | connections open at once; the next waits in the backlog |

### Observability (off unless turned on; both need `admin_socket`)

| Setting | Default | Meaning |
|---|---|---|
| `metrics.enabled` | `false` | `GET /metrics` on the admin socket, Prometheus text format. What is counted tells when secrets are used: treat it as sensitive |
| `audit.stdout` | `false` | with `audit.file`, also write every audit line to standard output (for a log collector that reads the container's output). Without a file the audit is on standard output anyway. If either write fails the call is answered 503 as for any audit failure. Needs a restart |
| `audit.max_size_mb` | `0`: no limit, the file grows and is never rotated by the service | rotate the audit file when a line would pass this size (MiB): `audit.log` becomes `audit.log.1`, `.1` becomes `.2`, and so on; the oldest beyond `audit.max_files` is deleted. Needs `audit.file`. **Without it a full disk stops the service** (503). Needs a restart |
| `audit.sync` | `false`: the line is in the cache of the kernel when the call is answered | write every audit line to the disk (`fsync`, and the directory after a rotation) before the call is answered, so that a line that was answered for survives a **power loss**; without it a crash of the process loses nothing, but a power loss or a kernel panic loses the lines of the last seconds. Needs `audit.file`. A failed `fsync` fails the call like a failed write (503 `audit log unavailable`). It costs an `fsync` for every call, one at a time, so the disk limits the calls a second (about 90 on a disk with an `fsync` of 11 ms): [audit-log.md](audit-log.md), "What the log promises". Needs a restart |
| `audit.write_timeout_seconds` | `0`, which means **10** | how long one audit line may take to be written (to the file and to standard output) before its call is refused with 503 `audit log unavailable`. It bounds a reader of standard output that stopped reading and a disk that does not answer: the calls then fail instead of hanging. While a line is stuck the next calls are refused at once; when it is written (late, said on standard error) the service answers again. 1 to 600; a value too small for the disk refuses calls that would have succeeded (with `audit.sync`, allow for the slowest `fsync`). There is no "no limit". Needs a restart |
| `audit.max_files` | `5` when `max_size_mb` is set | how many older files are kept (`audit.log.1` is the newest). Needs `audit.file`. Needs a restart |
| `metrics.detail` | `basic` | `basic`: decisions by face and outcome class; `full`: also the operation and the result word of the audit line |
| `debug.pprof` | `false` | the profiles of the process (CPU, heap, goroutines) on the admin socket. A heap profile may hold secrets: for the operator who holds the socket |

## Tokens

`tokens` is a list. A **token** is where private keys live.

| Setting | Default | Meaning |
|---|---|---|
| `name` | required | the name the keys refer to |
| `type` | required: `soft` or `pkcs11` | `soft`: private keys in files (tests, development, pilots: whoever reads the file has the key). `pkcs11`: a card or an HSM through a PKCS#11 module |
| `keys` | required | `label: value`. `soft`: the **file** with the private key, 64 hexadecimal digits (a P-256 key; owned by the user of the service, no permission for group or others: 0400). `pkcs11`: the **CKA_ID** of the key pair, in hex |
| `module` | `pkcs11`: required | the PKCS#11 library, for example `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so`. Give the full path: a bare name is accepted only when no token names another module |
| `token_label` or `token_serial` | `pkcs11`: one of them; **`token_serial` is required with `pin_file`** | which token of the module (`pkcs11-tool --module … -L` shows both). `token_serial` is the surer one: a label also matches `label (…)`, and another card can carry the same label. When several tokens match, the first is used for public keys and **no PIN is sent by itself** (a `pin_file`, or the PIN kept for a lost session): an operator must `hsmgate unlock` |
| `pin_file` | none: the token starts **locked** until `hsmgate unlock` | a file with the PIN, tried **once**: at start, or, if the card is not there then, when it is first seen (looked for every 3 seconds and by each call that needs it); the file is read at that moment. The card blocks after 3 wrong tries, and every start of the service tries it again. **Needs `token_serial`** (otherwise the service does not start): the PIN is not sent to whatever card carries a label. A serial is not proof of the device. Changing, adding or removing it needs a **restart**. Owned by the user of the service, mode 0400 ([operations.md](operations.md)) |

## Keys

`keys` is a map: the name a client asks for. A key has versions; a rotation adds one, and old ciphertexts still open.

| Setting | Default | Meaning |
|---|---|---|
| `versions` | required | a list; the last is the latest. Each: `token`, `label` (a key of that token), optional `replicas` (other tokens that hold the same key, tried in order when the first cannot answer; the public keys must be equal) and optional `fingerprint` (pins the public key, as `hsmgate check` prints it) |
| `aad.mode` | required: `fixed` or `context` | `fixed`: no context is accepted, the key has a constant one (what OpenBao's seal and etcd encryption need: they send none). `context`: the client sends a context, bound into the ciphertext, required to open it |
| `aad.fixed` | `openbao/seal/v1\|<key name>` | the constant of a `fixed` key |
| `aad.allow` | `context` mode: required, not empty | the prefixes a context must begin with (`["k8s/"]`). An empty prefix is refused |
| `max_bytes` | 8192 (up to 1 MiB) | the largest value; this service seals short secrets |
| `mac_hash` | `sha256` | the hash of the HMAC of a MAC key: `sha256`, `sha384`, `sha512` |
| `kmsjson`, `kmsgrpc`, `kmsrest` | `false` | expose the key on the KMS-JSON, gRPC or REST face (they need those faces enabled) |
| `kmsjson_usage` | `key_agreement` | what the key does on those faces: `key_agreement`, `encrypt_decrypt`, `sign_verify` or `generate_verify_mac`. One key has one usage |

## Clients

`clients` is a list. A **client** is whoever connects with a certificate of the CA of the service.

| Setting | Default | Meaning |
|---|---|---|
| `name` | required | shown in the audit log |
| `identity` | required | how the certificate is recognised; any one that is set must match: `uri` (a URI name in the certificate, for example a SPIFFE id: preferred), `sha256` (the hash of the certificate, 64 hex digits), `cn` (the common name: the last resort, as the CN is whatever the CA put there) |
| `keys.<name>.ops` | required | what the client may do with the key: `encrypt`, `decrypt`, `rewrap` (Transit); `derive`, `sign`, `verify`, `generate_mac`, `verify_mac` (the other faces) |
| `keys.<name>.per_minute`, `per_day` | **0: no limit** | calls allowed per minute and per day for this client and key |
| `keys.<name>.contexts` | none: the key's own `allow` only | narrows a `context` key for this client: a context must begin with one of these (this is how one namespace's certificate is kept to its own contexts) |
| `sigv4`, `jwt`, `oauth` | none | the credentials of the KMS-JSON, gRPC and REST faces ([specs](specs/README.md)); each may also let a client call without a certificate (`no_cert`) from listed addresses (`allow_from`) |

### Credentials of the other faces (inside a client)

Clients of the KMS-JSON, gRPC and REST faces also prove who they are with a credential, on top of the certificate (or instead of it, with `no_cert`).

| Setting | Meaning |
|---|---|
| `sigv4.access_key_id`, `sigv4.secret_file` | the access key and the file with its secret (32 bytes or more, no permission for group or others) that the client signs requests with (KMS-JSON) |
| `jwt.issuer`, `jwt.public_key_file` | the service account (`client_email`) and its public key or certificate, RSA 2048 bits or more (gRPC) |
| `oauth.client_id`, `oauth.secret_file` or `oauth.public_key_file` | the application id and exactly one of: a secret file (32 bytes or more) or the public key of its certificate, RSA 2048 bits or more (REST) |
| `allow_from`, `no_cert` (each of the three) | the addresses or CIDR blocks the credential may be used from (the TCP peer, never a header); `no_cert: true` lets the client call without a certificate, only from listed addresses and only for keys on its own face. Then the secret is the only proof: give such a client keys of its own and `per_minute` limits |

A client that is not in the list gets 403, whatever its certificate says. A client gets nothing it is not given: no key, no operation, no context beyond what is written here.

## The other faces (restart to turn on)

| Setting | Default | Meaning |
|---|---|---|
| `kmsjson.enabled` | `false` | the KMS-JSON face on the same listener ([kms-json.md](specs/kms-json.md)) |
| `kmsjson.region` | `local` | the region string of the credential scope that clients sign with |
| `kmsjson.mac_cache_seconds` | 0 (0 to 3600) | how long a MAC key derived on the token stays in memory; 0 means one ECDH on the token per MAC. The key is wiped when the time is up, by the service itself (not when it is next asked for), and a reload wipes all of them; a request that began before a reload cannot put its key back into the cache |
| `kmsjson.audit_message_prefix` | `false` | write the first 6 bytes of the hash of the message into the audit line |
| `kmsgrpc.enabled` | `false` | the gRPC face ([kms-grpc.md](specs/kms-grpc.md)) |
| `kmsgrpc.project`, `location`, `key_ring` | `hsmgate`, `global`, `main` | make the resource names `projects/P/locations/L/keyRings/R/cryptoKeys/KEY` |
| `kmsgrpc.token_path` | `/oauth2/token` | where clients ask for a bearer token |
| `kmsgrpc.token_audiences` | empty; **required** when a client has a `jwt` credential (else the service does not start) | the values of `aud` that the JWT assertion of a token exchange may carry: the token endpoint as the client library knows it (the `token_uri` of the service account file, for example `https://kms.example.org/oauth2/token`). Exact match, at most 20 values. A JWT that names none of them is refused (`bad_audience`). Applies at a reload, and a reload that changes the values ends the access tokens given before (`credential_changed`) |
| `kmsgrpc.bearer_audiences` | empty; **required** when a client has a `jwt` credential (else the service does not start) | the same for a JWT that the client signs and sends itself as the bearer (the service the library names, set with the library's audience option). The Go client library writes a `scope` and **no** `aud` unless its audience option is given, so a client that does not set it is refused once this list is set. Applies at a reload |
| `kmsrest.audiences` | empty; **required** when a client has `oauth.public_key_file` (a client secret has no `aud`) | the values of `aud` that a client assertion may carry: the token endpoint (RFC 7523 section 3), for example `https://kms.example.org/hsmgate/oauth2/v2.0/token`. Exact match. Applies at a reload, and a reload that changes the values ends the access tokens of the clients with a key (`credential_changed`) |
| `kmsgrpc.allow_any_audience` | `false` | **dangerous.** Lets the two lists above be empty; an empty list means `aud` is **not checked**, so a JWT signed for another service that trusts the same key is taken here. A list that is set is still checked. For clients that write no `aud` and cannot be told to. The service warns at start, at `check` and at a reload |
| `kmsrest.allow_any_audience` | `false` | **dangerous.** The same for `kmsrest.audiences` |
| `kmsrest.enabled` | `false` | the REST face ([kms-rest.md](specs/kms-rest.md)) |
| `kmsrest.tenant` | `hsmgate` | the directory identifier in the token path |

## Common mistakes

- **No `per_minute`** means no limit, not a default one. Give a client a limit that fits what it does.
- **A `context` key with no `allow`** is refused; a client with `contexts:` on a `fixed` key is refused too (there is nothing to narrow).
- **A key on the other faces has one usage**, and a `sign_verify` or `generate_verify_mac` key needs a token label that no other key uses: the right to derive would open anything sealed to the key.
- **`identity: {cn: ...}`** trusts the CA to give each name to one holder only; with a CA of your own that is easy to keep, with a shared one use `uri` or `sha256`.
