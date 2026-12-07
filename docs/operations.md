# Operations: unlock, rotation, a spare card, a lost card

The card side (initialising the card, DKEK shares, making and backing up the key) is in CiNim's `docs/hardware-key.md` sections 2-5; this page is about the service.

## Certificates without openssl: `hsmgate ca`

The service needs a server certificate and, for each calling program, a client certificate from one authority (mutual TLS). `hsmgate ca` is a small authority built into the program (the Go standard library, ECDSA P-256 with SHA-256, no other tool and no new dependency).

### In one command

Put the paths of the files in `tls:` of `hsmgate.yaml` (and the address in `listen:`), then:

```bash
hsmgate ca setup -config /etc/hsmgate/hsmgate.yaml -client demo
```

It makes the authority (in `ca/` next to the configuration), the server certificate **at the paths `tls:` names**, the authority's certificate as `tls.client_ca`, and a client certificate `demo` in `clients/` next to the configuration (`demo.pem`, `demo.key`, `ca.pem`: what the client needs). Nothing else is to be given:

- the **names** of the server certificate come from `listen:` (an address there is the one address; `0.0.0.0` or `:8443` means every address of the interfaces) and the host name, plus `127.0.0.1` and `localhost`; the command prints what it guessed (`-ip` and `-dns` say otherwise);
- the **owner** of the key file is the user `hsmgate` when the command runs as root and that user exists (`-owner` says otherwise);
- the **client** is named by `-client` (several: `-client a,b`); without it, only the server side is made, and the command shows how to add a client later.

It prints the `identity:` lines for the client (`cn` and `sha256`) to put under `clients:`; then start or restart the service. It overwrites nothing and stops before it makes anything if a file exists.

### Step by step

```bash
hsmgate ca init   -dir /root/hsmgate-ca                          # the authority: ca.key (PRIVATE, 0600) and ca.pem
hsmgate ca server -dir /root/hsmgate-ca -config /etc/hsmgate/hsmgate.yaml    # names guessed, files where tls: says
hsmgate ca server -dir /root/hsmgate-ca -out /etc/hsmgate -ip 192.0.2.10 -dns hsmgate.example -owner hsmgate   # or everything given
hsmgate ca client -dir /root/hsmgate-ca -out ./demo -cn demo     # demo.pem, demo.key, ca.pem (-config: into clients/ next to it)
hsmgate ca list   -dir /root/hsmgate-ca                          # what was issued, with the sha256 of each certificate
```

Certificates last 365 days by default (`-days`), never longer than the authority (10 years); keys are written with mode 0400 and nothing is overwritten.

### Where the key of the authority lives

The authority's key signs every certificate, so who holds it can make a client that the service accepts. `-mode` on `init` (or `setup`) chooses how it is kept:

| `-mode` | The key | What is in the directory | After `init` |
|---|---|---|---|
| `file` (default) | a file, `ca.key` (0600) | **a secret**: keep it off the service host, back it up like a key | nothing else needed |
| `sealed` | made in memory, written only **sealed** to the public key of an ECDH key of the token (`ca.key.sealed`, the `ecies2` format) | no secret: the sealed file opens only with that token | each `server` or `client` command needs the token and its PIN: the token opens the key for the time of one command |
| `token` | a **signing key of the token** (`-label` names it); the token makes the signatures | no secret, and no key at all: it never leaves the token | each `server` or `client` command needs the token and its PIN |

The `ca.key` of mode `file` is read in either of two forms: PKCS#8 (`BEGIN PRIVATE KEY`, what `hsmgate ca init` writes) or SEC1 (`BEGIN EC PRIVATE KEY`, what `openssl ecparam -genkey` writes), so an authority made with OpenSSL can be used with `ca client` and `ca server` as it is. The curve must be P-256; another curve or another kind of key is refused with a message that says so. (Releases up to 0.9.1 read only PKCS#8.)

With `-mode sealed` or `token` the command needs the token: `-config` names the configuration, `-token` the token in it (the first time; it is recorded in `ca.json` and found again by itself), `-label` the key of the token. The PIN is read from the terminal without echo (or from standard input with `-pin-stdin`; never an argument), tried once, and the command logs out when it ends.

**Sealed to the token** (no new key on the card: the ECDH key that already serves the service, here the label `master`):

```bash
# hsmgate.yaml:  tokens: [{name: card, type: pkcs11, module: /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so, token_label: mytoken, keys: {master: "01"}}]
hsmgate ca setup -config /etc/hsmgate/hsmgate.yaml -client demo -mode sealed -token card -label master      # asks for the PIN
hsmgate ca client -dir /etc/hsmgate/ca -config /etc/hsmgate/hsmgate.yaml -cn another                        # later: the PIN again
```

Sealing the authority's key needs no PIN (only the public key of the token); every later issue does, because the token must open the key. The sealed file is bound to its purpose and opens only with its own context, so sealing to the master key is safe, though a key of its own is tidier.

**On the token** (a signing key on the card, once; the best protection: no key outside the card at any time):

```bash
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so --login --keypairgen --key-type EC:prime256v1 --id 02 --label ca-sign --usage-sign
# hsmgate.yaml:  tokens: [{name: card, ..., keys: {master: "01", ca-sign: "02"}}]
hsmgate ca setup -config /etc/hsmgate/hsmgate.yaml -client demo -mode token -token card -label ca-sign      # asks for the PIN
```

The mode `token` needs a key that is only for signing (a key is used for signing or for ECDH, never both). With a card-bound authority nothing has to be stored safely except the card itself, and a stolen directory gives nobody a certificate. The card allows a few wrong PINs: the service and the command each log in on their own.

### What it does not do

There is no revocation list: to refuse a client, remove it from the configuration and reload (SIGHUP: effective at the next request); to replace a server certificate, issue a new one and restart. With the mode `file` keep `ca.key` off the service host (make the certificates elsewhere and copy the files) and back it up like a key. A deployment with its own PKI (a company CA, cert-manager, step-ca, Vault PKI) does not need this command.

## Start, unlock, reload

- `hsmgate check -config hsmgate.yaml` loads the configuration, opens the tokens and prints every key version with its holders, their state and the fingerprint of the public key (no PIN needed). A `pin_file` is read to see that it can be, and **not sent**: a card shows `locked` there, and a wrong PIN in the file costs no try of the card (it did up to 0.12.0). Compare the fingerprints with the ones you wrote down when the key was made.
- A token starts `locked` unless `pin_file` is set (one try). If the card is not there at start, the PIN waits: the token is looked for every 3 seconds and by each call that needs it, and the file is read and tried when the card is first seen (the service says so on standard error). `hsmgate unlock` before that takes its place. A `pin_file` needs `token_serial`. The file must be a regular file owned by the user the service runs as (or root), with no permission for group or others (`0400`). A systemd credential (`LoadCredential=`) does **not** qualify: systemd hands it to the service through an ACL, `stat` shows it as `0440`, and the service refuses it ("must not be readable by group or others", seen with systemd 257). Use `install -o hsmgate -g hsmgate -m 0400 /dev/stdin /etc/hsmgate/pin` and `pin_file: /etc/hsmgate/pin`; the PIN then rests on the machine, so the recommended way remains `hsmgate unlock`. `hsmgate unlock -config hsmgate.yaml -token card` asks for the PIN on the terminal (`-pin-stdin` reads it from standard input) and hands it over the admin socket; it stays in memory only.
  While locked, `encrypt` works (public key only) and `decrypt`/`rewrap` answer 503 `locked` (retryable). A refused PIN is never tried again by the service: the card blocks after 3 wrong tries.
- `kill -HUP <pid>` reloads the configuration, the policy (rate counters are kept), the server certificate and the client CA, and adds or removes keys and versions, without a restart and without a new PIN. A configuration that does not load, names an unknown token or key,
  or has holders with different public keys is refused and nothing changes (the reason is on standard error). The listen address, the admin socket, the audit file and a token's module or slot need a restart.

## Rotating a key

A version is a public key; a rotation adds one.

1. Make the new key pair on the card (same token, another `CKA_ID`) or on a new card; back it up like the first one.
2. Add its label to the token's `keys` and a version to the key in `hsmgate.yaml`: `versions: [{token: card, label: m}, {token: card, label: m2}]`. `hsmgate check` shows both fingerprints.
3. `kill -HUP`. New `encrypt` calls make `vault:v2:` texts; every `vault:v1:` text still opens (the old private key stays on the card).
4. Clients move what they hold with `rewrap` (CiNim: once per organisation's DEK; OpenBao: `bao operator rekey` is not needed, its seal key does not change, rewrap is for texts clients store). Count: the audit shows `rewrap` per client.
5. When no `v1` text is left anywhere (backups of databases count), the old key can be retired. Until then do not delete it.

## A spare card (no DKEK dance on the clients)

The service treats a second card as a **replica** of a key version: the same key restored from the DKEK backup onto the second card (CiNim `hardware-key.md` section 5), configured as another token:

```yaml
tokens:
  - {name: card,  type: pkcs11, module: ..., token_label: cinim, keys: {m: <CKA_ID>}}
  - {name: spare, type: pkcs11, module: ..., token_serial: <serial>, keys: {m: <CKA_ID>}}
keys:
  master: {versions: [{token: card, label: m, replicas: [{token: spare, label: m}]}], aad: ...}
```

`hsmgate check` refuses holders whose public keys differ (a wrong card restored). The first holder is used; the next is tried only when the first cannot answer (locked, removed, busy). A text that is bad is final on the first holder, not retried.
The spare card needs its own PIN entry (`hsmgate unlock -token spare`) and sits where the first one does, or elsewhere in another hsmgate process with the same configuration for that key.

## A lost or broken card

1. `hsmgate` keeps answering from replicas if there are any. Otherwise `decrypt` answers 503 (retryable) and `encrypt` still works, since the public key is cached; nothing new is lost, but nothing old opens.
2. Restore the key onto a new card from the DKEK backup and the shares (they are kept apart from the card and from the PIN). Add it as a token and as a replica (or replace the first holder), `kill -HUP`, `hsmgate unlock`.
3. If there is no backup, texts sealed under that key are lost for good. That is what the backup, and a periodic restore drill on the second card, are for.

## The KMS-JSON face

Enable it with `kmsjson: {enabled: true}` (a restart; a reload refuses to toggle it). Each client that uses it has a `sigv4` credential whose secret file is mode 0600; replace the file and send SIGHUP to rotate the secret. A refusal for a wrong secret and a refusal for a client that does not match the certificate are in the audit log as denied calls. See [specs/kms-json.md](specs/kms-json.md); how clients connect: [guides/kms-json-clients.md](guides/kms-json-clients.md).

Rotating a key of this face is adding a version (as in Transit): `Encrypt`, `GenerateDataKey`, `Sign` and `GenerateMac` use the latest version; `Decrypt` opens any (the blob names the version); `Verify` and `VerifyMac` try the latest and then the earlier versions, so what was made before the rotation still verifies (a client can ask for one version as `name@N`). A key signs, makes MACs or does ECDH, never two of them, and a token key may be used by one such key only. `kmsjson.mac_cache_seconds` keeps derived MAC keys in memory for that time; a reload clears them.

## Metrics

Off unless `metrics: {enabled: true}` (it needs `admin_socket`). Then `GET /metrics` on the **admin socket** (mode 0600, no network port) gives the counters in the text format of Prometheus. Detail `basic` (the default) counts decisions by **face and outcome class** only: `hsmgate_requests_total{face,outcome}` with `outcome` one of `ok`, `denied`, `throttled`, `error`, `invalid`. Detail `full` adds the operation and the result word of the audit log: `hsmgate_requests_total{face,op,result}`. In both: `hsmgate_audit_write_failures_total`, `hsmgate_token_state{token,state}` (1 for the state a token is in: ready, locked or absent), `hsmgate_gate_running` and `hsmgate_gate_waiting` (operations at the tokens and in line for them). With the REST or the gRPC face: `hsmgate_tokens_evicted_total{face,reason}`, a counter of the access tokens that were given up while they were live to make room for a new one; `reason` is `client_limit` (the client held 100 live tokens: usually a client that asks for a token at every call) or `table_full` (the face held 10 000, and another client may have lost one). It counts from the start of the process. A new token for a full table is picked under the lock that every token check takes, by a pass over the clients that hold tokens: measured on 2026-11-28 (`BenchmarkTokensIssueAtFullTable`, an i9-13900HX) 8 µs with 101 clients, 75 µs with 1000 and 1 ms with 10 000 (one token each), against 0.8 µs for an issue and a check when the table is not full. The gauges of the process itself (`hsmgate_go_*`, `hsmgate_process_*`: goroutines, heap, resident memory, open descriptors) are described in [long-running-checks.md](long-running-checks.md). No client, key or address is a label, so a peer cannot make new series; the table is bounded. The result words and how to read the audit log: [audit-log.md](audit-log.md).

Treat the numbers as **sensitive**. The Prometheus project does not call metrics secret, but what is counted here says when secrets are opened (a rise of decrypts), whether someone is probing (refusals), whether the card is locked or absent (a window), and how busy the card is. Vault and MinIO ask for a token to read their metrics by default, and KES lets a scrape in only by a certificate that its policy names. So: keep `basic` unless you need more; scrape from the host (`curl --unix-socket /run/hsmgate/admin.sock http://x/metrics`, or an exporter on the host with its own mutual TLS or token and a network that only the monitoring system reaches), never publish the socket on a network port without authentication, and give access to the dashboards as you would to the audit log. Alert on a token that is not ready, on a growing `hsmgate_gate_waiting`, on any `hsmgate_audit_write_failures_total` a rise of `hsmgate_tokens_evicted_total{reason="table_full"}` and on a rise of `outcome="denied"`.

## Several processes, several tokens

One hsmgate process serves one configuration: several keys, several clients, several tokens (cards in one or more readers), each key version pointing at its holders. Several processes on a host take separate `listen` ports and admin sockets, and one card must not be opened
by two processes at once (the card serves one session at a time and the PIN is tried per login): give a token to one process.

## Running in Docker (one machine or VM with the reader; no Kubernetes)

A card is a physical device: hsmgate runs on a machine (or a VM with the reader passed through) that has it, not on a scheduler that moves pods. `deploy/docker/compose.yaml` is the example; the image is built from the `Dockerfile` in the root.

- **pcscd stays on the host**; its socket `/run/pcscd` is mounted into the container. The image holds the OpenSC module and `libpcsclite1` (OpenSC loads it with `dlopen` and the package only *recommends* it: without it `C_Initialize` fails with `CKR_GENERAL_ERROR`).
- **User**: Debian's pcscd asks polkit (`org.debian.pcsc-lite.access_pcsc`, `access_card`: allowed for a local *active session* only). A container process has no session, so a non-root user gets `SCardEstablishContext failed: 0x8010006a`
  and the token shows `absent`. Verified on a card (2026-10-19): as root in the container (with `--cap-drop ALL`, `--read-only`, `no-new-privileges`) the service reads the key and is healthy; as uid 10001 or 1000 it does not.
  To run as a non-root user, give that user a polkit rule on the host (a user of that uid must exist on the host, so that polkit can name it) and set `user:` in the compose file. **That rule was not tried here.**
  Example for `/etc/polkit-1/rules.d/50-hsmgate.rules`: `polkit.addRule(function(a, s) { if ((a.id == "org.debian.pcsc-lite.access_pcsc" || a.id == "org.debian.pcsc-lite.access_card") && s.user == "hsmgate") return polkit.Result.YES; });`
- **The image** is distroless (glibc, CA certificates, the OpenSC module and its libraries; no shell, no package manager), so `docker compose exec hsmgate hsmgate …` works and `docker compose exec hsmgate sh` does not; to look inside, copy a file out with `docker cp`. It runs as user 10001 by default; the compose file overrides it to root for `pcscd`'s polkit (below).
- **The PIN**: either typed after each start, `docker compose exec hsmgate hsmgate unlock -config /etc/hsmgate/hsmgate.yaml -token card` (recommended: it is never at rest), or read from a file with `pin_file: /run/secrets/hsmgate_pin` and a compose `secrets:` entry (steps in `compose.yaml`).
  The file must be owned by the user the container runs as, mode 0400: **root** with the compose file here (the container runs as root with no capabilities, so a file of the host user is "permission denied" even when it is 0400), or uid 10001 for the image's default user. Mode 0440 is refused as in any other setup. Checked with the v0.7.0 image, `--cap-drop ALL`, a dummy PIN and a token label that does not exist, so no PIN try reached the card: user 1000 and a file of uid 1000 mode 0400 is read; user 0 and a file of uid 1000 gives "permission denied"; mode 0440 gives "must not be readable by group or others". The PIN is tried once at every container start: a wrong one costs a try each time.
- **Reload**: `docker compose kill -s HUP hsmgate`.
- **Health check**: `hsmgate ping` is a TCP connect to the listener (the service does not log it). With `-cert`, `-key` and `-ca` it makes the whole TLS 1.3 handshake and sends no request: give it a certificate of the CA that no client of the policy names, so it has no rights and leaves no audit line (the Helm chart does this). It never touches the token, so a locked token is not a failing container; use `hsmgate check` or the key information (`GET /v1/transit/keys/<name>`, `token_state`) to monitor the token.
- **Limits**: the example sets memory and process limits; `limits.max_concurrent` and `limits.queue_seconds` in the configuration bound how many operations wait for the card.
- **USB passthrough** (`--device /dev/bus/usb` with pcscd inside the container) is possible and was not tried.
