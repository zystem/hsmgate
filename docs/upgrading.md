# Upgrading

The latest release is supported, and the previous minor release for 30 days ([SECURITY.md](../SECURITY.md)). Upgrade one minor release at a time and read the notes below and in [CHANGELOG.md](../CHANGELOG.md).

General steps: read the notes; run `hsmgate check -config …` with the new binary (it needs no PIN); replace the binary or the image (pin the digest); restart; `hsmgate unlock`; look at the audit log. A configuration that the new version refuses is refused at the start, not at the first request. SIGHUP reloads the configuration without a restart for what a reload may change (not the listener, the admin socket, the audit file, the limits, the enabled faces).

## 0.12.4 to 0.13.0

No setting has to change, but **a client that offers no ALPN protocol is refused**: the handshake fails.

- **What changed.** The service now requires the client to offer at least one ALPN protocol (`http/1.1` or `h2`) in the TLS handshake. Before, a client that offered none was served. A client that offers a list with nothing the service speaks was refused already.
- **Who is affected.** Programs whose TLS library sends no ALPN: the Go client `github.com/zystem/hsmgate/client` **before v0.1.1** (v0.1.1 is tagged and offers `http/1.1`), `hsmgate encrypt`, `decrypt` and `ping` with `-cert` of releases before 0.13.0, `openssl s_client` without `-alpn http/1.1`, and a Go program that builds its own `http.Client` with a `TLSClientConfig` and no `ForceAttemptHTTP2`. **Not affected**, because they offer ALPN: `curl`, OpenBao (`seal "transit"` and `seal "awskms"`, 2.6.1), `vault-kubernetes-kms` 1.4.0, cosign 3.0.2, the AWS SDK v2 for Go 1.49.1 with `AWS_CA_BUNDLE`, the AWS provider 6.75.0 of Terraform and OpenTofu, `aws` CLI 1.45 (botocore), gRPC clients (`h2`) and the Python SDK in `test/kmsjson-boto3` (versions and dates in [guides/kms-json-clients.md](guides/kms-json-clients.md)). **Affected, from the project that owns it (2026-12-14):** the Transit client of CiNim (`std/httpclient` over OpenSSL, no `SSL_CTX_set_alpn_protos`: its ClientHello has no ALPN extension); it must offer `http/1.1` before the service is upgraded. Not checked: SOPS, the Node.js and Java SDKs, the other Nim clients.
- **How to find who is affected before you upgrade.** The audit log does not show it (a refused handshake never reaches the audit); the log of the service (standard error) shows `http: TLS handshake error from <address>: the client offered no ALPN protocol` for each. Run the new binary on a spare listener first, or read the log after the upgrade.
- **How to fix a client.** Update the Go client to v0.1.1 or later. For a Go program with its own transport set `ForceAttemptHTTP2: true` on the `http.Transport`, or `NextProtos: []string{"http/1.1"}` in its `tls.Config`. For `openssl s_client` add `-alpn http/1.1`. Other libraries: set the ALPN list to `http/1.1`.
- **Roll back** by installing the previous release; nothing is written to disk that the old binary cannot read.

## 0.12.3 to 0.12.4

No setting has to change.

- **`GET /v1/sys/health` of the Transit face tells the version of the program** (`"version": "v0.12.4"`) to a client that showed a verified certificate; any other peer still gets the word `hsmgate`. A client that compares the field with a fixed word must not do it with a certificate ([CHANGELOG.md](../CHANGELOG.md), [transit.md](specs/transit.md)).
- The Go client of the Transit face is a module of its own, `github.com/zystem/hsmgate/client`, with its own version ([client/README.md](../client/README.md)); it needs no step here. `golang.org/x/crypto` is 0.60.0 and `google.golang.org/grpc` 1.85.1.

## 0.12.2 to 0.12.3

No setting has to change. The release is built with Go 1.26.12 (binaries) and 1.27.5 (images), which fix GO-2026-7037, GO-2026-7049, GO-2026-7051 and GO-2026-7052 in the standard library (and GO-2026-7038 and GO-2026-7039 in the images); update ([CHANGELOG.md](../CHANGELOG.md)). A package does not restart the service: restart it yourself.

## 0.12.1 to 0.12.2

No setting has to change.

- **An audit line has a time limit**, the new setting `audit.write_timeout_seconds` (default 10, [configuration.md](configuration.md)). A call whose line is not written within it is refused with 503 `audit log unavailable` instead of hanging; this is what happens when the reader of standard output stops reading or the disk does not answer. With `audit.sync` on a slow disk, check that the slowest `fsync` stays well under the limit, or raise it. A line that is written late is told on standard error, and it may say `ok` for a call that got 503 ([audit-log.md](audit-log.md)).

## 0.12.0 to 0.12.1

No setting changes.

- **`hsmgate check` shows a card with a `pin_file` as `locked`**: it reads the file and no longer sends the PIN (a wrong one cost a try of the card). A script that took `state=ready` from `check` as the sign of a good PIN must ask the running service instead, on its admin socket: `curl -s --unix-socket /run/hsmgate/admin.sock http://localhost/status` prints `{"card":"ready","soft":"ready"}` (run on 2026-12-08 on 0.12.0). A file that cannot be read is a warning on standard error.

## 0.11.0 to 0.12.0

No setting has to change; `hsmgate check` with the new binary tells whether your file still loads.

- **A new field in every audit line of a call, `tls_group`** (the key exchange of the connection, for example `X25519MLKEM768`; absent without TLS). A reader of the log that refuses unknown fields must learn it first ([audit-log.md](audit-log.md)). The field stands before `result`, so a pattern that expects `"op":"x","result":"ok"` side by side no longer matches: read the lines as JSON.
- **New setting `tls.require_post_quantum`** (default `false`, reload for new connections). Do not turn it on before the audit shows that every client agrees on a hybrid group: look for lines whose `tls_group` has no `MLKEM` ([configuration.md](configuration.md)). Clients with OpenSSL 3.0 (and curl 8.5) offer none and are refused.

## 0.10.2 to 0.11.0

- **A reload refuses a change of `pin_file`** of a token that stays (it was accepted and did nothing): restart.
- **No PIN is sent by itself when several tokens match.** If more than one card or PIN slot matches `token_label` or `token_serial`, a `pin_file` is not used and a lost session is not logged in again; set `token_serial` or the full label. Before, the first one got the PIN.
- **A bare module name** (`opensc-pkcs11.so`) is refused when another token names another module: write full paths.
- **Breaking: `pin_file` needs `token_serial`.** A configuration with a `pin_file` and no serial is refused: the service does not start. Before upgrading, read the serial (`pkcs11-tool --module MODULE -L`, "serial num") and add `token_serial: "…"` to the token (quotes: a serial of digits must stay a string); `hsmgate check` with the new binary says if it is missing. `hsmgate-setup` has the flag `-token-serial` and writes no `pin_file` without it.

## 0.10.1 to 0.10.2

- Nothing to set.
- `hsmgate unlock` now ends with the status 0 when it unlocked the token (it was 1). A script that expected 1, or ignored the status, should be looked at.
- A restart of `pcscd` no longer needs a restart of hsmgate. A token that was `locked` while `pcscd` was restarted needs `hsmgate unlock` twice ([troubleshooting.md](troubleshooting.md)).

## 0.10.0 to 0.10.1

- **The audit file under systemd was created with mode 0600**, not the documented 0640 (the unit has `UMask=0077`). New files now get 0640, readable by the group `hsmgate`. A file that exists keeps its mode, also after it is rotated: `sudo chmod 0640 /var/log/hsmgate/audit.log*` if a shipper must read it. If nothing but the service should read the log, take the other members out of that group.
- Nothing to set. A reload that changes the values of `kmsgrpc.token_audiences` or `kmsrest.audiences` now ends the access tokens given before (`credential_changed`): the client has to ask for a new one, and not every library does that at once ([troubleshooting.md](troubleshooting.md)).

## 0.9.4 to 0.10.0

- **A REST client assertion must carry `sub` equal to the client id** (and `iss` as before). The official Azure client libraries write both; a hand-made assertion without `sub` is now refused (`bad_subject` in the audit line). A gRPC JWT whose `sub` is another account than its `iss` is refused too; a JWT with no `sub` still passes.
- **Breaking: a client that signs JWTs now needs audiences.** With a `jwt` client both `kmsgrpc.token_audiences` and `kmsgrpc.bearer_audiences` must be set, with a client that has `oauth.public_key_file` `kmsrest.audiences` ([configuration.md](configuration.md)); otherwise the service does not start (and a reload is refused). Give each gateway and environment its own values. To keep the old behaviour set `allow_any_audience: true` on the face (dangerous, warned about at start). A configuration with client secrets or AWS signatures only needs nothing. Find the values your clients write before you set a list: look at the `aud` of a token they send (`cut -d. -f2 | base64 -d`). The Go client library for the gRPC face writes no `aud` for its default bearer, only a `scope`; give it `option.WithAudiences(...)` first, or a list of bearer audiences refuses it.
- **An access token now lasts ten minutes, not an hour** (both faces that give one; `expires_in` says so). A client asks for tokens about every five minutes. Nothing to set. The reason: the tokens live in memory, so a restart or an upgrade of the service ends them, and the official Azure Go library (`azidentity`, client secret) then goes on sending its dead token, getting 401, until the token has less than five minutes left ([troubleshooting.md](troubleshooting.md)). With an hour that was up to 55 minutes; now it is five at most. This upgrade is itself such a restart: a client that holds a token of the old version may be refused for up to 55 minutes; restart it, or let it make a new client object.
- **An access token ends when its credential is replaced** (a new secret or key, or another client behind the same id): the client gets 401 (REST) or `UNAUTHENTICATED` (gRPC) at its next call and has to ask for a new token. Not every library does that by itself (the next point). Tokens survive a reload that changes nothing, as before. For an emergency revoke: replace the secret or key and reload (SIGHUP); the tokens given before are dead from that moment.
- **A client of the REST face that proves itself with a certificate now works with the official Azure Go library.** The library signs the assertion with PS256 and writes `nbf` and no `iat`; the face refused both (found on 2026-11-21 with a test against the library), and now takes PS256 (as RFC 7518 section 3.5 says: SHA-256, a salt as long as the hash) and `nbf` in place of `iat`. The gRPC face still takes RS256 only; both faces take `nbf` where there is no `iat`. A client secret is not affected. Other Azure libraries (Python, Java, .NET) were not tried; they use the same assertion in the same way, but that is not checked.

## 0.9.3 to 0.9.4

- Nothing to do in the configuration or the formats. A package replaces the files in `/usr/bin` and does not restart the service; restart it yourself.
- The deb and the rpm now install a polkit rule for the account `hsmgate` (`/usr/share/polkit-1/rules.d/50-hsmgate.rules`). If the service uses a card and `pcscd` refused it ("no matching token in the reader"), the upgrade fixes that; restart `pcscd` or the machine if the rule is not picked up. The rpm also carries an optional SELinux module: [selinux.md](selinux.md). Not run: the upgrade of an installed rpm with the module already loaded.

## 0.9.2 to 0.9.3

- Nothing to do in the configuration or the formats. A package replaces the files in `/usr/bin` and does not restart the service. 0.9.2 had two faults in the directories (`hsmgate-setup -auto` gave `/etc/hsmgate` to the service account, and the unit made `/var/log/hsmgate` 0755; `rpm -V hsmgate` showed both): **`dnf upgrade` to 0.9.3 puts both right by itself** (tried on AlmaLinux 10, 2026-11-19; the service is restarted by you, and the new unit keeps the mode). For a deb that was not tried: if `dpkg -V hsmgate` shows a difference, `sudo chown root:hsmgate /etc/hsmgate` and `sudo chmod 0750 /var/log/hsmgate` do it by hand.

## 0.9.1 to 0.9.2

- Nothing to do. `hsmgate ca` now also reads an authority key in the SEC1 form (`BEGIN EC PRIVATE KEY`), and `hsmgate-setup` no longer shows an untouched file as "unsaved". A package replaces the files in `/usr/bin` and does not restart the service.

## 0.8 to 0.9 (0.9.1, 0.9.2, 0.9.3)

- Nothing in the configuration or the formats changed: `hsmgate check -config …` with the new binary is enough to know.
- New and optional: the terminal tool `hsmgate-setup` and the packages (deb, rpm, AppImage), [installing-packages.md](installing-packages.md). A package puts the program in `/usr/bin` and its unit in `/usr/lib/systemd/system`, never restarts the service and never touches `/etc/hsmgate` or the keys. A binary you placed in `/usr/local/bin` and a unit of your own in `/etc/systemd/system` come first and keep working: check `command -v hsmgate` and `systemctl cat hsmgate` after installing one. Not run: an upgrade from 0.8.0 by a package (0.9.1 is the first release that has one; 0.9.0 was never released).
- The image has a fixed `libssl3` (CVE-2026-84782); no action.

## 0.7 to 0.8

- **Helm chart: the audit file is not written by default.** `audit.file` is `false`: the audit goes to the output of the container (`kubectl logs deploy/<release>-hsmgate`). A cluster that reads `/var/log/hsmgate/audit.log` (a collector, `audit.persistence`) sets `audit.file=true`. The service and its configuration are not changed by this.
- With `audit.file=true` the chart rotates the file itself (`audit.maxSizeMB` 25, `audit.maxFiles` 5) and refuses a pair that does not fit the 256 MiB `emptyDir`. `audit.maxSizeMB=0` is the old behaviour (no limit).
- New settings of the service, all optional, off by default: `audit.stdout`, `audit.max_size_mb`, `audit.max_files`. SIGHUP now also opens the audit file again, so `logrotate` with a rename works.
- The chart runs `hsmgate ping` with a TLS handshake as its probe (`probe.tls`): use the image of the same release (0.8.0); with an older image set `probe.tls=false`.
- New and optional in the chart: `fluentbit.enabled`, `extraContainers`, `extraVolumes`.
- The service no longer logs `http: TLS handshake error ... EOF` for a bare TCP connect.

## 0.3 to 0.4

- **`ecies1` is gone.** The service seals and opens `ecies2` only. Texts sealed by 0.3 or earlier in the old format (`ecies1.…`) are **not** read any more: with 0.3.x, `rewrap` them (Transit `rewrap`) so that they become `ecies2`, and only then upgrade. 0.3.0 and later already write `ecies2`; only data written before that is affected.
- The option `seal_format` is removed: delete it from the configuration (an unknown option is refused at the start).
- `require_fips` only checks that the Go cryptographic module is in FIPS 140-3 mode.
- Ciphertexts are shorter: 441 characters for a 32-byte data key in Transit form (473 before); the largest plaintext that keeps a Kubernetes KMS v2 ciphertext under 1 kB is 250 bytes.

## 0.2 to 0.3

- New optional faces (`kmsgrpc`, `kmsrest`) and `seal_format` (default `ecies2`). A service that wrote `ecies2` cannot be rolled back to 0.2 and keep those texts readable.
- CI and releases moved to GitHub Actions: releases are signed ([verifying-releases.md](verifying-releases.md)); the image is at `ghcr.io/zystem/hsmgate`.

## 0.1 to 0.2

- The KMS-JSON face (optional) and its credentials; the image is distroless (no shell: use `docker cp`, not `exec sh`).
- Keys exposed on a face may not share a private key; ciphertext blobs of that face carry the key name and version (`HGK2`).
