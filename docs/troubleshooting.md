# When it does not work

Two places tell you most: the **audit log** (one JSON line per call: `client`, `face`, `key`, `op`, `result`; a refusal is written down too) and the **log of the service** (standard error: what is wrong with a file, a token, a TLS handshake). Two commands show the state:

```bash
hsmgate check -config /etc/hsmgate/hsmgate.yaml          # loads the configuration, opens the tokens, lists every key version and its holders; needs no PIN
curl --unix-socket /run/hsmgate/admin.sock http://x/status    # {"card":"ready","soft":"ready"}: "locked" means a PIN is needed (hsmgate unlock)
```

Run `check` as the user the service runs as (`runuser -u hsmgate -- hsmgate check ...`): as root it refuses a key file that belongs to another user, and that is the point.

## What the client sees

| What you see | Meaning | What to do |
|---|---|---|
| `http: TLS handshake error from <address>: the client offered no ALPN protocol: it must offer http/1.1 (or h2)` (log of the service); the client sees `tls: internal error`, or `no application protocol` when it offered a list the service does not speak | The client sends no ALPN protocol (or only one the service does not speak) in the TLS handshake, and the service requires one. Clients of this repository before 0.13.0 (`client/` before v0.1.1), and Go programs with their own `TLSClientConfig`, do not send it | Update the client; in Go set `ForceAttemptHTTP2: true` on the transport or `NextProtos: []string{"http/1.1"}`; for `openssl s_client` add `-alpn http/1.1`. [upgrading.md](upgrading.md) |
| The handshake fails: `tls: client didn't provide a certificate` (in the log of the service), `certificate required`, `bad certificate`, a connection reset | The service answers only clients with a certificate of its CA | Give the client its certificate and key (`curl --cert ... --key ...`, `HSMGATE_CERT`/`HSMGATE_KEYFILE`) |
| `tls: client offered only unsupported versions` (log) | TLS 1.3 is the only version offered | Use a client that speaks TLS 1.3 |
| `tls: no key exchanges supported by both client and server` (log of the service); the client sees `handshake failure` (`curl: (35) ... alert handshake failure`) | `tls.require_post_quantum` is set and the client offers no ML-KEM (for example OpenSSL before 3.5) | Give the client a TLS library with ML-KEM, or unset the setting and reload |
| `x509: certificate signed by unknown authority` (client) | The client does not trust the CA of the service | Give it `ca.crt`/`ca.pem` of the service (`--cacert`, `HSMGATE_CA`, `tls_ca_cert`) |
| `x509: certificate is valid for A, not B` (client) | The address the client uses is not one of the names in the certificate of the service | Connect by a name that is in it, or make the certificate again with that name (`hsmgate ca server -dns/-ip ...`; chart: `tls.generate.extraNames`, `ingress.host`) |
| **403** `permission denied`; `result` is `forbidden` | The certificate is valid, but the policy has no such client, key or operation for it | Check `identity` of the client (`cn`, `uri` or `sha256` of its certificate), its `keys:` and `ops:` in the configuration; the audit line names the client it saw |
| **403** `permission denied`; `result` is `forbidden_context` | The context is not in the `contexts:` of this client for this key | Use a context that begins with one of them |
| **400** `bad_context`: `missing context`, `this key takes no context`, `context not allowed for this key`, `context is too long`, `failed to base64-decode context` | The key needs a context (`aad.mode: context`) and none was sent; or it has a fixed one (`aad.mode: fixed`) and one was sent; or the context is outside `allow:` of the key; or it is not base64 (the Transit API sends it in base64; `hsmgate encrypt -context` does that for you) | Send a context for such a key, none for a fixed one, one that begins with a prefix of `allow:` |
| **400** `invalid ciphertext: cannot be opened with this key` | Wrong key, wrong context, or a damaged text | Open it with the key and the context it was sealed with; for a text from another hsmgate, its key is not this one |
| **400** `invalid request body` / `missing plaintext` | The JSON is wrong, or `plaintext` is not base64 | The Transit API wants the plaintext in base64 |
| **413** `request body too large` | A value is larger than `max_bytes` of the key (default 8192) | This service seals short secrets (data keys, root keys), not files |
| **429** `rate limit exceeded` (`throttled`) | The client passed `per_minute` or `per_day` of its key (0, or none, is no limit) | Retry later (`X-Hsmgate-Retryable: true`) or raise the limit |
| **503** `token locked` (`locked`) | A smart card is waiting for its PIN. `encrypt` still works, `decrypt` and `rewrap` do not | `hsmgate unlock -token NAME` (or `pin_file`); retryable |
| **503** `token unavailable` | The card is out, or its session was lost; it is reopened at the next call | Check the reader and `pcscd`; retryable |
| **503** `internal error` on every call to a card while `/status` says `ready`, or `token unavailable` while it says `locked` and the card is there (0.10.1 and earlier) | `pcscd` was restarted or stopped under the service (an upgrade of `pcscd` does that): the PKCS#11 module is left broken in the running process ([tokens/smartcard-hsm.md](tokens/smartcard-hsm.md), "A card that goes away") | Update; with the older release restart hsmgate (and `unlock` without a `pin_file`) |
| `hsmgate unlock` says `token unavailable: ... CKR_GENERAL_ERROR` | `pcscd` was restarted while the card was locked; that call started the module again | Run `unlock` once more |
| The card is `locked` after the reader was plugged in, although `pin_file` is set | 0.10.2 and earlier: the PIN file is read at start only. Later: the one try was made (the log says why it failed: a file that cannot be read, a refused PIN, an error of the card) | `hsmgate unlock -token NAME`, or restart |
| `hsmgate: token NAME: its pin_file waits and will be tried when the token can be used: …` | The card or reader was not there at start, or several tokens match | Plug it in. If it is in, check the reader, `pcscd`, `token_label` and `token_serial` |
| `more than one token matches, so no PIN is sent by itself: set token_serial (or the full token_label)` | Several cards, or two PINs of one card, match the configuration | Set `token_serial`, or the full `token_label`; or take the other card out; or `hsmgate unlock` |
| `token NAME: pin_file needs token_serial` | A `pin_file` is bound to one card; the configuration names it by label only | Add `token_serial` (`pkcs11-tool --module MODULE -L`, "serial num"), or remove `pin_file` and unlock by hand |
| `token NAME: pin_file cannot change in a reload: restart` | The `pin_file` of a token was added, removed or changed; nothing of the new configuration was applied | Restart the service |
| `module "X" is a bare name beside other modules: give every pkcs11 token the full path of its module` | Two spellings could be one library | Write full paths |
| **503** `busy` | More operations than `limits.max_concurrent` (default 8) waited longer than `queue_seconds` (default 2) | Retry (`Retry-After`); raise the limits if it is the normal load |
| **503** `audit log unavailable` | The audit file cannot be written (disk full, no permission), or a line was not written within `audit.write_timeout_seconds`: the reader of standard output (journald, the container runtime, a pipe) stopped reading, or the disk does not answer. With no log, nothing leaves: this is by design | Free the disk or fix the permissions of the audit file. For a time limit: see why the reader of standard output stopped; the service answers again by itself when it goes on |
| standard error: `the audit line of request … was written late, after …` | A line that had timed out was written when the reader went on. Its call had been refused (503) although the line may say `ok` | Nothing to fix in the service; look at the reader of the audit. Count the line as a refused call |
| **401** `The access token is not valid` (REST face) or `UNAUTHENTICATED` (gRPC face) for a client that worked a moment ago; `result` is `bad_token` | The token ended: the service was restarted (tokens live in memory only), its credential was replaced or the audiences of its assertion were changed (`credential_changed`), or the table was full. The official Azure Go library keeps sending the token it has cached until that token has less than five minutes left | Wait: at most five minutes (a token lasts ten). At once: restart the client, or make a new client object in it |
| **404** `unsupported path` | A path or a method the face does not have | Compare with the [Transit](specs/transit.md) API: `/v1/transit/{encrypt,decrypt,rewrap}/<key>`, `/v1/transit/keys/<key>` |

`X-Hsmgate-Retryable` says whether it makes sense to try again; the `hsmgate encrypt`/`decrypt` commands and `internal/client` follow it.

## What the service says when it starts

| Message | Meaning | What to do |
|---|---|---|
| `... must not be readable by group or others (mode 440)` | A secret file (PIN file, soft key, SigV4 or REST secret) has permission bits for group or others. A systemd credential (`LoadCredential=`) shows as 0440 and is refused too | `chmod 0400`; the file belongs to the user the service runs as ([operations.md](operations.md), "Start, unlock, reload") |
| `... is owned by another user` | The file is owned by neither the user of the service nor root | `chown` it to the user of the service |
| `... is not a regular file` | A directory, a link to somewhere else, a socket | Point the setting at a regular file |
| `token card stays locked: ...` | The PIN file was refused (see above) or the card does not take the PIN. It is tried **once**: the card blocks after 3 wrong tries | Fix the file or unlock by hand; look at the retry counter of the card before trying again |
| `key X: aad mode context needs allow patterns` and the other `key ...`/`client ...` messages | The configuration is wrong: the message names the key or client and the rule | Fix it; `hsmgate check` repeats the same check without starting anything |
| `tls.client_ca: no certificates read` | The file of the CA of the clients has no PEM certificate in it | Point it at the `ca.pem` that signed the client certificates |
| `http: TLS handshake error from <address>: EOF`, every few seconds, in a pod (**0.7.3 and earlier**; later versions do not write it) | A probe, a load balancer or a port check opened a TCP connection to the port and closed it without a byte. That is no failure, and the later versions do not write this one line | Harmless: ignore it, or update. To have the probe make the whole handshake (a certificate of the CA that no client of the policy uses: no rights, no audit line) use `hsmgate ping -cert ... -key ... -ca ...`; the Helm chart does that by itself with the certificates it makes. A handshake error with other words (`client didn't provide a certificate`, `unknown certificate authority`) is a client or a scanner and is still written ([the table above](#what-the-client-sees)) |
| `hsmgate: audit file not reopened, the old one stays in use: ...` (after SIGHUP) | The service could not open the audit file at its path again (the directory is gone, no permission); it keeps writing to the file it had, which may be the one `logrotate` renamed | Fix the path or the permissions and send SIGHUP again |
| `hsmgate: audit rotation failed, the file stays in use and grows: ...` (`audit.max_size_mb`) | The service could not rename the audit file to `.1` (no permission on the directory, a full disk); it goes on writing to the same file, so it passes its limit. Written at most once a minute | Fix the directory; the rotation is tried again at the next line |
| `hsmgate: reload refused, nothing changed: ...` (after SIGHUP) | The new configuration does not load; the old one is still in use | Fix the file and send SIGHUP again |
| `ConfigurationDirectory 'hsmgate' already exists but the mode is different` (systemd) | A warning about the mode of `/etc/hsmgate` (750 against 755 in the unit) | Harmless; set `ConfigurationDirectoryMode=0750` in the unit to silence it |

## The service does not start: audiences

| Message | Meaning | What to do |
|---|---|---|
| `a client has a jwt credential: set kmsgrpc.token_audiences and kmsgrpc.bearer_audiences (…)` | A gRPC client signs JWTs and a list of accepted `aud` values is empty | Set the lists it names: the `token_uri` of the service account file, and the audience your client is given (`option.WithAudiences` in the Go library). Or `kmsgrpc.allow_any_audience: true` (dangerous) |
| `client NAME proves itself with a key: set kmsrest.audiences (…)` | The same for the REST face | Set the token endpoint, `https://HOST/TENANT/oauth2/v2.0/token`. Or `kmsrest.allow_any_audience: true` (dangerous) |
| `warning: … is empty: the "aud" of a JWT is not checked there` | Not an error: `allow_any_audience` is on | Set the list when your clients can write `aud` |

## The setup tool and the packages

| Message | Meaning | What to do |
|---|---|---|
| `hsmgate: installed, not configured. Run 'sudo hsmgate-setup' ...` (after `apt install`) | The package was installed with nobody at a terminal, so no quick setup ran. The service does not start without a configuration | `sudo hsmgate-setup` at a terminal, or `sudo hsmgate-setup -auto` for the defaults ([installing-packages.md](installing-packages.md)) |
| `hsmgate: the automatic setup did not finish: run 'sudo hsmgate-setup' to see why.` | `HSMGATE_SETUP_AUTO=1` was set and the quick setup stopped; its own message is just above | Read that message; remove the files it names and run `sudo hsmgate-setup -auto` again |
| `hsmgate-setup needs a terminal; for an unattended setup use -auto` | The tool was started with its input or output not on a terminal (a pipe, a script, a CI job) | Use `-auto` with its flags, or run it in a terminal ([setup-tool.md](setup-tool.md)) |
| `hsmgate: hsmgate-setup is not installed (it is next to hsmgate ...)` | `hsmgate setup` did not find the tool: a binary taken alone from a release has no tool beside it | Install the package, or take `hsmgate-setup-linux-amd64` from the release and put it next to `hsmgate`; `HSMGATE_SETUP` names its path |
| `.../hsmgate.yaml exists: the quick setup makes the first configuration and does not write over one` | There already is a configuration | Change it in the menus (`sudo hsmgate-setup`), or move the file away to start again |
| `not saved, the service would refuse it: ...` | The change made in the menus gives a file that the service would not load; the reason follows | Fix the value, or discard the changes (Review and save); nothing was written |
| `the certificates were not made (the configuration and the key file are written: remove ... and ... to start again)` | The quick setup wrote the configuration and the key, and `hsmgate ca setup` failed; its message follows | Remove the two files it names and run the setup again |
| `hsmgate check does not accept what was written: ... is owned by another user` | A secret file of the service is not the service account's, or the configuration cannot be read by its group | `chown hsmgate` the key file (mode 0400); the configuration is `root:hsmgate`, mode 0640 |
| `hsmgate: upgraded. The running service still has the old program: restart it when you are ready` | A package was upgraded while the service runs; it is not restarted, because a card without a `pin_file` would start locked | `sudo systemctl restart hsmgate`, then `hsmgate unlock` if the card has no PIN file |
| `./hsmgate-….AppImage: not found` (or `No such file or directory`) with the file there and executable, inside a container or a chroot | The machine registers the AppImage format with the kernel for a launcher (AppImageLauncher: `ls /proc/sys/fs/binfmt_misc/` shows `appimage-type2`), and the launcher is not in the container | Run the AppImage outside the container, or on a machine without that registration; the way to test a copy in a container is in [installing-packages.md](installing-packages.md#appimage) |

## In a container or a cluster

- **The pod does not start, `owned by another user` or `must not be readable`**: the files of a Secret volume must be mode 0400 and owned by the user that runs the service. The chart runs it as root (every capability dropped, read-only root file system) with `defaultMode: 256`; do not add `fsGroup` (it adds a group bit and the service refuses the file). With Docker the owner of the file must be the user of the container.
- **`helm install` fails on the TLS Secret**: the chart makes the files itself by default; with `tls.existingSecret` the Secret must exist in the namespace of the release with `tls.crt`, `tls.key` and `ca.crt` ([chart README](../deploy/helm/hsmgate/README.md)).
- **A client in another cluster gets a handshake error**: the Ingress must pass the TLS through (ingress-nginx: `--enable-ssl-passthrough`), and its host must be in the certificate of the service.
- **The pod is evicted, `ephemeral local storage usage exceeds`**: the audit file (`audit.file=true`) grew past the 256 MiB `emptyDir`. Set `audit.maxSizeMB` (the default 25 keeps at most 150 MB; the chart refuses a pair that does not fit), use `audit.persistence.enabled=true`, or leave `audit.file=false` and read the audit from `kubectl logs`.
- **After renewing a certificate the clients still see the old one**: the service reads its certificate at start and on SIGHUP (`kill -HUP`, or restart the pod); nothing tells the pod that a Secret changed.

## OpenBao

OpenBao that cannot unseal and says it cannot connect or check the seal: look at the audit log of hsmgate first. No line at all means the call did not get past the handshake (the certificate, the CA, the name in `address`); a line with `forbidden` means the client's CN is not in `config.clients`; `bad_context` means the key has `aad.mode: context` and the OpenBao seal sends no context (give the key `aad: {mode: fixed}`).

## Still stuck

Open an issue with the lines of the service log and of the audit log around the failure, `hsmgate version`, and the configuration with the secrets and addresses removed (never a PIN, a key file or a private key).
