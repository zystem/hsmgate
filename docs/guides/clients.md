# Connecting a client: recipes

What every client needs is the same three files and an address: its **certificate** and **key** (made by `hsmgate ca client`, by the Helm chart, or by your own CA), the **CA certificate** of the service, and the address `https://host:8443`. The client is known by the identity of its certificate (`identity:` in `clients:`) and may do only what its `keys:` say ([configuration.md](../configuration.md)). Without a certificate the handshake fails.

The examples use the service that `hsmgate dev` starts ([README](../../README.md#try-it-in-a-minute-no-hardware-nothing-to-prepare)): the key `demo` (no context) and `demo-ctx` (a context beginning with `demo/`). Replace the address and the names with yours.

## The Go client

A program in Go uses [the module `github.com/zystem/hsmgate/client`](../../client/README.md): no dependency, the retries for a locked or restarting service, and `Transient(err)` to tell a final refusal from one that waiting cures. `go get github.com/zystem/hsmgate/client@latest`; the calls, the settings and their defaults are in its README.

## The command line: `hsmgate encrypt` and `decrypt`

```bash
export HSMGATE_ADDR=https://127.0.0.1:8443 HSMGATE_CA=ca.pem HSMGATE_CERT=demo.pem HSMGATE_KEYFILE=demo.key HSMGATE_TRANSIT_KEY=demo
echo 'my secret' | hsmgate encrypt > sealed.txt        # vault:v1:...
hsmgate decrypt < sealed.txt                           # my secret
echo x | hsmgate encrypt -transit-key demo-ctx -context demo/a > c.txt
hsmgate decrypt -transit-key demo-ctx -context demo/a < c.txt
```

It follows the service's hint of whether to try again (a locked card, a busy service, a rate limit) for up to a minute (`-wait`). A whole directory at once, and Kubernetes Secrets: `-in-dir`, `-out-dir`, `-in-files`, `-context-prefix`, `-k8s` (`hsmgate encrypt -h`; [secrets in pods](kubernetes-pod-secrets.md)).

## `curl` (the Transit API)

Values are base64. This is the API of Vault and OpenBao's Transit engine, so any client library for it works with the mount `transit`.

```bash
C="curl -s --cacert ca.pem --cert demo.pem --key demo.key"; U=https://127.0.0.1:8443/v1/transit
$C -X POST $U/encrypt/demo -d "{\"plaintext\":\"$(printf 'my secret' | base64)\"}"
#  {"data":{"ciphertext":"vault:v1:..."}}
$C -X POST $U/decrypt/demo -d '{"ciphertext":"vault:v1:..."}'
#  {"data":{"plaintext":"bXkgc2VjcmV0"}}            (base64 of: my secret)
$C -X POST $U/rewrap/demo  -d '{"ciphertext":"vault:v1:..."}'     # under the latest key version, the plaintext never shown
$C $U/keys/demo                                                    # versions, fingerprints, public keys
# a key with a context: the context is base64 too
$C -X POST $U/encrypt/demo-ctx -d "{\"plaintext\":\"eA==\",\"context\":\"$(printf 'demo/a' | base64)\"}"
```

What the answers mean: `{"errors":["permission denied"]}` with 403 is a client, key, operation or context that the policy does not give; `context not allowed for this key` with 400 is a context outside the key's `allow:`. [troubleshooting.md](../troubleshooting.md) lists the rest; the whole API is in [transit.md](../specs/transit.md) and [openapi.yaml](../../api/openapi.yaml).

## OpenBao: auto-unseal

In OpenBao's configuration (the key needs `aad: {mode: fixed}`, because the seal sends no context, and the client needs `encrypt` and `decrypt` on it):

```hcl
seal "transit" {
  address         = "https://hsmgate.example.com:8443"
  mount_path      = "transit/"
  key_name        = "openbao-unseal"
  tls_ca_cert     = "/path/ca.pem"
  tls_client_cert = "/path/openbao.pem"
  tls_client_key  = "/path/openbao.key"
}
```

Then `bao operator init -recovery-shares=1`; OpenBao opens itself after a restart. In Kubernetes, with the Helm charts of both, and across two clusters: [the chart's README](../../deploy/helm/hsmgate/README.md#openbao-auto-unseal). Run against OpenBao v2.6.1 over mTLS ([transit-face.md](../transit-face.md)).

## blobgate: sealed secrets, in one key

blobgate (a store of blobs that uses the Go client, [client/README.md](../../client/README.md)) keeps three kinds of secret under one key of hsmgate, told apart by the **context**. The key is in `aad.mode: context` and the three prefixes are the whole list in `aad.allow`; the client needs `encrypt` and `decrypt` on the key, and `rewrap` for a later change of the key version (blobgate does not call it today).

```yaml
keys:
  blobgate:
    versions: [{token: soft, label: m1}]      # or a card; see the other examples
    aad:
      mode: context
      allow: ["blobgate/seal-key/v1|", "blobgate/store/v1|", "blobgate/backup-key/v1|"]
clients:
  - name: blobgate
    identity: {cn: blobgate}                  # the common name of its client certificate
    keys:
      blobgate: {ops: [encrypt, decrypt, rewrap]}
```

| Prefix | What is sealed | blobgate setting |
|---|---|---|
| `blobgate/seal-key/v1\|` | the key of the secrets of the stores, kept in hsmgate | `BLOBGATE_SEAL_MODE=hsmgate-key` |
| `blobgate/store/v1\|` + the name of the store | the secrets of each store, sealed by hsmgate | `BLOBGATE_SEAL_MODE=hsmgate-rows` |
| `blobgate/backup-key/v1\|` | the key of the database backups, kept in hsmgate | `BLOBGATE_BACKUP_KEY_SEALED` |

These are the defaults of blobgate. Each prefix can be changed there: `BLOBGATE_HSMGATE_CONTEXT` (the key of the stores), `BLOBGATE_HSMGATE_STORE_CONTEXT` (the secrets of each store) and `BLOBGATE_HSMGATE_BACKUP_CONTEXT` (the key of the backups), as the blobgate project confirmed on 2026-12-13; `allow:` must then name the new prefix.

- **Size.** A value is at most the key's `max_bytes` (8192 by default, [configuration.md](../configuration.md)). The secrets of one store are one value, so a store with very many nodes can exceed it: blobgate then refuses the save with "larger than hsmgate takes". Raise `max_bytes` on the key (up to 1 MiB) if that happens.
- **Availability.** blobgate waits for hsmgate at its start for up to 2 minutes, and restoring the backups after the loss of its cluster needs hsmgate to answer. Run hsmgate apart from the cluster that blobgate runs in.

How it was checked: on 2026-12-12 the configuration above was loaded with `hsmgate check` (configuration ok), served by a temporary instance (software token, hsmgate built from `main`), and `hsmgate encrypt` and `decrypt` sealed and opened a text with each of the three prefixes; a context outside them (`other/x`) was refused with `context not allowed for this key`. The blobgate project reports that its tests passed against `hsmgate dev` 0.12.2 with and without `tls.require_post_quantum` (that run is theirs, not repeated here). Not run: `rewrap`, a change of the key version, a card, hsmgate in Kubernetes with blobgate.

## Kubernetes

- **Encryption of etcd** (the API server's `EncryptionConfiguration` with a KMS v2 provider): through the `vault-kubernetes-kms` plugin, which speaks Transit: [kubernetes-kms-v2.md](../specs/kubernetes-kms-v2.md).
- **Secrets in pods without Vault**: ciphertexts in ordinary Secrets, opened by the pod at start with `hsmgate decrypt`; one namespace's certificate sees only its own contexts: [kubernetes-pod-secrets.md](kubernetes-pod-secrets.md).

## Clients of cloud key services

Programs written for the key services of the large clouds (their SDKs sign requests): the KMS-JSON, gRPC and REST faces, each with its own credential: [kms-json-clients.md](kms-json-clients.md), [specs](../specs/README.md).

## Making the files of a client

| How hsmgate was installed | Where the client files come from |
|---|---|
| `hsmgate dev` | `DIR/clients/demo.pem`, `demo.key`, `ca.pem` |
| By hand (systemd, Docker) | `hsmgate ca client -dir ca -config hsmgate.yaml -cn NAME` (then a client with `identity: {cn: NAME}` in `clients:`) |
| The Helm chart | the Secret `<release>-client-<name>` ([the chart](../../deploy/helm/hsmgate/README.md)) |
