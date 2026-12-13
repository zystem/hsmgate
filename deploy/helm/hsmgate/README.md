# hsmgate Helm chart

Runs hsmgate with a **software token** (the private keys are files in a Secret): for tests, development and pilots. It is not for keys that must outlive the cluster: whoever can read the Secret has the keys. A SmartCard-HSM needs a machine with a reader and is not covered by this chart ([operations.md](../../../docs/operations.md), "Docker" and "systemd").

## Install

The chart is an OCI artifact on ghcr.io, signed like the image ([verifying-releases.md](../../../docs/verifying-releases.md)). It is public, and so is the image: no registry login is needed (checked 2026-12-05 for chart 0.11.0 and image v0.11.0).

```bash
helm install hsmgate oci://ghcr.io/zystem/charts/hsmgate --version 0.12.4 \
  --namespace hsmgate --create-namespace \
  -f my-values.yaml
```

`--version` is the number of the release without the `v`; the chart starts the image of the same release.

### TLS: made by the chart, or yours

The service answers only clients with a certificate of its CA; a client is known by the CN of its certificate (`identity: {cn: ...}` in `config.clients`).

**By default the chart makes everything, once:** a CA (`<release>-ca`, with its key: nothing mounts it), the certificate of the service (`<release>-tls`: `tls.crt`, `tls.key`, `ca.crt`; the names are the service's own, `localhost`, `ingress.host` and `tls.generate.extraNames`) and a certificate for each name in `tls.generate.clients` (default `[demo]`: the Secret `<release>-client-demo` with `tls.crt`, `tls.key`, `ca.crt`). An upgrade reuses what exists (the Secrets carry `helm.sh/resource-policy: keep`, so an uninstall leaves them, and a client that holds a certificate keeps working after a reinstall). To give a client its files:

```bash
kubectl -n hsmgate get secret hsmgate-client-demo -o jsonpath='{.data.tls\.crt}' | base64 -d > demo.pem     # likewise tls.key and ca.crt
```

or mount the Secret into the pod of the client. Add a client: put its name into `tls.generate.clients` **and** a client with the same `identity.cn` into `config.clients`, then `helm upgrade`.

*Health probes.* With the certificates made by the chart the readiness and liveness probes run `hsmgate ping` with the whole TLS handshake and a certificate (CN `hsmgate-probe`, Secret `<release>-probe`) that no client of the policy names: it has no rights, sends no request, leaves no audit line and nothing in the log of the service. With `tls.existingSecret`, or `probe.tls: false`, they are a TCP connect (the service does not log that either). Do not name a client `hsmgate-probe`. Not run in a cluster yet; run locally on 2026-11-13 with the certificates of `helm template` (handshake accepted, nothing in the log, no audit line).

*Renewal.* The certificates last 730 days (the CA 3650) and nothing renews them. To renew the probe's certificate delete its Secret `<release>-probe` the same way. To renew the service's certificate delete the Secret `<release>-tls` and `helm upgrade` (the CA is kept, so the clients stay valid; the pod then needs a restart: `kubectl rollout restart deploy/<release>`); for a client delete its Secret the same way and hand out the new files. A new CA: delete all of `<release>-ca`, `-tls` and the clients' Secrets, and give the clients their files again. The keys the chart makes are RSA 2048 (Helm makes no other); `hsmgate ca` ([operations.md](../../../docs/operations.md)) makes P-256 ones, and files made by it, or by your own PKI, go in through `tls.existingSecret`.

**Your own Secret:** `--set tls.existingSecret=hsmgate-tls`, in the release's namespace, with `tls.crt` and `tls.key` (the certificate of the service; the names clients connect to, such as `hsmgate.hsmgate.svc`, must be in it) and `ca.crt` (the CA that signed the certificates of the clients).

```bash
kubectl -n hsmgate create secret generic hsmgate-tls \
  --from-file=tls.crt=server.pem --from-file=tls.key=server.key --from-file=ca.crt=clients-ca.pem
```

**From cert-manager:** [`examples/cert-manager.yaml`](examples/cert-manager.yaml) makes the same Secrets (a CA of its own, the certificate of the service and the certificates of two clients), and cert-manager renews them. Apply it before the install and set `tls.existingSecret`:

```bash
kubectl -n hsmgate apply -f examples/cert-manager.yaml
kubectl -n hsmgate wait certificate/hsmgate-tls certificate/demo-client certificate/openbao-client --for=condition=Ready --timeout=2m
```

With an ACME issuer (Let's Encrypt) `ca.crt` is not what clients are signed by: the clients of hsmgate need a CA of your own. cert-manager renews the files in the Secret, but nothing tells the pod: restart it after a renewal (or use a tool such as Reloader).

### Reaching it from outside the cluster

hsmgate knows a client by the certificate it presents in the handshake, so a proxy that ends TLS hides the client from it (and the policy has nothing to decide on). Everything here keeps the handshake end to end:

- **Ingress with TLS passthrough:** `--set ingress.enabled=true --set ingress.host=hsmgate.example.com`. For ingress-nginx the chart adds `ssl-passthrough: "true"`; the controller must be started with `--enable-ssl-passthrough` (it is off by default), and the host must be one of the names in the certificate of the service (add it to `dnsNames` in the cert-manager example). For another controller set `ingress.className` and `ingress.annotations` to what it needs. The Ingress is not an HTTP router here: it only picks the pod by the name in the handshake (SNI).
- **A Service of type `LoadBalancer` or `NodePort`:** `service.type`.
- A Gateway API `TLSRoute` with `mode: Passthrough` (not made by the chart).

For a client in the cluster the Service `hsmgate.<namespace>.svc:8443` is enough. With `networkPolicy.enabled` add the namespace of the ingress controller to `networkPolicy.from`.

### The keys and the clients

`config.keys` and `config.clients` are the `keys:` and `clients:` of `hsmgate.yaml` ([the example](../../hsmgate.example.yaml)); a key names the soft token (`softToken.name`, default `soft`) and one of its labels (`softToken.labels`, default `m1`). The defaults make one key `demo` and one client `demo`: replace them. Anything else of the configuration (the other faces, `seal_suite`, `limits`, `metrics`) goes into `config.extra`.

```yaml
config:
  extra:
    kmsjson: {enabled: true, region: local}
  keys:
    apps:
      versions: [{token: soft, label: m1}]
      aad: {mode: context, allow: ["k8s/"]}
  clients:
    - name: shop
      identity: {cn: shop}
      keys: {apps: {ops: [encrypt, decrypt]}}
```

### OpenBao (auto-unseal)

OpenBao unseals itself through hsmgate with `seal "transit"`: the key stays behind hsmgate, OpenBao holds only what hsmgate sealed. The files are in [`examples/`](examples/): [`values-openbao.yaml`](examples/values-openbao.yaml) (for this chart: the key `openbao-unseal`, with a fixed context because the seal sends none; the client `openbao`, `encrypt` and `decrypt` only; its certificate), [`openbao-seal.hcl`](examples/openbao-seal.hcl) (the stanza) and [`openbao-helm-values.yaml`](examples/openbao-helm-values.yaml) (the values of the OpenBao chart). Soft keys live in a Secret of the cluster of hsmgate: **back that Secret up** (`<release>-soft`), what OpenBao sealed cannot be opened without it.

**In the same cluster:** install this chart with `-f examples/values-openbao.yaml`, mount the Secret `<release>-client-openbao` into OpenBao and use `address = "https://hsmgate.<namespace>.svc:8443"` in the stanza.

**In another cluster** (hsmgate in A, OpenBao in B):

1. *In A.* A name that resolves to the ingress controller of A is needed (say `hsmgate.example.com`); the chart puts it into the certificate of the service. The controller must pass the TLS through (ingress-nginx: `--enable-ssl-passthrough`).

   ```bash
   helm install hsmgate oci://ghcr.io/zystem/charts/hsmgate --version 0.12.4 -n hsmgate --create-namespace \
     -f examples/values-openbao.yaml --set ingress.enabled=true --set ingress.host=hsmgate.example.com
   ```

2. *Copy the certificate of the client to B.* The Secret `hsmgate-client-openbao` holds `tls.crt`, `tls.key` and `ca.crt`:

   ```bash
   kubectl --context B create namespace openbao
   kubectl --context A -n hsmgate get secret hsmgate-client-openbao -o json \
     | jq 'del(.metadata.namespace,.metadata.resourceVersion,.metadata.uid,.metadata.creationTimestamp,.metadata.annotations,.metadata.labels,.metadata.managedFields)' \
     | kubectl --context B -n openbao apply -f -
   ```

3. *Install OpenBao in B* with [`openbao-helm-values.yaml`](examples/openbao-helm-values.yaml) (set `address` to your host): the chart mounts the Secret at `/openbao/userconfig/hsmgate-client-openbao/`, which is what the stanza names.

   ```bash
   helm repo add openbao https://openbao.github.io/openbao-helm
   helm --kube-context B install openbao openbao/openbao -n openbao -f examples/openbao-helm-values.yaml
   ```

4. *Initialise once:* `kubectl --context B -n openbao exec openbao-0 -- bao operator init -recovery-shares=1 -recovery-threshold=1` (keep the recovery key and the root token), then delete the pod: it starts unsealed. In A the audit of hsmgate shows `encrypt` and `decrypt` by the client `openbao`.

**What was run (2026-11-12, a Talos cluster):** the chart 0.7.3 from ghcr.io and the OpenBao chart with [`openbao-helm-values.yaml`](examples/openbao-helm-values.yaml) in two namespaces of one cluster (the address `https://hsmgate.<namespace>.svc:8443`, the client Secret copied between namespaces as in step 2): `helm test` passed, `bao operator init -recovery-shares=1`, the pod deleted and started again, and it came up **unsealed by itself** (`type: transit`); the audit of hsmgate shows `encrypt` and `decrypt` by the client `openbao` on the key `openbao-unseal`, `result: ok`. OpenBao keeps asking hsmgate to `encrypt` (and now and then `decrypt`) every few seconds to check its seal, so expect steady lines in the audit log. **Not run:** two clusters with the Ingress with TLS passthrough in between (the part that differs is the address and the controller). Earlier: OpenBao v2.6.1 with this seal over mTLS ([transit-face.md](../../../docs/transit-face.md)).

### The soft keys

By default the chart makes a random key for each label at the first install, in a Secret `<release>-hsmgate-soft`, and **keeps it when the release is uninstalled** (`helm.sh/resource-policy: keep`): what was sealed under a key can never be opened without it. **Back that Secret up** before you rely on it. To bring your own, make a Secret with one entry per label (64 hexadecimal digits each) and set `softToken.existingSecret` and `softToken.generate=false`.

### The audit log

By default (`audit.file=false`) the audit goes only to the output of the container, so `kubectl logs deploy/<release>-hsmgate` shows it and the container runtime rotates it; nothing is kept on a volume. With `audit.file=true` the service also writes a file, and with `audit.stdout=true` (the default) every line also to the output (the same lines as in the file; never a key, a plaintext or a PIN). With `audit.file=true` the keys `stdout`, `max_size_mb` and `max_files` are written into the configuration only when they are on (`audit.stdout=true`, `audit.maxSizeMB>0`); an image that does not know them (0.7.3 and earlier) needs `--set audit.stdout=false --set audit.maxSizeMB=0`. `audit.maxSizeMB` (default 25) and `audit.maxFiles` (5) make the service rotate the file itself (`audit.log`, `audit.log.1` ... `.5`; the volume then holds at most `maxSizeMB x (maxFiles + 1)`, 150 MB by default; on the default `emptyDir` of 256 MiB the chart refuses a pair that does not fit, on a claim you size it yourself); 0 means no rotation and the file grows until the volume is full, when the service answers 503. For the file: on the default `emptyDir` it is lost with the pod; `audit.persistence.enabled=true` keeps it on a claim (kept when the release is uninstalled).

### Shipping the audit with Fluent Bit

`fluentbit.enabled=true` (needs `audit.file=true`) adds a [Fluent Bit](https://fluentbit.io) container to the pod. It reads `/var/log/hsmgate/audit.log` from the shared volume and sends each line (a JSON object, fields as in [audit-log.md](../../../docs/audit-log.md)) to the `[OUTPUT]` sections of `fluentbit.outputs`; `fluentbit.filters` takes `[FILTER]` sections. The default output prints to the log of the container (`kubectl logs <pod> -c fluent-bit`). It follows the rotation by the service. The offset is kept on an `emptyDir`, so a restarted pod reads the file from the start again (a store may then see lines twice).

```yaml
audit: {file: true}
fluentbit:
  enabled: true
  outputs: |
    [OUTPUT]
        Name   http
        Match  hsmgate.audit
        Host   victorialogs.logging.svc
        Port   9428
        URI    /insert/jsonline?_stream_fields=client,face&_msg_field=op&_time_field=time
        Format json_lines
```

Delivery is not part of the audit guarantee: the file is the record, and a failed send is retried by Fluent Bit, not by hsmgate. The container runs as uid 0 (the file is 0640, owned by root), read-only root file system, no capability; the volume is mounted read-only. Run on 2026-11-13 in Docker with the rendered configuration and a sample file (the lines came out as JSON with a `date`); The sample for VictoriaLogs was then run in a cluster against a real store, see below (2026-12-13). For Falco see [examples/falco](examples/falco/README.md): Fluent Bit cannot feed its `collector` (it joins lines into one request).

### Your own containers and volumes

`extraContainers` and `extraVolumes` add anything you write, as in a Pod spec, to the pod: a log agent other than Fluent Bit, an exporter. The chart does not check them. They can mount the volume `audit` (the audit file; mount it `readOnly`, and run as uid 0, since the file is 0640 owned by root) and `run` (the admin socket), and the volumes you add. The names the chart uses (`hsmgate`, `fluent-bit`, `config`, `tls`, `soft`, `run`, `audit`, `fluentbit-config`, `fluentbit-state`) must not be reused. [examples/vector-sidecar-values.yaml](examples/vector-sidecar-values.yaml) adds a Vector sidecar this way (for the Falco `collector`, [examples/falco](examples/falco/README.md)). Checked with `helm lint` and `kubectl apply --dry-run=client` (no cluster); the pod was **not run**.

**What was run in a cluster (2026-11-13, a Talos cluster with 3 control-plane nodes and workers, in a namespace made for it and removed afterwards):** first this chart with the image `ghcr.io/zystem/hsmgate:v0.7.3` and `probe.tls=false` (the release 0.8.0 did not exist yet):
- Default values (`audit.file=false`): the audit lines of three calls of the client `demo` (`ok`, `ok`, `forbidden`) are in `kubectl logs deploy/hsmgate`; one container.
- `audit.file=true`, `audit.stdout=false`, `audit.maxSizeMB=0` and `fluentbit.enabled=true`: Fluent Bit 5.1.5 read the audit file and printed every line as JSON in its own log (six lines for two runs of the three calls); the service log had none of them.
- `extraContainers` and `extraVolumes`: a `busybox` container read the audit file from the `audit` volume and wrote it to a volume added with `extraVolumes`.
- **Then with the published release (2026-11-13, the chart `oci://ghcr.io/zystem/charts/hsmgate` 0.8.0, digest `sha256:61aa06a7...ffa118`, image `ghcr.io/zystem/hsmgate:v0.8.0`, the same cluster, a namespace made for it and removed afterwards):**
  - The pod became ready with the default probe, `hsmgate ping` with the whole TLS handshake and the certificate of `<release>-probe`; in a minute of probes the service log had **no** `TLS handshake error` line and the audit file stayed empty.
  - `audit.file=true`, `audit.maxSizeMB=1`, `audit.maxFiles=2` (and `audit.stdout` at its default, on): 9000 `encrypt` calls of one client (one process, a key in `context` mode). `audit.log.1` held 5999 lines (1,048,478 bytes, under the limit), `audit.log` the other 3001: none lost or split. The same 9000 lines were in `kubectl logs`. No rotation warning.
  - SIGHUP: the file was renamed (`audit.log` to `audit.log.manual`) from a container of the pod, `kill -HUP 1` sent from an ephemeral container, the service logged `configuration reloaded`, made a new empty `audit.log`, and 50 further calls went into it; the renamed file stayed at 3001 lines.
  - **Not run in a cluster:** the Vector sidecar and Falco.

**Delivery to VictoriaLogs (2026-12-13, a Talos cluster with 3 control-plane nodes and workers, the chart 0.12.4 with the image `ghcr.io/zystem/hsmgate:v0.12.4`, a namespace made for it):** `audit.file=true`, `audit.stdout=false`, `audit.maxSizeMB=1`, `audit.maxFiles=2` and `fluentbit.enabled=true` with the output of the example above (`Host` the Service of a VictoriaLogs v1.53.0 in another namespace, `json_date_key false`, and `extra_fields=test_run=...` to find the lines). A Job in the cluster made 9002 calls of the client `demo` (`ok`, `throttled` by its `per_minute: 120`, and one `forbidden`). Every line was in VictoriaLogs: 9007 lines with 9007 different `request_id` (the calls of a first small run are in it too), by `result` 120 `ok`, 8885 `throttled`, 2 `forbidden`; the lines came with `_msg` the operation, the stream `{client, face}`, `_time` the time of the call and `tls_group`. The file was rotated by the service meanwhile (1 MiB), Fluent Bit logged `handle rotation()` and none of the lines was lost or doubled. Not run: a restart of the pod (the offset is on an `emptyDir`, so the lines are read again), VictoriaLogs down while the lines are written, a store with a login.

## How it runs

One replica, strategy `Recreate`, a read-only root file system, no capabilities, seccomp `RuntimeDefault`, no service-account token. The container runs as **uid 0**: the key files come from a Secret volume (owned by root, mode 0400) and the service refuses a secret that group or others can read, so `fsGroup` is not an option and only root can read them. With every capability dropped that root can do nothing else. The Pod Security level is therefore *baseline*, not *restricted* (`runAsNonRoot`). A namespace that **enforces** the Pod Security Standard `restricted` refuses such a pod (Helm prints "would violate PodSecurity restricted" even where it only warns, as in the test of 2026-11-12): use a namespace at `baseline`, which allows uid 0 with no capabilities.

The configuration is a ConfigMap; a change restarts the pod. `networkPolicy.enabled=true` limits ingress to port 8443 (set `networkPolicy.from` to the namespaces that may call) and allows no egress. `helm test <release>` connects to the port.

All values are in [values.yaml](values.yaml).
