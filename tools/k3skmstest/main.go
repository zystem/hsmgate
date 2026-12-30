// Command k3skmstest tries Kubernetes KMS v2 against a real kube-apiserver: hsmgate (a software key, or a PKCS#11 token) and vault-kubernetes-kms
// on a single-node k3s host, as two systemd units. It replaces tools/k3s-kms-test.sh, with the same steps.
//
// Run AS ROOT ON THE K3S NODE. It changes the node: read the steps, run `backup` first, and use it on a test cluster.
// Build it where Go is, and copy the file to the node:
//
//	CGO_ENABLED=0 go build -trimpath -buildvcs=false -o k3s-kms-test ./tools/k3skmstest
//
//	k3s-kms-test preflight        read-only: k3s state, an existing secrets encryption, conflicts
//	k3s-kms-test backup          copies /etc/rancher/k3s and the encryption config to /var/backups/k3s-kms-<time> (BACKUP_DB=1: the datastore too, k3s is stopped briefly)
//	HSMGATE_BIN=... PLUGIN_BIN=... k3s-kms-test install   binaries, certificates, software key, configuration, two units
//	k3s-kms-test enable          EncryptionConfiguration (kms v2 first, identity second), k3s drop-in, RESTART of k3s
//	k3s-kms-test verify          a Secret is stored as a KMS envelope; health of the KMS provider
//	k3s-kms-test rotate          a second key version in hsmgate (reload), a new Secret is written after the apiserver saw the new key_id
//	k3s-kms-test outage          stops hsmgate for 30 s: the provider must fail its health check; a write may still work (a cached DEK); then it must recover
//	k3s-kms-test locked          (CARD=1) hsmgate restarts WITHOUT the PIN file: the token is locked; looks at health, then restores the PIN file
//	k3s-kms-test restart-outage  stops hsmgate and the plug-in, restarts k3s, looks at health, reads and writes, then brings them back
//	k3s-kms-test disable         identity first, restart, REWRITE every Secret, then remove the provider and the units
//
// Why `disable` rewrites the Secrets: anything written while the provider was first is stored under it and is unreadable without the plug-in.
// The software key is for a test: the cluster's Secrets are sealed under a key in a file on the same node.
// CARD=1 (with CARD_KEY_ID=<CKA_ID hex>, CARD_PIN_FILE=<file>, CARD_SERIAL=<token serial>, CARD_LABEL=<token label>, default cinim) uses a PKCS#11
// token instead: the key name is k8s-etcd. The PIN file is read by hsmgate itself; this program never reads or prints it. `rotate` needs a second
// key and is not available with CARD=1.
//
// Settings from the environment: D (default /opt/hsmgate-test), SOCK_DIR (/run/hsmgate-kms), PORT (18443), UNIT_DIR (/etc/systemd/system).
//
// Everything is done by the program itself (certificates with crypto/x509, the HTTPS calls with net/http, files with os, the search in the datastore
// in Go). Only what Go cannot do runs as a program, with an argument list and never through a shell: `k3s` (and its `kubectl`), `systemctl`,
// `journalctl`, `tailscale`.
//
// Status: ported from the shell script on 2026-12-15 and NOT run on a k3s node yet (the unit tests cover the files it writes).
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const usage = `usage: k3s-kms-test preflight | backup | install | enable | verify | rotate | outage | locked | restart-outage | disable
Run as root on the k3s node. See the top of tools/k3skmstest/main.go for what each step does and for the settings.`

const (
	encConfigPath = "/var/lib/rancher/k3s/server/kms-encryption-config.yaml"
	dropInPath    = "/etc/rancher/k3s/config.yaml.d/90-hsmgate-kms.yaml"
	k3sEncrypt    = "/var/lib/rancher/k3s/server/cred/encryption-config.json"
	datastoreDir  = "/var/lib/rancher/k3s/server/db"
	cardModule    = "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"
	keyName       = "k8s-etcd"
)

// settings is what the environment says.
type settings struct {
	dir, sockDir, unitDir string
	port                  string
	card                  bool
	cardKeyID, cardPIN    string
	cardSerial, cardLabel string
}

func (s settings) sock() string { return filepath.Join(s.sockDir, "kms.sock") }

func getenv(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func fromEnv() (settings, error) {
	s := settings{
		dir:        getenv("D", "/opt/hsmgate-test"),
		sockDir:    getenv("SOCK_DIR", "/run/hsmgate-kms"),
		unitDir:    getenv("UNIT_DIR", "/etc/systemd/system"),
		port:       getenv("PORT", "18443"),
		card:       os.Getenv("CARD") == "1",
		cardKeyID:  os.Getenv("CARD_KEY_ID"),
		cardPIN:    os.Getenv("CARD_PIN_FILE"),
		cardSerial: os.Getenv("CARD_SERIAL"),
		cardLabel:  getenv("CARD_LABEL", "cinim"),
	}
	if n, err := strconv.Atoi(s.port); err != nil || n < 1 || n > 65535 {
		return s, fmt.Errorf("PORT %q is not a port number", s.port)
	}
	return s, nil
}

// ---- text the program writes (pure functions, tested) ----

// hsmgateConfig is hsmgate.yaml for the test: versions is the number of key versions of a software key (1 or 2).
func hsmgateConfig(s settings, versions int) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "listen: 127.0.0.1:%s\n", s.port)
	fmt.Fprintf(&b, "tls: {cert: %s/certs/srv.pem, key: %s/certs/srv.key, client_ca: %s/certs/ca.pem}\n", s.dir, s.dir, s.dir)
	fmt.Fprintf(&b, "audit: {file: %s/audit.log}\n", s.dir)
	if s.card {
		if versions != 1 {
			return "", errors.New("rotate needs a second key: not available with CARD=1")
		}
		if s.cardKeyID == "" {
			return "", errors.New("CARD_KEY_ID must be set (the CKA_ID of the key, hex)")
		}
		if s.cardPIN == "" {
			return "", errors.New("CARD_PIN_FILE must be set")
		}
		if s.cardSerial == "" {
			return "", errors.New("CARD_SERIAL must be set")
		}
		fmt.Fprintf(&b, "tokens: [{name: card, type: pkcs11, module: %s, token_label: %s, token_serial: \"%s\", pin_file: %s, keys: {m: %s}}]\n",
			cardModule, s.cardLabel, s.cardSerial, s.cardPIN, s.cardKeyID)
		b.WriteString("keys:\n")
		fmt.Fprintf(&b, "  %s: {versions: [{token: card, label: m}], aad: {mode: fixed, fixed: \"k8s-kms/v1|%s\"}}\n", keyName, keyName)
	} else {
		keys := fmt.Sprintf("m: %s/k1.hex", s.dir)
		vers := "{token: soft, label: m}"
		if versions == 2 {
			keys = fmt.Sprintf("m: %s/k1.hex, m2: %s/k2.hex", s.dir, s.dir)
			vers = "{token: soft, label: m}, {token: soft, label: m2}"
		}
		fmt.Fprintf(&b, "tokens: [{name: soft, type: soft, keys: {%s}}]\n", keys)
		b.WriteString("keys:\n")
		fmt.Fprintf(&b, "  %s: {versions: [%s], aad: {mode: fixed, fixed: \"k8s-kms/v1|%s\"}}\n", keyName, vers, keyName)
	}
	b.WriteString("clients:\n")
	fmt.Fprintf(&b, "  - {name: kube-kms, identity: {cn: kube-kms}, keys: {%s: {ops: [encrypt, decrypt], per_minute: 600}}}\n", keyName)
	return b.String(), nil
}

// pinLine is the setting that the `locked` step takes away: ` pin_file: <path>,`.
var pinLine = regexp.MustCompile(` pin_file: [^,]*,`)

func withoutPIN(config string) string { return pinLine.ReplaceAllString(config, "") }

// encryptionConfig is the EncryptionConfiguration of the apiserver: order is "kms-first" or "identity-first".
func encryptionConfig(order, sock string) (string, error) {
	kms := fmt.Sprintf("- kms: {apiVersion: v2, name: hsmgate, endpoint: \"unix://%s\", timeout: 10s}", sock)
	identity := "- identity: {}"
	var first, second string
	switch order {
	case "kms-first":
		first, second = kms, identity
	case "identity-first":
		first, second = identity, kms
	default:
		return "", fmt.Errorf("unknown order %q", order)
	}
	return "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n  - resources: [secrets]\n    providers:\n      " +
		first + "\n      " + second + "\n", nil
}

func dropIn() string {
	return fmt.Sprintf("kube-apiserver-arg+:\n  - \"encryption-provider-config=%s\"\n", encConfigPath)
}

// units returns the text of hsmgate-test.service and vkk-test.service.
func units(s settings) (hsmgate, plugin string) {
	hsmgate = "[Unit]\nDescription=hsmgate (test, software key)\nAfter=network.target\n" +
		"[Service]\nExecStart=" + s.dir + "/hsmgate serve -config " + s.dir + "/hsmgate.yaml\nExecReload=/bin/kill -HUP $MAINPID\nRestart=on-failure\n" +
		"[Install]\nWantedBy=multi-user.target\n"
	plugin = "[Unit]\nDescription=vault-kubernetes-kms against hsmgate (test)\nAfter=hsmgate-test.service\nRequires=hsmgate-test.service\n" +
		"[Service]\nEnvironment=VAULT_CACERT=" + s.dir + "/certs/ca.pem VAULT_CLIENT_CERT=" + s.dir + "/certs/kms.pem VAULT_CLIENT_KEY=" + s.dir + "/certs/kms.key\n" +
		"ExecStartPre=/bin/mkdir -p " + s.sockDir + "\n" +
		"ExecStart=" + s.dir + "/vault-kubernetes-kms -auth-method token -token unused -vault-address https://127.0.0.1:" + s.port +
		" -transit-mount transit -transit-key " + keyName + " -socket unix://" + s.sock() + " -force-socket-overwrite -health-port 18444\n" +
		"Restart=on-failure\n" +
		"[Install]\nWantedBy=multi-user.target\n"
	return hsmgate, plugin
}

// ---- small text helpers (tested) ----

// grepLines returns the lines of text that match the (case-insensitive) pattern, at most max of them (0 = all), each cut to cut characters (0 = whole).
func grepLines(text, pattern string, max, cut int) []string {
	re := regexp.MustCompile("(?i)" + pattern)
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if !re.MatchString(l) {
			continue
		}
		out = append(out, cutChars(l, cut))
		if max > 0 && len(out) == max {
			break
		}
	}
	return out
}

func cutChars(s string, n int) string {
	if n <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// firstFields is the first word of each non-empty line, at most max of them (0 = all).
func firstFields(text string, max int) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		out = append(out, f[0])
		if max > 0 && len(out) == max {
			break
		}
	}
	return out
}

func firstLines(text string, n int) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

func lastLines(path string, n, cut int) ([]string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- a path of the test's own
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	for i := range lines {
		lines[i] = cutChars(lines[i], cut)
	}
	return lines, nil
}

// fileContains reports whether the file holds needle (read in pieces: a datastore can be big).
func fileContains(path string, needle []byte) (bool, error) {
	f, err := os.Open(path) // #nosec G304 -- a path of the test's own
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }() // opened to read only: nothing to flush
	r := bufio.NewReaderSize(f, 1<<20)
	buf := make([]byte, 0, 2<<20)
	chunk := make([]byte, 1<<20)
	for {
		n, err := r.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if bytes.Contains(buf, needle) {
			return true, nil
		}
		if keep := len(needle) - 1; len(buf) > keep { // what could be the start of a match that crosses the next piece
			buf = append(buf[:0], buf[len(buf)-keep:]...)
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}

// anyFileContains looks in every file that matches the glob.
func anyFileContains(glob string, needle []byte) (bool, error) {
	files, err := filepath.Glob(glob)
	if err != nil {
		return false, err
	}
	for _, f := range files {
		found, err := fileContains(f, needle)
		if err != nil {
			return false, err
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}

// ---- certificates (crypto/x509, no openssl) ----

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func writePEM(path, kind string, der []byte, mode os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), mode)
}

func writeKey(path string, key *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return writePEM(path, "EC PRIVATE KEY", der, 0o600)
}

// writeCerts makes, in dir: ca.key, ca.pem (a test authority), srv.* (hsmgate's server certificate for 127.0.0.1) and kms.* (the plug-in's client
// certificate, CN kube-kms). They are valid for 30 days.
func writeCerts(dir string, now time.Time) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	sn, err := serial()
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: "hsmgate-test-ca"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(0, 0, 30),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	if err := writeKey(filepath.Join(dir, "ca.key"), caKey); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, "ca.pem"), "CERTIFICATE", caDER, 0o644); err != nil {
		return err
	}
	leaf := func(name, cn string, ips []net.IP, usage x509.ExtKeyUsage) error {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		sn, err := serial()
		if err != nil {
			return err
		}
		tmpl := &x509.Certificate{
			SerialNumber: sn, Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(0, 0, 30),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			return err
		}
		if err := writeKey(filepath.Join(dir, name+".key"), key); err != nil {
			return err
		}
		return writePEM(filepath.Join(dir, name+".pem"), "CERTIFICATE", der, 0o644)
	}
	if err := leaf("srv", "hsmgate", []net.IP{net.IPv4(127, 0, 0, 1)}, x509.ExtKeyUsageServerAuth); err != nil {
		return err
	}
	return leaf("kms", "kube-kms", nil, x509.ExtKeyUsageClientAuth)
}

// newHexKey writes 32 random bytes as 64 hex characters (no newline), mode 0600, unless the file is there.
func newHexKey(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(hex.EncodeToString(b)), 0o600)
}

// ---- the machine ----

type node struct {
	s settings
}

func say(format string, a ...any) { fmt.Printf("\n== "+format+"\n", a...) }

// capture runs a program and returns what it printed (stdout and stderr together, as `2>&1` did).
func capture(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 -- fixed program names, an argument list, no shell
	return string(out), err
}

// captureOut returns stdout only (stderr goes to ours).
func captureOut(stdin []byte, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...) // #nosec G204 -- as above
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	return string(out), err
}

// show runs a program with its output on ours.
func show(name string, args ...string) error {
	cmd := exec.Command(name, args...) // #nosec G204 -- as above
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func kubectl(args ...string) (string, error) {
	return capture("k3s", append([]string{"kubectl"}, args...)...)
}

func kubectlOut(stdin []byte, args ...string) (string, error) {
	return captureOut(stdin, "k3s", append([]string{"kubectl"}, args...)...)
}

func showKubectl(args ...string) error { return show("k3s", append([]string{"kubectl"}, args...)...) }

func systemctl(args ...string) error { return show("systemctl", args...) }

func (n node) waitAPI() error {
	for i := 0; i < 90; i++ {
		if _, err := kubectl("get", "nodes"); err == nil {
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return errors.New("the API did not come back in 3 minutes. Look at: journalctl -u k3s -n 40 --no-pager ; ss -ltnp | grep 6443")
}

// hg is a call to hsmgate's HTTPS face with the plug-in's client certificate.
func (n node) hg(path string) (string, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(n.s.dir, "certs/kms.pem"), filepath.Join(n.s.dir, "certs/kms.key"))
	if err != nil {
		return "", err
	}
	ca, err := os.ReadFile(filepath.Join(n.s.dir, "certs/ca.pem")) // #nosec G304 -- the test's own file
	if err != nil {
		return "", err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}}
	resp, err := client.Get("https://127.0.0.1:" + n.s.port + path)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }() // the body was read; a failed close changes nothing
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

func (n node) kmsHealth() {
	out, _ := kubectl("get", "--raw=/healthz?verbose")
	printOrNote(grepLines(out, "kms", 0, 0), "no kms line in /healthz?verbose")
}

func printOrNote(lines []string, note string) {
	if len(lines) == 0 {
		fmt.Println(note)
		return
	}
	fmt.Println(strings.Join(lines, "\n"))
}

func ls(path string) string {
	entries, err := os.ReadDir(path)
	if err != nil {
		return err.Error()
	}
	var b strings.Builder
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "%s %8d %s\n", info.Mode(), info.Size(), e.Name())
	}
	return b.String()
}

func (n node) preflight() error {
	say("k3s")
	if out, err := capture("k3s", "--version"); err != nil {
		fmt.Println("k3s: cannot run:", err)
	} else {
		fmt.Println(firstLines(out, 1))
	}
	active, _ := capture("systemctl", "is-active", "k3s")
	fmt.Print(active)
	say("existing secrets encryption (a conflict if enabled)")
	if _, err := os.Stat(k3sEncrypt); err == nil {
		fmt.Println("PRESENT:", k3sEncrypt)
		out, _ := capture("k3s", "secrets-encrypt", "status")
		fmt.Println(firstLines(out, 8))
	} else {
		fmt.Println("none")
	}
	say("k3s config")
	fmt.Print(ls("/etc/rancher/k3s"))
	fmt.Print(ls("/etc/rancher/k3s/config.yaml.d"))
	found := false
	re := regexp.MustCompile(`encryption-provider-config|secrets-encryption`)
	_ = filepath.Walk("/etc/rancher/k3s", func(p string, info os.FileInfo, err error) error {
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(p) // #nosec G304,G122 -- reading k3s's own configuration, as root, on purpose
		if err != nil {
			return nil
		}
		for i, l := range strings.Split(string(data), "\n") {
			if re.MatchString(l) {
				fmt.Printf("%s:%d:%s\n", p, i+1, l)
				found = true
			}
		}
		return nil
	})
	if !found {
		fmt.Println("no encryption flags in /etc/rancher/k3s")
	}
	say("datastore")
	fmt.Print(ls(datastoreDir))
	say("tools")
	for _, t := range []string{"k3s", "systemctl", "journalctl"} {
		if _, err := exec.LookPath(t); err == nil {
			fmt.Println(t, "ok")
		} else {
			fmt.Println(t, "MISSING")
		}
	}
	say("ports and sockets")
	// tailscaled can take 6443 on the tailnet address while k3s is stopped, and then k3s cannot start ("address already in use")
	if _, err := exec.LookPath("tailscale"); err == nil {
		if out, err := capture("tailscale", "serve", "status"); err == nil && strings.Contains(out, "6443") {
			fmt.Println("WARNING: tailscale serve has a rule for 6443: during a k3s restart tailscaled may take the port. Turn it off first (tailscale serve --tcp=6443 off).")
		}
	}
	if l, err := net.Listen("tcp", "127.0.0.1:"+n.s.port); err != nil {
		fmt.Printf("port %s is taken\n", n.s.port)
	} else {
		_ = l.Close()
		fmt.Printf("port %s free\n", n.s.port)
	}
	fmt.Print(ls(n.s.sockDir))
	return nil
}

// copyTree copies a file or a directory with modes, owners and links (as `cp -a`).
func copyTree(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	case info.IsDir():
		if err := os.MkdirAll(dst, info.Mode().Perm()|0o700); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyTree(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return os.Chmod(dst, info.Mode().Perm())
	case info.Mode().IsRegular():
		in, err := os.Open(src) // #nosec G304 -- a path the test chose
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()                                                   // opened to read only: nothing to flush
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm()) // #nosec G304 -- as above
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	}
	return nil // a socket or a device: not copied
}

func (n node) backup() error {
	b := "/var/backups/k3s-kms-" + time.Now().Format("20060102-150405")
	if err := os.MkdirAll(b, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(b, 0o700); err != nil {
		return err
	}
	if err := copyTree("/etc/rancher/k3s", filepath.Join(b, "etc-rancher-k3s")); err != nil {
		return err
	}
	if _, err := os.Stat(k3sEncrypt); err == nil {
		if err := copyTree(k3sEncrypt, filepath.Join(b, filepath.Base(k3sEncrypt))); err != nil {
			return err
		}
	}
	if os.Getenv("BACKUP_DB") == "1" {
		if err := systemctl("stop", "k3s"); err != nil {
			return err
		}
		cerr := copyTree(datastoreDir, filepath.Join(b, "db"))
		if err := systemctl("start", "k3s"); err != nil {
			return err
		}
		if cerr != nil {
			return cerr
		}
		if err := n.waitAPI(); err != nil {
			return err
		}
		fmt.Println("datastore copied (k3s was stopped for it)")
	} else {
		fmt.Println("datastore NOT copied (BACKUP_DB=1 stops k3s briefly and copies it)")
	}
	if err := os.WriteFile("/var/backups/k3s-kms-last", []byte(b+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Println("backup:", b)
	fmt.Print(ls(b))
	return nil
}

func (n node) writeConfig(versions int) error {
	if !n.s.card && versions == 2 {
		if err := newHexKey(filepath.Join(n.s.dir, "k2.hex")); err != nil {
			return err
		}
	}
	text, err := hsmgateConfig(n.s, versions)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(n.s.dir, "hsmgate.yaml"), text, 0o600)
}

// writeFile replaces the file (a new file and a rename, so that a running program that has the old one open is not hurt).
func writeFile(path, text string, mode os.FileMode) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(text), mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// installBinary is `install -m 0755`: the old file is replaced, not overwritten (a running program cannot be opened for writing).
func installBinary(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- the path the caller gave
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }() // opened to read only: nothing to flush
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755) // #nosec G304 -- the test's own path
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func (n node) install() error {
	if err := n.installFiles(); err != nil {
		return err
	}
	if err := n.startUnits(); err != nil {
		return err
	}
	return n.checkInstalled()
}

// installFiles makes the directory of the test with the two programs, the certificates, the key (a file one when there is no card) and the configuration.
func (n node) installFiles() error {
	hsmgateBin, pluginBin := os.Getenv("HSMGATE_BIN"), os.Getenv("PLUGIN_BIN")
	if hsmgateBin == "" {
		return errors.New("HSMGATE_BIN must be set (the path of the hsmgate binary)")
	}
	if pluginBin == "" {
		return errors.New("PLUGIN_BIN must be set (the path of the vault-kubernetes-kms binary)")
	}
	d := n.s.dir
	if err := os.MkdirAll(filepath.Join(d, "certs"), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(d, 0o700); err != nil {
		return err
	}
	if err := installBinary(hsmgateBin, filepath.Join(d, "hsmgate")); err != nil {
		return err
	}
	if err := installBinary(pluginBin, filepath.Join(d, "vault-kubernetes-kms")); err != nil {
		return err
	}
	if err := writeCerts(filepath.Join(d, "certs"), time.Now()); err != nil {
		return err
	}
	if !n.s.card {
		if err := newHexKey(filepath.Join(d, "k1.hex")); err != nil {
			return err
		}
	}
	return n.writeConfig(1)
}

// startUnits writes the two systemd units and starts hsmgate first, then the plug-in.
func (n node) startUnits() error {
	hs, pl := units(n.s)
	if err := writeFile(filepath.Join(n.s.unitDir, "hsmgate-test.service"), hs, 0o644); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(n.s.unitDir, "vkk-test.service"), pl, 0o644); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if err := systemctl("enable", "--now", "hsmgate-test.service"); err != nil {
		return err
	}
	time.Sleep(2 * time.Second)
	if err := systemctl("enable", "--now", "vkk-test.service"); err != nil {
		return err
	}
	time.Sleep(3 * time.Second)
	return nil
}

// checkInstalled shows the units, checks the plug-in socket and that hsmgate answers the plug-in's client certificate.
func (n node) checkInstalled() error {
	say("units")
	_ = systemctl("is-active", "hsmgate-test", "vkk-test")
	info, err := os.Stat(n.s.sock())
	if err != nil {
		_ = show("journalctl", "-u", "vkk-test", "-n", "15", "--no-pager")
		return fmt.Errorf("no plug-in socket: %w", err)
	}
	fmt.Println(info.Mode(), n.s.sock())
	say("hsmgate answers the plug-in's client certificate")
	body, err := n.hg("/v1/transit/keys/" + keyName)
	if err != nil {
		return err
	}
	if len(body) > 300 {
		body = body[:300]
	}
	fmt.Println(body)
	return nil
}

func (n node) writeEncConfig(order string) error {
	text, err := encryptionConfig(order, n.s.sock())
	if err != nil {
		return err
	}
	return writeFile(encConfigPath, text, 0o600)
}

func (n node) enable() error {
	if info, err := os.Stat(n.s.sock()); err != nil || info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("no plug-in socket %s: run install first", n.s.sock())
	}
	if _, err := os.Stat(k3sEncrypt); err == nil {
		return errors.New("k3s secrets-encryption is on: this would conflict. Stop")
	}
	if err := n.writeEncConfig("kms-first"); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dropInPath), 0o755); err != nil {
		return err
	}
	if err := writeFile(dropInPath, dropIn(), 0o644); err != nil {
		return err
	}
	say("restarting k3s (the API is down for about a minute; running pods keep running)")
	if err := systemctl("restart", "k3s"); err != nil {
		return err
	}
	if err := n.waitAPI(); err != nil {
		return err
	}
	return showKubectl("get", "nodes")
}

func (n node) tailAudit(count int) {
	lines, err := lastLines(filepath.Join(n.s.dir, "audit.log"), count, 200)
	if err != nil {
		fmt.Println("audit:", err)
		return
	}
	fmt.Println(strings.Join(lines, "\n"))
}

func decodedSecret(ns, name string) (string, error) {
	out, err := kubectlOut(nil, "-n", ns, "get", "secret", name, "-o", "jsonpath={.data.plain}")
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	return string(raw), err
}

func (n node) verify() error {
	say("provider health")
	n.kmsHealth()
	yaml, err := kubectlOut(nil, "create", "namespace", "kms-test", "--dry-run=client", "-o", "yaml")
	if err != nil {
		return err
	}
	if _, err := kubectlOut([]byte(yaml), "apply", "-f", "-"); err != nil {
		return err
	}
	name := fmt.Sprintf("kms-probe-%d", time.Now().Unix())
	plain := fmt.Sprintf("ThisIsPlainText-%d", os.Getpid())
	if _, err := kubectl("-n", "kms-test", "create", "secret", "generic", name, "--from-literal=plain="+plain); err != nil {
		return err
	}
	say("read back through the API")
	got, err := decodedSecret("kms-test", name)
	if err != nil {
		return err
	}
	fmt.Println(got)
	say("what is stored in the datastore")
	glob := filepath.Join(datastoreDir, "state.db*")
	if found, err := anyFileContains(glob, []byte(plain)); err != nil {
		return err
	} else if found {
		return errors.New("FAIL: the plaintext is in the datastore")
	}
	fmt.Println("the plaintext is not in the datastore")
	if found, err := anyFileContains(glob, []byte("k8s:enc:kms:v2:hsmgate")); err != nil {
		return err
	} else if !found {
		return errors.New("no KMS envelope found (check the apiserver log)")
	}
	fmt.Println("OK: a 'k8s:enc:kms:v2:hsmgate' envelope is stored")
	say("hsmgate audit (last lines)")
	n.tailAudit(4)
	return nil
}

var latestVersion = regexp.MustCompile(`"latest_version":[0-9]*`)

func (n node) rotate() error {
	if err := n.writeConfig(2); err != nil {
		return err
	}
	if err := systemctl("reload", "hsmgate-test"); err != nil {
		return err
	}
	time.Sleep(2 * time.Second)
	say("key versions now")
	if body, err := n.hg("/v1/transit/keys/" + keyName); err == nil {
		fmt.Println(latestVersion.FindString(body))
	}
	fmt.Println("waiting 75 s: the apiserver polls the plug-in's Status about once a minute")
	time.Sleep(75 * time.Second)
	name := fmt.Sprintf("kms-rot-%d", time.Now().Unix())
	if _, err := kubectl("-n", "kms-test", "create", "secret", "generic", name, fmt.Sprintf("--from-literal=plain=rotated-%d", os.Getpid())); err != nil {
		return err
	}
	got, err := decodedSecret("kms-test", name)
	if err != nil {
		return err
	}
	fmt.Println(got)
	say("the Secrets written under the first key still open")
	if err := showKubectl("-n", "kms-test", "get", "secrets", "-o", "name"); err != nil {
		return err
	}
	say("hsmgate audit (last lines)")
	n.tailAudit(6)
	return nil
}

func (n node) outage() error {
	say("stopping hsmgate for 30 s")
	if err := systemctl("stop", "hsmgate-test"); err != nil {
		return err
	}
	time.Sleep(20 * time.Second)
	say("provider health while it is down")
	out, _ := kubectl("get", "--raw=/healthz?verbose")
	fmt.Println(strings.Join(grepLines(out, "kms", 0, 0), "\n"))
	say("a Secret write while it is down (observed on k3s v1.36.5: it works, the apiserver reuses a cached DEK; reads after an apiserver restart do need the plug-in)")
	out, err := kubectl("-n", "kms-test", "create", "secret", "generic", "kms-outage", "--from-literal=a=b")
	fmt.Print(out)
	if err == nil {
		fmt.Println("the write worked (cached DEK)")
		if err := showKubectl("-n", "kms-test", "delete", "secret", "kms-outage"); err != nil {
			return err
		}
	} else {
		fmt.Println("the write failed")
	}
	if err := systemctl("start", "hsmgate-test"); err != nil {
		return err
	}
	time.Sleep(3 * time.Second)
	if err := systemctl("restart", "vkk-test"); err != nil {
		return err
	}
	time.Sleep(15 * time.Second)
	say("after the restart")
	out, _ = kubectl("get", "--raw=/healthz?verbose")
	fmt.Println(strings.Join(grepLines(out, "kms", 0, 0), "\n"))
	if err := showKubectl("-n", "kms-test", "create", "secret", "generic", "kms-after-outage", "--from-literal=a=b"); err != nil {
		return err
	}
	fmt.Println("writes work again")
	return nil
}

func (n node) tokenState() {
	body, err := n.hg("/v1/transit/keys/" + keyName)
	if err != nil {
		fmt.Println("hsmgate does not answer:", err)
		return
	}
	for _, m := range regexp.MustCompile(`"token_state":"[a-z]*"`).FindAllString(body, -1) {
		fmt.Println(m)
	}
}

// waitReady waits up to tries*3 s for /readyz and returns the number of tries used.
func waitReady(tries int, probe string) int {
	i := 1
	for ; i <= tries; i++ {
		if _, err := kubectl("--request-timeout=5s", "get", "--raw="+probe); err == nil {
			break
		}
		time.Sleep(3 * time.Second)
	}
	return i
}

// locked and restartOutage look at what happens while the provider is down: the commands are expected to fail, their output is what is looked at.
func (n node) locked() error {
	if !n.s.card {
		return errors.New("locked needs CARD=1")
	}
	cfg := filepath.Join(n.s.dir, "hsmgate.yaml")
	data, err := os.ReadFile(cfg) // #nosec G304 -- the test's own file
	if err != nil {
		return err
	}
	withPIN := cfg + ".with-pin"
	if err := os.WriteFile(withPIN, data, 0o600); err != nil {
		return err
	}
	stripped := withoutPIN(string(data))
	if err := writeFile(cfg, stripped, 0o600); err != nil {
		return err
	}
	fmt.Printf("pin_file lines in the config now: %d\n", strings.Count(stripped, "pin_file"))
	say("restarting hsmgate without the PIN file")
	_ = systemctl("restart", "hsmgate-test")
	time.Sleep(3 * time.Second)
	n.tokenState()
	say("waiting 80 s for the apiserver to poll Status (the probe needs a decrypt)")
	time.Sleep(80 * time.Second)
	out, _ := kubectl("--request-timeout=15s", "get", "--raw=/readyz?verbose")
	fmt.Println(strings.Join(grepLines(out, "kms-providers", 2, 80), "\n"))
	say("a write and a read of an existing Secret while the token is locked")
	out, err = kubectl("--request-timeout=15s", "-n", "kms-test", "create", "secret", "generic", "kms-locked-write", "--from-literal=a=b")
	fmt.Print(out)
	if err == nil {
		fmt.Println("the write worked (cached DEK)")
	} else {
		fmt.Println("the write failed")
	}
	out, _ = kubectl("--request-timeout=15s", "-n", "kms-test", "get", "secrets", "--no-headers")
	fmt.Println(strings.Join(firstFields(out, 3), "\n"))
	say("the PIN file is back: hsmgate restarts and logs in")
	if err := os.Rename(withPIN, cfg); err != nil {
		return err
	}
	_ = systemctl("restart", "hsmgate-test")
	time.Sleep(3 * time.Second)
	n.tokenState()
	waitReady(40, "/readyz")
	out, _ = kubectl("get", "--raw=/readyz?verbose")
	fmt.Println(strings.Join(grepLines(out, "kms-providers", 0, 60), "\n"))
	_, _ = kubectl("-n", "kms-test", "delete", "secret", "kms-locked-write", "--ignore-not-found")
	return nil
}

func (n node) restartOutage() error {
	say("before: the Secrets written under the provider (from verify) must read")
	out, _ := kubectl("--request-timeout=15s", "-n", "kms-test", "get", "secrets", "--no-headers")
	fmt.Println(strings.Join(firstFields(out, 3), "\n"))
	say("stopping the plug-in and hsmgate, then restarting k3s")
	if err := systemctl("stop", "vkk-test", "hsmgate-test"); err != nil {
		return err
	}
	// `systemctl restart k3s` does not return while the provider is unreachable (k3s is Type=notify and its Secret cache cannot list the Secrets
	// stored under the provider): observed on k3s v1.36.5. So the restart is started without waiting, the program looks at the API, which does
	// answer, and then starts the services.
	if err := systemctl("restart", "--no-block", "k3s"); err != nil {
		return err
	}
	i := waitReady(60, "/livez")
	fmt.Printf("(the API answered /livez after about %d s)\n", i*3)
	say("health while the provider is unreachable")
	out, _ = kubectl("--request-timeout=15s", "get", "--raw=/readyz?verbose")
	fmt.Println(strings.Join(grepLines(out, "kms|ready|healthz check failed", 3, 0), "\n"))
	say("reading a Secret that was written under the provider (needs a decrypt; the apiserver has no cached DEK after a restart)")
	out, _ = kubectl("--request-timeout=15s", "-n", "kms-test", "get", "secrets")
	fmt.Println(firstLines(out, 3))
	say("reading a Secret that is not under the provider (kube-system, written before the provider was enabled)")
	out, _ = kubectl("--request-timeout=15s", "-n", "kube-system", "get", "secrets", "--no-headers")
	for _, l := range strings.Split(firstLines(out, 2), "\n") {
		fmt.Println(cutChars(l, 120))
	}
	say("writing a new Secret")
	out, err := kubectl("--request-timeout=15s", "-n", "kms-test", "create", "secret", "generic", "kms-down-write", "--from-literal=a=b")
	fmt.Print(out)
	if err == nil {
		fmt.Println("the write worked")
	} else {
		fmt.Println("the write failed")
	}
	say("bringing hsmgate and the plug-in back")
	_ = systemctl("start", "hsmgate-test")
	time.Sleep(3 * time.Second)
	_ = systemctl("start", "vkk-test")
	i = waitReady(40, "/readyz")
	fmt.Printf("(readyz ok after about %d s)\n", i*3)
	out, _ = kubectl("get", "--raw=/readyz?verbose")
	fmt.Println(strings.Join(grepLines(out, "kms", 0, 0), "\n"))
	say("after: the Secrets read again")
	out, _ = kubectl("--request-timeout=15s", "-n", "kms-test", "get", "secrets", "--no-headers")
	fmt.Println(strings.Join(firstFields(out, 5), "\n"))
	_, _ = kubectl("-n", "kms-test", "delete", "secret", "kms-down-write", "--ignore-not-found")
	return nil
}

func (n node) disable() error {
	if _, err := os.Stat(dropInPath); err != nil {
		fmt.Println("(drop-in not there)")
	}
	if err := n.leaveProvider(); err != nil {
		return err
	}
	if err := n.removeProviderConfig(); err != nil {
		return err
	}
	if err := n.stopUnits(); err != nil {
		return err
	}
	_, _ = kubectl("delete", "namespace", "kms-test", "--ignore-not-found")
	fmt.Printf("done; %s is left for you to remove\n", n.s.dir)
	return nil
}

// leaveProvider puts the identity first, restarts k3s and rewrites every Secret, so that none stays under the provider.
func (n node) leaveProvider() error {
	if err := n.writeEncConfig("identity-first"); err != nil {
		return err
	}
	if err := systemctl("restart", "k3s"); err != nil {
		return err
	}
	if err := n.waitAPI(); err != nil {
		return err
	}
	say("rewriting every Secret so that none stays under the provider")
	all, err := kubectlOut(nil, "get", "secrets", "-A", "-o", "json")
	if err != nil {
		return err
	}
	_, err = kubectlOut([]byte(all), "replace", "-f", "-")
	return err
}

// removeProviderConfig removes the drop-in and the encryption configuration, restarts k3s and shows the nodes.
func (n node) removeProviderConfig() error {
	for _, p := range []string{dropInPath, encConfigPath} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := systemctl("restart", "k3s"); err != nil {
		return err
	}
	if err := n.waitAPI(); err != nil {
		return err
	}
	return showKubectl("get", "nodes")
}

// stopUnits stops and removes the two units of the test.
func (n node) stopUnits() error {
	say("stopping the units")
	if err := systemctl("disable", "--now", "vkk-test", "hsmgate-test"); err != nil {
		return err
	}
	for _, u := range []string{"vkk-test.service", "hsmgate-test.service"} {
		if err := os.Remove(filepath.Join(n.s.unitDir, u)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return systemctl("daemon-reload")
}

var steps = map[string]func(node) error{
	"preflight":      node.preflight,
	"backup":         node.backup,
	"install":        node.install,
	"enable":         node.enable,
	"verify":         node.verify,
	"rotate":         node.rotate,
	"outage":         node.outage,
	"locked":         node.locked,
	"restart-outage": node.restartOutage,
	"disable":        node.disable,
}

func main() {
	if len(os.Args) != 2 || steps[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "run as root on the k3s node")
		os.Exit(1)
	}
	s, err := fromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "k3s-kms-test:", err)
		os.Exit(1)
	}
	if err := steps[os.Args[1]](node{s}); err != nil {
		fmt.Fprintln(os.Stderr, "k3s-kms-test:", err)
		os.Exit(1)
	}
}
