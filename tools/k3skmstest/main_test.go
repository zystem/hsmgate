package main

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func testSettings() settings {
	return settings{dir: "/opt/t", sockDir: "/run/s", unitDir: "/etc/u", port: "18443", cardLabel: "cinim"}
}

func TestHsmgateConfigSoftIsYAMLWithTheKeyAndTheClient(t *testing.T) {
	for _, versions := range []int{1, 2} {
		text, err := hsmgateConfig(testSettings(), versions)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatalf("versions %d: not YAML: %v\n%s", versions, err, text)
		}
		if doc["listen"] != "127.0.0.1:18443" {
			t.Fatalf("listen = %v", doc["listen"])
		}
		keys := doc["keys"].(map[string]any)["k8s-etcd"].(map[string]any)["versions"].([]any)
		if len(keys) != versions {
			t.Fatalf("versions: want %d, got %d", versions, len(keys))
		}
		tokens := doc["tokens"].([]any)[0].(map[string]any)["keys"].(map[string]any)
		if len(tokens) != versions {
			t.Fatalf("token keys: want %d, got %d", versions, len(tokens))
		}
		client := doc["clients"].([]any)[0].(map[string]any)
		if client["name"] != "kube-kms" {
			t.Fatalf("client = %v", client)
		}
	}
}

func TestHsmgateConfigCard(t *testing.T) {
	s := testSettings()
	s.card, s.cardKeyID, s.cardPIN, s.cardSerial = true, "01", "/etc/pin", "ABC"
	text, err := hsmgateConfig(s, 1)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("not YAML: %v\n%s", err, text)
	}
	tok := doc["tokens"].([]any)[0].(map[string]any)
	if tok["type"] != "pkcs11" || tok["token_serial"] != "ABC" || tok["pin_file"] != "/etc/pin" || tok["token_label"] != "cinim" {
		t.Fatalf("token = %v", tok)
	}
	if _, err := hsmgateConfig(s, 2); err == nil || !strings.Contains(err.Error(), "CARD=1") {
		t.Fatalf("rotate with a card must be refused, got %v", err)
	}
	for _, miss := range []func(*settings){func(x *settings) { x.cardKeyID = "" }, func(x *settings) { x.cardPIN = "" }, func(x *settings) { x.cardSerial = "" }} {
		c := s
		miss(&c)
		if _, err := hsmgateConfig(c, 1); err == nil {
			t.Fatal("a missing card setting must be refused")
		}
	}
}

func TestWithoutPINTakesOnlyThePINSetting(t *testing.T) {
	s := testSettings()
	s.card, s.cardKeyID, s.cardPIN, s.cardSerial = true, "01", "/etc/pin", "ABC"
	text, _ := hsmgateConfig(s, 1)
	stripped := withoutPIN(text)
	if strings.Contains(stripped, "pin_file") || !strings.Contains(stripped, "token_serial") || !strings.Contains(stripped, "keys: {m: 01}") {
		t.Fatalf("stripped:\n%s", stripped)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(stripped), &doc); err != nil {
		t.Fatalf("not YAML after the PIN is taken away: %v", err)
	}
}

func TestEncryptionConfigOrder(t *testing.T) {
	for order, firstKey := range map[string]string{"kms-first": "kms", "identity-first": "identity"} {
		text, err := encryptionConfig(order, "/run/s/kms.sock")
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Kind      string
			Resources []struct {
				Resources []string
				Providers []map[string]any
			}
		}
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatalf("%s: %v", order, err)
		}
		p := doc.Resources[0].Providers
		if doc.Kind != "EncryptionConfiguration" || len(p) != 2 {
			t.Fatalf("%s: %+v", order, doc)
		}
		if _, ok := p[0][firstKey]; !ok {
			t.Fatalf("%s: the first provider is %v", order, p[0])
		}
		if kms, ok := p[map[string]int{"kms": 0, "identity": 1}[firstKey]]["kms"].(map[string]any); ok && kms["endpoint"] != "unix:///run/s/kms.sock" {
			t.Fatalf("endpoint = %v", kms["endpoint"])
		}
	}
	if _, err := encryptionConfig("other", "/x"); err == nil {
		t.Fatal("an unknown order must be refused")
	}
}

func TestUnitsNameTheFilesOfTheTest(t *testing.T) {
	hs, pl := units(testSettings())
	for _, want := range []string{"ExecStart=/opt/t/hsmgate serve -config /opt/t/hsmgate.yaml", "ExecReload=/bin/kill -HUP $MAINPID"} {
		if !strings.Contains(hs, want) {
			t.Errorf("hsmgate unit lacks %q:\n%s", want, hs)
		}
	}
	for _, want := range []string{"Requires=hsmgate-test.service", "VAULT_CLIENT_KEY=/opt/t/certs/kms.key", "-vault-address https://127.0.0.1:18443",
		"-socket unix:///run/s/kms.sock", "ExecStartPre=/bin/mkdir -p /run/s"} {
		if !strings.Contains(pl, want) {
			t.Errorf("plug-in unit lacks %q:\n%s", want, pl)
		}
	}
	if !strings.Contains(dropIn(), `encryption-provider-config=`+encConfigPath) {
		t.Errorf("drop-in = %q", dropIn())
	}
}

func TestGrepAndFields(t *testing.T) {
	text := "[+]ping ok\n[+]kms-provider-0 ok\n[-]KMS-two failed: x\nother\n"
	if got := grepLines(text, "kms", 0, 0); len(got) != 2 || got[1] != "[-]KMS-two failed: x" {
		t.Fatalf("grep = %q", got)
	}
	if got := grepLines(text, "kms", 1, 6); len(got) != 1 || got[0] != "[+]kms" {
		t.Fatalf("grep max/cut = %q", got)
	}
	if got := firstFields("a 1\n\n  b 2\nc 3\n", 2); strings.Join(got, ",") != "a,b" {
		t.Fatalf("fields = %q", got)
	}
	if got := firstLines("1\n2\n3\n", 2); got != "1\n2" {
		t.Fatalf("firstLines = %q", got)
	}
}

func TestFileContainsAcrossThePieces(t *testing.T) {
	dir := t.TempDir()
	needle := []byte("k8s:enc:kms:v2:hsmgate")
	// the needle starts just before the end of the first 1 MiB piece, so that it is in two pieces
	data := append(make([]byte, 1<<20-5), needle...)
	data = append(data, make([]byte, 100)...)
	path := filepath.Join(dir, "state.db")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.db-wal"), []byte("nothing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := fileContains(path, needle); err != nil || !ok {
		t.Fatalf("a needle across two pieces: %v %v", ok, err)
	}
	if ok, _ := fileContains(path, []byte("absent-text")); ok {
		t.Fatal("found a text that is not there")
	}
	if ok, err := anyFileContains(filepath.Join(dir, "state.db*"), needle); err != nil || !ok {
		t.Fatalf("anyFileContains: %v %v", ok, err)
	}
	if ok, _ := anyFileContains(filepath.Join(dir, "none*"), needle); ok {
		t.Fatal("no files, no match")
	}
}

func TestLastLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("one\ntwo\nthree-long-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := lastLines(path, 2, 5)
	if err != nil || strings.Join(got, "|") != "two|three" {
		t.Fatalf("got %q %v", got, err)
	}
	if _, err := lastLines(path+".none", 2, 5); err == nil {
		t.Fatal("a missing file must be an error")
	}
}

func TestCertificatesWorkTogether(t *testing.T) {
	dir := t.TempDir()
	if err := writeCerts(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("ca.pem is not a certificate")
	}
	load := func(name string) *x509.Certificate {
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	srv, kms := load("srv"), load("kms")
	if _, err := srv.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("the server certificate does not verify: %v", err)
	}
	if err := srv.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatalf("the server certificate is not for 127.0.0.1: %v", err)
	}
	if _, err := kms.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("the client certificate does not verify: %v", err)
	}
	if kms.Subject.CommonName != "kube-kms" {
		t.Fatalf("client CN = %q", kms.Subject.CommonName)
	}
	for _, k := range []string{"ca.key", "srv.key", "kms.key"} {
		if info, err := os.Stat(filepath.Join(dir, k)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v, %v", k, info.Mode(), err)
		}
	}
}

func TestNewHexKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k1.hex")
	if err := newHexKey(path); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(path)
	if len(first) != 64 || strings.ContainsAny(string(first), "\n ") {
		t.Fatalf("key = %q", first)
	}
	if err := newHexKey(path); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(path); string(again) != string(first) {
		t.Fatal("an existing key must be kept")
	}
}

func TestCopyTreeKeepsModesAndLinks(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "src"), filepath.Join(t.TempDir(), "dst")
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "secret"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/secret", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dst, "sub", "secret")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", info, err)
	}
	if target, err := os.Readlink(filepath.Join(dst, "link")); err != nil || target != "sub/secret" {
		t.Fatalf("link: %q %v", target, err)
	}
}

func TestInstallBinaryReplacesAndWriteFileRenames(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	_ = os.WriteFile(src, []byte("new"), 0o600)
	_ = os.WriteFile(dst, []byte("old"), 0o644)
	if err := installBinary(src, dst); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "new" {
		t.Fatalf("dst = %q", got)
	}
	if info, _ := os.Stat(dst); info.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %v", info.Mode())
	}
	if err := writeFile(dst, "text", 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst + ".new"); !os.IsNotExist(err) {
		t.Fatal("the temporary file must be gone")
	}
}

func TestFromEnv(t *testing.T) {
	t.Setenv("PORT", "70000")
	if _, err := fromEnv(); err == nil {
		t.Fatal("a port out of range must be refused")
	}
	t.Setenv("PORT", "")
	t.Setenv("D", "")
	t.Setenv("CARD", "1")
	s, err := fromEnv()
	if err != nil || s.dir != "/opt/hsmgate-test" || s.port != "18443" || !s.card || s.cardLabel != "cinim" {
		t.Fatalf("defaults: %+v %v", s, err)
	}
}

func TestHgCallsHsmgateWithTheClientCertificate(t *testing.T) {
	dir := t.TempDir()
	if err := writeCerts(filepath.Join(dir, "certs"), time.Now()); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "certs/srv.pem"), filepath.Join(dir, "certs/srv.key"))
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := os.ReadFile(filepath.Join(dir, "certs/ca.pem"))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 1 || r.TLS.PeerCertificates[0].Subject.CommonName != "kube-kms" {
			http.Error(w, "no client certificate", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"latest_version":2,"path":"` + r.URL.Path + `"}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	s := testSettings()
	s.dir, s.port = dir, port
	body, err := node{s}.hg("/v1/transit/keys/k8s-etcd")
	if err != nil {
		t.Fatal(err)
	}
	if got := latestVersion.FindString(body); got != `"latest_version":2` || !strings.Contains(body, "/v1/transit/keys/k8s-etcd") {
		t.Fatalf("body = %q (%q)", body, got)
	}
}
