package server

import (
	"bytes"
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zystem/hsmgate/internal/audit"
	"github.com/zystem/hsmgate/internal/config"
)

// Every face writes the key exchange of the connection into its audit line, and tls.require_post_quantum refuses a client that has only a classical one.
func TestTLSGroupInTheAuditAndRequiredPostQuantum(t *testing.T) {
	dir := t.TempDir()
	ca := mk(t, "ca", nil, true, false)
	srvCert := mk(t, "hsmgate", &ca, false, true)
	good := mk(t, "openbao", &ca, false, false)
	cfg := baseConfig(t, dir, ca, srvCert)
	cfg.KMSJSON.Enabled, cfg.KMSGRPC.Enabled, cfg.KMSRest.Enabled = true, true, true
	// a face that is on needs a key on it, each with a private key of its own
	for i, name := range []string{"on-json", "on-grpc", "on-rest"} {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(strings.Repeat(fmt.Sprintf("%02x", 0x21+i), 32)), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg.Tokens[0].Keys[name] = file
		k := config.Key{AAD: config.AAD{Mode: "fixed"}, Versions: []config.Version{{Token: "soft", Label: name}}}
		k.KMSJSON, k.KMSGRPC, k.KMSRest = i == 0, i == 1, i == 2
		if i != 0 {
			k.KMSJSONUsage = config.UsageEncryptDecrypt
		}
		cfg.Keys[name] = k
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	log := &bytes.Buffer{}
	s, err := New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.HTTP.ErrorLog = newErrorLog(io.Discard) // the refused handshakes below are expected
	go func() { _ = s.Serve(l) }()            // ends with the server
	defer func() { _ = s.HTTP.Close() }()     // clean-up at the end of the test
	pool := x509.NewCertPool()
	pool.AddCert(ca.x)
	base := "https://" + l.Addr().String()

	// one request of each face on a new connection; the answer does not matter here, the audit line does
	faces := []struct{ face, method, path, contentType, target, body string }{
		{"transit", "PUT", "/v1/transit/encrypt/bao-seal", "application/json", "", `{"plaintext":"aGk="}`},
		{"kmsjson", "POST", "/", "application/x-amz-json-1.1", "TrentService.Encrypt", `{}`},
		{"kmsgrpc", "POST", cfg.KMSGRPC.TokenPath, "application/x-www-form-urlencoded", "", "grant_type=x"},
		{"kmsrest", "POST", "/" + cfg.KMSRest.Tenant + "/oauth2/v2.0/token", "application/x-www-form-urlencoded", "", "grant_type=x"},
	}
	call := func(i int, groups []tls.CurveID) error {
		f := faces[i]
		cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{NextProtos: []string{"http/1.1"}, RootCAs: pool, Certificates: []tls.Certificate{good.cert}, CurvePreferences: groups}}}
		req, err := http.NewRequest(f.method, base+f.path, strings.NewReader(f.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", f.contentType)
		if f.target != "" {
			req.Header.Set("X-Amz-Target", f.target)
		}
		resp, err := cl.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body) // the check that follows would show it
		return resp.Body.Close()
	}
	lines := func() []audit.Event {
		var out []audit.Event
		d := json.NewDecoder(bytes.NewReader(log.Bytes()))
		for d.More() {
			var e audit.Event
			if err := d.Decode(&e); err != nil {
				t.Fatal(err)
			}
			out = append(out, e)
		}
		log.Reset()
		return out
	}

	for i, f := range faces {
		for _, c := range []struct {
			offer []tls.CurveID
			want  string
		}{{nil, "X25519MLKEM768"}, {[]tls.CurveID{tls.X25519}, "X25519"}, {[]tls.CurveID{tls.CurveP256}, "CurveP256"}} {
			if fips140.Enabled() && c.want == "X25519" { // X25519 alone is not offered in FIPS 140-3 mode: the handshake must fail, with nothing in the audit
				if err := call(i, c.offer); err == nil || len(lines()) != 0 {
					t.Errorf("%s: X25519 alone in FIPS mode: %v", f.face, err)
				}
				continue
			}
			if err := call(i, c.offer); err != nil {
				t.Fatalf("%s %s: %v", f.face, c.want, err)
			}
			got := lines()
			if len(got) != 1 || got[0].Face != f.face || got[0].TLSGroup != c.want {
				t.Errorf("%s: want one line with tls_group %s, got %+v", f.face, c.want, got)
			}
		}
	}

	// the reload turns the requirement on for the connections that follow
	strict := *cfg
	strict.TLS.RequirePostQuantum = true
	if err := s.Reload(&strict); err != nil {
		t.Fatal(err)
	}
	for _, classical := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521} {
		if err := call(0, []tls.CurveID{classical}); err == nil {
			t.Errorf("%v: the handshake was not refused", classical)
		}
	}
	if got := lines(); len(got) != 0 {
		t.Errorf("a refused handshake wrote an audit line: %+v", got)
	}
	for _, hybrid := range postQuantumGroups {
		if err := call(0, []tls.CurveID{hybrid}); err != nil {
			t.Errorf("%v: %v", hybrid, err)
			continue
		}
		if got := lines(); len(got) != 1 || got[0].TLSGroup != hybrid.String() {
			t.Errorf("%v: %+v", hybrid, got)
		}
	}
	// a client that offers both gets the hybrid one even when it names the classical group first
	if err := call(0, []tls.CurveID{tls.X25519, tls.X25519MLKEM768}); err != nil {
		t.Fatal(err)
	}
	if got := lines(); len(got) != 1 || got[0].TLSGroup != "X25519MLKEM768" {
		t.Errorf("both offered: %+v", got)
	}
}

func TestRequirePostQuantumNeedsTLS(t *testing.T) {
	_, err := config.Parse([]byte("insecure_loopback_client: c\ntls: {require_post_quantum: true}\ntokens: []\nkeys: {}\nclients: []\n"))
	if err == nil || !strings.Contains(err.Error(), "require_post_quantum") {
		t.Errorf("accepted together with plain HTTP: %v", err)
	}
}
