package transit

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The exact version is told to a peer whose client certificate was verified, and to no one else: a connection without a certificate (allowed when a client has `no_cert`) gets the
// fixed word, as does a service that was not given a version.
func TestHealthTellsTheVersionOnlyWithAVerifiedCertificate(t *testing.T) {
	r := newRig(t, nil)
	verified := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
	shownOnly := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}} // shown, not verified: never happens with the server's TLS settings, but is not trusted either
	for _, c := range []struct {
		name    string
		version string
		state   *tls.ConnectionState
		want    string
	}{
		{"verified certificate", "v1.2.3", verified, "v1.2.3"},
		{"no TLS state", "v1.2.3", nil, "hsmgate"},
		{"no certificate", "v1.2.3", &tls.ConnectionState{}, "hsmgate"},
		{"a certificate that is not verified", "v1.2.3", shownOnly, "hsmgate"},
		{"no version given", "", verified, "hsmgate"},
	} {
		r.face.Version = c.version
		req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
		req.TLS = c.state
		w := httptest.NewRecorder()
		r.face.ServeHTTP(w, req)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"version":"`+c.want+`"`) {
			t.Errorf("%s: %d %s, want version %q", c.name, w.Code, w.Body.String(), c.want)
		}
	}
}
