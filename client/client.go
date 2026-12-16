// Package client is the Go client of the Transit face of hsmgate (https://github.com/zystem/hsmgate): it seals a short secret with a key that stays on the token of the service and opens
// it again. It is the standard library only: TLS 1.3 with a client certificate, and no group of the key exchange is named, so that the hybrid one with ML-KEM that Go offers by default is
// agreed when the service takes it (hsmgate's `tls.require_post_quantum` refuses a client without it). The signatures of the certificates are not post-quantum.
//
// What the service answers is read as hsmgate documents it (api/openapi.yaml there): `PUT /v1/transit/encrypt/<key>` and `decrypt/<key>` with a JSON body, the context in base64, the
// ciphertext `vault:v<N>:...`; an error is `{"errors": [...]}` and the header `X-Hsmgate-Retryable` says whether trying again can help.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config says where the service is and who we are to it.
type Config struct {
	URL      string // https://host:port; plain http only for a loopback address (a test, a service on the same machine)
	Key      string // the name of the key in the configuration of hsmgate
	CAFile   string // the CA that signed the certificate of the service (PEM); empty: the system's roots
	CertFile string // our client certificate (PEM)
	KeyFile  string // its private key (PEM)
	// Tries is how many times a call that the service called retryable (or that did not reach it) is made; 0 is DefaultTries.
	Tries int
	// Wait is the pause before the second try, doubled for each next one; 0 is one second.
	Wait time.Duration
	// Timeout is the time of one call; 0 is 15 seconds.
	Timeout time.Duration
}

// DefaultTries is how many times a call is made when it fails in a way that trying again can help.
const DefaultTries = 4

// maxAnswer is how much of an answer is read: an answer of the service is a few hundred bytes.
const maxAnswer = 1 << 20

// Client talks to one hsmgate with one key.
type Client struct {
	cfg   Config
	base  string
	certs *certSource // nil for plain http
	// the transport is made again when the file of the CA changes (a CA that is replaced in a running service)
	mu      sync.Mutex
	hc      *http.Client
	caStamp string
	checked time.Time
	recheck time.Duration
}

// Error is an answer of the service that is not 200.
type Error struct {
	Status     int
	Messages   []string
	Retryable  bool
	retryAfter time.Duration
}

func (e *Error) Error() string {
	msg := strings.Join(e.Messages, "; ")
	if e.Status == 0 { // no answer: the call did not reach the service, or its answer was cut
		return "hsmgate: " + msg
	}
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("hsmgate answered %d: %s", e.Status, msg)
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Transient says whether an error is one that waiting can cure: the service said it is retryable (locked, busy), or a call did not reach it (it is down or starting).
func Transient(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Retryable
}

// New checks the settings and makes the client. It does not call the service.
func New(cfg Config) (*Client, error) {
	u, err := checkURL(cfg)
	if err != nil {
		return nil, err
	}
	c := &Client{cfg: cfg, base: strings.TrimRight(cfg.URL, "/"), recheck: time.Second}
	var pool *x509.CertPool
	if u.Scheme == "https" {
		if pool, err = c.loadTLS(cfg); err != nil {
			return nil, err
		}
	}
	if cfg.Tries <= 0 {
		cfg.Tries = DefaultTries
	}
	if cfg.Wait <= 0 {
		cfg.Wait = time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	c.cfg = cfg
	c.hc = c.newHTTP(pool)
	return c, nil
}

// checkURL checks the address and the key of the settings and returns the parsed address.
func checkURL(cfg Config) (*url.URL, error) {
	if cfg.URL == "" {
		return nil, errors.New("hsmgate client: URL is not set")
	}
	if cfg.Key == "" {
		return nil, errors.New("hsmgate client: Key is not set")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("hsmgate client: URL is not an address of the form https://host:port: %q", cfg.URL)
	}
	if u.Scheme == "http" && !loopback(u.Hostname()) {
		return nil, errors.New("hsmgate client: URL: plain http is accepted for a loopback address only; use https with a client certificate")
	}
	return u, nil
}

// loadTLS reads the client certificate (and again when its files change, so that a renewed certificate is used by the next connection without a restart)
// and the authority, if one is named.
func (c *Client) loadTLS(cfg Config) (*x509.CertPool, error) {
	if cfg.CertFile == "" || cfg.KeyFile == "" {
		return nil, errors.New("hsmgate client: CertFile and KeyFile are not set: hsmgate answers clients with a certificate only")
	}
	var err error
	if c.certs, err = newCertSource(cfg.CertFile, cfg.KeyFile); err != nil {
		return nil, fmt.Errorf("the client certificate of hsmgate: %w", err)
	}
	if cfg.CAFile == "" {
		return nil, nil
	}
	if c.caStamp, err = stampOf(cfg.CAFile); err != nil {
		return nil, fmt.Errorf("hsmgate client: CAFile: %w", err)
	}
	return loadPool(cfg.CAFile)
}

func loadPool(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("hsmgate client: CAFile: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("hsmgate client: CAFile holds no certificate")
	}
	return pool, nil
}

func (c *Client) newHTTP(pool *x509.CertPool) *http.Client {
	tr := &http.Transport{
		// MinVersion only: no CurvePreferences, so that the default of Go, with the hybrid exchange that has ML-KEM, is what is offered.
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, NextProtos: []string{"http/1.1"}}, // the service requires ALPN
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		MaxIdleConns:          2,
		IdleConnTimeout:       60 * time.Second,
	}
	if c.certs != nil {
		tr.TLSClientConfig.GetClientCertificate = c.certs.get
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// client is the HTTP client to use now: when the file of the CA has changed and holds a good CA, a new one, and the connections of the old one are dropped. A file that cannot be
// read or holds no certificate (a replacement that is half written) leaves the old CA in use, and is looked at again at the next check.
func (c *Client) client() *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.CAFile == "" || c.certs == nil || time.Since(c.checked) < c.recheck {
		return c.hc
	}
	c.checked = time.Now()
	if stamp, err := stampOf(c.cfg.CAFile); err == nil && stamp != c.caStamp {
		if pool, err := loadPool(c.cfg.CAFile); err == nil {
			old := c.hc
			c.hc, c.caStamp = c.newHTTP(pool), stamp
			old.CloseIdleConnections()
		}
	}
	return c.hc
}

// Close drops the idle connections.
func (c *Client) Close() { c.client().CloseIdleConnections() }

type request struct {
	Plaintext  string `json:"plaintext,omitempty"`
	Ciphertext string `json:"ciphertext,omitempty"`
	Context    string `json:"context,omitempty"`
}

type answer struct {
	Data struct {
		Ciphertext string `json:"ciphertext"`
		Plaintext  string `json:"plaintext"`
		// the key (GET keys/<name>)
		Name       string `json:"name"`
		Latest     int    `json:"latest_version"`
		MinDecrypt int    `json:"min_decryption_version"`
		TokenState string `json:"token_state"`
		Keys       map[string]struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"keys"`
	} `json:"data"`
	Errors []string `json:"errors"`
}

// Encrypt seals plain under the latest version of the key; aad is the context of the Transit API, bound into the ciphertext (hsmgate checks it against the prefixes the key allows).
func (c *Client) Encrypt(ctx context.Context, aad string, plain []byte) (string, error) {
	if len(plain) == 0 {
		return "", errors.New("hsmgate: nothing to seal")
	}
	a, err := c.call(ctx, "encrypt", request{Plaintext: base64.StdEncoding.EncodeToString(plain), Context: base64.StdEncoding.EncodeToString([]byte(aad))})
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(a.Data.Ciphertext, "vault:v") {
		return "", errors.New("hsmgate: the answer has no ciphertext")
	}
	return a.Data.Ciphertext, nil
}

// Decrypt opens a ciphertext that Encrypt gave, with the same aad (context).
func (c *Client) Decrypt(ctx context.Context, aad, ciphertext string) ([]byte, error) {
	a, err := c.call(ctx, "decrypt", request{Ciphertext: ciphertext, Context: base64.StdEncoding.EncodeToString([]byte(aad))})
	if err != nil {
		return nil, err
	}
	plain, err := base64.StdEncoding.DecodeString(a.Data.Plaintext)
	if err != nil || len(plain) == 0 {
		return nil, errors.New("hsmgate: the answer has no plaintext")
	}
	return plain, nil
}

// call makes one Transit operation (a PUT with a JSON body), again when the service says trying again can help (503, 429, or a call that did not reach it), at most Tries times and never past the context.
func (c *Client) call(ctx context.Context, op string, body request) (answer, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return answer{}, err
	}
	return c.try(ctx, http.MethodPut, c.base+"/v1/transit/"+op+"/"+url.PathEscape(c.cfg.Key), raw)
}

// try makes a request, again when the service says that trying again can help.
func (c *Client) try(ctx context.Context, method, target string, raw []byte) (answer, error) {
	wait := c.cfg.Wait
	var last error
	for try := 1; try <= c.cfg.Tries; try++ {
		a, retry, err := c.once(ctx, method, target, raw)
		if err == nil {
			return a, nil
		}
		last = err
		if !retry || try == c.cfg.Tries {
			break
		}
		var e *Error
		if errors.As(err, &e) && e.retryAfter > 0 {
			wait = max(wait, e.retryAfter)
		}
		select {
		case <-ctx.Done():
			return answer{}, fmt.Errorf("%w (gave up: %v)", last, ctx.Err())
		case <-time.After(wait):
		}
		wait *= 2
	}
	return answer{}, last
}

func (c *Client) once(parent context.Context, method, target string, raw []byte) (answer, bool, error) {
	ctx, cancel := context.WithTimeout(parent, c.cfg.Timeout)
	defer cancel()
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return answer{}, false, err
	}
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client().Do(req)
	if err != nil {
		// the call did not get an answer: the service may be down or restarting, so try again; the text names no secret (the URL has none)
		return answer{}, parent.Err() == nil, &Error{Messages: []string{err.Error()}, Retryable: parent.Err() == nil}
	}
	defer func() { _ = resp.Body.Close() }() // the answer was read; a failed close changes nothing
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return answer{}, parent.Err() == nil, &Error{Messages: []string{"reading the answer: " + err.Error()}, Retryable: parent.Err() == nil}
	}
	var a answer
	_ = json.Unmarshal(data, &a)
	if resp.StatusCode == http.StatusOK {
		return a, false, nil
	}
	e := &Error{Status: resp.StatusCode, Messages: a.Errors}
	switch resp.Header.Get("X-Hsmgate-Retryable") {
	case "true":
		e.Retryable = true
	case "false":
	default: // a proxy or an older service sent none: only what is passing by its status
		e.Retryable = resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusGatewayTimeout
	}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 60 {
		e.retryAfter = time.Duration(s) * time.Second
	}
	return a, e.Retryable, e
}

// Rewrap opens a ciphertext inside the service and seals it again under the latest version of the key, with the same aad: the plaintext never leaves the service. It is the
// operation of a key rotation (the client needs the operation `rewrap` in its grant). A ciphertext that is already under the latest version is sealed again all the same.
func (c *Client) Rewrap(ctx context.Context, aad, ciphertext string) (string, error) {
	a, err := c.call(ctx, "rewrap", request{Ciphertext: ciphertext, Context: base64.StdEncoding.EncodeToString([]byte(aad))})
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(a.Data.Ciphertext, "vault:v") {
		return "", errors.New("hsmgate: the answer has no ciphertext")
	}
	return a.Data.Ciphertext, nil
}

// KeyInfo is what the service says about the key of the client.
type KeyInfo struct {
	Name          string
	LatestVersion int // the version that Encrypt and Rewrap use; the `N` of `vault:vN:` in a new ciphertext
	// MinDecryptionVersion is the oldest version that still opens a ciphertext.
	MinDecryptionVersion int
	// TokenState is the state of the best holder of the latest version: "ready", "locked" or "absent".
	TokenState string
	// Fingerprints maps a version number to the SHA-256 of the public key of that version (hex).
	Fingerprints map[int]string
}

// KeyInfo reads the state of the key (GET keys/<name>). It does not make the token work, so it is the cheap way to ask whether the key is there, which version is the latest (to find
// the ciphertexts that Rewrap should renew) and whether the token is ready. Any grant on the key allows it; the service limits it to 120 a minute for a client and key.
func (c *Client) KeyInfo(ctx context.Context) (KeyInfo, error) {
	a, err := c.try(ctx, http.MethodGet, c.base+"/v1/transit/keys/"+url.PathEscape(c.cfg.Key), nil)
	if err != nil {
		return KeyInfo{}, err
	}
	if a.Data.Name == "" || a.Data.Latest < 1 {
		return KeyInfo{}, errors.New("hsmgate: the answer is not a key")
	}
	info := KeyInfo{Name: a.Data.Name, LatestVersion: a.Data.Latest, MinDecryptionVersion: a.Data.MinDecrypt, TokenState: a.Data.TokenState, Fingerprints: map[int]string{}}
	for v, k := range a.Data.Keys {
		if n, err := strconv.Atoi(v); err == nil {
			info.Fingerprints[n] = k.Fingerprint
		}
	}
	return info, nil
}

// Health asks whether the service is up (GET /v1/sys/health): nil means that it answered 200. It answers at once, touches no token and names no key (use KeyInfo for the state of the
// token). It is made once, with no retries, so that a readiness check says what is true now; an error is an *Error as for the other calls. (The `version` in the answer of the service is
// the fixed word "hsmgate", not a version, so it is not given.)
func (c *Client) Health(ctx context.Context) error {
	_, _, err := c.once(ctx, http.MethodGet, c.base+"/v1/sys/health", nil)
	return err
}

// certSource gives the client certificate and reads the files again when they have changed (a renewal by cert-manager or by `hsmgate ca client`). When the new files cannot be
// read (a renewal that is half written) the last good certificate stays in use.
type certSource struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              tls.Certificate
	stamp             string
}

func stampOf(files ...string) (string, error) {
	var b strings.Builder
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%d:%d;", st.ModTime().UnixNano(), st.Size())
	}
	return b.String(), nil
}

func newCertSource(certFile, keyFile string) (*certSource, error) {
	s := &certSource{certFile: certFile, keyFile: keyFile}
	stamp, err := stampOf(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	if s.cert, err = tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return nil, err
	}
	s.stamp = stamp
	return s, nil
}

func (s *certSource) get(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stamp, err := stampOf(s.certFile, s.keyFile); err == nil && stamp != s.stamp {
		if cert, err := tls.LoadX509KeyPair(s.certFile, s.keyFile); err == nil {
			s.cert, s.stamp = cert, stamp
		}
	}
	c := s.cert
	return &c, nil
}
