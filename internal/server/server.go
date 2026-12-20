// Package server wires the configuration into a running service: tokens, policy, audit, the Transit face, and TLS 1.3 with a required client certificate.
//
// A configuration is applied as a whole ("generation"): the configuration, the tokens (as views with their own label map), the policy, how clients are
// identified and the TLS settings are prepared and checked first and published together; a reload that fails changes nothing. SIGHUP is the way in (Reload).
package server

import (
	"bytes"
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/zystem/hsmgate/internal/audit"
	"github.com/zystem/hsmgate/internal/authn"
	"github.com/zystem/hsmgate/internal/backend"
	"github.com/zystem/hsmgate/internal/config"
	"github.com/zystem/hsmgate/internal/face/kmsgrpc"
	"github.com/zystem/hsmgate/internal/face/kmsjson"
	"github.com/zystem/hsmgate/internal/face/kmsrest"
	"github.com/zystem/hsmgate/internal/face/transit"
	"github.com/zystem/hsmgate/internal/gate"
	"github.com/zystem/hsmgate/internal/kmsops"
	"github.com/zystem/hsmgate/internal/metrics"
	"github.com/zystem/hsmgate/internal/peer"
	"github.com/zystem/hsmgate/internal/policy"
	"github.com/zystem/hsmgate/internal/say"
	"github.com/zystem/hsmgate/internal/scheme/ecies"
)

// maxDrain bounds the wait for requests of an old generation before the tokens a reload dropped are closed anyway (a stuck driver call cannot be cancelled).
const maxDrain = 10 * time.Minute

type generation struct {
	creds  map[string]kmsjson.Cred // the signing credentials of the second face, by access key id
	gcreds map[string]kmsgrpc.Cred // the service accounts of the gRPC face, by issuer
	rcreds map[string]kmsrest.Cred // the credentials of the REST face, by client id
	cfg    *config.Config
	tokens map[string]backend.Token
	auth   *authn.Authenticator
	tlsCfg *tls.Config
	pol    *policy.Policy
}

type Server struct {
	HTTP     *http.Server
	Insecure bool

	audit     *audit.Log
	face      *transit.Face
	kms       *kmsjson.Face // nil when the second face is off
	grpc      *kmsgrpc.Face // nil when the gRPC face is off
	rest      *kmsrest.Face // nil when the REST face is off
	gate      *gate.Gate
	maxConns  int
	stats     *metrics.Registry
	auditFile *audit.File // nil when the audit goes to standard output or to a writer given by a test

	mu  sync.RWMutex
	gen *generation

	// checkOnly: built for `hsmgate check`. A pin_file is read to see that it can be, and never sent: a wrong PIN would cost a try of the card.
	checkOnly bool
}

// Version is the version of the program, set by the main package before New. The Transit face tells it to a client with a verified certificate (sys/health); empty: it is never told.
var Version string

// New builds the service from a checked configuration; auditOut nil means the file of the configuration, or standard output.
func New(cfg *config.Config, auditOut io.Writer) (*Server, error) {
	return build(cfg, auditOut, false)
}

// NewCheck builds the service for `hsmgate check`: as New, but no token is given a PIN, so a card with a pin_file stays locked (its public keys are read without a login).
func NewCheck(cfg *config.Config, auditOut io.Writer) (*Server, error) {
	return build(cfg, auditOut, true)
}

func build(cfg *config.Config, auditOut io.Writer, checkOnly bool) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	auditFile, auditOut, err := openAudit(cfg, auditOut, os.Stdout)
	if err != nil {
		return nil, err
	}
	if err := checkFIPS(cfg); err != nil {
		return nil, err
	}
	s := &Server{audit: newAuditLog(cfg, auditOut, os.Stderr), auditFile: auditFile, checkOnly: checkOnly}
	gen, _, fresh, err := s.prepare(cfg, nil)
	if err != nil {
		closeTokens(fresh)
		return nil, err
	}
	s.gen = gen
	s.face = &transit.Face{Cfg: cfg, Tokens: gen.tokens, Policy: gen.pol, Audit: s.audit, Version: Version}
	conc, maxConns, wait := limitsOf(cfg.Limits)
	s.maxConns = maxConns
	if cfg.Metrics.Enabled {
		s.stats = metrics.New(cfg.Metrics.Detail == "full")
		s.audit.Observer = s.stats.Observe
	}
	s.gate = gate.New(conc, wait)
	s.face.Limit(s.gate)
	s.HTTP = &http.Server{Addr: cfg.Listen, Handler: s.handler(cfg, gen), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: newErrorLog(nil), HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 16}}
	if cfg.InsecureLoopbackClient != "" {
		if err := s.insecureLoopback(cfg, gen); err != nil {
			return nil, err
		}
		return s, nil
	}
	s.secure(cfg, gen)
	return s, nil
}

// limitsOf gives the limits of the configuration, with the defaults for what it leaves at 0: 8 operations at once, 128 connections, a wait of 2 seconds.
func limitsOf(l config.Limits) (conc, maxConns int, wait time.Duration) {
	conc, maxConns, wait = l.MaxConcurrent, l.MaxConnections, time.Duration(l.QueueSeconds)*time.Second
	if conc == 0 {
		conc = 8
	}
	if maxConns == 0 {
		maxConns = 128
	}
	if wait == 0 {
		wait = 2 * time.Second
	}
	return conc, maxConns, wait
}

// handler makes the faces that the configuration turns on, and the handler that sends a request to the one that handles it (the Transit face is the rest).
func (s *Server) handler(cfg *config.Config, gen *generation) http.Handler {
	var handler http.Handler = s.face
	if cfg.KMSJSON.Enabled {
		s.kms = &kmsjson.Face{Cfg: cfg, Tokens: gen.tokens, Policy: gen.pol, Audit: s.audit, Creds: gen.creds, Gate: s.gate, Created: time.Now(), Fails: peer.NewFailures(), MacKeys: kmsops.NewMacCache()}
		handler = route(handler, kmsjson.IsKMSJSON, s.kms)
	}
	if cfg.KMSGRPC.Enabled {
		s.grpc = kmsgrpc.New(s.audit, s.gate, cfg.KMSGRPC.TokenPath)
		handler = route(handler, s.grpc.Handles, s.grpc)
	}
	if cfg.KMSRest.Enabled {
		s.rest = kmsrest.New(s.audit, s.gate, cfg.KMSRest.Tenant)
		handler = route(handler, s.rest.Handles, s.rest)
	}
	return handler
}

// route sends the requests that handles accepts to face, and the others to inner.
func route(inner http.Handler, handles func(*http.Request) bool, face http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handles(r) {
			face.ServeHTTP(w, r)
			return
		}
		inner.ServeHTTP(w, r)
	})
}

// insecureLoopback sets up the mode with no client certificate (the Insecure mode), which only a loopback address may have.
func (s *Server) insecureLoopback(cfg *config.Config, gen *generation) error {
	if !loopback(cfg.Listen) {
		closeTokens(gen.tokens)
		return fmt.Errorf("insecure_loopback_client is allowed on a loopback address only")
	}
	who := cfg.InsecureLoopbackClient
	s.face.Identify = func(*http.Request) (string, bool) { return who, true }
	if s.kms != nil {
		s.kms.Identify = func(*http.Request) (string, bool) { return "", true } // no certificate: the client is the one of the credential
	}
	if s.grpc != nil {
		s.grpc.Reload(cfg, gen.tokens, gen.pol, func(*http.Request) (string, bool) { return "", true }, gen.gcreds)
	}
	if s.rest != nil {
		s.rest.Reload(cfg, gen.tokens, gen.pol, func(*http.Request) (string, bool) { return "", true }, gen.rcreds)
	}
	s.Insecure = true
	return nil
}

// secure sets up the TLS mode: the client is the one of its certificate.
func (s *Server) secure(cfg *config.Config, gen *generation) {
	s.face.Identify = identifier(gen.auth)
	if s.kms != nil {
		s.kms.Identify = identifier(gen.auth)
	}
	if s.grpc != nil {
		s.grpc.Reload(cfg, gen.tokens, gen.pol, identifier(gen.auth), gen.gcreds)
	}
	if s.rest != nil {
		s.rest.Reload(cfg, gen.tokens, gen.pol, identifier(gen.auth), gen.rcreds)
	}
	// the configuration of a connection is taken at its handshake, so a reload applies to the next connection (and requests are judged by the current CA anyway)
	// (MinVersion and ClientAuth here are the floor if the function ever returned nothing: TLS 1.3 and a verified certificate, or a certificate that is not shown, never less)
	s.HTTP.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		// ALPN is required: a client that offers none is refused before anything else is looked at. (A client that offers a list with no protocol of ours is refused by the library with the alert no_application_protocol.)
		if len(h.SupportedProtos) == 0 {
			return nil, ErrNoALPN
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.gen.tlsCfg, nil
	}}
}

// checkFIPS: with require_fips, checks that the cryptographic module is in FIPS 140-3 mode.
func checkFIPS(cfg *config.Config) error {
	if cfg.RequireFIPS && !fips140.Enabled() {
		return fmt.Errorf("require_fips: the Go cryptographic module is not in FIPS 140-3 mode (start with GODEBUG=fips140=on, or use a binary built with GOFIPS140)")
	}
	if fips140.Enabled() && !ecies.Approved(cfg.SealSuite) {
		return fmt.Errorf("seal_suite %s uses an algorithm that is not approved in the FIPS 140-3 mode this process runs in: use ecies2 or ecies3", cfg.SealSuite)
	}
	return nil
}

func identifier(a *authn.Authenticator) transit.Identify {
	return func(r *http.Request) (string, bool) { return a.Identify(r.TLS) }
}

// prepare builds a generation from a configuration without changing anything that is running. old is the current generation (nil at the start).
// fresh are the tokens that were opened for it: the caller closes them if the generation is not used. removed are tokens of old that the new one does not name.
func (s *Server) prepare(cfg *config.Config, old *generation) (gen *generation, removed map[string]backend.Token, fresh map[string]backend.Token, err error) {
	fresh = map[string]backend.Token{}
	tokens, err := s.openTokens(cfg, old, fresh)
	if err != nil {
		return nil, nil, fresh, err
	}
	if err := VerifyDistinct(cfg, tokens); err != nil {
		return nil, nil, fresh, err
	}
	if err := VerifyReplicas(cfg, tokens); err != nil {
		return nil, nil, fresh, err
	}
	var roots *x509.CertPool
	var tcfg *tls.Config
	if cfg.InsecureLoopbackClient == "" {
		if tcfg, err = loadTLS(cfg); err != nil {
			return nil, nil, fresh, err
		}
		roots = tcfg.ClientCAs
	}
	gcreds, err := kmsgrpc.LoadCreds(cfg)
	if err != nil {
		return nil, nil, fresh, err
	}
	rcreds, err := kmsrest.LoadCreds(cfg)
	if err != nil {
		return nil, nil, fresh, err
	}
	creds, err := loadCreds(cfg)
	if err != nil {
		return nil, nil, fresh, err
	}
	var counters *policy.Counters
	if old != nil {
		counters = old.pol.Counters()
	}
	gen = &generation{creds: creds, gcreds: gcreds, rcreds: rcreds, cfg: cfg, tokens: tokens, auth: authn.New(cfg.Clients, roots), tlsCfg: tcfg, pol: policy.New(cfg, counters)}
	return gen, goneTokens(old, tokens), fresh, nil
}

// openTokens opens the tokens of the configuration: a card of old that is the same one is kept (its keys are looked at again), and each one opened here is put in fresh (also
// when a later one fails, so that the caller can close it).
func (s *Server) openTokens(cfg *config.Config, old *generation, fresh map[string]backend.Token) (map[string]backend.Token, error) {
	tokens := map[string]backend.Token{}
	for _, t := range cfg.Tokens {
		var prev backend.Token
		if old != nil {
			prev = old.tokens[t.Name]
		}
		if err := s.openToken(t, prev, tokens, fresh); err != nil {
			return nil, err
		}
	}
	return tokens, nil
}

func (s *Server) openToken(t config.Token, prev backend.Token, tokens, fresh map[string]backend.Token) error {
	switch t.Type {
	case "soft":
		k, err := backend.NewSoft(t.Keys)
		if err != nil {
			return fmt.Errorf("token %s: %w", t.Name, err)
		}
		tokens[t.Name] = k
	case "pkcs11":
		return s.openPKCS11(t, prev, tokens, fresh)
	}
	return nil
}

func (s *Server) openPKCS11(t config.Token, prev backend.Token, tokens, fresh map[string]backend.Token) error {
	pc := backend.PKCS11Config{Module: t.Module, TokenLabel: t.TokenLabel, TokenSerial: t.TokenSerial, Keys: t.Keys}
	if p, ok := prev.(*backend.PKCS11); ok {
		if !p.SameToken(pc) {
			return fmt.Errorf("token %s: module, token_label and token_serial cannot change in a reload: restart", t.Name)
		}
		tokens[t.Name] = p.View(t.Keys)
		return nil
	}
	p, err := backend.OpenPKCS11(pc)
	if err != nil {
		return fmt.Errorf("token %s: %w", t.Name, err)
	}
	fresh[t.Name] = p
	tokens[t.Name] = p
	switch {
	case t.PinFile == "":
	case s.checkOnly:
		checkPINFile(os.Stderr, t.Name, t.PinFile)
	default:
		unlockFromFile(p, t.Name, t.PinFile)
	}
	return nil
}

// goneTokens are the tokens of old that the new generation does not use: a token is gone when no token of the new generation is the same physical token (by identity, not by
// name: a name can be given to another token).
func goneTokens(old *generation, tokens map[string]backend.Token) map[string]backend.Token {
	removed := map[string]backend.Token{}
	if old == nil {
		return removed
	}
	for n, t := range old.tokens {
		still := false
		for _, nt := range tokens {
			if sameToken(t, nt) {
				still = true
			}
		}
		if !still {
			removed[n] = t
		}
	}
	return removed
}

// postQuantumGroups are the hybrid key exchanges (an elliptic curve and ML-KEM) that tls.require_post_quantum leaves.
var postQuantumGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

func loadTLS(cfg *config.Config) (*tls.Config, error) {
	pool := x509.NewCertPool()
	ca, err := os.ReadFile(cfg.TLS.ClientCA)
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("tls.client_ca: no certificates read")
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLS.Cert, cfg.TLS.Key)
	if err != nil {
		return nil, err
	}
	auth := tls.RequireAndVerifyClientCert
	if cfg.CertOptional() { // a certificate that is shown is still verified; a connection without one is judged per request: the Transit face refuses it, the KMS-JSON face only for clients that may
		auth = tls.VerifyClientCertIfGiven
	}
	t := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: auth, ClientCAs: pool, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	if cfg.TLS.RequirePostQuantum {
		t.CurvePreferences = postQuantumGroups // a filter of the library's list: the order stays the library's
	}
	return t, nil
}

// ErrNoALPN is what a client that offers no ALPN protocol gets: the handshake fails, and this line is in the log of the service.
var ErrNoALPN = errors.New("the client offered no ALPN protocol: it must offer http/1.1 (or h2); see docs/troubleshooting.md")

// VerifyDistinct checks that, with a key-service face in use, no two keys of the configuration hold the same public key (and so the same private key) whatever their labels, ids or token
// names say (audit of 2026-10-21, CR-01; config.distinctKeys does the part that the configuration alone can tell). A holder that does not answer now is skipped here; a pinned
// fingerprint covers it, and the next reload looks again.
func VerifyDistinct(cfg *config.Config, tokens map[string]backend.Token) error {
	inUse := cfg.KMSJSON.Enabled || cfg.KMSGRPC.Enabled || cfg.KMSRest.Enabled
	for _, k := range cfg.Keys {
		inUse = inUse || k.OnAnyFace()
	}
	if !inUse {
		return nil
	}
	names := make([]string, 0, len(cfg.Keys))
	for n := range cfg.Keys {
		names = append(names, n)
	}
	sort.Strings(names)
	owner := map[string]string{}
	for _, name := range names {
		for i, v := range cfg.Keys[name].Versions {
			for _, h := range v.Holders() {
				tok, ok := tokens[h.Token]
				if !ok {
					continue
				}
				pt, err := tok.Point(h.Label)
				if err != nil {
					continue
				}
				fp := fingerprintOf(pt)
				if other, taken := owner[fp]; taken && other != name {
					return fmt.Errorf("keys %s and %s (version %d) hold the same public key %s: with the KMS-JSON face in use every key needs a private key of its own", other, name, i+1, fp[:16])
				}
				owner[fp] = name
			}
		}
	}
	return nil
}

// VerifyReplicas checks that every holder of a key version that answers must have the same public key (and the pinned one, if the version has a fingerprint).
// A holder that cannot answer now (card out) is skipped here and judged again at every use.
func VerifyReplicas(cfg *config.Config, tokens map[string]backend.Token) error {
	for name, k := range cfg.Keys {
		for i, v := range k.Versions {
			var first []byte
			for _, h := range v.Holders() {
				tok, ok := tokens[h.Token]
				if !ok {
					return fmt.Errorf("key %s version %d: unknown token %q", name, i+1, h.Token)
				}
				pt, err := tok.Point(h.Label)
				if err != nil {
					continue
				}
				if v.Fingerprint != "" && !equalFold(v.Fingerprint, fingerprintOf(pt)) {
					return fmt.Errorf("key %s version %d: token %s holds a key that is not the pinned fingerprint", name, i+1, h.Token)
				}
				if first == nil {
					first = pt
				} else if string(first) != string(pt) {
					return fmt.Errorf("key %s version %d: token %s holds a different key than the first holder", name, i+1, h.Token)
				}
			}
		}
	}
	return nil
}

// Reload applies a new configuration as a whole, or not at all. The listen address, the admin socket, the audit file, the limits, the profiles and the metrics need a restart.
func (s *Server) Reload(cfg *config.Config) error {
	if s.Insecure {
		return fmt.Errorf("reload is for the TLS mode")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	s.mu.RLock()
	old := s.gen
	s.mu.RUnlock()
	if err := needsRestart(old.cfg, cfg); err != nil {
		return err
	}
	if err := samePINFiles(old.cfg, cfg); err != nil {
		return err
	}
	if err := checkFIPS(cfg); err != nil {
		return err
	}
	gen, removed, fresh, err := s.prepare(cfg, old)
	if err != nil {
		closeTokens(fresh) // only what this attempt opened; nothing that is running was touched
		return err
	}
	s.mu.Lock()
	s.gen = gen
	s.mu.Unlock()
	waitOld := s.reloadFaces(cfg, gen)
	// a token that is gone tries no PIN that was waiting for it, also while its last requests finish
	for _, t := range removed {
		if w, ok := t.(interface{ StopWaiting() }); ok {
			w.StopWaiting()
		}
	}
	// tokens the new configuration no longer uses are logged out when the requests that began with the old generation are done
	go func() {
		done := make(chan struct{})
		go func() { waitOld(); close(done) }()
		select {
		case <-done:
		case <-time.After(maxDrain):
		}
		closeTokens(removed)
	}()
	return nil
}

// reloadFaces gives the new generation to every face that is on, and returns what waits for the requests that began with the old one.
func (s *Server) reloadFaces(cfg *config.Config, gen *generation) func() {
	waitOld := s.face.Reload(cfg, gen.tokens, gen.pol, identifier(gen.auth))
	if s.kms != nil {
		waitKMS := s.kms.Reload(cfg, gen.tokens, gen.pol, identifier(gen.auth), gen.creds)
		waitFirst := waitOld
		waitOld = func() { waitFirst(); waitKMS() }
	}
	if s.grpc != nil {
		waitGRPC := s.grpc.Reload(cfg, gen.tokens, gen.pol, identifier(gen.auth), gen.gcreds)
		waitFirst := waitOld
		waitOld = func() { waitFirst(); waitGRPC() }
	}
	if s.rest != nil {
		waitRest := s.rest.Reload(cfg, gen.tokens, gen.pol, identifier(gen.auth), gen.rcreds)
		waitFirst := waitOld
		waitOld = func() { waitFirst(); waitRest() }
	}
	return waitOld
}

// needsRestart is the error for a change that a reload cannot apply, in the order of the checks: the faces, then the profiles and the metrics, then the rest.
func needsRestart(oc, cfg *config.Config) error {
	if cfg.KMSJSON.Enabled != oc.KMSJSON.Enabled {
		return fmt.Errorf("kmsjson.enabled cannot change in a reload: restart")
	}
	if cfg.KMSGRPC.Enabled != oc.KMSGRPC.Enabled || cfg.KMSGRPC.TokenPath != oc.KMSGRPC.TokenPath {
		return fmt.Errorf("kmsgrpc.enabled and kmsgrpc.token_path cannot change in a reload: restart")
	}
	if cfg.KMSRest.Enabled != oc.KMSRest.Enabled || cfg.KMSRest.Tenant != oc.KMSRest.Tenant {
		return fmt.Errorf("kmsrest.enabled and kmsrest.tenant cannot change in a reload: restart")
	}
	// the profiles and the metrics are set up when the process starts (the admin handler, the counters, the observer of the audit line): a reload that changed them would be accepted
	// and do nothing, and an operator who turned the profiles off would believe that they are off
	if cfg.Debug.Pprof != oc.Debug.Pprof || cfg.Metrics.Enabled != oc.Metrics.Enabled || cfg.Metrics.Detail != oc.Metrics.Detail {
		return fmt.Errorf("debug.pprof, metrics.enabled and metrics.detail cannot change in a reload: restart")
	}
	if !sameProcessSettings(oc, cfg) {
		return fmt.Errorf("listen, admin_socket, audit.*, limits and transit.mount cannot change in a reload: restart")
	}
	return nil
}

// sameProcessSettings: the settings that are used when the process starts are the same in both.
func sameProcessSettings(oc, cfg *config.Config) bool {
	return cfg.Listen == oc.Listen && cfg.AdminSocket == oc.AdminSocket && cfg.Audit.File == oc.Audit.File && cfg.Audit.Stdout == oc.Audit.Stdout &&
		cfg.Audit.MaxSizeMB == oc.Audit.MaxSizeMB && cfg.Audit.MaxFiles == oc.Audit.MaxFiles && cfg.Audit.Sync == oc.Audit.Sync &&
		cfg.Audit.WriteTimeoutSeconds == oc.Audit.WriteTimeoutSeconds && cfg.Limits == oc.Limits && cfg.Transit.Mount == oc.Transit.Mount
}

// Tokens is the current set (the admin door uses it).
func (s *Server) Tokens() map[string]backend.Token {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gen.tokens
}

// Describe lists, for `hsmgate check`, every key version with the fingerprint of its public key and the state of its holders.
func (s *Server) Describe() []string {
	var out []string
	g := s.gen
	for _, name := range sortedKeys(g.cfg.Keys) {
		for i, v := range g.cfg.Keys[name].Versions {
			for j, h := range v.Holders() {
				fp, st := "(unreadable)", g.tokens[h.Token].State()
				if pt, err := g.tokens[h.Token].Point(h.Label); err == nil {
					fp = fingerprintOf(pt)
				}
				role := "primary"
				if j > 0 {
					role = "replica"
				}
				pin := ""
				if v.Fingerprint != "" {
					pin = " pinned=" + v.Fingerprint
				}
				out = append(out, fmt.Sprintf("key %s v%d %s token=%s state=%s fingerprint=%s%s", name, i+1, role, h.Token, st, fp, pin))
			}
		}
	}
	return out
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func (s *Server) Serve(l net.Listener) error {
	l = newLimitListener(l, s.maxConns)
	if s.Insecure {
		return s.HTTP.Serve(l)
	}
	return s.HTTP.ServeTLS(l, "", "")
}

// samePINFiles refuses a reload that adds, removes or moves the pin_file of a token that stays. The PIN source belongs to the token as it was opened (it may be waiting
// for the card), so a change that looked accepted would leave the old file in use.
func samePINFiles(old, next *config.Config) error {
	was := map[string]string{}
	for _, t := range old.Tokens {
		if t.Type == "pkcs11" {
			was[t.Name] = t.PinFile
		}
	}
	for _, t := range next.Tokens {
		if f, ok := was[t.Name]; ok && t.Type == "pkcs11" && f != t.PinFile {
			return fmt.Errorf("token %s: pin_file cannot change in a reload: restart", t.Name)
		}
	}
	return nil
}

// waitingUnlocker is a token that can keep a PIN source until it is there (backend.PKCS11).
type waitingUnlocker interface {
	UnlockFrom(read func() ([]byte, error), done func(error)) (waiting bool, err error)
}

// unlockFromFile unlocks a token with its pin_file: the PIN is tried once, now or when the token is first there. The service starts either way and says why a token is locked.
func unlockFromFile(u waitingUnlocker, name, path string) {
	read := func() ([]byte, error) { return readPIN(path) }
	// a file that cannot be read is said at the start, not when the card arrives
	pin, err := read()
	if err != nil {
		fmt.Fprintf(os.Stderr, "hsmgate: token %s stays locked: %v\n", name, err)
		return
	}
	clear(pin)
	waiting, err := u.UnlockFrom(read, func(err error) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "hsmgate: token %s stays locked: %v\n", name, err)
			return
		}
		fmt.Fprintf(os.Stderr, "hsmgate: token %s is there now and was unlocked with its pin_file\n", name)
	})
	switch {
	case waiting:
		fmt.Fprintf(os.Stderr, "hsmgate: token %s: its pin_file waits and will be tried when the token can be used: %v\n", name, err)
	case err != nil:
		fmt.Fprintf(os.Stderr, "hsmgate: token %s stays locked: %v\n", name, err)
	}
}

// checkPINFile says whether a pin_file can be read, as the service would read it, without sending the PIN anywhere. The service would start with such a token locked, so it
// is a warning, not a refusal.
func checkPINFile(w io.Writer, name, path string) {
	pin, err := readPIN(path)
	if err != nil {
		say.F(w, "hsmgate: warning: token %s would stay locked: %v\n", name, err)
		return
	}
	clear(pin)
	say.F(w, "hsmgate: token %s: its pin_file can be read; the PIN was not tried\n", name)
}

// readPIN reads a PIN file; the line end is not a part of the PIN. The caller clears what it gets.
func readPIN(path string) ([]byte, error) {
	pin, err := backend.ReadSecretFile(path, 256)
	if err != nil {
		return nil, err
	}
	for len(pin) > 0 && (pin[len(pin)-1] == '\n' || pin[len(pin)-1] == '\r') {
		pin = pin[:len(pin)-1]
	}
	return pin, nil
}

func closeTokens(m map[string]backend.Token) {
	for _, t := range m {
		if c, ok := t.(interface{ Close() }); ok {
			c.Close()
		}
	}
}

// openAudit says where the audit goes: out when a test gives one; otherwise the file of the configuration (also to stdout with audit.stdout), or stdout alone.
// The *audit.File (nil when there is no file) is what a SIGHUP reopens.
func openAudit(cfg *config.Config, out, stdout io.Writer) (*audit.File, io.Writer, error) {
	if out != nil {
		return nil, out, nil
	}
	if cfg.Audit.File == "" {
		return nil, stdout, nil
	}
	f, err := audit.OpenFile(cfg.Audit.File, int64(cfg.Audit.MaxSizeMB)<<20, cfg.Audit.MaxFiles)
	if err != nil {
		return nil, nil, err
	}
	if err := f.SetSync(cfg.Audit.Sync); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("audit.sync: %w", err)
	}
	f.Warn = func(err error) {
		fmt.Fprintln(os.Stderr, "hsmgate: audit rotation failed, the file stays in use and grows:", err)
	}
	if cfg.Audit.Stdout {
		return f, io.MultiWriter(f, stdout), nil
	}
	return f, f, nil
}

// newAuditLog makes the audit log over out with the time limit of the configuration; a line that timed out and was written later (or failed) is told on warn.
func newAuditLog(cfg *config.Config, out, warn io.Writer) *audit.Log {
	l := audit.New(out)
	l.SetWriteTimeout(time.Duration(cfg.Audit.WriteTimeoutSeconds) * time.Second)
	l.Late = func(e audit.Event, took time.Duration, err error) {
		if err != nil {
			say.F(warn, "hsmgate: the audit line of request %s, held up for %v, failed: %v\n", e.RequestID, took.Round(time.Millisecond), err)
			return
		}
		say.F(warn, "hsmgate: the audit line of request %s was written late, after %v: its call was refused (503); the audit can be written again\n", e.RequestID, took.Round(time.Millisecond))
	}
	return l
}

// ReopenAudit opens the audit file again (after logrotate renamed it); nothing to do when the audit is not a file of the service.
func (s *Server) ReopenAudit() error {
	if s.auditFile == nil {
		return nil
	}
	return s.auditFile.Reopen()
}

// Close stops the listener, logs the tokens out and makes them forget their PIN. The signal handler of `serve` calls it.
func (s *Server) Close() {
	_ = s.HTTP.Close() // the error that made us stop is the one to report
	closeTokens(s.Tokens())
}

func sameToken(a, b backend.Token) bool {
	ia, oka := a.(interface{ Identity() any })
	ib, okb := b.(interface{ Identity() any })
	return oka && okb && ia.Identity() == ib.Identity()
}

// signingSecret is a copy of the SigV4 secret in the content of its file, without the white space around it; the service keeps it, because a signature is checked with it. It
// takes the buffer over and clears all of it, whether it accepts the secret or not.
func signingSecret(content []byte, shortest int) ([]byte, error) {
	defer clear(content)
	sec := bytes.TrimSpace(content)
	if len(sec) < shortest {
		return nil, fmt.Errorf("the signing secret is shorter than %d bytes", shortest)
	}
	return append([]byte(nil), sec...), nil
}

// loadCreds reads the signing secrets of the clients that have a credential: each from its own file, which must be the kind of file a key is (owner, mode, size).
func loadCreds(cfg *config.Config) (map[string]kmsjson.Cred, error) {
	creds := map[string]kmsjson.Cred{}
	for _, c := range cfg.Clients {
		if c.SigV4 == nil {
			continue
		}
		b, err := backend.ReadSecretFile(c.SigV4.SecretFile, 256)
		if err != nil {
			return nil, fmt.Errorf("client %s: sigv4.secret_file: %w", c.Name, err)
		}
		shortest := 20
		if c.SigV4.NoCert {
			shortest = 32
		}
		sec, err := signingSecret(b, shortest)
		if err != nil {
			return nil, fmt.Errorf("client %s: %w", c.Name, err)
		}
		from, err := c.SigV4.Prefixes()
		if err != nil {
			return nil, fmt.Errorf("client %s: %w", c.Name, err)
		}
		creds[c.SigV4.AccessKeyID] = kmsjson.Cred{Client: c.Name, Secret: sec, NoCert: c.SigV4.NoCert, From: from}
	}
	return creds, nil
}

// evicted renders the count of the access tokens a face gave up while they were live.
func evicted(face string, count func() (clientLimit, tableFull uint64)) []metrics.Gauge {
	c, t := count()
	const name, help = "hsmgate_tokens_evicted_total", "Live access tokens given up for a new one, by face and by the limit that was met."
	return []metrics.Gauge{
		{Name: name, Help: help, Counter: true, Labels: fmt.Sprintf("face=%q,reason=%q", face, "client_limit"), Value: float64(c)},
		{Name: name, Help: help, Counter: true, Labels: fmt.Sprintf("face=%q,reason=%q", face, "table_full"), Value: float64(t)},
	}
}

// metricsHandler renders the counters and the state of the tokens and of the line to them, for the admin socket.
func (s *Server) metricsHandler() http.Handler {
	if s.stats == nil { // off unless the configuration turns it on
		return nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var g []metrics.Gauge
		tokens := s.Tokens()
		names := make([]string, 0, len(tokens))
		for n := range tokens {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			state := tokens[n].State()
			for _, st := range []string{"ready", "locked", "absent"} {
				v := 0.0
				if st == state {
					v = 1
				}
				g = append(g, metrics.Gauge{Name: "hsmgate_token_state", Help: "1 for the state a token is in.", Labels: fmt.Sprintf("token=%q,state=%q", n, st), Value: v})
			}
		}
		g = append(g,
			metrics.Gauge{Name: "hsmgate_gate_running", Help: "Operations at the tokens now.", Value: float64(s.gate.Running())},
			metrics.Gauge{Name: "hsmgate_gate_waiting", Help: "Operations waiting for their turn at the tokens.", Value: float64(s.gate.InLine())})
		if s.grpc != nil {
			g = append(g, evicted("kmsgrpc", s.grpc.TokensEvicted)...)
		}
		if s.rest != nil {
			g = append(g, evicted("kmsrest", s.rest.TokensEvicted)...)
		}
		g = append(g, metrics.RuntimeGauges()...)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.stats.Write(w, g)
	})
}
