// Package config is hsmgate.yaml: tokens, keys, clients, listeners. Everything is checked at load; a bad file never starts a service.
package config

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/zystem/hsmgate/internal/scheme/ecies"
)

type Config struct {
	Listen string `yaml:"listen"`
	TLS    TLS    `yaml:"tls"`
	// SealSuite is the suite of the sealed format that the service writes: "ecies2" (the default: HKDF-SHA-256 and AES-256-GCM), "ecies3" (HKDF-SHA-512 and AES-256-GCM) or "ecies4"
	// (HKDF-SHA-256 and XChaCha20-Poly1305: another cipher family, not approved in a FIPS 140-3 module). Every suite is always read, so that changing this at a reload (or after a
	// break of an algorithm) leaves the texts that exist openable; `rewrap` moves them to the new suite (docs/key-management.md).
	SealSuite string `yaml:"seal_suite"`
	// RequireFIPS: refuse to start unless the process runs with the Go cryptographic module in FIPS 140-3 mode (GODEBUG=fips140=on, or a binary built with GOFIPS140; docs/compliance.md). It says nothing about the token.
	RequireFIPS bool `yaml:"require_fips"`
	// InsecureLoopbackClient, when set, serves plain HTTP on a loopback address as this client: for tests and development only.
	InsecureLoopbackClient string `yaml:"insecure_loopback_client"`
	Transit                struct {
		Mount string `yaml:"mount"`
	} `yaml:"transit"`
	// KMSJSON turns on the second face: a subset of the JSON API of cloud key services of the same name-shape (docs/specs/kms-json.md). It shares the listener with Transit.
	KMSJSON struct {
		Enabled bool   `yaml:"enabled"`
		Region  string `yaml:"region"` // the region string of the credential scope that clients sign with; default "local"
		// MacCacheSeconds: how long the MAC key derived from a key on the token is kept in memory (0: not at all, one ECDH on the token for every MAC). A cache makes MACs fast and puts
		// a key derived from the token's key into the memory of the process for that time.
		MacCacheSeconds int `yaml:"mac_cache_seconds"`
		// AuditMessagePrefix: write the first 6 bytes of the hash of a signed or authenticated message into the audit line (to tie a line to a message). Off by default: the hash of a
		// message with little variety can be guessed from its prefix by whoever reads the log (audit of 2026-10-21).
		AuditMessagePrefix bool `yaml:"audit_message_prefix"`
	} `yaml:"kmsjson"`
	// Metrics: GET /metrics on the admin socket, off unless enabled. Detail "basic" (the default) counts decisions by face and outcome class only; "full" adds the operation and the
	// result words of the audit log. What is counted tells when secrets are used and how much is refused, so it is treated as sensitive (docs/threat-model.md).
	Metrics struct {
		Enabled bool   `yaml:"enabled"`
		Detail  string `yaml:"detail"`
	} `yaml:"metrics"`
	// Debug: tools for finding what is wrong inside a running process, off unless turned on; they are served on the admin socket (mode 0600) only. Pprof serves the profiles of the
	// process (CPU, heap, goroutines): a heap profile holds memory that may hold secrets, so it is for the operator who holds the socket, never for a network.
	Debug struct {
		Pprof bool `yaml:"pprof"`
	} `yaml:"debug"`
	// KMSGRPC turns on the gRPC face: the API of a cloud key service as its client libraries speak it (gRPC over HTTP/2, authenticated by a bearer token that a client gets by
	// proving that it holds the private key of a service account). It shares the listener with the other faces. Project, Location and KeyRing make the resource names
	// ("projects/P/locations/L/keyRings/R/cryptoKeys/KEY"); the defaults are "hsmgate", "global" and "main".
	KMSGRPC struct {
		Enabled   bool   `yaml:"enabled"`
		Project   string `yaml:"project"`
		Location  string `yaml:"location"`
		KeyRing   string `yaml:"key_ring"`
		TokenPath string `yaml:"token_path"` // where clients ask for a token; default /oauth2/token
		// TokenAudiences are the values of "aud" that the assertion of a token exchange may carry (the token endpoint as the client library knows it, "token_uri" of the service
		// account file, for example "https://kms.example.org/oauth2/token"). BearerAudiences are the same for a JWT used directly as the bearer (the service the library names,
		// for example "https://cloudkms.googleapis.com/"). Both are required when a client has a jwt credential: without them a JWT that was signed for another service that trusts
		// the same key is taken here. AllowAnyAudience lets them be empty, and then "aud" is not checked, for clients that write none (the default of the Go client library).
		TokenAudiences   []string `yaml:"token_audiences"`
		BearerAudiences  []string `yaml:"bearer_audiences"`
		AllowAnyAudience bool     `yaml:"allow_any_audience"`
	} `yaml:"kmsgrpc"`
	// KMSRest turns on the REST face: the API of a cloud key vault as its client libraries speak it (JSON over HTTPS, authenticated by a bearer token that a client gets by
	// proving its client secret or the private key of its credential at the token endpoint). It shares the listener with the other faces. Tenant is the directory identifier that
	// appears in the token path; the default is "hsmgate".
	KMSRest struct {
		Enabled bool   `yaml:"enabled"`
		Tenant  string `yaml:"tenant"`
		// Audiences are the values of "aud" that the client assertion may carry (the token endpoint as the client library knows it, for example
		// "https://kms.example.org/hsmgate/oauth2/v2.0/token"). Required when a client proves itself with a key (oauth.public_key_file); a client secret has no "aud".
		// AllowAnyAudience lets the list be empty, and then "aud" is not checked.
		Audiences        []string `yaml:"audiences"`
		AllowAnyAudience bool     `yaml:"allow_any_audience"`
	} `yaml:"kmsrest"`
	// AdminSocket is a unix socket (mode 0600) for unlock and status; unset: no admin door.
	AdminSocket string `yaml:"admin_socket"`
	// Limits bound the work that reaches the tokens at once (a card serves one operation at a time). Changing them needs a restart.
	Limits Limits `yaml:"limits"`
	Audit  struct {
		File string `yaml:"file"`
		// Stdout: with a file, also write every line to standard output (a log collector of a container reads it there). Without a file the audit is on standard output anyway.
		Stdout bool `yaml:"stdout"`
		// MaxSizeMB: rotate the file by the service when it would pass this size (MiB); 0 (the default) means no limit and no rotation by the service. MaxFiles: how many older files
		// (audit.log.1 is the newest) are kept; 0 means 5. Both need File.
		MaxSizeMB int `yaml:"max_size_mb"`
		MaxFiles  int `yaml:"max_files"`
		// Sync: write every line to the disk (fsync) before the call is answered, so that a line that was answered for survives a power loss (without it the line is in the cache of
		// the kernel, which a crash of the process does not lose and a power loss does, for some seconds). Needs File. It costs an fsync for every call.
		Sync bool `yaml:"sync"`
		// WriteTimeoutSeconds: how long one line may take to be written before its call is refused (503); 0 means 10. Bounds a reader of standard output that stopped
		// reading, or a disk that does not answer: the calls then fail instead of hanging.
		WriteTimeoutSeconds int `yaml:"write_timeout_seconds"`
	} `yaml:"audit"`
	Tokens  []Token        `yaml:"tokens"`
	Keys    map[string]Key `yaml:"keys"`
	Clients []Client       `yaml:"clients"`
}

type Limits struct {
	MaxConcurrent int `yaml:"max_concurrent"` // operations that may run or wait for a token at once; default 8
	QueueSeconds  int `yaml:"queue_seconds"`  // how long one may wait for its turn before 503; default 2
	// MaxConnections: connections open at once on the listener (the next waits in the backlog); default 128. A client holds one or a few; with HTTP/2 each carries at most 16 requests at a time.
	MaxConnections int `yaml:"max_connections"`
}

type TLS struct {
	Cert     string `yaml:"cert"`
	Key      string `yaml:"key"`
	ClientCA string `yaml:"client_ca"`
	// RequirePostQuantum: only the hybrid post-quantum key exchanges are agreed to; a client without ML-KEM fails the handshake.
	RequirePostQuantum bool `yaml:"require_post_quantum"`
}

// Token is one physical (or software) token. Type "soft" holds private keys in files: tests and development.
type Token struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"` // soft or pkcs11
	// soft: label -> file with 64 hex digits. pkcs11: label -> CKA_ID of the key pair, in hex.
	Keys map[string]string `yaml:"keys"`
	// pkcs11 only
	Module      string `yaml:"module"`
	TokenLabel  string `yaml:"token_label"`
	TokenSerial string `yaml:"token_serial"`
	// PinFile: tried once, at start or when the token is first there; needs TokenSerial. Without it the token starts locked until `hsmgate unlock`.
	PinFile string `yaml:"pin_file"`
}

// Key is a named key of the Transit face. Versions[i] is version i+1; the last one is the latest.
type Key struct {
	Versions []Version `yaml:"versions"`
	AAD      AAD       `yaml:"aad"`
	MaxBytes int       `yaml:"max_bytes"`
	// MACHash is the hash of the HMAC of a key with the usage generate_verify_mac: "sha256" (the default), "sha384" or "sha512". It is chosen per key, so that a key can be made with
	// another hash if one is ever broken; the faces name the algorithm the key has (HMAC_SHA_256, HS384, ...) and refuse a request for another one.
	MACHash string `yaml:"mac_hash"`
	// KMSJSON lets clients with the "derive" right use the key through the KMS-JSON face: ECDH with a key that stays on the token. That face has no context, so whoever may derive
	// can open anything sealed to the key: such a key must be in "fixed" mode (a key in context mode would lose the isolation of its contexts) and is best dedicated to this use.
	KMSJSON bool `yaml:"kmsjson"`
	// KMSGRPC and KMSRest expose the key on the other two key-service faces (the gRPC one and the REST one), with the same usage and the same rules as KMSJSON.
	KMSGRPC bool `yaml:"kmsgrpc"`
	KMSRest bool `yaml:"kmsrest"`
	// KMSJSONUsage: "key_agreement" (the default: DeriveSharedSecret, the client seals and opens) or "encrypt_decrypt" (Encrypt, Decrypt, ReEncrypt, GenerateDataKey: the service seals
	// and opens, as in the Transit face, and the request's EncryptionContext is the additional data) or "sign_verify" (Sign and Verify: ECDSA P-256 with SHA-256, the signature made on the
	// token; the key label must be used by no other key) or "generate_verify_mac" (GenerateMac and VerifyMac: HMAC-SHA-256 with a key derived on the token by ECDH, see
	// internal/keyops/mac.go; the key label must be used by no other key). One key has one usage: the right to derive would open anything sealed to the key.
	KMSJSONUsage string `yaml:"kmsjson_usage"`
}

const (
	UsageKeyAgreement   = "key_agreement"
	UsageEncryptDecrypt = "encrypt_decrypt"
	UsageSignVerify     = "sign_verify"
	UsageMAC            = "generate_verify_mac"
)

// MACBits is the size in bits of the hash of the key's HMAC: 256, 384 or 512.
func (k Key) MACBits() int {
	switch k.MACHash {
	case "sha384":
		return 384
	case "sha512":
		return 512
	}
	return 256
}

// OnAnyFace reports whether the key is exposed on at least one of the key-service faces; the rules about names, usages and separate private keys hold for all of them.
func (k Key) OnAnyFace() bool { return k.KMSJSON || k.KMSGRPC || k.KMSRest }

// OnFace reports whether the key is exposed on the face of this name ("kmsjson", "kmsgrpc", "kmsrest").
func (k Key) OnFace(face string) bool {
	switch face {
	case "kmsjson":
		return k.KMSJSON
	case "kmsgrpc":
		return k.KMSGRPC
	case "kmsrest":
		return k.KMSRest
	}
	return false
}

// Usage of a key on the KMS-JSON face.
func (k Key) Usage() string {
	if k.KMSJSONUsage == "" {
		return UsageKeyAgreement
	}
	return k.KMSJSONUsage
}

// Version is one version of a key. Replicas are other tokens that hold the same key (a spare card made from a DKEK backup): they are tried, in order,
// when the first token cannot answer; their public key must be the same, or the configuration is refused.
type Version struct {
	Token    string    `yaml:"token"`
	Label    string    `yaml:"label"`
	Replicas []Replica `yaml:"replicas"`
	// Fingerprint, when set, pins the public key of this version (hex, as `hsmgate check` prints it): a holder with another key is never used.
	Fingerprint string `yaml:"fingerprint"`
}

type Replica struct {
	Token string `yaml:"token"`
	Label string `yaml:"label"`
}

// Holders lists the primary and then the replicas.
func (v Version) Holders() []Replica {
	return append([]Replica{{v.Token, v.Label}}, v.Replicas...)
}

// AAD says how the additional data of the AEAD is made. Mode "fixed": a constant for the key, no context accepted (OpenBao's seal sends none;
// the default value is the one kekd used, so that existing ciphertexts open). Mode "context": the context of the request, exactly, required,
// and it must begin with one of Allow.
type AAD struct {
	Mode  string   `yaml:"mode"`
	Fixed string   `yaml:"fixed"`
	Allow []string `yaml:"allow"`
}

type Client struct {
	Name     string           `yaml:"name"`
	Identity Identity         `yaml:"identity"`
	Keys     map[string]Grant `yaml:"keys"`
	// SigV4 is the credential that this client signs its requests with on the KMS-JSON face (inside the same mutual TLS). The secret is read from a file (mode 0600), never from this file.
	SigV4 *SigV4 `yaml:"sigv4"`
	// JWT is the credential on the gRPC face: the client holds the private key of a service account and proves it with a signed token (RS256); the service holds the public key.
	JWT *JWT `yaml:"jwt"`
	// OAuth is the credential on the REST face: a client id with a secret (read from a file) or with the public key of a certificate whose private key the client holds.
	OAuth *OAuth `yaml:"oauth"`
}

// OAuth is an application credential as the REST face knows it. Exactly one of SecretFile (32 bytes or more) and PublicKeyFile (RSA, 2048 bits or more) is set. AllowFrom and NoCert
// mean what they mean for SigV4.
type OAuth struct {
	ClientID      string   `yaml:"client_id"`
	SecretFile    string   `yaml:"secret_file"`
	PublicKeyFile string   `yaml:"public_key_file"`
	AllowFrom     []string `yaml:"allow_from"`
	NoCert        bool     `yaml:"no_cert"`
}

// JWT is a service account as the gRPC face knows it. Issuer is the "client_email" of the service account file; PublicKeyFile is a PEM public key (RSA, at least 2048 bits) or a
// certificate. AllowFrom and NoCert mean what they mean for SigV4: addresses the credential may be used from (required for NoCert), and no client certificate needed.
type JWT struct {
	Issuer        string   `yaml:"issuer"`
	PublicKeyFile string   `yaml:"public_key_file"`
	AllowFrom     []string `yaml:"allow_from"`
	NoCert        bool     `yaml:"no_cert"`
}

// NoCertCredential reports whether some credential of the client lets it call without a client certificate.
func (c Client) NoCertCredential() bool {
	return (c.SigV4 != nil && c.SigV4.NoCert) || (c.JWT != nil && c.JWT.NoCert) || (c.OAuth != nil && c.OAuth.NoCert)
}

type SigV4 struct {
	AccessKeyID string `yaml:"access_key_id"`
	SecretFile  string `yaml:"secret_file"`
	// AllowFrom limits the addresses this credential may be used from (addresses or CIDR blocks; the address of the TCP peer, never a header). Empty: any, which NoCert does not allow.
	AllowFrom []string `yaml:"allow_from"`
	// NoCert: this client may call with the signature alone, without a client certificate, for programs that cannot present one (the SDKs of cloud key services take only a CA bundle).
	// It is one proof instead of two: the secret is then the only thing that says who calls, and it must be 32 bytes or more. Allowed for keys of the usages encrypt_decrypt, sign_verify
	// and generate_verify_mac (not key_agreement), from listed addresses. A secret that is stolen and used from a listed address signs or makes MACs as the client: give such a client
	// keys of its own and per_minute limits. The client needs no identity (if it has one, a certificate that is shown must still agree).
	NoCert bool `yaml:"no_cert"`
}

// Prefixes reads AllowFrom.
func (s SigV4) Prefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, a := range s.AllowFrom {
		if p, err := netip.ParsePrefix(a); err == nil {
			out = append(out, p.Masked())
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return nil, fmt.Errorf("allow_from: %q is not an address or a CIDR block", a)
		}
		ip = ip.Unmap()
		out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
	}
	return out, nil
}

// Identity says how a client is recognised: any one that is set must match. URI is a URI SAN, SHA256 the hex SHA-256 of the certificate, CN the last resort.
type Identity struct {
	URI    string `yaml:"uri"`
	SHA256 string `yaml:"sha256"`
	CN     string `yaml:"cn"`
}

type Grant struct {
	Ops       []string `yaml:"ops"`
	PerMinute int      `yaml:"per_minute"`
	PerDay    int      `yaml:"per_day"`
	// Contexts narrows a key in context mode for this client: the context of a request must begin with one of these (and with one of the key's own aad.allow).
	// Empty: no narrowing beyond the key's. This is how a client certificate of one namespace is kept to the contexts of that namespace.
	Contexts []string `yaml:"contexts"`
}

const DefaultMaxBytes = 8192

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the path is the operator's own argument
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse reads and checks a configuration; unknown fields are errors (a misspelt policy line must not be silently ignored).
func Parse(raw []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

const (
	MaxBytesLimit = 1 << 20 // the largest max_bytes
	maxRate       = 1_000_000
)

func isHex(s string, n int) bool {
	if n > 0 && len(s) != n {
		return false
	}
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Validate checks the configuration as a whole. Ambiguity is an error: duplicate names, two clients with one identity, limits that read as "none" by accident.
// The checks run in the order of the helpers below, and the first error is the one reported.
func (c *Config) Validate() error {
	if c.Transit.Mount == "" {
		c.Transit.Mount = "transit"
	}
	if err := c.validateLimits(); err != nil {
		return err
	}
	if err := c.validateAudit(); err != nil {
		return err
	}
	if err := c.validateMetrics(); err != nil {
		return err
	}
	if err := c.validateSeal(); err != nil {
		return err
	}
	if err := c.validateTransportOptions(); err != nil {
		return err
	}
	tokens, err := c.validateTokens()
	if err != nil {
		return err
	}
	if err := c.validateKeys(tokens); err != nil {
		return err
	}
	if err := c.validateClients(); err != nil {
		return err
	}
	if err := c.validateKMSJSON(); err != nil {
		return err
	}
	if err := c.validateKMSGRPC(); err != nil {
		return err
	}
	return c.validateKMSRest()
}

func (c *Config) validateLimits() error {
	if c.Limits.MaxConcurrent < 0 || c.Limits.QueueSeconds < 0 || c.Limits.MaxConcurrent > 1024 || c.Limits.QueueSeconds > 60 || c.Limits.MaxConnections < 0 || c.Limits.MaxConnections > 65535 {
		return fmt.Errorf("limits: max_concurrent 0..1024, queue_seconds 0..60 and max_connections 0..65535")
	}
	return nil
}

func (c *Config) validateAudit() error {
	if c.Audit.MaxSizeMB < 0 || c.Audit.MaxFiles < 0 || c.Audit.MaxSizeMB > 1<<20 || c.Audit.MaxFiles > 1000 {
		return fmt.Errorf("audit: max_size_mb 0..1048576 and max_files 0..1000")
	}
	if c.Audit.WriteTimeoutSeconds < 0 || c.Audit.WriteTimeoutSeconds > 600 {
		return fmt.Errorf("audit.write_timeout_seconds: 0..600 (0 means 10)")
	}
	if (c.Audit.MaxSizeMB > 0 || c.Audit.MaxFiles > 0) && c.Audit.File == "" {
		return fmt.Errorf("audit.max_size_mb and audit.max_files need audit.file")
	}
	if c.Audit.Sync && c.Audit.File == "" {
		return fmt.Errorf("audit.sync needs audit.file")
	}
	if c.Audit.MaxSizeMB > 0 && c.Audit.MaxFiles == 0 {
		c.Audit.MaxFiles = 5
	}
	return nil
}

func (c *Config) validateMetrics() error {
	switch c.Metrics.Detail {
	case "":
		c.Metrics.Detail = "basic"
	case "basic", "full":
	default:
		return fmt.Errorf("metrics.detail must be basic or full")
	}
	if c.Metrics.Enabled && c.AdminSocket == "" {
		return fmt.Errorf("metrics.enabled needs admin_socket (the metrics are served on it, not on the network)")
	}
	return nil
}

func (c *Config) validateSeal() error {
	if c.SealSuite == "" {
		c.SealSuite = ecies.DefaultSuite
	}
	if !slices.Contains(ecies.Suites(), c.SealSuite) {
		return fmt.Errorf("seal_suite must be one of %s", strings.Join(ecies.Suites(), ", "))
	}
	if c.RequireFIPS && !ecies.Approved(c.SealSuite) {
		return fmt.Errorf("require_fips: seal_suite %s uses an algorithm that is not approved in a FIPS 140-3 module", c.SealSuite)
	}
	return nil
}

// validateTransportOptions: the options that need a TLS listener or the admin socket.
func (c *Config) validateTransportOptions() error {
	if c.TLS.RequirePostQuantum && c.InsecureLoopbackClient != "" {
		return fmt.Errorf("tls.require_post_quantum: insecure_loopback_client serves plain HTTP, which has no key exchange to require")
	}
	if c.Debug.Pprof && c.AdminSocket == "" {
		return fmt.Errorf("debug.pprof needs admin_socket (the profiles are served on it, not on the network)")
	}
	return nil
}

// validateTokens checks the tokens and returns them by name.
func (c *Config) validateTokens() (map[string]Token, error) {
	tokens := map[string]Token{}
	for _, t := range c.Tokens {
		if t.Name == "" || (t.Type != "soft" && t.Type != "pkcs11") {
			return nil, fmt.Errorf("token %q: type must be soft or pkcs11", t.Name)
		}
		if _, dup := tokens[t.Name]; dup {
			return nil, fmt.Errorf("token %q is defined twice", t.Name)
		}
		if err := checkPKCS11Token(t); err != nil {
			return nil, err
		}
		tokens[t.Name] = t
	}
	if err := oneNamePerModule(c.Tokens); err != nil {
		return nil, err
	}
	return tokens, nil
}

// checkPKCS11Token: the rules of a token that talks to a card (a soft token has none).
func checkPKCS11Token(t Token) error {
	if t.Type != "pkcs11" {
		return nil
	}
	if t.Module == "" {
		return fmt.Errorf("token %q: module is required", t.Name)
	}
	for label, id := range t.Keys {
		if !isHex(id, 0) {
			return fmt.Errorf("token %s key %s: the CKA_ID must be hex and not empty", t.Name, label)
		}
	}
	// the PIN of a file goes to the card with nobody looking: it is bound to one card, not to a label that another card can carry
	if t.PinFile != "" && t.TokenSerial == "" {
		return fmt.Errorf("token %s: pin_file needs token_serial (`pkcs11-tool --module %s -L` shows it as \"serial num\")", t.Name, t.Module)
	}
	return nil
}

func (c *Config) validateKeys(tokens map[string]Token) error {
	for name, k := range c.Keys {
		if len(k.Versions) == 0 {
			return fmt.Errorf("key %s: no versions", name)
		}
		if k.MaxBytes < 0 || k.MaxBytes > MaxBytesLimit {
			return fmt.Errorf("key %s: max_bytes must be 0..%d", name, MaxBytesLimit)
		}
		if err := checkVersions(name, k, tokens); err != nil {
			return err
		}
		if err := checkAAD(name, k); err != nil {
			return err
		}
	}
	return nil
}

// checkVersions: every version of a key names a token that exists and holds a key of that label.
func checkVersions(name string, k Key, tokens map[string]Token) error {
	for i, v := range k.Versions {
		if v.Fingerprint != "" && !isHex(v.Fingerprint, 64) {
			return fmt.Errorf("key %s version %d: fingerprint must be 64 hex digits", name, i+1)
		}
		for _, h := range v.Holders() {
			t, ok := tokens[h.Token]
			if !ok {
				return fmt.Errorf("key %s version %d: unknown token %q", name, i+1, h.Token)
			}
			if _, ok := t.Keys[h.Label]; !ok {
				return fmt.Errorf("key %s version %d: token %s has no key %q", name, i+1, h.Token, h.Label)
			}
		}
	}
	return nil
}

func checkAAD(name string, k Key) error {
	switch k.AAD.Mode {
	case "fixed":
	case "context":
		if len(k.AAD.Allow) == 0 {
			return fmt.Errorf("key %s: aad mode context needs allow patterns", name)
		}
		for _, a := range k.AAD.Allow {
			if a == "" {
				return fmt.Errorf("key %s: an empty allow pattern would allow every context", name)
			}
		}
	default:
		return fmt.Errorf("key %s: aad mode must be fixed or context", name)
	}
	return nil
}

func (c *Config) validateClients() error {
	names := map[string]bool{}
	idents := map[string]string{}
	for _, cl := range c.Clients {
		if cl.Name == "" {
			return fmt.Errorf("a client has no name")
		}
		if names[cl.Name] {
			return fmt.Errorf("client %q is defined twice", cl.Name)
		}
		names[cl.Name] = true
		ident, err := clientIdentity(cl)
		if err != nil {
			return err
		}
		if ident != "" {
			if other, dup := idents[ident]; dup {
				return fmt.Errorf("clients %s and %s have the same identity", other, cl.Name)
			}
			idents[ident] = cl.Name
		}
		if err := c.checkGrants(cl); err != nil {
			return err
		}
	}
	return nil
}

// clientIdentity returns the identity of a client as one string ("uri:…", "sha256:…", "cn:…"), or "" for a client that is known by its signature or token alone.
func clientIdentity(cl Client) (string, error) {
	id := cl.Identity
	set, ident := 0, ""
	if id.URI != "" {
		set++
		ident = "uri:" + id.URI
		if u, err := url.Parse(id.URI); err != nil || u.Scheme == "" {
			return "", fmt.Errorf("client %s: identity.uri is not a URI", cl.Name)
		}
	}
	if id.SHA256 != "" {
		set++
		ident = "sha256:" + strings.ToLower(id.SHA256)
		if !isHex(id.SHA256, 64) {
			return "", fmt.Errorf("client %s: identity.sha256 must be 64 hex digits", cl.Name)
		}
	}
	if id.CN != "" {
		set++
		ident = "cn:" + id.CN
	}
	certless := set == 0 && cl.NoCertCredential() // identified by its signature or token alone
	if set != 1 && !certless {
		return "", fmt.Errorf("client %s: exactly one of identity.uri, identity.sha256, identity.cn is required (several would be an OR)", cl.Name)
	}
	return ident, nil
}

// knownOps are the operations a client may be given on a key.
var knownOps = []string{"encrypt", "decrypt", "rewrap", "derive", "sign", "verify", "generate_mac", "verify_mac"}

// checkGrants: what a client may do with each key: the key exists, the rates and the operations are sane, the contexts fit the key.
func (c *Config) checkGrants(cl Client) error {
	for key, g := range cl.Keys {
		if _, ok := c.Keys[key]; !ok {
			return fmt.Errorf("client %s: unknown key %q", cl.Name, key)
		}
		if g.PerMinute < 0 || g.PerDay < 0 || g.PerMinute > maxRate || g.PerDay > maxRate {
			return fmt.Errorf("client %s key %s: per_minute and per_day must be 0..%d (0 is no limit)", cl.Name, key, maxRate)
		}
		for _, op := range g.Ops {
			if !slices.Contains(knownOps, op) {
				return fmt.Errorf("client %s key %s: unknown op %q", cl.Name, key, op)
			}
		}
		if len(g.Contexts) > 0 && c.Keys[key].AAD.Mode != "context" {
			return fmt.Errorf("client %s key %s: contexts only apply to a key in context mode", cl.Name, key)
		}
		for _, x := range g.Contexts {
			if x == "" {
				return fmt.Errorf("client %s key %s: an empty context prefix would allow every context", cl.Name, key)
			}
		}
	}
	return nil
}

// MaxVersions is the most versions a key may have on a key-service face; a version number is written into a ciphertext blob in two bytes.
const MaxVersions = 1000

var idChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"

// validateKMSGRPC: the rules of the gRPC face.
func (c *Config) validateKMSGRPC() error {
	g := &c.KMSGRPC
	if g.Project == "" {
		g.Project = "hsmgate"
	}
	if g.Location == "" {
		g.Location = "global"
	}
	if g.KeyRing == "" {
		g.KeyRing = "main"
	}
	if g.TokenPath == "" {
		g.TokenPath = "/oauth2/token"
	}
	if err := c.checkGRPCSettings(); err != nil {
		return err
	}
	if err := checkFaceKeys("kmsgrpc", c.Keys, func(k Key) bool { return k.KMSGRPC }, g.Enabled); err != nil {
		return err
	}
	issuers, err := c.checkJWTClients()
	if err != nil {
		return err
	}
	if len(issuers) > 0 && !g.AllowAnyAudience {
		var missing []string
		if len(g.TokenAudiences) == 0 {
			missing = append(missing, "kmsgrpc.token_audiences")
		}
		if len(g.BearerAudiences) == 0 {
			missing = append(missing, "kmsgrpc.bearer_audiences")
		}
		if len(missing) > 0 {
			return fmt.Errorf("a client has a jwt credential: set %s (the values of \"aud\" that its JWT may carry), or kmsgrpc.allow_any_audience: true to take a JWT whatever it was signed for", strings.Join(missing, " and "))
		}
	}
	return nil
}

// checkGRPCSettings: the audiences of both token faces, the names of the project, the location and the key ring, the path of the token endpoint.
func (c *Config) checkGRPCSettings() error {
	g := &c.KMSGRPC
	for what, list := range map[string][]string{"token_audiences": g.TokenAudiences, "bearer_audiences": g.BearerAudiences, "audiences": c.KMSRest.Audiences} {
		if what == "audiences" {
			what = "kmsrest.audiences"
		} else {
			what = "kmsgrpc." + what
		}
		if err := checkAudiences(list); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
	for what, v := range map[string]string{"project": g.Project, "location": g.Location, "key_ring": g.KeyRing} {
		if len(v) > 63 || strings.Trim(v, idChars) != "" {
			return fmt.Errorf("kmsgrpc.%s must be 1 to 63 letters, digits, dashes and underscores", what)
		}
	}
	if !strings.HasPrefix(g.TokenPath, "/") || len(g.TokenPath) < 2 || len(g.TokenPath) > 100 || strings.ContainsAny(g.TokenPath, " ?#") || g.TokenPath == "/v1" || strings.HasPrefix(g.TokenPath, "/v1/") {
		return fmt.Errorf("kmsgrpc.token_path must be a path such as /oauth2/token (not under /v1)")
	}
	return nil
}

// checkFaceKeys: the keys of a face that has no key agreement (kmsgrpc, kmsrest); the face that is switched on needs at least one key.
func checkFaceKeys(face string, keys map[string]Key, on func(Key) bool, enabled bool) error {
	any := false
	for name, k := range keys {
		if on(k) {
			any = true
			if k.Usage() == UsageKeyAgreement {
				return fmt.Errorf("key %s: %s needs kmsjson_usage encrypt_decrypt, sign_verify or generate_verify_mac (that face has no key agreement)", name, face)
			}
		}
	}
	if enabled && !any {
		return fmt.Errorf("%s.enabled but no key has %s: true", face, face)
	}
	return nil
}

// checkNoCertOps: a client that has no certificate may not derive or rewrap on a key.
func checkNoCertOps(client, key string, g Grant) error {
	for _, op := range g.Ops {
		if op == "derive" || op == "rewrap" {
			return fmt.Errorf("client %s key %s: a client without a certificate may not have the right %s", client, key, op)
		}
	}
	return nil
}

// checkJWTClients checks the jwt credentials of the clients and returns the issuers by client.
func (c *Config) checkJWTClients() (map[string]string, error) {
	issuers := map[string]string{}
	for _, cl := range c.Clients {
		if cl.JWT == nil {
			continue
		}
		if !c.KMSGRPC.Enabled {
			return nil, fmt.Errorf("client %s has a jwt credential but kmsgrpc.enabled is false", cl.Name)
		}
		if err := c.checkJWT(cl, issuers); err != nil {
			return nil, err
		}
	}
	return issuers, nil
}

func (c *Config) checkJWT(cl Client, issuers map[string]string) error {
	j := cl.JWT
	if len(j.Issuer) < 3 || len(j.Issuer) > 200 || strings.Trim(j.Issuer, idChars+"@.") != "" {
		return fmt.Errorf("client %s: jwt.issuer must be 3 to 200 letters, digits and @ . - _", cl.Name)
	}
	if j.PublicKeyFile == "" {
		return fmt.Errorf("client %s: jwt.public_key_file is required", cl.Name)
	}
	if other, dup := issuers[j.Issuer]; dup {
		return fmt.Errorf("clients %s and %s have the same jwt.issuer", other, cl.Name)
	}
	issuers[j.Issuer] = cl.Name
	if _, err := (SigV4{AllowFrom: j.AllowFrom}).Prefixes(); err != nil {
		return fmt.Errorf("client %s: jwt.%w", cl.Name, err)
	}
	if !j.NoCert {
		return nil
	}
	if len(j.AllowFrom) == 0 {
		return fmt.Errorf("client %s: jwt.no_cert needs jwt.allow_from (a client without a certificate is held to listed addresses)", cl.Name)
	}
	for key, g := range cl.Keys {
		if k := c.Keys[key]; !k.KMSGRPC || k.Usage() == UsageKeyAgreement {
			return fmt.Errorf("client %s key %s: a client without a certificate may use only keys that are on the gRPC face", cl.Name, key)
		}
		if err := checkNoCertOps(cl.Name, key, g); err != nil {
			return err
		}
	}
	return nil
}

// validateKMSRest: the rules of the REST face.
func (c *Config) validateKMSRest() error {
	r := &c.KMSRest
	if r.Tenant == "" {
		r.Tenant = "hsmgate"
	}
	if len(r.Tenant) > 63 || strings.Trim(r.Tenant, idChars+".") != "" {
		return fmt.Errorf("kmsrest.tenant must be 1 to 63 letters, digits, dots, dashes and underscores")
	}
	if err := checkFaceKeys("kmsrest", c.Keys, func(k Key) bool { return k.KMSRest }, r.Enabled); err != nil {
		return err
	}
	ids := map[string]string{}
	for _, cl := range c.Clients {
		if cl.OAuth == nil {
			continue
		}
		if !r.Enabled {
			return fmt.Errorf("client %s has an oauth credential but kmsrest.enabled is false", cl.Name)
		}
		if err := c.checkOAuth(cl, ids); err != nil {
			return err
		}
	}
	if len(r.Audiences) == 0 && !r.AllowAnyAudience {
		for _, cl := range c.Clients {
			if cl.OAuth != nil && cl.OAuth.PublicKeyFile != "" {
				return fmt.Errorf("client %s proves itself with a key: set kmsrest.audiences (the values of \"aud\" that its assertion may carry: the token endpoint), or kmsrest.allow_any_audience: true to take an assertion whatever it was signed for", cl.Name)
			}
		}
	}
	return nil
}

func (c *Config) checkOAuth(cl Client, ids map[string]string) error {
	o := cl.OAuth
	if len(o.ClientID) < 3 || len(o.ClientID) > 100 || strings.Trim(o.ClientID, idChars+"@.") != "" {
		return fmt.Errorf("client %s: oauth.client_id must be 3 to 100 letters, digits and @ . - _", cl.Name)
	}
	if (o.SecretFile == "") == (o.PublicKeyFile == "") {
		return fmt.Errorf("client %s: oauth needs exactly one of secret_file and public_key_file", cl.Name)
	}
	if other, dup := ids[o.ClientID]; dup {
		return fmt.Errorf("clients %s and %s have the same oauth.client_id", other, cl.Name)
	}
	ids[o.ClientID] = cl.Name
	if _, err := (SigV4{AllowFrom: o.AllowFrom}).Prefixes(); err != nil {
		return fmt.Errorf("client %s: oauth.%w", cl.Name, err)
	}
	if !o.NoCert {
		return nil
	}
	if len(o.AllowFrom) == 0 {
		return fmt.Errorf("client %s: oauth.no_cert needs oauth.allow_from (a client without a certificate is held to listed addresses)", cl.Name)
	}
	for key, g := range cl.Keys {
		if k := c.Keys[key]; !k.KMSRest || k.Usage() == UsageKeyAgreement {
			return fmt.Errorf("client %s key %s: a client without a certificate may use only keys that are on the REST face", cl.Name, key)
		}
		if err := checkNoCertOps(cl.Name, key, g); err != nil {
			return err
		}
	}
	return nil
}

// UncheckedAudiences names the audience settings that are empty although a client signs JWTs for their face, so that "aud" is not checked there. The service starts like that only
// with allow_any_audience, and says so.
func (c *Config) UncheckedAudiences() []string {
	var jwt, key bool
	for _, cl := range c.Clients {
		jwt = jwt || cl.JWT != nil
		key = key || (cl.OAuth != nil && cl.OAuth.PublicKeyFile != "")
	}
	var out []string
	if jwt {
		if len(c.KMSGRPC.TokenAudiences) == 0 {
			out = append(out, "kmsgrpc.token_audiences")
		}
		if len(c.KMSGRPC.BearerAudiences) == 0 {
			out = append(out, "kmsgrpc.bearer_audiences")
		}
	}
	if key && len(c.KMSRest.Audiences) == 0 {
		out = append(out, "kmsrest.audiences")
	}
	return out
}

// validateKMSJSON: the second face has rules of its own.
func (c *Config) validateKMSJSON() error {
	if err := c.checkKMSJSONSettings(); err != nil {
		return err
	}
	for name, k := range c.Keys {
		k, err := checkKMSJSONKey(name, k)
		if err != nil {
			return err
		}
		c.Keys[name] = k
	}
	if err := c.distinctKeys(); err != nil {
		return err
	}
	akids := map[string]string{}
	for _, cl := range c.Clients {
		if err := c.checkKMSJSONClient(cl, akids); err != nil {
			return err
		}
	}
	if c.KMSJSON.Enabled {
		any := false
		for _, k := range c.Keys {
			any = any || k.KMSJSON
		}
		if !any {
			return fmt.Errorf("kmsjson.enabled but no key has kmsjson: true")
		}
	}
	return nil
}

func (c *Config) checkKMSJSONSettings() error {
	if c.KMSJSON.Region == "" {
		c.KMSJSON.Region = "local"
	}
	if c.KMSJSON.MacCacheSeconds < 0 || c.KMSJSON.MacCacheSeconds > 3600 {
		return fmt.Errorf("kmsjson.mac_cache_seconds must be 0 to 3600")
	}
	for _, r := range c.KMSJSON.Region {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return fmt.Errorf("kmsjson.region must be lowercase letters, digits and dashes")
		}
	}
	return nil
}

// checkKMSJSONKey checks one key against the key-service faces and returns it with the default of mac_hash filled in.
func checkKMSJSONKey(name string, k Key) (Key, error) {
	if k.OnAnyFace() {
		// the name is read back from a key id ("name", "alias/name", an identifier ending in ":key/name", "name@N") and written into ciphertext blobs with a length byte
		if len(name) == 0 || len(name) > 128 || strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") != "" {
			return k, fmt.Errorf("key %s: a key exposed on a key-service face is named with 1 to 128 letters, digits, dots, dashes and underscores", name)
		}
		if len(k.Versions) > MaxVersions {
			return k, fmt.Errorf("key %s: a key exposed on a key-service face has at most %d versions", name, MaxVersions)
		}
	}
	if k.KMSJSONUsage != "" && !k.OnAnyFace() {
		return k, fmt.Errorf("key %s: kmsjson_usage needs kmsjson: true (or kmsgrpc, kmsrest)", name)
	}
	if err := checkUsage(name, k); err != nil {
		return k, err
	}
	switch k.MACHash {
	case "":
		k.MACHash = "sha256"
	case "sha256", "sha384", "sha512":
	default:
		return k, fmt.Errorf("key %s: mac_hash must be sha256, sha384 or sha512", name)
	}
	if k.MACHash != "sha256" && k.Usage() != UsageMAC {
		return k, fmt.Errorf("key %s: mac_hash is for a key with kmsjson_usage generate_verify_mac", name)
	}
	return k, nil
}

// checkUsage: the usage of a key on the key-service faces is one of the four, and key agreement needs a fixed AAD.
func checkUsage(name string, k Key) error {
	switch k.KMSJSONUsage {
	case "", UsageKeyAgreement:
		if k.OnAnyFace() && k.AAD.Mode != "fixed" {
			return fmt.Errorf("key %s: kmsjson key agreement needs aad mode fixed (DeriveSharedSecret has no context, so a key in context mode would lose the isolation of its contexts); use kmsjson_usage: encrypt_decrypt for a key with contexts", name)
		}
	case UsageEncryptDecrypt:
	case UsageSignVerify, UsageMAC:
		// a private key signs, makes MACs or does ECDH, never two of them: see distinctKeys
	default:
		return fmt.Errorf("key %s: kmsjson_usage must be key_agreement, encrypt_decrypt, sign_verify or generate_verify_mac", name)
	}
	return nil
}

// checkKMSJSONClient: the rights of a client against the usage of each key, and its sigv4 credential.
func (c *Config) checkKMSJSONClient(cl Client, akids map[string]string) error {
	derives, err := c.checkRightsAgainstUsage(cl)
	if err != nil {
		return err
	}
	if cl.SigV4 != nil {
		a := cl.SigV4
		if len(a.AccessKeyID) < 16 || len(a.AccessKeyID) > 128 || strings.Trim(a.AccessKeyID, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") != "" {
			return fmt.Errorf("client %s: sigv4.access_key_id must be 16 to 128 letters and digits", cl.Name)
		}
		if a.SecretFile == "" {
			return fmt.Errorf("client %s: sigv4.secret_file is required", cl.Name)
		}
		if other, dup := akids[a.AccessKeyID]; dup {
			return fmt.Errorf("clients %s and %s have the same sigv4.access_key_id", other, cl.Name)
		}
		akids[a.AccessKeyID] = cl.Name
	}
	if derives && cl.SigV4 == nil {
		return fmt.Errorf("client %s: derive needs a sigv4 credential", cl.Name)
	}
	if cl.SigV4 != nil {
		if err := c.checkSigV4Reach(cl); err != nil {
			return err
		}
		if !c.KMSJSON.Enabled {
			return fmt.Errorf("client %s has a sigv4 credential but kmsjson.enabled is false", cl.Name)
		}
	}
	return nil
}

// checkRightsAgainstUsage: sign and verify only on a sign_verify key, the MAC rights only on a MAC key, derive only on a key_agreement key. It tells whether the client derives.
func (c *Config) checkRightsAgainstUsage(cl Client) (derives bool, err error) {
	for key, g := range cl.Keys {
		for _, op := range g.Ops {
			if err := c.checkRight(cl.Name, key, op); err != nil {
				return false, err
			}
			derives = derives || op == "derive"
		}
	}
	return derives, nil
}

func (c *Config) checkRight(client, key, op string) error {
	k := c.Keys[key]
	if err := checkSignRights(client, key, op, k); err != nil {
		return err
	}
	if err := checkMACRights(client, key, op, k); err != nil {
		return err
	}
	if op == "derive" && (!k.KMSJSON || k.Usage() != UsageKeyAgreement) {
		return fmt.Errorf("client %s key %s: the right derive needs kmsjson: true and the usage key_agreement on the key", client, key)
	}
	return nil
}

// checkSignRights: sign and verify go with the usage sign_verify, and that usage has no other right.
func checkSignRights(client, key, op string, k Key) error {
	if (op == "sign" || op == "verify") && (!k.OnAnyFace() || k.Usage() != UsageSignVerify) {
		return fmt.Errorf("client %s key %s: the right %s needs kmsjson: true and the usage sign_verify on the key", client, key, op)
	}
	if k.OnAnyFace() && k.Usage() == UsageSignVerify && op != "sign" && op != "verify" {
		return fmt.Errorf("client %s key %s: a key with the usage sign_verify has the rights sign and verify only, not %s", client, key, op)
	}
	return nil
}

// checkMACRights: generate_mac and verify_mac go with the usage generate_verify_mac, and that usage has no other right.
func checkMACRights(client, key, op string, k Key) error {
	if (op == "generate_mac" || op == "verify_mac") && (!k.OnAnyFace() || k.Usage() != UsageMAC) {
		return fmt.Errorf("client %s key %s: the right %s needs kmsjson: true and the usage generate_verify_mac on the key", client, key, op)
	}
	if k.OnAnyFace() && k.Usage() == UsageMAC && op != "generate_mac" && op != "verify_mac" {
		return fmt.Errorf("client %s key %s: a key with the usage generate_verify_mac has the rights generate_mac and verify_mac only, not %s", client, key, op)
	}
	return nil
}

// checkSigV4Reach: the allowed addresses of a sigv4 client, and what a client without a certificate may use.
func (c *Config) checkSigV4Reach(cl Client) error {
	if _, err := cl.SigV4.Prefixes(); err != nil {
		return fmt.Errorf("client %s: sigv4.%w", cl.Name, err)
	}
	if !cl.SigV4.NoCert {
		return nil
	}
	if len(cl.SigV4.AllowFrom) == 0 {
		return fmt.Errorf("client %s: sigv4.no_cert needs sigv4.allow_from (a client without a certificate is held to listed addresses)", cl.Name)
	}
	for key, g := range cl.Keys {
		// the usage key_agreement (DeriveSharedSecret) needs a certificate: it opens whatever is sealed to the key and has no context to check
		if k := c.Keys[key]; !k.KMSJSON || k.Usage() == UsageKeyAgreement {
			return fmt.Errorf("client %s key %s: a client without a certificate may use keys with kmsjson_usage encrypt_decrypt, sign_verify or generate_verify_mac, not key_agreement", cl.Name, key)
		}
		if err := checkNoCertOps(cl.Name, key, g); err != nil {
			return err
		}
	}
	return nil
}

// CertOptional reports whether some client may call the KMS-JSON face without a client certificate, so the listener must let a connection without one through (the Transit face refuses it per request).
func (c *Config) CertOptional() bool {
	for _, cl := range c.Clients {
		if cl.NoCertCredential() {
			return true
		}
	}
	return false
}

// physicalKey names the key a holder points at as well as the configuration can tell, without asking the token: the file of a soft key; the module, token and CKA_ID of a PKCS#11 key.
func (c *Config) physicalKey(tokenName, label string) string {
	for _, t := range c.Tokens {
		if t.Name != tokenName {
			continue
		}
		ref := t.Keys[label]
		if t.Type == "soft" {
			return "file:" + filepath.Clean(ref)
		}
		return "p11:" + t.Module + "|" + t.TokenLabel + "|" + t.TokenSerial + "|" + strings.ToLower(ref)
	}
	return "unknown:" + tokenName + "/" + label
}

// distinctKeys: once the KMS-JSON face is in use, no two keys of the configuration may rest on the same private key (audit of 2026-10-21, CR-01). That face gives raw ECDH
// (DeriveSharedSecret), signatures and MACs, and a private key that does any of these under one name and another under a second name loses the separation: a client that may
// derive on one name can compute what is sealed, signed or authenticated under the other (the MAC key of a derived-key MAC is one ECDH away). The check is on what the
// configuration says (the file, the CKA_ID of the module and token, pinned fingerprints); the service also compares the public keys when the tokens answer (server.VerifyDistinct).
// The holders of one key version (a spare card) are one key by definition.
func (c *Config) distinctKeys() error {
	inUse := false
	for _, k := range c.Keys {
		inUse = inUse || k.OnAnyFace()
	}
	if !c.KMSJSON.Enabled && !c.KMSGRPC.Enabled && !c.KMSRest.Enabled && !inUse {
		return nil
	}
	owner := map[string]string{} // physical key or fingerprint -> name of the key
	names := make([]string, 0, len(c.Keys))
	for n := range c.Keys {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, v := range c.Keys[name].Versions {
			if err := c.claimVersion(owner, name, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// claimVersion records the private keys of one version (its holders, and its pinned fingerprint) as belonging to the key name; a private key that another name holds is an error.
func (c *Config) claimVersion(owner map[string]string, name string, v Version) error {
	claim := func(id string) error {
		if other, taken := owner[id]; taken && other != name {
			return fmt.Errorf("keys %s and %s rest on the same private key (%s): with the KMS-JSON face in use every key needs a private key of its own, or a derive on one name computes what is sealed, signed or authenticated under the other", other, name, strings.TrimPrefix(id, "fp:"))
		}
		owner[id] = name
		return nil
	}
	for _, h := range v.Holders() {
		if err := claim(c.physicalKey(h.Token, h.Label)); err != nil {
			return err
		}
	}
	if v.Fingerprint != "" {
		return claim("fp:" + strings.ToLower(v.Fingerprint))
	}
	return nil
}

// FixedAAD is the constant additional data of a key in mode fixed.
func (k Key) FixedAAD(name string) string {
	if k.AAD.Fixed != "" {
		return k.AAD.Fixed
	}
	return "openbao/seal/v1|" + name
}

// checkAudiences: a value of "aud" is what a client library writes, normally a URL; it is compared as it is, so a space or a control character in it is a mistake.
func checkAudiences(list []string) error {
	if len(list) > 20 {
		return fmt.Errorf("at most 20 values")
	}
	seen := map[string]bool{}
	for _, a := range list {
		if a == "" || len(a) > 500 || strings.TrimSpace(a) != a || strings.ContainsFunc(a, func(r rune) bool { return r < 0x20 || r == 0x7f || r == ' ' }) {
			return fmt.Errorf("%q is not an audience (1 to 500 characters, no spaces or control characters)", a)
		}
		if seen[a] {
			return fmt.Errorf("%q is listed twice", a)
		}
		seen[a] = true
	}
	return nil
}

// oneNamePerModule: tokens of one PKCS#11 module share its start and stop, and the service knows two paths of one file as one module. A bare name (found by the dynamic
// loader) cannot be compared with another spelling, so it must be the only one.
func oneNamePerModule(tokens []Token) error {
	names := map[string]bool{}
	bare := ""
	for _, t := range tokens {
		if t.Type == "pkcs11" {
			names[t.Module] = true
			if !strings.ContainsRune(t.Module, '/') {
				bare = t.Module
			}
		}
	}
	if bare != "" && len(names) > 1 {
		return fmt.Errorf("module %q is a bare name beside other modules: give every pkcs11 token the full path of its module", bare)
	}
	return nil
}
