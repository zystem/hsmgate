// Package kmsjson is the second face of the service: a subset of the JSON API that cloud key services of this kind speak, enough for a client to fetch the public key of a key that
// stays on the token (GetPublicKey, DescribeKey, ListKeys, ListAliases) and to have the token do ECDH with a public key of its own choice (DeriveSharedSecret). The client then
// seals and opens by itself; the service never sees a data key. The names in this package are descriptive of the API shape; the service is not affiliated with the makers of any
// cloud service whose clients can talk to it (the client functions it serves are named after go.step.sm/crypto/kms/awskms, Apache-2.0: see docs/specs/kms-json.md §2a'), and the wire constants (X-Amz-Target, "TrentService.", the content type, error type names) are those the clients require.
//
// Authentication is two-fold, both required: the client certificate of the TLS connection (as for the Transit face) and a signature of the request (package sigv4) with the
// credential of the same client. Authorisation is the policy of the service: a key is visible to a client with any grant on it, and DeriveSharedSecret needs the right "derive".
// A key must have kmsjson: true; since this face has no context, it can only be a key in "fixed" mode (config.Validate).
package kmsjson

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zystem/hsmgate/internal/audit"
	"github.com/zystem/hsmgate/internal/backend"
	"github.com/zystem/hsmgate/internal/config"
	"github.com/zystem/hsmgate/internal/gate"
	"github.com/zystem/hsmgate/internal/keyops"
	"github.com/zystem/hsmgate/internal/kmsops"
	"github.com/zystem/hsmgate/internal/peer"
	"github.com/zystem/hsmgate/internal/policy"
	"github.com/zystem/hsmgate/internal/sigv4"
)

const (
	face        = "kmsjson"
	targetStart = "TrentService."
	contentType = "application/x-amz-json-1.1"
	maxBody     = 64 << 10
	keySpec     = "ECC_NIST_P256"
	account     = "000000000000"
)

// Cred is the credential of a client: the secret of an access key.
type Cred struct {
	Client string
	Secret []byte
	// NoCert: the client may call without a client certificate. From: the addresses the credential may be used from (empty: any).
	NoCert bool
	From   []netip.Prefix
}

type Face struct {
	Cfg    *config.Config
	Tokens map[string]backend.Token
	Policy *policy.Policy
	Audit  *audit.Log
	// Identify names the client of the TLS connection. ok with an empty name means "no certificate" (development mode on a loopback address): the client is then the one of the credential.
	Identify func(*http.Request) (client string, ok bool)
	Creds    map[string]Cred // by access key id
	Gate     *gate.Gate
	Created  time.Time
	Now      func() time.Time // for tests
	// NoCertificate says that the connection of a request showed no client certificate; nil: judged from the TLS state. For tests.
	NoCertificate func(*http.Request) bool
	// MacKeys keeps derived MAC keys for kmsjson.mac_cache_seconds; shared by the generations.
	MacKeys  *kmsops.MacCache
	macEpoch uint64 // the epoch of the generation in MacKeys: a Face made for a request carries the one of its generation
	// Fails counts the refused signatures by the address of the peer; created by the first request, shared by the generations.
	Fails *peer.Failures

	mu    sync.RWMutex
	track *tracker
}

type tracker struct{ wg sync.WaitGroup }

// Reload replaces the generation for the requests that come after; the returned function waits for the requests of the previous one (as in the Transit face).
func (f *Face) Reload(cfg *config.Config, tokens map[string]backend.Token, pol *policy.Policy, id func(*http.Request) (string, bool), creds map[string]Cred) (waitOld func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old := f.track
	f.Cfg, f.Tokens, f.Policy, f.Identify, f.Creds = cfg, tokens, pol, id, creds
	epoch := f.MacKeys.Next()
	f.macEpoch = epoch
	f.MacKeys.Advance(epoch) // a reload wipes the MAC keys derived under the previous generation, and a request of it can put none back
	f.track = &tracker{}
	if old == nil {
		return func() {}
	}
	return old.wg.Wait
}

func (f *Face) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.RLock()
	missing := f.track == nil
	f.mu.RUnlock()
	if missing {
		f.mu.Lock()
		if f.track == nil {
			f.track = &tracker{}
		}
		f.mu.Unlock()
	}
	f.mu.RLock()
	g := &Face{Cfg: f.Cfg, Tokens: f.Tokens, Policy: f.Policy, Audit: f.Audit, Identify: f.Identify, Creds: f.Creds, Gate: f.Gate, Created: f.Created, Now: f.Now, NoCertificate: f.NoCertificate, Fails: f.Fails, MacKeys: f.MacKeys, macEpoch: f.macEpoch}
	t := f.track
	t.wg.Add(1) // under the read lock, as in the Transit face
	f.mu.RUnlock()
	defer t.wg.Done()
	g.serve(w, r)
}

// IsKMSJSON reports whether the request looks like a call of this face. The server uses it to choose between the faces.
func IsKMSJSON(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("X-Amz-Target"), targetStart)
}

func knownOp(op string) bool {
	switch op {
	case "GetPublicKey", "DescribeKey", "ListKeys", "ListAliases", "DeriveSharedSecret":
		return true
	}
	return isCryptoOp(op)
}

func (f *Face) noCertificate(r *http.Request) bool {
	if f.NoCertificate != nil {
		return f.NoCertificate(r)
	}
	return r.TLS != nil && len(r.TLS.PeerCertificates) == 0
}

func (f *Face) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// serve answers the operations of the face. GetPublicKey serves awskms KMS.GetPublicKey and the preload of KMS.CreateSigner; Sign (crypto.go) serves
// Signer.Sign. DescribeKey, ListKeys, ListAliases, DeriveSharedSecret and the sealing, MAC and random calls serve no function of awskms: they are for
// the official SDK. awskms CreateKey, CreateAlias and Decrypter (RSA) are not served.
func (f *Face) serve(w http.ResponseWriter, r *http.Request) {
	rid := requestID(r)
	w.Header().Set("X-Request-Id", rid)
	w.Header().Set("x-amzn-RequestId", rid)
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), targetStart)
	ev := audit.Event{TLSGroup: peer.TLSGroup(r), RequestID: rid, Face: face, Op: strings.ToLower(op)}
	if !knownOp(op) { // the name is the peer's, and the line is written before anyone is known: a long or odd name must not reach the log
		ev.Op = "unknown"
	}
	c := &call{f: f, w: w, r: r, ev: &ev}
	c.refuse = func(status int, typ, msg, result string, retry bool) {
		ev.Result = result
		_ = f.Audit.Write(ev) // the call is refused either way; the log counts a failed line itself
		fail(w, status, typ, msg, retry)
	}
	if !f.Cfg.KMSJSON.Enabled || r.URL.Path != "/" || !IsKMSJSON(r) {
		fail(w, 404, "UnknownOperationException", "unknown operation", false)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		c.refuse(400, "ValidationException", "the request body is too large or cannot be read", "bad_request", false)
		return
	}
	client, ok := f.authenticate(c, body)
	if !ok {
		return
	}
	c.client = client
	ev.Client = client
	if !f.Audit.Healthy() && f.Audit.Write(audit.Event{RequestID: rid, Face: face, Op: "audit-probe", Result: "probe"}) != nil {
		w.Header().Set("Retry-After", "5")
		fail(w, 500, "KMSInternalException", "audit log unavailable", true)
		return
	}
	c.succeed = func(payload any) {
		ev.Result = "ok"
		if err := f.Audit.Write(ev); err != nil {
			w.Header().Set("Retry-After", "5")
			fail(w, 500, "KMSInternalException", "audit log unavailable", true)
			return
		}
		reply(w, 200, payload)
	}

	switch op {
	case "GetPublicKey", "DescribeKey", "DeriveSharedSecret":
		f.keyCall(c, op, body)
	case "ListKeys", "ListAliases":
		if f.Policy.CheckList(client) != policy.Allow {
			c.refuse(400, "ThrottlingException", "rate limit exceeded", "throttled", true)
			return
		}
		f.list(op, client, c.succeed)
	default:
		if isCryptoOp(op) {
			c.crypto(op, body)
			return
		}
		c.refuse(400, "UnsupportedOperationException", "the operation is not supported by this service", "unsupported", false)
	}
}

// signatureFault names the answer for a signature that was refused.
func signatureFault(err error) (typ, result string) {
	switch {
	case errors.Is(err, sigv4.ErrMissing):
		return "MissingAuthenticationTokenException", "unsigned"
	case errors.Is(err, sigv4.ErrUnknown):
		return "UnrecognizedClientException", "unknown_access_key"
	case errors.Is(err, sigv4.ErrMalformed):
		return "IncompleteSignatureException", "malformed_signature"
	}
	return "InvalidSignatureException", "bad_signature"
}

// authenticate finds who calls: the certificate, then the signature, and they must agree. A request with no certificate at all is judged after the signature: only a credential marked no_cert may be used so.
// ok is false when the call was refused.
func (f *Face) authenticate(c *call, body []byte) (client string, ok bool) {
	r := c.r
	src := peer.Addr(r)
	client, known := f.Identify(r)
	certless := false
	if !known {
		if !f.noCertificate(r) {
			c.refuse(403, "AccessDeniedException", "the client is not known to the service", "unauthenticated", false)
			return "", false
		}
		certless, client = true, ""
		// only a request with no certificate is counted and blocked by address: a client that showed a certificate is already known, and a peer must not be able to lock out
		// the clients behind the same address (a node, a NAT) by sending bad signatures
		if f.Fails.Blocked(src, f.now()) {
			c.w.Header().Set("Retry-After", "60")
			c.refuse(400, "ThrottlingException", "too many refused signatures from this address", "throttled_auth", true)
			return "", false
		}
	}
	count := func() {
		if certless {
			f.Fails.Add(src, f.now())
		}
	}
	v := &sigv4.Verifier{Region: f.Cfg.KMSJSON.Region, Service: "kms", Now: f.Now, Secrets: func(akid string) ([]byte, bool) {
		c, ok := f.Creds[akid]
		return c.Secret, ok
	}}
	akid, err := v.Verify(r, body)
	if err != nil {
		typ, result := signatureFault(err)
		count()
		c.refuse(400, typ, err.Error(), result, false)
		return "", false
	}
	cred := f.Creds[akid]
	switch {
	case certless && !cred.NoCert:
		count()
		c.refuse(403, "AccessDeniedException", "the client is not known to the service", "unauthenticated", false)
		return "", false
	case len(cred.From) > 0 && !peer.Allowed(cred.From, src):
		count()
		c.refuse(403, "AccessDeniedException", "the credential may not be used from this address", "address_refused", false)
		return "", false
	case client != "" && client != cred.Client:
		c.refuse(403, "AccessDeniedException", "the credential does not belong to the client certificate", "credential_mismatch", false)
		return "", false
	}
	return cred.Client, true
}

// keyReq is the body of GetPublicKey, DescribeKey and DeriveSharedSecret.
type keyReq struct {
	KeyID                 string          `json:"KeyId"`
	KeyAgreementAlgorithm string          `json:"KeyAgreementAlgorithm"`
	PublicKey             string          `json:"PublicKey"`
	DryRun                bool            `json:"DryRun"`
	Recipient             json.RawMessage `json:"Recipient"`
}

// keyCall runs the three calls that name one key and read its public side or derive from it.
func (f *Face) keyCall(c *call, op string, body []byte) {
	client := c.client
	var req keyReq
	if err := json.Unmarshal(body, &req); err != nil {
		c.refuse(400, "SerializationException", "the request is not valid JSON", "bad_request", false)
		return
	}
	name, ver, found := f.resolve(req.KeyID)
	if !found || !f.Policy.Allowed(client, name) {
		c.ev.Key = ""
		// a key that does not exist and a key the client may not see get the same answer
		c.refuse(400, "AccessDeniedException", "the key does not exist or the client has no right to it", "forbidden", false)
		return
	}
	c.ev.Key = name
	key := f.Cfg.Keys[name]
	if ver == 0 {
		ver = len(key.Versions)
	}
	switch {
	case key.Usage() == config.UsageEncryptDecrypt || key.Usage() == config.UsageMAC:
		f.symmetricKey(c, op, name, ver, key)
	case key.Usage() == config.UsageSignVerify && op == "DeriveSharedSecret":
		c.refuse(400, "InvalidKeyUsageException", usageErrText, "bad_usage", false)
	case op != "DeriveSharedSecret":
		f.publicInfo(c, op, req, name, ver, key)
	default:
		f.derive(c, req, name, key.Versions[ver-1])
	}
}

// symmetricKey answers for a key that has no public side.
func (f *Face) symmetricKey(c *call, op, name string, ver int, key config.Key) {
	switch op {
	case "DescribeKey":
		if f.Policy.CheckMeta(c.client, name) != policy.Allow {
			c.refuse(400, "ThrottlingException", "rate limit exceeded", "throttled", true)
			return
		}
		c.succeed(map[string]any{"KeyMetadata": f.metadata(name, ver, key)})
	case "GetPublicKey":
		c.refuse(400, "UnsupportedOperationException", "the key is a symmetric key: it has no public key", "unsupported", false)
	default:
		c.refuse(400, "InvalidKeyUsageException", usageErrText, "bad_usage", false)
	}
}

// publicInfo answers GetPublicKey and DescribeKey: public information, no token operation of its own, a small budget.
func (f *Face) publicInfo(c *call, op string, req keyReq, name string, ver int, key config.Key) {
	if f.Policy.CheckMeta(c.client, name) != policy.Allow {
		c.refuse(400, "ThrottlingException", "rate limit exceeded", "throttled", true)
		return
	}
	release, ok := f.Gate.Take(c.r.Context())
	if !ok {
		c.refuse(400, "ThrottlingException", "the service is busy", "busy", true)
		return
	}
	defer release()
	point, err := keyops.PointOf(f.Tokens, key.Versions[ver-1])
	if err != nil {
		f.tokenFailure(c.refuse, err)
		return
	}
	if op != "GetPublicKey" {
		c.succeed(map[string]any{"KeyMetadata": f.metadata(name, ver, key)})
		return
	}
	out := map[string]any{"KeyId": f.arnFor(req.KeyID, name), "PublicKey": base64.StdEncoding.EncodeToString(spki(point)), "KeySpec": keySpec, "CustomerMasterKeySpec": keySpec,
		"KeyUsage": "KEY_AGREEMENT", "KeyAgreementAlgorithms": []string{"ECDH"}}
	if key.Usage() == config.UsageSignVerify {
		delete(out, "KeyAgreementAlgorithms")
		out["KeyUsage"], out["SigningAlgorithms"] = "SIGN_VERIFY", []string{"ECDSA_SHA_256"}
	}
	c.succeed(out)
}

// derive answers DeriveSharedSecret.
func (f *Face) derive(c *call, req keyReq, name string, version config.Version) {
	switch f.Policy.Check(c.client, name, "derive") {
	case policy.Forbidden:
		c.refuse(400, "AccessDeniedException", "the client has no right to derive with this key", "forbidden", false)
		return
	case policy.Throttled:
		c.w.Header().Set("Retry-After", "5")
		c.refuse(400, "ThrottlingException", "rate limit exceeded", "throttled", true)
		return
	}
	if req.KeyAgreementAlgorithm != "ECDH" {
		c.refuse(400, "ValidationException", "KeyAgreementAlgorithm must be ECDH", "bad_request", false)
		return
	}
	if len(req.Recipient) > 0 && string(req.Recipient) != "null" {
		c.refuse(400, "ValidationException", "Recipient (an attestation document) is not supported", "bad_request", false)
		return
	}
	der, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil || len(der) == 0 || len(der) > 8192 {
		c.refuse(400, "ValidationException", "PublicKey must be a base64 DER SubjectPublicKeyInfo of at most 8192 bytes", "bad_request", false)
		return
	}
	pub, err := peerPoint(der)
	if err != nil {
		c.refuse(400, "ValidationException", err.Error(), "bad_request", false)
		return
	}
	sum := sha256.Sum256(pub)
	c.ev.Context = "peer=" + hex.EncodeToString(sum[:6]) // public by nature; ties a line of the log to the key of the caller without keeping it
	if req.DryRun {
		c.refuse(400, "DryRunOperationException", "the request would have succeeded, but the DryRun option is set", "dry_run", false)
		return
	}
	release, ok := f.Gate.Take(c.r.Context())
	if !ok {
		c.refuse(400, "ThrottlingException", "the service is busy", "busy", true)
		return
	}
	defer release()
	z, err := keyops.Derive(f.Tokens, version, pub)
	if err != nil {
		f.tokenFailure(c.refuse, err)
		return
	}
	defer func() {
		for i := range z {
			z[i] = 0
		}
	}()
	c.succeed(map[string]any{"KeyId": f.arnFor(req.KeyID, name), "KeyAgreementAlgorithm": "ECDH", "SharedSecret": base64.StdEncoding.EncodeToString(z)})
}

func (f *Face) tokenFailure(refuse func(int, string, string, string, bool), err error) {
	switch {
	case errors.Is(err, backend.ErrLocked):
		refuse(500, "KeyUnavailableException", "the token is locked", "locked", true)
	case errors.Is(err, backend.ErrUnavailable):
		refuse(500, "KeyUnavailableException", "the token is not available", "unavailable", true)
	default:
		refuse(500, "KMSInternalException", "internal error", "internal_error", true)
	}
}

// resolve reads a KeyId: the name, alias/name, an identifier of our form (arn:hsmgate:kms:REGION:ACCOUNT:key/name or .../alias/name); "@N" after the name selects version N (an extension: the
// protocol has no version), else the latest. found is false for a key that is not enabled for this face.
func (f *Face) resolve(id string) (name string, version int, found bool) {
	s := id
	if strings.HasPrefix(s, "arn:") {
		if i := strings.LastIndex(s, ":key/"); i >= 0 {
			s = s[i+len(":key/"):]
		} else if i := strings.LastIndex(s, ":alias/"); i >= 0 {
			s = s[i+len(":alias/"):]
		} else {
			return "", 0, false
		}
	}
	s = strings.TrimPrefix(s, "alias/")
	if i := strings.LastIndex(s, "@"); i >= 0 {
		n, err := strconv.Atoi(s[i+1:])
		if err != nil || n < 1 || n > config.MaxVersions {
			return "", 0, false
		}
		version, s = n, s[:i]
	}
	k, known := f.Cfg.Keys[s]
	if !known || !k.KMSJSON || version > len(k.Versions) {
		return "", 0, false
	}
	return s, version, true
}

// arnFor is the identifier of a key for an answer. A client that names the key with a full identifier (arn:PARTITION:kms:REGION:ACCOUNT:key/NAME) gets that very identifier back when it
// names this key: programs that keep the identifier in what they make (the Encryption SDK keeps it in the message and compares it when it reads) need the answer to equal what they
// asked with. Otherwise the identifier is ours.
func (f *Face) arnFor(given, name string) string {
	if len(given) <= 200 && strings.HasPrefix(given, "arn:") && strings.HasSuffix(given, ":key/"+name) {
		p := strings.Split(strings.TrimSuffix(given, ":key/"+name), ":") // arn, partition, kms, region, account
		if len(p) == 5 && p[2] == "kms" && safeARNPart(p[1], 32) && safeARNPart(p[3], 32) && safeARNPart(p[4], 12) {
			return given
		}
	}
	return f.arn(name)
}

func safeARNPart(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func (f *Face) arn(name string) string {
	return "arn:hsmgate:kms:" + f.Cfg.KMSJSON.Region + ":" + account + ":key/" + name
}

func (f *Face) metadata(name string, ver int, k config.Key) map[string]any {
	created := float64(f.Created.Unix())
	state := "Enabled"
	if k.Usage() == config.UsageMAC {
		return map[string]any{"KeyId": name, "Arn": f.arn(name), "CreationDate": created, "Enabled": true, "Description": "key " + name + " of the key service",
			"KeyUsage": "GENERATE_VERIFY_MAC", "KeyState": state, "KeySpec": "HMAC_" + itoa(k.MACBits()), "CustomerMasterKeySpec": "HMAC_" + itoa(k.MACBits()), "MacAlgorithms": []string{macAlgorithm(k)},
			"KeyManager": "CUSTOMER", "MultiRegion": false, "HsmgateVersion": ver, "HsmgateLatestVersion": len(k.Versions)}
	}
	if k.Usage() == config.UsageSignVerify {
		return map[string]any{"KeyId": name, "Arn": f.arn(name), "CreationDate": created, "Enabled": true, "Description": "key " + name + " of the key service",
			"KeyUsage": "SIGN_VERIFY", "KeyState": state, "KeySpec": keySpec, "CustomerMasterKeySpec": keySpec, "SigningAlgorithms": []string{"ECDSA_SHA_256"},
			"KeyManager": "CUSTOMER", "MultiRegion": false, "HsmgateVersion": ver, "HsmgateLatestVersion": len(k.Versions)}
	}
	if k.Usage() == config.UsageEncryptDecrypt {
		return map[string]any{"KeyId": name, "Arn": f.arn(name), "CreationDate": created, "Enabled": true, "Description": "key " + name + " of the key service",
			"KeyUsage": "ENCRYPT_DECRYPT", "KeyState": state, "KeySpec": "SYMMETRIC_DEFAULT", "CustomerMasterKeySpec": "SYMMETRIC_DEFAULT", "EncryptionAlgorithms": []string{algorithm},
			"KeyManager": "CUSTOMER", "MultiRegion": false, "HsmgateVersion": ver, "HsmgateLatestVersion": len(k.Versions)}
	}
	return map[string]any{"KeyId": name, "Arn": f.arn(name), "CreationDate": created, "Enabled": true, "Description": "key " + name + " of the key service",
		"KeyUsage": "KEY_AGREEMENT", "KeyState": state, "KeySpec": keySpec, "CustomerMasterKeySpec": keySpec, "KeyAgreementAlgorithms": []string{"ECDH"},
		"KeyManager": "CUSTOMER", "MultiRegion": false, "HsmgateVersion": ver, "HsmgateLatestVersion": len(k.Versions)}
}

func (f *Face) list(op, client string, succeed func(any)) {
	var names []string
	for n, k := range f.Cfg.Keys {
		if k.KMSJSON && f.Policy.Allowed(client, n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if op == "ListKeys" {
		keys := []map[string]string{}
		for _, n := range names {
			keys = append(keys, map[string]string{"KeyId": n, "KeyArn": f.arn(n)})
		}
		succeed(map[string]any{"Keys": keys, "Truncated": false})
		return
	}
	aliases := []map[string]any{}
	for _, n := range names {
		aliases = append(aliases, map[string]any{"AliasName": "alias/" + n, "AliasArn": "arn:hsmgate:kms:" + f.Cfg.KMSJSON.Region + ":" + account + ":alias/" + n,
			"TargetKeyId": n, "CreationDate": float64(f.Created.Unix()), "LastUpdatedDate": float64(f.Created.Unix())})
	}
	succeed(map[string]any{"Aliases": aliases, "Truncated": false})
}

// peerPoint reads the public key of the caller: a DER SubjectPublicKeyInfo of a point on P-256. A point that is not on the curve, or another curve, is refused before the token sees it.
func peerPoint(der []byte) ([]byte, error) {
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("PublicKey is not a DER SubjectPublicKeyInfo")
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("PublicKey must be a P-256 key")
	}
	e, err := ec.ECDH()
	if err != nil {
		return nil, errors.New("PublicKey is not a point of the curve")
	}
	return e.Bytes(), nil
}

// spki is the DER SubjectPublicKeyInfo of a P-256 point of 65 bytes.
func spki(point []byte) []byte {
	return append([]byte{0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00}, point...)
}

func itoa(n int) string { return strconv.Itoa(n) }

func requestID(r *http.Request) string {
	if id := r.Header.Get("X-Request-Id"); id != "" && len(id) <= 64 && safeID(id) {
		return id
	}
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func safeID(s string) bool {
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	b, _ := json.Marshal(v)
	_, _ = io.Copy(w, bytes.NewReader(b)) // the client may have gone; nobody to tell
}

func fail(w http.ResponseWriter, status int, typ, msg string, retry bool) {
	w.Header().Set("x-amzn-ErrorType", typ)
	w.Header().Set("X-Hsmgate-Retryable", strconv.FormatBool(retry))
	reply(w, status, map[string]string{"__type": typ, "message": msg})
}
