package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The fixture is everything the service under test needs: a CA, a certificate of
// the service, the certificates of the clients, soft keys and a configuration. It
// is made here, in a directory that is new, so that any implementation can read it.

type vectorFile struct {
	Master struct {
		Fingerprint string `json:"fingerprint"`
		PrivateHex  string `json:"private_hex"`
		PublicHex   string `json:"public_hex"`
	} `json:"master"`
	Valid []struct {
		Name     string `json:"name"`
		AAD      string `json:"aad"`
		PlainHex string `json:"plain_hex"`
		Wrapped  string `json:"wrapped"`
	} `json:"valid"`
	Invalid []struct {
		Name    string `json:"name"`
		AAD     string `json:"aad"`
		Wrapped string `json:"wrapped"`
		Error   string `json:"error"`
	} `json:"invalid"`
}

type fixture struct {
	dir     string
	port    int
	cfgPath string
	cfg     string
	audit   string
	admin   string
	pool    *x509.CertPool
	ca      *x509.Certificate
	caKey   *ecdsa.PrivateKey
	certs   map[string]tls.Certificate
	fips    bool              // the program is the FIPS build: its configuration says require_fips, and what that mode forbids is expected to be refused
	secrets map[string][]byte // the SigV4 secrets, as the service reads them (the hexadecimal text is the secret)
	vectors vectorFile
}

func loadVectors(path string) (vectorFile, error) {
	var v vectorFile
	b, err := os.ReadFile(path) // #nosec G304 -- a path given on the command line
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return v, err
	}
	if v.Master.PrivateHex == "" || len(v.Valid) == 0 || len(v.Invalid) == 0 {
		return v, fmt.Errorf("%s: no master key or no vectors", path)
	}
	return v, nil
}

func newCA(name string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	c, err := x509.ParseCertificate(der)
	return c, key, err
}

func issue(ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, server bool, serial int64) (tls.Certificate, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if server {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tpl.DNSNames = []string{"localhost"}
	} else {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	return pair, certPEM, keyPEM, err
}

// clientNames are the certificates made; "stranger" is in no policy at the start.
var clientNames = []string{"demo", "reader", "limited", "stranger", "sdk", "sdk2"}

const configHead = `listen: 127.0.0.1:%d
tls:
  cert: %s/server.pem
  key: %s/server.key
  client_ca: %s/ca.pem
audit: {file: %s/audit.log}
admin_socket: %s
tokens:
  - name: soft
    type: soft
    keys: {vec: %s/vec.hex, m1: %s/m1.hex, m2: %s/m2.hex}
keys:
  demo: {versions: [{token: soft, label: m1}], aad: {mode: fixed}}
  demo-ctx: {versions: [{token: soft, label: m1}], aad: {mode: context, allow: ["demo/"]}}
  vec: {versions: [{token: soft, label: vec}], aad: {mode: context, allow: ["cinim/dek/"]}}
  vec-fixed: {versions: [{token: soft, label: vec}], aad: {mode: fixed, fixed: "openbao/seal/v1|bao-seal"}}
  rot: {versions: [{token: soft, label: m1}], aad: {mode: fixed}}
  small: {versions: [{token: soft, label: m1}], aad: {mode: fixed}, max_bytes: 16}
clients:
  - name: demo
    identity: {cn: demo}
    keys:
      demo: {ops: [encrypt, decrypt, rewrap]}
      demo-ctx: {ops: [encrypt, decrypt, rewrap]}
      vec: {ops: [decrypt]}
      vec-fixed: {ops: [decrypt]}
      rot: {ops: [encrypt, decrypt, rewrap]}
      small: {ops: [encrypt, decrypt]}
  - name: reader
    identity: {cn: reader}
    keys:
      demo: {ops: [decrypt]}
  - name: limited
    identity: {cn: limited}
    keys:
      demo: {ops: [encrypt], per_minute: 3}
`

// strangerClient is added to the policy by the reload test.
const strangerClient = `  - name: stranger
    identity: {cn: stranger}
    keys:
      demo: {ops: [encrypt, decrypt]}
`

func makeFixture(dir string, port int, vectors vectorFile, fips bool) (*fixture, error) {
	f := &fixture{dir: dir, port: port, vectors: vectors, fips: fips, certs: map[string]tls.Certificate{}, secrets: map[string][]byte{}}
	ca, caKey, err := newCA("conformance CA")
	if err != nil {
		return nil, err
	}
	f.ca, f.caKey = ca, caKey
	f.pool = x509.NewCertPool()
	f.pool.AddCert(ca)
	write := func(name string, data []byte, mode os.FileMode) error {
		return os.WriteFile(filepath.Join(dir, name), data, mode)
	}
	if err := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o644); err != nil {
		return nil, err
	}
	_, spem, skey, err := issue(ca, caKey, "conformance service", true, 2)
	if err != nil {
		return nil, err
	}
	if err := write("server.pem", spem, 0o644); err != nil {
		return nil, err
	}
	if err := write("server.key", skey, 0o400); err != nil {
		return nil, err
	}
	for i, n := range clientNames {
		pair, _, _, err := issue(ca, caKey, n, false, int64(10+i))
		if err != nil {
			return nil, err
		}
		f.certs[n] = pair
	}
	m1 := make([]byte, 32)
	if _, err := rand.Read(m1); err != nil {
		return nil, err
	}
	m1[0] = m1[0]&0x7f | 0x01 // far below the order of P-256 and not zero, so the key is valid
	if err := write("m1.hex", []byte(fmt.Sprintf("%x", m1)), 0o400); err != nil {
		return nil, err
	}
	m2 := make([]byte, 32)
	if _, err := rand.Read(m2); err != nil {
		return nil, err
	}
	m2[0] = m2[0]&0x7f | 0x01
	if err := write("m2.hex", []byte(fmt.Sprintf("%x", m2)), 0o400); err != nil {
		return nil, err
	}
	if err := write("vec.hex", []byte(vectors.Master.PrivateHex), 0o400); err != nil {
		return nil, err
	}
	for _, n := range []string{"ka", "enc", "encx", "sig", "mac"} {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		k[0] = k[0]&0x7f | 0x01
		if err := write(n+".hex", []byte(fmt.Sprintf("%x", k)), 0o400); err != nil {
			return nil, err
		}
	}
	for _, n := range []string{"sdk", "sdk2", "nocert"} {
		sec := make([]byte, 32)
		if _, err := rand.Read(sec); err != nil {
			return nil, err
		}
		f.secrets[n] = sec
		if err := write(n+".secret", []byte(fmt.Sprintf("%x", sec)), 0o600); err != nil {
			return nil, err
		}
	}
	f.audit = filepath.Join(dir, "audit.log")
	f.admin = filepath.Join(dir, "admin.sock")
	f.cfgPath = filepath.Join(dir, "hsmgate.yaml")
	f.cfg = fmt.Sprintf(configHead, port, dir, dir, dir, dir, f.admin, dir, dir, dir)
	if fips {
		f.cfg = "require_fips: true\n" + f.cfg
	}
	return f, f.writeConfig(f.cfg)
}

func (f *fixture) writeConfig(text string) error {
	return os.WriteFile(f.cfgPath, []byte(text), 0o600)
}

func (f *fixture) client(name string) *clientConn {
	return newClient(f, []tls.Certificate{f.certs[name]}, f.pool, 0)
}

// variant is another instance of the same policy: its own port, audit file and admin
// socket, and a change of the text. It needs a restart-only setting to differ from the
// main one (for example the audit file or tls.require_post_quantum).
type variant struct {
	cfgPath, audit, admin string
	port                  int
}

func (f *fixture) variant(name string, mutate func(text string, v variant) string) (variant, error) {
	port, err := freePort()
	if err != nil {
		return variant{}, err
	}
	v := variant{port: port, cfgPath: filepath.Join(f.dir, name+".yaml"), audit: filepath.Join(f.dir, name+"-audit.log"), admin: filepath.Join(f.dir, name+".sock")}
	text := f.cfg
	text = strings.Replace(text, fmt.Sprintf("listen: 127.0.0.1:%d", f.port), fmt.Sprintf("listen: 127.0.0.1:%d", port), 1)
	text = strings.Replace(text, f.audit, v.audit, 1)
	text = strings.Replace(text, f.admin, v.admin, 1)
	if mutate != nil {
		text = mutate(text, v)
	}
	return v, os.WriteFile(v.cfgPath, []byte(text), 0o600)
}

// kmsConfig is the configuration of the instance that serves the KMS-JSON face.
// With that face in use every key needs a private key of its own, so it is a file
// of its own with its own keys and no key of the Transit tests.
const kmsConfig = `listen: 127.0.0.1:%[1]d
tls:
  cert: %[2]s/server.pem
  key: %[2]s/server.key
  client_ca: %[2]s/ca.pem
audit: {file: %[3]s}
admin_socket: %[4]s
kmsjson: {enabled: true, region: local}
tokens:
  - name: soft
    type: soft
    keys: {ka: %[2]s/ka.hex, enc: %[2]s/enc.hex, encx: %[2]s/encx.hex, sig: %[2]s/sig.hex, mac: %[2]s/mac.hex}
keys:
  ka: {kmsjson: true, versions: [{token: soft, label: ka}], aad: {mode: fixed}}
  enc: {kmsjson: true, kmsjson_usage: encrypt_decrypt, versions: [{token: soft, label: enc}], aad: {mode: fixed}}
  encx: {kmsjson: true, kmsjson_usage: encrypt_decrypt, versions: [{token: soft, label: encx}], aad: {mode: context, allow: ["app/"]}}
  sig: {kmsjson: true, kmsjson_usage: sign_verify, versions: [{token: soft, label: sig}], aad: {mode: fixed}}
  mac: {kmsjson: true, kmsjson_usage: generate_verify_mac, versions: [{token: soft, label: mac}], aad: {mode: fixed}}
clients:
  - name: sdk
    identity: {cn: sdk}
    sigv4: {access_key_id: AKIDSDKSDKSDKSDKSDKS, secret_file: %[2]s/sdk.secret}
    keys:
      ka: {ops: [derive]}
      enc: {ops: [encrypt, decrypt]}
      encx: {ops: [encrypt, decrypt]}
      sig: {ops: [sign, verify]}
      mac: {ops: [generate_mac, verify_mac]}
  - name: sdk2
    identity: {cn: sdk2}
    sigv4: {access_key_id: AKIDSDK2SDK2SDK2SDK2, secret_file: %[2]s/sdk2.secret}
    keys:
      enc: {ops: [decrypt]}
`

// kmsVariant makes the configuration of the KMS-JSON instance, with its own port, audit file and admin socket.
func (f *fixture) kmsVariant(name string, mutate func(string) string) (variant, error) {
	port, err := freePort()
	if err != nil {
		return variant{}, err
	}
	v := variant{port: port, cfgPath: filepath.Join(f.dir, name+".yaml"), audit: filepath.Join(f.dir, name+"-audit.log"), admin: filepath.Join(f.dir, name+".sock")}
	text := fmt.Sprintf(kmsConfig, port, f.dir, v.audit, v.admin)
	if f.fips {
		text = "require_fips: true\n" + text
	}
	if mutate != nil {
		text = mutate(text)
	}
	return v, os.WriteFile(v.cfgPath, []byte(text), 0o600)
}
