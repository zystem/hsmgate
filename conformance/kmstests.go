package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"
)

var kmsAccessKey = map[string]string{
	"sdk":    "AKIDSDKSDKSDKSDKSDKS",
	"sdk2":   "AKIDSDK2SDK2SDK2SDK2",
	"nocert": "AKIDNOCERTNOCERTNOC1",
}

// who is a client of the face: the certificate it shows (empty: none) and the credential it signs with.
type who struct{ cert, cred string }

var (
	sdkWho  = who{"sdk", "sdk"}
	sdk2Who = who{"sdk2", "sdk2"}
)

// conn is a client of the instance that serves the face.
func (t *T) conn(w who) *clientConn {
	var c *clientConn
	if w.cert == "" {
		c = newClient(t.fx, nil, t.fx.pool, 0)
	} else {
		c = t.fx.client(w.cert)
	}
	c.port = t.r.kmsv.port
	return c
}

func (t *T) sign(w who) sigv4Opts {
	return sigv4Opts{accessKey: kmsAccessKey[w.cred], secret: []byte(fmt.Sprintf("%x", t.fx.secrets[w.cred]))}
}

// call signs and sends an operation of the face as w.
func (t *T) call(w who, target string, body map[string]any) reply {
	c := t.conn(w)
	r, err := c.kms(target, body, t.sign(w), nil)
	t.noErr(err, target)
	return r
}

func errType(r reply) string {
	s, _ := r.json["__type"].(string)
	if i := strings.LastIndex(s, "#"); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// refused checks the answer is an error of the given type and returns it.
func (t *T) refused(r reply, typ, what string) {
	t.check(r.status >= 400 && errType(r) == typ, "%s: status %d type %q, want %q (%s)", what, r.status, errType(r), typ, trim(r.raw))
}

func (t *T) ok(r reply, what string) {
	t.check(r.status == 200, "%s: status %d (%s)", what, r.status, trim(r.raw))
}

func d64(t *T, v any) []byte {
	s, _ := v.(string)
	b, err := base64.StdEncoding.DecodeString(s)
	t.check(err == nil, "not base64: %q", trim(s))
	return b
}

func (t *T) publicKey(w who, key string) (*ecdsa.PublicKey, reply) {
	r := t.call(w, "GetPublicKey", map[string]any{"KeyId": key})
	t.ok(r, "GetPublicKey "+key)
	pk, err := x509.ParsePKIXPublicKey(d64(t, r.json["PublicKey"]))
	t.must(err == nil, "GetPublicKey %s: PublicKey is not a DER SubjectPublicKeyInfo: %v", key, err)
	ec, ok := pk.(*ecdsa.PublicKey)
	t.must(ok && ec.Curve == elliptic.P256(), "GetPublicKey %s: not a P-256 key", key)
	return ec, r
}

func kmsSuite() []testcase {
	return []testcase{
		{"kmsjson", "signed-call-with-a-certificate", func(t *T) {
			r := t.call(sdkWho, "GetPublicKey", map[string]any{"KeyId": "ka"})
			t.ok(r, "GetPublicKey")
		}},
		{"kmsjson", "unsigned-request-is-refused", func(t *T) {
			o := t.sign(sdkWho)
			o.omitAuth = true
			r, err := t.conn(sdkWho).kms("GetPublicKey", map[string]any{"KeyId": "ka"}, o, nil)
			t.noErr(err, "call")
			t.refused(r, "MissingAuthenticationTokenException", "no Authorization header")
		}},
		{"kmsjson", "unknown-access-key-is-refused", func(t *T) {
			o := t.sign(sdkWho)
			o.accessKey = "AKIDNOSUCHKEYNOSUCHK"
			r, err := t.conn(sdkWho).kms("GetPublicKey", map[string]any{"KeyId": "ka"}, o, nil)
			t.noErr(err, "call")
			t.refused(r, "UnrecognizedClientException", "an access key the policy does not know")
		}},
		{"kmsjson", "wrong-secret-is-refused", func(t *T) {
			o := t.sign(sdkWho)
			o.badSecret = true
			r, err := t.conn(sdkWho).kms("GetPublicKey", map[string]any{"KeyId": "ka"}, o, nil)
			t.noErr(err, "call")
			t.refused(r, "InvalidSignatureException", "a signature made with another secret")
		}},
		{"kmsjson", "malformed-authorization-is-refused", func(t *T) {
			o := t.sign(sdkWho)
			o.rawAuth = "AWS4-HMAC-SHA256 Credential=broken"
			r, err := t.conn(sdkWho).kms("GetPublicKey", map[string]any{"KeyId": "ka"}, o, nil)
			t.noErr(err, "call")
			t.refused(r, "IncompleteSignatureException", "a malformed Authorization header")
		}},
		{"kmsjson", "a-header-that-must-be-signed-is-not", func(t *T) {
			o := t.sign(sdkWho)
			o.skipHost = true
			r, err := t.conn(sdkWho).kms("GetPublicKey", map[string]any{"KeyId": "ka"}, o, nil)
			t.noErr(err, "call")
			t.check(r.status >= 400 && errType(r) != "", "host left out of the signed headers: status %d %s", r.status, trim(r.raw))
		}},
		{"kmsjson", "clock-skew-over-five-minutes-is-refused", func(t *T) {
			o := t.sign(sdkWho)
			o.now = time.Now().Add(-10 * time.Minute)
			r, err := t.conn(sdkWho).kms("GetPublicKey", map[string]any{"KeyId": "ka"}, o, nil)
			t.noErr(err, "call")
			t.check(r.status >= 400 && errType(r) != "", "a request 10 minutes old: status %d %s", r.status, trim(r.raw))
			o.now = time.Now().Add(-2 * time.Minute)
			r, err = t.conn(sdkWho).kms("GetPublicKey", map[string]any{"KeyId": "ka"}, o, nil)
			t.noErr(err, "call")
			t.ok(r, "a request 2 minutes old")
		}},
		{"kmsjson", "payload-hash-must-be-the-real-one", func(t *T) {
			o := t.sign(sdkWho)
			o.payloadHeader = "UNSIGNED-PAYLOAD"
			r, err := t.conn(sdkWho).kms("GetPublicKey", map[string]any{"KeyId": "ka"}, o, nil)
			t.noErr(err, "call")
			t.check(r.status >= 400 && errType(r) != "", "UNSIGNED-PAYLOAD: status %d %s", r.status, trim(r.raw))
		}},
		{"kmsjson", "certificate-and-credential-must-name-one-client", func(t *T) {
			r := t.call(who{cert: "sdk", cred: "sdk2"}, "GetPublicKey", map[string]any{"KeyId": "enc"})
			t.refused(r, "AccessDeniedException", "the certificate of one client, the credential of another")
		}},
		{"kmsjson", "no-certificate-without-no_cert-is-refused", func(t *T) {
			_, err := t.conn(who{"", "sdk"}).kms("GetPublicKey", map[string]any{"KeyId": "ka"}, t.sign(sdkWho), nil)
			t.check(err != nil, "a signed call with no certificate got an answer on a listener that requires one")
		}},
		{"kmsjson", "get-public-key", func(t *T) {
			pk, r := t.publicKey(sdkWho, "ka")
			t.check(r.json["KeySpec"] == "ECC_NIST_P256" && r.json["KeyUsage"] == "KEY_AGREEMENT", "KeySpec/KeyUsage: %v %v", r.json["KeySpec"], r.json["KeyUsage"])
			algs, _ := r.json["KeyAgreementAlgorithms"].([]any)
			t.check(len(algs) == 1 && algs[0] == "ECDH", "KeyAgreementAlgorithms: %v", r.json["KeyAgreementAlgorithms"])
			id, _ := r.json["KeyId"].(string)
			t.check(id == "arn:hsmgate:kms:local:000000000000:key/ka", "KeyId: %q", id)
			// the forms of a key id name the same key
			for _, k := range []string{"alias/ka", "arn:hsmgate:kms:local:000000000000:key/ka", "ka@1"} {
				other, _ := t.publicKey(sdkWho, k)
				t.check(other.Equal(pk), "the key id %q names another key", k)
			}
		}},
		{"kmsjson", "describe-key-and-listings", func(t *T) {
			r := t.call(sdkWho, "DescribeKey", map[string]any{"KeyId": "ka"})
			t.ok(r, "DescribeKey")
			md, _ := r.json["KeyMetadata"].(map[string]any)
			t.check(md != nil && md["KeyUsage"] == "KEY_AGREEMENT" && md["KeyState"] == "Enabled", "KeyMetadata: %v", r.json["KeyMetadata"])
			_, isNum := md["CreationDate"].(float64)
			t.check(isNum, "CreationDate is not a number: %v", md["CreationDate"])
			l := t.call(sdkWho, "ListKeys", map[string]any{})
			t.ok(l, "ListKeys")
			t.check(strings.Contains(l.raw, "key/ka") && strings.Contains(l.raw, "key/enc") && !strings.Contains(l.raw, "key/demo"), "ListKeys of sdk: %s", trim(l.raw))
			l2 := t.call(sdk2Who, "ListKeys", map[string]any{})
			t.ok(l2, "ListKeys of sdk2")
			t.check(strings.Contains(l2.raw, "key/enc") && !strings.Contains(l2.raw, "key/ka") && !strings.Contains(l2.raw, "key/sig"), "ListKeys of sdk2 holds only what it may use: %s", trim(l2.raw))
			a := t.call(sdkWho, "ListAliases", map[string]any{})
			t.ok(a, "ListAliases")
			t.check(strings.Contains(a.raw, "alias/ka"), "ListAliases: %s", trim(a.raw))
		}},
		{"kmsjson", "derive-shared-secret-equals-a-local-ecdh", func(t *T) {
			pub, _ := t.publicKey(sdkWho, "ka")
			eph, err := ecdh.P256().GenerateKey(rand.Reader)
			t.noErr(err, "ephemeral key")
			der, err := x509.MarshalPKIXPublicKey(eph.PublicKey())
			t.noErr(err, "marshal")
			r := t.call(sdkWho, "DeriveSharedSecret", map[string]any{"KeyId": "ka", "KeyAgreementAlgorithm": "ECDH", "PublicKey": base64.StdEncoding.EncodeToString(der)})
			t.ok(r, "DeriveSharedSecret")
			srv, err := pub.ECDH()
			t.noErr(err, "server key")
			want, err := eph.ECDH(srv)
			t.noErr(err, "local ECDH")
			t.check(string(d64(t, r.json["SharedSecret"])) == string(want), "the shared secret is not the X coordinate of a local ECDH")
			t.check(r.json["KeyAgreementAlgorithm"] == "ECDH" && r.json["KeyId"] == "arn:hsmgate:kms:local:000000000000:key/ka", "answer fields: %s", trim(r.raw))
		}},
		{"kmsjson", "derive-refusals", func(t *T) {
			eph, _ := ecdh.P256().GenerateKey(rand.Reader)
			der, _ := x509.MarshalPKIXPublicKey(eph.PublicKey())
			good := map[string]any{"KeyId": "ka", "KeyAgreementAlgorithm": "ECDH", "PublicKey": base64.StdEncoding.EncodeToString(der)}
			with := func(k string, v any) map[string]any {
				m := map[string]any{}
				for a, b := range good {
					m[a] = b
				}
				m[k] = v
				return m
			}
			t.refused(t.call(sdkWho, "DeriveSharedSecret", with("KeyAgreementAlgorithm", "RSA")), "ValidationException", "another algorithm")
			bad := append([]byte{}, der...)
			bad[len(bad)-1] ^= 0x01 // the point is no longer on the curve
			bad[len(bad)-2] ^= 0x01
			t.refused(t.call(sdkWho, "DeriveSharedSecret", with("PublicKey", base64.StdEncoding.EncodeToString(bad))), "ValidationException", "a point off the curve")
			t.refused(t.call(sdkWho, "DeriveSharedSecret", with("PublicKey", base64.StdEncoding.EncodeToString([]byte("not a key")))), "ValidationException", "not a key")
			t.refused(t.call(sdkWho, "DeriveSharedSecret", with("Recipient", map[string]any{"KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256", "AttestationDocument": "AA=="})), "ValidationException", "Recipient")
			t.refused(t.call(sdkWho, "DeriveSharedSecret", with("DryRun", true)), "DryRunOperationException", "DryRun")
			unknown := t.call(sdkWho, "DeriveSharedSecret", with("KeyId", "nosuchkey"))
			ungranted := t.call(sdk2Who, "DeriveSharedSecret", with("KeyId", "ka"))
			t.refused(unknown, "AccessDeniedException", "an unknown key")
			t.refused(ungranted, "AccessDeniedException", "a key without the grant")
			t.check(unknown.status == ungranted.status && unknown.json["message"] == ungranted.json["message"], "an unknown key and an ungranted key must look the same: %s / %s", trim(unknown.raw), trim(ungranted.raw))
		}},
		{"kmsjson", "usage-of-a-key-is-one", func(t *T) {
			eph, _ := ecdh.P256().GenerateKey(rand.Reader)
			der, _ := x509.MarshalPKIXPublicKey(eph.PublicKey())
			t.refused(t.call(sdkWho, "DeriveSharedSecret", map[string]any{"KeyId": "enc", "KeyAgreementAlgorithm": "ECDH", "PublicKey": base64.StdEncoding.EncodeToString(der)}), "InvalidKeyUsageException", "derive on a sealing key")
			t.refused(t.call(sdkWho, "Encrypt", map[string]any{"KeyId": "ka", "Plaintext": b64("x")}), "InvalidKeyUsageException", "encrypt on a key-agreement key")
			t.refused(t.call(sdkWho, "GetPublicKey", map[string]any{"KeyId": "enc"}), "UnsupportedOperationException", "GetPublicKey of a sealing key")
		}},
		{"kmsjson", "encrypt-and-decrypt", func(t *T) {
			r := t.call(sdkWho, "Encrypt", map[string]any{"KeyId": "enc", "Plaintext": b64(plain32)})
			t.ok(r, "Encrypt")
			blob := r.json["CiphertextBlob"]
			t.check(len(d64(t, blob)) > 0, "empty CiphertextBlob")
			d := t.call(sdkWho, "Decrypt", map[string]any{"KeyId": "enc", "CiphertextBlob": blob})
			t.ok(d, "Decrypt")
			t.check(d.json["Plaintext"] == b64(plain32), "Decrypt gave %v", d.json["Plaintext"])
			d = t.call(sdkWho, "Decrypt", map[string]any{"CiphertextBlob": blob})
			t.ok(d, "Decrypt without KeyId: the blob names the key")
			t.check(d.json["Plaintext"] == b64(plain32), "Decrypt without KeyId gave %v", d.json["Plaintext"])
			re := t.call(sdkWho, "ReEncrypt", map[string]any{"SourceKeyId": "enc", "DestinationKeyId": "enc", "CiphertextBlob": blob})
			t.ok(re, "ReEncrypt")
			d = t.call(sdkWho, "Decrypt", map[string]any{"CiphertextBlob": re.json["CiphertextBlob"]})
			t.check(d.json["Plaintext"] == b64(plain32), "a re-encrypted blob opens to %v", d.json["Plaintext"])
			t.refused(t.call(sdkWho, "Decrypt", map[string]any{"CiphertextBlob": b64("garbage that is not a blob")}), "InvalidCiphertextException", "garbage")
			t.refused(t.call(sdkWho, "Encrypt", map[string]any{"KeyId": "enc", "Plaintext": b64(strings.Repeat("a", 4097))}), "ValidationException", "a plaintext over 4096 bytes")
			t.refused(t.call(sdkWho, "Encrypt", map[string]any{"KeyId": "enc", "Plaintext": ""}), "ValidationException", "an empty plaintext")
			t.refused(t.call(sdk2Who, "Encrypt", map[string]any{"KeyId": "enc", "Plaintext": b64("x")}), "AccessDeniedException", "encrypt without the grant")
			t.ok(t.call(sdk2Who, "Decrypt", map[string]any{"CiphertextBlob": blob}), "decrypt with the decrypt grant")
		}},
		{"kmsjson", "encryption-context", func(t *T) {
			t.refused(t.call(sdkWho, "Encrypt", map[string]any{"KeyId": "enc", "Plaintext": b64("x"), "EncryptionContext": map[string]string{"app": "a"}}), "ValidationException", "a context on a fixed key")
			t.refused(t.call(sdkWho, "Encrypt", map[string]any{"KeyId": "encx", "Plaintext": b64("x")}), "ValidationException", "no context on a context key")
			t.refused(t.call(sdkWho, "Encrypt", map[string]any{"KeyId": "encx", "Plaintext": b64("x"), "EncryptionContext": map[string]string{"purpose": "other/a"}}), "ValidationException", "a context outside allow")
			r := t.call(sdkWho, "Encrypt", map[string]any{"KeyId": "encx", "Plaintext": b64(plain32), "EncryptionContext": map[string]string{"app/purpose": "a"}})
			t.ok(r, "Encrypt with a good context")
			blob := r.json["CiphertextBlob"]
			d := t.call(sdkWho, "Decrypt", map[string]any{"CiphertextBlob": blob, "EncryptionContext": map[string]string{"app/purpose": "a"}})
			t.ok(d, "Decrypt with the same context")
			t.check(d.json["Plaintext"] == b64(plain32), "plaintext differs")
			t.refused(t.call(sdkWho, "Decrypt", map[string]any{"CiphertextBlob": blob, "EncryptionContext": map[string]string{"app/purpose": "b"}}), "InvalidCiphertextException", "another context")
			t.refused(t.call(sdkWho, "Decrypt", map[string]any{"CiphertextBlob": blob}), "ValidationException", "no context on decrypt (the key needs one)")
		}},
		{"kmsjson", "sign-and-verify", func(t *T) {
			pk, r := t.publicKey(sdkWho, "sig")
			t.check(r.json["KeyUsage"] == "SIGN_VERIFY", "KeyUsage of a signing key: %v", r.json["KeyUsage"])
			msg := []byte("message to sign")
			digest := sha256.Sum256(msg)
			for _, mode := range []struct {
				typ string
				in  []byte
			}{{"RAW", msg}, {"DIGEST", digest[:]}} {
				s := t.call(sdkWho, "Sign", map[string]any{"KeyId": "sig", "Message": base64.StdEncoding.EncodeToString(mode.in), "MessageType": mode.typ, "SigningAlgorithm": "ECDSA_SHA_256"})
				t.ok(s, "Sign "+mode.typ)
				sig := d64(t, s.json["Signature"])
				t.check(ecdsa.VerifyASN1(pk, digest[:], sig), "the signature (%s) does not verify with the public key", mode.typ)
				v := t.call(sdkWho, "Verify", map[string]any{"KeyId": "sig", "Message": base64.StdEncoding.EncodeToString(mode.in), "MessageType": mode.typ, "SigningAlgorithm": "ECDSA_SHA_256", "Signature": s.json["Signature"]})
				t.ok(v, "Verify "+mode.typ)
				t.check(v.json["SignatureValid"] == true, "SignatureValid: %v", v.json["SignatureValid"])
				bad := t.call(sdkWho, "Verify", map[string]any{"KeyId": "sig", "Message": b64("another message"), "MessageType": "RAW", "SigningAlgorithm": "ECDSA_SHA_256", "Signature": s.json["Signature"]})
				t.refused(bad, "KMSInvalidSignatureException", "a signature of another message")
			}
			t.refused(t.call(sdk2Who, "Sign", map[string]any{"KeyId": "sig", "Message": b64("x"), "MessageType": "RAW", "SigningAlgorithm": "ECDSA_SHA_256"}), "AccessDeniedException", "sign without the grant")
			t.refused(t.call(sdkWho, "Sign", map[string]any{"KeyId": "sig", "Message": b64("short"), "MessageType": "DIGEST", "SigningAlgorithm": "ECDSA_SHA_256"}), "ValidationException", "a digest that is not 32 bytes")
		}},
		{"kmsjson", "generate-and-verify-mac", func(t *T) {
			g := t.call(sdkWho, "GenerateMac", map[string]any{"KeyId": "mac", "Message": b64("m"), "MacAlgorithm": "HMAC_SHA_256"})
			t.ok(g, "GenerateMac")
			t.check(len(d64(t, g.json["Mac"])) == 32 && g.json["MacAlgorithm"] == "HMAC_SHA_256", "Mac: %s", trim(g.raw))
			g2 := t.call(sdkWho, "GenerateMac", map[string]any{"KeyId": "mac", "Message": b64("m"), "MacAlgorithm": "HMAC_SHA_256"})
			t.check(g2.json["Mac"] == g.json["Mac"], "the same message gave two MACs")
			v := t.call(sdkWho, "VerifyMac", map[string]any{"KeyId": "mac", "Message": b64("m"), "MacAlgorithm": "HMAC_SHA_256", "Mac": g.json["Mac"]})
			t.ok(v, "VerifyMac")
			t.check(v.json["MacValid"] == true, "MacValid: %v", v.json["MacValid"])
			t.refused(t.call(sdkWho, "VerifyMac", map[string]any{"KeyId": "mac", "Message": b64("another"), "MacAlgorithm": "HMAC_SHA_256", "Mac": g.json["Mac"]}), "KMSInvalidMacException", "another message")
			t.refused(t.call(sdkWho, "GenerateMac", map[string]any{"KeyId": "mac", "Message": "", "MacAlgorithm": "HMAC_SHA_256"}), "ValidationException", "an empty message")
		}},
		{"kmsjson", "unsupported-operation", func(t *T) {
			t.refused(t.call(sdkWho, "CreateKey", map[string]any{}), "UnsupportedOperationException", "CreateKey")
		}},
		{"kmsjson", "audit-line", func(t *T) {
			c := t.conn(sdkWho)
			r, err := c.kms("GetPublicKey", map[string]any{"KeyId": "ka"}, t.sign(sdkWho), map[string]string{"X-Request-Id": "kms-audit-1"})
			t.noErr(err, "call")
			t.ok(r, "GetPublicKey")
			m := t.auditLineIn(t.r.kmsv.audit, "kms-audit-1")
			t.check(m["client"] == "sdk" && m["face"] == "kmsjson" && m["key"] == "ka" && m["result"] == "ok", "audit line: %v", m)
			t.check(m["op"] != nil && m["op"] != "", "audit line has no op: %v", m)
		}},
		{"kmsjson", "client-without-a-certificate", func(t *T) {
			v, err := t.fx.kmsVariant("nocert", func(text string) string {
				text = text + `  - name: nocert
    identity: {cn: nocert}
    sigv4: {access_key_id: AKIDNOCERTNOCERTNOC1, secret_file: ` + t.fx.dir + `/nocert.secret, no_cert: true, allow_from: ["127.0.0.1"]}
    keys:
      enc: {ops: [encrypt, decrypt]}
      sig: {ops: [sign, verify]}
      mac: {ops: [generate_mac, verify_mac]}
`
				return text
			})
			t.noErr(err, "make the configuration")
			p, err := launch(t.r.bin, v.cfgPath, t.fx.dir+"/nocert.log", v.port, v.admin)
			t.noErr(err, "start an instance with a client that has no certificate")
			defer p.stop()
			c := newClient(t.fx, nil, t.fx.pool, 0)
			c.port = v.port
			o := sigv4Opts{accessKey: kmsAccessKey["nocert"], secret: []byte(fmt.Sprintf("%x", t.fx.secrets["nocert"]))}
			r, err := c.kms("Encrypt", map[string]any{"KeyId": "enc", "Plaintext": b64(plain32)}, o, nil)
			t.noErr(err, "call")
			t.ok(r, "Encrypt with a signature and no certificate")
			r, err = c.kms("GenerateMac", map[string]any{"KeyId": "mac", "Message": b64("m"), "MacAlgorithm": "HMAC_SHA_256"}, o, nil)
			t.noErr(err, "call")
			t.ok(r, "GenerateMac with a signature and no certificate")
			r, err = c.kms("DeriveSharedSecret", map[string]any{"KeyId": "ka", "KeyAgreementAlgorithm": "ECDH", "PublicKey": "AA=="}, o, nil)
			t.noErr(err, "call")
			t.refused(r, "AccessDeniedException", "derive for a client without a certificate")
			o.badSecret = true
			r, err = c.kms("Encrypt", map[string]any{"KeyId": "enc", "Plaintext": b64("x")}, o, nil)
			t.noErr(err, "call")
			t.refused(r, "InvalidSignatureException", "a wrong secret without a certificate")
			// Transit still needs a certificate in that instance
			tr, err := c.do(http.MethodPut, "/v1/transit/encrypt/demo", []byte(`{"plaintext":"AA=="}`), nil)
			t.check(err != nil || tr.status >= 400, "Transit answered a client with no certificate: %s", trim(tr.raw))
			_ = tls.VersionTLS13
		}},
	}
}
