package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// A client of the KMS-JSON face: a request signed with SigV4 ("AWS4-HMAC-SHA256",
// service kms), written here from the published scheme with the standard library.

type sigv4Opts struct {
	accessKey string
	secret    []byte
	now       time.Time // zero: now
	// what a test may break
	omitAuth      bool
	badSecret     bool
	skipHost      bool // host is not among the signed headers
	payloadHeader string
	rawAuth       string
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// kmsReq makes the headers of one signed call.
func (c *clientConn) kmsHeaders(target string, body []byte, o sigv4Opts) map[string]string {
	now := o.now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	host := fmt.Sprintf("127.0.0.1:%d", c.port)
	h := map[string]string{
		"Content-Type": "application/x-amz-json-1.1",
		"X-Amz-Target": "TrentService." + target,
		"X-Amz-Date":   amzDate,
	}
	payload := sha256hex(body)
	if o.payloadHeader != "" {
		h["X-Amz-Content-Sha256"] = o.payloadHeader
		payload = o.payloadHeader
	}
	if o.omitAuth {
		return h
	}
	if o.rawAuth != "" {
		h["Authorization"] = o.rawAuth
		return h
	}
	signed := []string{"content-type", "host", "x-amz-date", "x-amz-target"}
	canon := map[string]string{"content-type": h["Content-Type"], "host": host, "x-amz-date": amzDate, "x-amz-target": h["X-Amz-Target"]}
	if o.payloadHeader != "" {
		signed = []string{"content-type", "host", "x-amz-content-sha256", "x-amz-date", "x-amz-target"}
		canon["x-amz-content-sha256"] = o.payloadHeader
	}
	if o.skipHost {
		var s []string
		for _, n := range signed {
			if n != "host" {
				s = append(s, n)
			}
		}
		signed = s
	}
	var ch strings.Builder
	for _, n := range signed {
		ch.WriteString(n + ":" + canon[n] + "\n")
	}
	signedList := strings.Join(signed, ";")
	canonical := strings.Join([]string{http.MethodPost, "/", "", ch.String(), signedList, payload}, "\n")
	scope := day + "/local/kms/aws4_request"
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256hex([]byte(canonical))
	secret := o.secret
	if o.badSecret {
		secret = append([]byte("x"), secret...)
	}
	k := hmacSHA256([]byte("AWS4"+string(secret)), day)
	k = hmacSHA256(k, "local")
	k = hmacSHA256(k, "kms")
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, sts))
	h["Authorization"] = fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", o.accessKey, scope, signedList, sig)
	return h
}

// kms calls an operation of the face with a JSON body.
func (c *clientConn) kms(target string, body map[string]any, o sigv4Opts, extra map[string]string) (reply, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return reply{}, err
	}
	h := c.kmsHeaders(target, b, o)
	for k, v := range extra {
		h[k] = v
	}
	return c.do(http.MethodPost, "/", b, h)
}
