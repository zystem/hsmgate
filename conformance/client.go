package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type clientConn struct {
	f    *fixture
	hc   *http.Client
	port int
}

func newClient(f *fixture, certs []tls.Certificate, pool *x509.CertPool, maxVersion uint16) *clientConn {
	return newClientCurves(f, certs, pool, maxVersion, nil)
}

// newClientCurves is newClient with the key exchanges the client offers (nil: the defaults of the Go library, which include the hybrid ones).
func newClientCurves(f *fixture, certs []tls.Certificate, pool *x509.CertPool, maxVersion uint16, curves []tls.CurveID) *clientConn {
	// the service requires ALPN: the clients of the suite offer http/1.1 unless a test says otherwise (newClientProtos)
	cfg := &tls.Config{RootCAs: pool, Certificates: certs, MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1", CurvePreferences: curves, NextProtos: []string{"http/1.1"}}
	if maxVersion != 0 {
		cfg.MaxVersion = maxVersion
	}
	tr := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}
	return &clientConn{f: f, port: f.port, hc: &http.Client{Transport: tr, Timeout: 20 * time.Second}}
}

// newClientProtos is a client with exactly this ALPN list (nil: none at all).
func newClientProtos(f *fixture, certs []tls.Certificate, pool *x509.CertPool, protos []string) *clientConn {
	c := newClient(f, certs, pool, 0)
	c.hc.Transport.(*http.Transport).TLSClientConfig.NextProtos = protos
	return c
}

type reply struct {
	status int
	hdr    http.Header
	raw    string
	json   map[string]any
}

// errors returns the messages of {"errors": [...]}.
func (r reply) errors() string {
	es, _ := r.json["errors"].([]any)
	var out []string
	for _, e := range es {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return strings.Join(out, "; ")
}

// data returns r.json["data"] as a map (empty when absent).
func (r reply) data() map[string]any {
	d, _ := r.json["data"].(map[string]any)
	if d == nil {
		d = map[string]any{}
	}
	return d
}

func (c *clientConn) do(method, path string, body []byte, hdr map[string]string) (reply, error) {
	req, err := http.NewRequestWithContext(context.Background(), method, "https://127.0.0.1:"+itoa(c.port)+path, bytes.NewReader(body))
	if err != nil {
		return reply{}, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return reply{}, err
	}
	r := reply{status: resp.StatusCode, hdr: resp.Header, raw: string(raw)}
	_ = json.Unmarshal(raw, &r.json)
	return r, nil
}

// op calls a Transit operation with a JSON body.
func (c *clientConn) op(method, name, key string, body map[string]any, hdr map[string]string) (reply, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return reply{}, err
	}
	return c.do(method, "/v1/transit/"+name+"/"+key, b, hdr)
}

// admin talks to the admin socket (a unix socket, no TLS).
func adminGet(sock, path string) (reply, error) {
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://localhost"+path, nil)
	if err != nil {
		return reply{}, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	r := reply{status: resp.StatusCode, hdr: resp.Header, raw: string(raw)}
	_ = json.Unmarshal(raw, &r.json)
	return r, nil
}
