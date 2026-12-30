// Command carddecrypt is a round trip through hsmgate on a real SmartCard-HSM: encrypt (public key only), then decrypt (login, then ECDH on the card).
//
//	PIN_FILE=/path/to/pin-file KEY_ID=<CKA_ID hex> TOKEN_LABEL=<label> TOKEN_SERIAL=<serial> go run ./tools/carddecrypt   (from the root of the repository)
//
// MODULE (default /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so) and PORT (default 18302) may be set too. The PIN is read by hsmgate itself from the file,
// tried ONCE; this program never reads or prints it. A refused PIN costs one of the card's 3 tries.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", a...)
	os.Exit(1)
}

func need(name string) string {
	v := os.Getenv(name)
	if v == "" {
		fail("set %s (see the head of tools/carddecrypt/main.go)", name)
	}
	return v
}

func def(name, d string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return d
}

// call sends one transit request and returns the status and the body.
func call(port, op string, body map[string]string) (int, []byte) {
	b, err := json.Marshal(body)
	if err != nil {
		fail("%v", err)
	}
	req, err := http.NewRequest(http.MethodPut, fmt.Sprintf("http://localhost:%s/v1/transit/%s/k", port, op), bytes.NewReader(b))
	if err != nil {
		fail("%v", err)
	}
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		fail("%s: %v", op, err)
	}
	defer func() { _ = resp.Body.Close() }() // the body was read; a failed close changes nothing
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func main() {
	pinFile := need("PIN_FILE")
	module := def("MODULE", "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so")
	keyID, label, serial := need("KEY_ID"), need("TOKEN_LABEL"), need("TOKEN_SERIAL")
	port := def("PORT", "18302")
	if _, err := os.Stat("go.mod"); err != nil {
		fail("run it from the root of the repository: go run ./tools/carddecrypt")
	}
	t, err := os.MkdirTemp("", "carddecrypt")
	if err != nil {
		fail("%v", err)
	}
	defer func() { _ = os.RemoveAll(t) }() // clean-up of a temporary path; a leftover is harmless
	bin := filepath.Join(t, "hsmgate")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", bin, "./cmd/hsmgate")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		fail("go build: %v", err)
	}
	cfg := filepath.Join(t, "c.yaml")
	audit := filepath.Join(t, "audit.log")
	text := fmt.Sprintf(`listen: 127.0.0.1:%s
insecure_loopback_client: tester
audit: {file: %s}
tokens:
  - {name: card, type: pkcs11, module: %s, token_label: %s, token_serial: "%s", pin_file: %s, keys: {m: %s}}
keys:
  k: {versions: [{token: card, label: m}], aad: {mode: context, allow: ["cinim/dek/v1|"]}}
clients:
  - {name: tester, identity: {cn: tester}, keys: {k: {ops: [encrypt, decrypt]}}}
`, port, audit, module, label, serial, pinFile, keyID)
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		fail("%v", err)
	}

	srv, errLog := startService(bin, cfg, filepath.Join(t, "err.log"))
	defer func() { _ = srv.Process.Kill(); _, _ = srv.Process.Wait() }()
	up := waitListening(port)
	logged, _ := os.ReadFile(errLog)
	fmt.Print(string(logged))
	if !up {
		fail("the service did not listen on port %s", port)
	}

	ct, plain, ctx := encryptOnce(port)
	decryptOnCard(port, ct, plain, ctx)
	wrongContextFails(port, ct)
	printAudit(audit)
}

// startService starts the service built above, with its standard error in a file; it returns the process and the path of that file.
func startService(bin, cfg, errPath string) (*exec.Cmd, string) {
	errLog, err := os.Create(errPath) // #nosec G304 -- a file in the temporary directory made above
	if err != nil {
		fail("%v", err)
	}
	srv := exec.Command(bin, "serve", "-config", cfg) // #nosec G204 -- the program built above
	srv.Stderr = errLog
	if err := srv.Start(); err != nil {
		fail("start: %v", err)
	}
	return srv, errLog.Name()
}

// waitListening waits up to 20 s for the port to accept a connection: a card takes its time to open.
func waitListening(port string) bool {
	for i := 0; i < 100; i++ {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second); err == nil {
			_ = c.Close() // the error that made us stop is the one to report
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

// encryptOnce seals a short text under the context and returns the ciphertext, the plaintext and the context (both in base64).
func encryptOnce(port string) (ct, plain, ctx string) {
	ctx, plain = b64([]byte("cinim/dek/v1|t1")), b64([]byte("0123456789abcdef"))
	code, body := call(port, "encrypt", map[string]string{"plaintext": plain, "context": ctx})
	var enc struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
			Plaintext  string `json:"plaintext"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &enc); err != nil || code != http.StatusOK || enc.Data.Ciphertext == "" {
		fail("encrypt answered %d: %s", code, body)
	}
	ct = enc.Data.Ciphertext
	fmt.Printf("encrypt ok: %s...\n", ct[:min(24, len(ct))])
	return ct, plain, ctx
}

// decryptOnCard opens the ciphertext and checks that the plaintext is the one that was sealed.
func decryptOnCard(port, ct, plain, ctx string) {
	start := time.Now()
	code, body := call(port, "decrypt", map[string]string{"ciphertext": ct, "context": ctx})
	took := time.Since(start)
	var dec struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &dec); err != nil || code != http.StatusOK || dec.Data.Plaintext != plain {
		fail("decrypt FAILED (%d): %s", code, body)
	}
	fmt.Printf("decrypt on the card: OK (%.3f s)\n", took.Seconds())
}

// wrongContextFails checks that the same ciphertext is refused under another context.
func wrongContextFails(port, ct string) {
	fmt.Println("wrong context must fail:")
	code, _ := call(port, "decrypt", map[string]string{"ciphertext": ct, "context": b64([]byte("cinim/dek/v1|t2"))})
	fmt.Printf("  HTTP %d\n", code)
	if code == http.StatusOK {
		fail("a wrong context was accepted")
	}
}

// printAudit prints each line of the audit log, cut at 150 characters.
func printAudit(audit string) {
	fmt.Println("audit:")
	a, _ := os.ReadFile(audit) // #nosec G304 -- the audit file of the service started above
	for _, line := range strings.Split(strings.TrimRight(string(a), "\n"), "\n") {
		fmt.Println(line[:min(150, len(line))])
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
