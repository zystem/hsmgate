// Command softhsmtest runs the PKCS#11 backend against SoftHSM2: a throw-away token with an EC P-256 key, then the Go test that logs in and does
// ECDH on it; then the built-in CA (hsmgate ca) with its key on the token (a signing key) and sealed to the token (the ECDH key), the certificates
// it makes checked; then hsmgate check, which sends no PIN.
//
//	go run ./tools/softhsmtest        (from the root of the repository)
//
// Needs softhsm2-util, pkcs11-tool (opensc) and the SoftHSM2 module (SOFTHSM2_MODULE names it when it is not in the usual place).
// NOT run by the author on the development machine (they are not installed there); CI runs it.
package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const pin = "123456"

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", a...)
	os.Exit(1)
}

func must(err error, what string) {
	if err != nil {
		fail("%s: %v", what, err)
	}
}

// run starts a program with an argument list (never through a shell). Its output goes to ours; stdin is what the caller gives (or nothing).
func run(env []string, stdin string, name string, args ...string) {
	cmd := exec.Command(name, args...) // #nosec G204 -- fixed programs, arguments made here
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if err := cmd.Run(); err != nil {
		fail("%s %s: %v", name, strings.Join(args, " "), err)
	}
}

// output is run, with what the program prints returned (both streams).
func output(env []string, name string, args ...string) (string, string, error) {
	cmd := exec.Command(name, args...) // #nosec G204 -- fixed programs, arguments made here
	cmd.Env = append(os.Environ(), env...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	return so.String(), se.String(), err
}

func module() string {
	if m := os.Getenv("SOFTHSM2_MODULE"); m != "" {
		return m
	}
	for _, m := range []string{"/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"} {
		if _, err := os.Stat(m); err == nil {
			return m
		}
	}
	fail("no SoftHSM2 module (set SOFTHSM2_MODULE)")
	return ""
}

func write(path, text string, mode os.FileMode) {
	must(os.WriteFile(path, []byte(text), mode), "write "+path)
}

// verify checks a certificate against the authority for one purpose, as `openssl verify -purpose` did.
func verify(caPath, certPath string, usage x509.ExtKeyUsage) error {
	load := func(p string) (*x509.Certificate, error) {
		b, err := os.ReadFile(p) // #nosec G304 -- paths made here
		if err != nil {
			return nil, err
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s: no PEM block", p)
		}
		return x509.ParseCertificate(blk.Bytes)
	}
	ca, err := load(caPath)
	if err != nil {
		return err
	}
	leaf, err := load(certPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{usage}})
	return err
}

func main() {
	if _, err := os.Stat("go.mod"); err != nil {
		fail("run it from the root of the repository: go run ./tools/softhsmtest")
	}
	mod := module()
	t, err := os.MkdirTemp("", "softhsmtest")
	must(err, "temporary directory")
	defer func() { _ = os.RemoveAll(t) }() // clean-up of a temporary path; a leftover is harmless
	must(os.Mkdir(filepath.Join(t, "tokens"), 0o700), "tokens directory")
	write(filepath.Join(t, "softhsm2.conf"), fmt.Sprintf("directories.tokendir = %s\nobjectstore.backend = file\n", filepath.Join(t, "tokens")), 0o600)
	soft := []string{"SOFTHSM2_CONF=" + filepath.Join(t, "softhsm2.conf")}
	pinFile := filepath.Join(t, "pin")
	write(pinFile, pin, 0o600)

	run(soft, "", "softhsm2-util", "--init-token", "--free", "--label", "hsmgate-test", "--so-pin", "87654321", "--pin", pin)
	run(soft, "", "pkcs11-tool", "--module", mod, "--token-label", "hsmgate-test", "--login", "--pin", pin,
		"--keypairgen", "--key-type", "EC:prime256v1", "--id", "01", "--label", "master", "--usage-derive")
	run(append(soft, "HSMGATE_P11_MODULE="+mod, "HSMGATE_P11_KEY_ID=01", "HSMGATE_P11_TOKEN_LABEL=hsmgate-test", "HSMGATE_P11_PIN_FILE="+pinFile),
		"", "go", "test", "-count=1", "-run", "RealModule", "-v", "./internal/backend")

	// the built-in certificate authority (hsmgate ca), its key on the token and sealed to it; the certificates it makes are checked
	run(soft, "", "pkcs11-tool", "--module", mod, "--token-label", "hsmgate-test", "--login", "--pin", pin,
		"--keypairgen", "--key-type", "EC:prime256v1", "--id", "02", "--label", "ca-sign", "--usage-sign")
	bin := filepath.Join(t, "hsmgate")
	run(nil, "", "go", "build", "-buildvcs=false", "-o", bin, "./cmd/hsmgate")
	cfg := filepath.Join(t, "hsmgate.yaml")
	write(cfg, fmt.Sprintf("tokens:\n  - name: card\n    type: pkcs11\n    module: %s\n    token_label: hsmgate-test\n    keys: {master: \"01\", ca-sign: \"02\"}\n", mod), 0o600)
	for _, mode := range []string{"token", "sealed"} {
		label := "ca-sign"
		if mode == "sealed" {
			label = "master"
		}
		d, out := filepath.Join(t, "ca-"+mode), filepath.Join(t, "out-"+mode)
		// sealing needs no PIN; a key on the token needs one to sign the certificate of the authority
		run(soft, pin, bin, "ca", "init", "-dir", d, "-mode", mode, "-config", cfg, "-token", "card", "-label", label, "-pin-stdin")
		if _, err := os.Stat(filepath.Join(d, "ca.key")); err == nil {
			fail("%s: ca.key exists, and the key must exist nowhere else", mode)
		}
		run(soft, pin, bin, "ca", "server", "-dir", d, "-out", out, "-ip", "127.0.0.1", "-config", cfg, "-pin-stdin")
		run(soft, pin, bin, "ca", "client", "-dir", d, "-out", out, "-cn", "demo", "-config", cfg, "-pin-stdin")
		must(verify(filepath.Join(out, "ca.pem"), filepath.Join(out, "server.pem"), x509.ExtKeyUsageServerAuth), mode+": server.pem")
		must(verify(filepath.Join(out, "ca.pem"), filepath.Join(out, "demo.pem"), x509.ExtKeyUsageClientAuth), mode+": demo.pem")
	}
	fmt.Println("built-in CA on SoftHSM2: ok")

	// hsmgate check sends no PIN: with the right PIN in pin_file the token stays locked, and the public key is still read (up to 0.12.0 check logged in with it)
	listing, _, err := output(soft, "pkcs11-tool", "--module", mod, "-L")
	must(err, "pkcs11-tool -L")
	serial := ""
	inToken := false
	for _, line := range strings.Split(listing, "\n") {
		if regexp.MustCompile(`token label\s*:\s*hsmgate-test\s*$`).MatchString(line) {
			inToken = true
		}
		if m := regexp.MustCompile(`serial num\s*:\s*(\S+)`).FindStringSubmatch(line); inToken && m != nil {
			serial = m[1]
			break
		}
	}
	if serial == "" {
		fail("no serial number of the token in:\n%s", listing)
	}
	checkCfg := filepath.Join(t, "check.yaml")
	write(checkCfg, fmt.Sprintf(`tokens:
  - name: card
    type: pkcs11
    module: %s
    token_label: hsmgate-test
    token_serial: "%s"
    pin_file: %s
    keys: {master: "01"}
keys:
  k: {aad: {mode: fixed}, versions: [{token: card, label: master}]}
clients: []
insecure_loopback_client: demo
listen: 127.0.0.1:18443
`, mod, serial, pinFile), 0o600)
	so, se, err := output(soft, bin, "check", "-config", checkCfg)
	fmt.Print(so, se)
	if err != nil {
		fail("hsmgate check failed: %v", err)
	}
	if !regexp.MustCompile(`key k v1 primary token=card state=locked fingerprint=[0-9a-f]{64}`).MatchString(so) {
		fail("the key is not shown as locked with its fingerprint")
	}
	if !strings.Contains(se, "token card: its pin_file can be read; the PIN was not tried") {
		fail("check did not say that it did not try the PIN")
	}
	fmt.Println("check without a PIN on SoftHSM2: ok")
}
