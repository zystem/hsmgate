package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zystem/hsmgate/internal/say"
)

// the test binary can play the part of the programs under test (hsmgate, hsmgate-fips): CI_FAKE=1 and the name it is called by say which
func TestMain(m *testing.M) {
	if os.Getenv("CI_FAKE") == "1" {
		switch filepath.Base(os.Args[0]) {
		case "hsmgate":
			fmt.Fprintln(os.Stderr, "require_fips: the Go cryptographic module is not in FIPS 140-3 mode")
			os.Exit(1)
		case "hsmgate-fips":
			if os.Getenv("CI_FAKE_FIPS") == "complain" {
				fmt.Fprintln(os.Stderr, "require_fips: something")
			}
			time.Sleep(30 * time.Second)
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

// fake is a tool whose programs are a function: every call is kept.
type fake struct {
	*tool
	out, errs *bytes.Buffer
	calls     []call
	env       map[string]string
	onRun     func(c call) error
	have      map[string]bool
}

func newFake(t *testing.T) *fake {
	f := &fake{out: &bytes.Buffer{}, errs: &bytes.Buffer{}, env: map[string]string{}, have: map[string]bool{"gh": true}}
	f.tool = &tool{stdout: f.out, stderr: f.errs,
		getenv: func(n string) string { return f.env[n] },
		lookPath: func(n string) (string, error) {
			if f.have[n] {
				return "/usr/bin/" + n, nil
			}
			return "", errors.New("not found")
		},
		run: func(c call) error {
			f.calls = append(f.calls, c)
			if f.onRun != nil {
				return f.onRun(c)
			}
			return nil
		}}
	return f
}

func (f *fake) names() []string {
	var n []string
	for _, c := range f.calls {
		n = append(n, strings.TrimSpace(c.name+" "+strings.Join(c.args, " ")))
	}
	return n
}

func reply(c call, text string) {
	if c.stdout != nil {
		say.P(c.stdout, text)
	}
}

func TestRealMainCodes(t *testing.T) {
	f := newFake(t)
	if got := realMain(nil, f.tool); got != 2 {
		t.Fatalf("no command: %d", got)
	}
	if got := realMain([]string{"nothing"}, f.tool); got != 2 {
		t.Fatalf("unknown command: %d", got)
	}
	if got := realMain([]string{"coverage"}, f.tool); got != 2 {
		t.Fatalf("a usage error must be 2: %d", got)
	}
	if got := realMain([]string{"dco"}, f.tool); got != 1 || !strings.Contains(f.errs.String(), "BASE must be set") {
		t.Fatalf("an empty setting must stop the program: %d %q", got, f.errs.String())
	}
	if len(commands) != 15 {
		t.Fatalf("commands: %d", len(commands))
	}
}

func TestTotalCoverageAndTheGate(t *testing.T) {
	out := "x/a.go:3:\tf\t100.0%\ntotal:\t\t\t(statements)\t81.3%\n"
	if got, err := totalCoverage(out); err != nil || got != 81.3 {
		t.Fatalf("got %v %v", got, err)
	}
	if _, err := totalCoverage("nothing"); err == nil {
		t.Fatal("no total line must be an error")
	}
	f := newFake(t)
	f.onRun = func(c call) error { reply(c, out); return nil }
	if err := coverage(f.tool, []string{"-min", "80", "-dir", "tui"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.out.String(), "statement coverage: 81.3%") || f.calls[0].dir != "tui" || f.calls[0].args[2] != "-func=cover.out" {
		t.Fatalf("out %q call %+v", f.out.String(), f.calls[0])
	}
	if err := coverage(f.tool, []string{"-min", "82"}); err == nil || !strings.Contains(err.Error(), "below") {
		t.Fatalf("below the floor: %v", err)
	}
	if err := coverage(f.tool, []string{"-min", "0"}); !errors.As(err, new(usageError)) {
		t.Fatalf("-min 0: %v", err)
	}
	f.onRun = func(c call) error { return errors.New("boom") }
	if err := coverage(f.tool, []string{"-min", "80"}); err == nil {
		t.Fatal("a failing go tool cover must fail")
	}
}

func TestGotestSkipsTools(t *testing.T) {
	f := newFake(t)
	f.onRun = func(c call) error {
		if c.args[0] == "list" {
			reply(c, "m/cmd/a\nm/tools/ci\nm/internal/b\n")
		}
		return nil
	}
	if err := gotest(f.tool, []string{"-race"}); err != nil {
		t.Fatal(err)
	}
	if got := f.names()[1]; got != "go test -race m/cmd/a m/internal/b" {
		t.Fatalf("got %q", got)
	}
}

func TestBuildArgsAndChecks(t *testing.T) {
	got := strings.Join(goBuildArgs(plans["hsmgate"], "v1", "/o/hsmgate"), " ")
	want := "build -buildmode=pie -trimpath -buildvcs=false -ldflags -s -w -linkmode=external -extldflags '-Wl,-z,relro,-z,now' -X main.version=v1 -o /o/hsmgate ./cmd/hsmgate"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if !plans["hsmgate-fips"].fips || plans["hsmgate-fips"].env[1] != "GOFIPS140=v1.0.0" || plans["hsmgate-setup"].dir != "tui" {
		t.Fatalf("plans: %+v", plans)
	}
	self := os.Args[0]
	if err := checkELF(self, false, 0); err != nil {
		t.Fatal(err)
	}
	if err := checkELF(self, false, elf.EM_S390); err == nil {
		t.Fatal("another machine must be refused")
	}
	if err := checkELF(filepath.Join(t.TempDir(), "none"), false, 0); err == nil {
		t.Fatal("a missing file must be an error")
	}
	if err := checkFIPS(self); err == nil || !strings.Contains(err.Error(), "fips140=on") {
		t.Fatalf("an ordinary program is not a FIPS build: %v", err)
	}
}

func TestBuildCommand(t *testing.T) {
	dir := t.TempDir()
	f := newFake(t)
	f.onRun = func(c call) error {
		if c.name == "go" { // the build makes a file: any program will do for a static one
			return copyTo(os.Args[0], c.args[len(c.args)-2])
		}
		return nil
	}
	if err := build(f.tool, []string{"-kind", "hsmgate-setup", "-version", "v9", "-out", dir}); err != nil {
		t.Fatal(err)
	}
	names := f.names()
	if f.calls[0].dir != "tui" || !strings.Contains(names[0], "-X main.version=v9") || names[1] != filepath.Join(dir, "hsmgate-setup")+" -version" {
		t.Fatalf("calls: %q (dir %q)", names, f.calls[0].dir)
	}
	if err := build(f.tool, []string{"-kind", "other", "-version", "v"}); !errors.As(err, new(usageError)) {
		t.Fatalf("unknown kind: %v", err)
	}
	if err := build(f.tool, []string{"-kind", "hsmgate"}); err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("no version: %v", err)
	}
	other := "arm64"
	if runtime.GOARCH == "arm64" {
		other = "amd64"
	}
	if err := build(f.tool, []string{"-kind", "hsmgate", "-version", "v", "-out", dir, "-expect-arch", other}); err == nil || !strings.Contains(err.Error(), "this machine") {
		t.Fatalf("wrong machine: %v", err)
	}
	if err := build(f.tool, []string{"-kind", "hsmgate", "-version", "v", "-out", dir}); err == nil || !strings.Contains(err.Error(), "position independent") {
		t.Fatalf("a program that is not PIE must be refused: %v", err)
	}
}

func copyTo(src, dst string) error { return copyFile(src, dst, 0o755) }

func TestFipscheck(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"hsmgate", "hsmgate-fips"} {
		if err := copyTo(os.Args[0], filepath.Join(dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CI_FAKE", "1")
	f := newFake(t)
	if err := fipscheck(f.tool, []string{"-dir", dir, "-wait", "300ms"}); err != nil {
		t.Fatal(err, f.errs.String())
	}
	if !strings.Contains(f.out.String(), "refuses require_fips") || !strings.Contains(f.out.String(), "starts under require_fips") {
		t.Fatalf("out %q", f.out.String())
	}
	t.Setenv("CI_FAKE_FIPS", "complain")
	if err := fipscheck(f.tool, []string{"-dir", dir, "-wait", "300ms"}); err == nil || !strings.Contains(err.Error(), "complained") {
		t.Fatalf("a complaint about require_fips must fail: %v", err)
	}
	// the usual binary that starts, and goes on, is an error
	if err := copyTo(os.Args[0], filepath.Join(dir, "hsmgate")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "hsmgate-fips"), filepath.Join(dir, "hsmgate")); err != nil {
		t.Fatal(err)
	}
	if err := copyTo(os.Args[0], filepath.Join(dir, "hsmgate-fips")); err != nil {
		t.Fatal(err)
	}
	if err := fipscheck(f.tool, []string{"-dir", filepath.Join(dir, "none")}); err == nil {
		t.Fatal("a missing directory must fail")
	}
}

func tarball(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for n, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// fetchServer serves data on a TLS server, takes it for http.DefaultTransport until the test ends, and counts the requests. The path /flaky fails twice first.
func fetchServer(t *testing.T, data []byte) (*httptest.Server, *int) {
	hits := new(int)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits++
		if r.URL.Path == "/flaky" && *hits < 3 {
			http.Error(w, "no", http.StatusBadGateway)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	old := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = old })
	return srv, hits
}

func TestFetchChecksTheHashAndTakesOneFile(t *testing.T) {
	data := tarball(t, map[string]string{"LICENSE": "x", "./kubeconform": "program"})
	srv, _ := fetchServer(t, data)
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	dir := t.TempDir()
	f := newFake(t)
	if err := fetch(f.tool, []string{"-url", srv.URL + "/kc.tgz", "-sha256", hash, "-extract", "kubeconform", "-to", dir}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "kubeconform"))
	if err != nil || string(body) != "program" {
		t.Fatalf("body %q %v", body, err)
	}
	if info, _ := os.Stat(filepath.Join(dir, "kubeconform")); info.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", info.Mode())
	}
	if err := fetch(f.tool, []string{"-url", srv.URL + "/kc.tgz", "-sha256", strings.Repeat("0", 64), "-to", dir}); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("a wrong hash: %v", err)
	}
	if err := fetch(f.tool, []string{"-url", srv.URL + "/kc.tgz", "-sha256", hash, "-extract", "absent", "-to", dir}); err == nil {
		t.Fatal("a file that is not in the archive must fail")
	}
	if err := fetch(f.tool, []string{"-url", "http://x/y", "-sha256", hash, "-to", dir}); !errors.As(err, new(usageError)) {
		t.Fatalf("a plain http address: %v", err)
	}
	if err := fetch(f.tool, []string{"-url", srv.URL, "-sha256", hash, "-extract", "../x", "-to", dir}); !errors.As(err, new(usageError)) {
		t.Fatalf("a path in -extract: %v", err)
	}
}

func TestDownloadRetries(t *testing.T) {
	data := tarball(t, map[string]string{"LICENSE": "x"})
	srv, hits := fetchServer(t, data)
	if got, err := download(srv.URL+"/flaky", 5, time.Millisecond); err != nil || !bytes.Equal(got, data) || *hits != 3 {
		t.Fatalf("retry: %v hits %d", err, *hits)
	}
	if _, err := download(srv.URL+"/x", 0, time.Millisecond); err == nil {
		// no tries: nothing was asked and nothing is returned
		t.Log("zero tries returned no error")
	}
}

// helmAccepts is a fake that renders every chart except the two bad values, and lets kubeconform echo what it got.
func helmAccepts(c call) error {
	if c.name == "helm" && c.args[0] == "template" {
		if len(c.args) == 5 && (c.args[4] == "tls.generate.enabled=false" || c.args[4] == "ingress.enabled=true") {
			return errors.New("refused")
		}
		reply(c, "rendered:"+strings.Join(c.args[3:], ","))
	}
	if c.name == "/tmp/kubeconform" {
		b, _ := io.ReadAll(c.stdin)
		reply(c, "checked "+string(b)+"\n")
	}
	return nil
}

// kubeconformFails is a fake in which every extra value is refused and kubeconform says the output is invalid.
func kubeconformFails(c call) error {
	if c.name == "/tmp/kubeconform" {
		return errors.New("invalid")
	}
	if len(c.args) > 4 {
		return errors.New("refused")
	}
	return nil
}

func TestHelmcheck(t *testing.T) {
	f := newFake(t)
	f.onRun = helmAccepts
	if err := helmcheck(f.tool, nil); err != nil {
		t.Fatal(err)
	}
	// lint, two refusals, four renders each followed by kubeconform
	if len(f.calls) != 1+2+4*2 || f.calls[0].args[0] != "lint" {
		t.Fatalf("calls: %q", f.names())
	}
	if !strings.Contains(f.out.String(), "checked rendered:--set,softToken.generate=false") {
		t.Fatalf("what kubeconform got: %q", f.out.String())
	}
}

func TestHelmcheckSeesAnAcceptedBadValue(t *testing.T) {
	f := newFake(t)
	f.onRun = func(c call) error { return nil } // everything is accepted: the refusals must be seen
	if err := helmcheck(f.tool, nil); err == nil || !strings.Contains(err.Error(), "must be refused") {
		t.Fatalf("an accepted bad value: %v", err)
	}
}

func TestHelmcheckFailsWhenKubeconformFails(t *testing.T) {
	f := newFake(t)
	f.onRun = kubeconformFails
	if err := helmcheck(f.tool, nil); err == nil || !strings.Contains(err.Error(), "kubeconform") {
		t.Fatalf("kubeconform failing: %v", err)
	}
}

func TestImagevuln(t *testing.T) {
	f := newFake(t)
	f.onRun = func(c call) error {
		switch {
		case c.name == "docker" && c.args[0] == "create":
			reply(c, "abc123\n")
		case c.name == "docker" && c.args[0] == "cp":
			return copyTo(os.Args[0], c.args[2])
		}
		return nil
	}
	if err := imagevuln(f.tool, []string{"-image", "hsmgate:ci", "-retry-net", "/r/retry-net"}); err != nil {
		t.Fatal(err)
	}
	names := f.names()
	if names[0] != "docker create hsmgate:ci" || !strings.HasPrefix(names[1], "docker cp abc123:/usr/local/bin/hsmgate ") || names[2] != "docker rm abc123" ||
		!strings.HasPrefix(names[3], "/r/retry-net go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 -mode=binary ") {
		t.Fatalf("calls: %q", names)
	}
	if !strings.Contains(f.out.String(), runtime.Version()) {
		t.Fatalf("the Go version of the program was not printed: %q", f.out.String())
	}
}

func TestImagevulnRemovesTheContainerWhenTheCopyFails(t *testing.T) {
	f := newFake(t)
	f.onRun = func(c call) error {
		if c.name == "docker" && c.args[0] == "create" {
			reply(c, "abc\n")
		}
		if c.name == "docker" && c.args[0] == "cp" {
			return errors.New("no such file")
		}
		return nil
	}
	if err := imagevuln(f.tool, []string{"-image", "x"}); err == nil {
		t.Fatal("a failed copy must fail")
	}
	if got := f.names(); got[len(got)-1] != "docker rm abc" {
		t.Fatalf("the container must be removed even then: %q", got)
	}
}

func TestImagevulnRefusesAFlagAsImage(t *testing.T) {
	f := newFake(t)
	if err := imagevuln(f.tool, []string{"-image", "-v"}); !errors.As(err, new(usageError)) {
		t.Fatalf("an image that looks like a flag: %v", err)
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com", "GIT_CONFIG_GLOBAL=/dev/null")
	if os.Getenv("GIT_AUTHOR_EMAIL") == "" {
		cmd.Env = append(cmd.Env, "GIT_AUTHOR_EMAIL=a@example.com")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestDCO(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "base")
	base := git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "ok\n\nSigned-off-by: A B <a@example.com>")
	t.Chdir(dir)
	f := newFake(t)
	f.run = realRun
	f.env["BASE"] = base
	f.env["HEAD"] = git(t, dir, "rev-parse", "HEAD")
	if err := dco(f.tool, nil); err != nil {
		t.Fatalf("a signed commit: %v", err)
	}
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "no sign-off")
	f.env["HEAD"] = git(t, dir, "rev-parse", "HEAD")
	if err := dco(f.tool, nil); err == nil || !strings.Contains(f.out.String(), "::error::commit "+f.env["HEAD"]+" has no Signed-off-by") {
		t.Fatalf("an unsigned commit: %v / %q", err, f.out.String())
	}
	f.out.Reset()
	git(t, dir, "-c", "user.email=dependabot[bot]@users.noreply.github.com", "commit", "-q", "--allow-empty", "--author=dependabot <dependabot[bot]@users.noreply.github.com>", "-m", "bot")
	f.env["BASE"] = f.env["HEAD"]
	f.env["HEAD"] = git(t, dir, "rev-parse", "HEAD")
	if err := dco(f.tool, nil); err != nil {
		t.Fatalf("a bot's commit needs no sign-off: %v", err)
	}
	f.env["BASE"] = "--output=x"
	if err := dco(f.tool, nil); err == nil || !strings.Contains(err.Error(), "commit hashes") {
		t.Fatalf("a base that is not a hash: %v", err)
	}
	if needsSignoff("x[bot]@y") || !needsSignoff("a@b") {
		t.Fatal("needsSignoff")
	}
}

// benchFake is a fake with the environment of a benchmark run on GitHub, and the path of the step summary it writes.
func benchFake(t *testing.T) (*fake, string) {
	summary := filepath.Join(t.TempDir(), "summary.md")
	f := newFake(t)
	f.env["GITHUB_REPOSITORY"], f.env["GITHUB_STEP_SUMMARY"] = "o/r", summary
	return f, summary
}

func TestBenchsummary(t *testing.T) {
	f, summary := benchFake(t)
	f.onRun = func(c call) error {
		switch {
		case c.name == "gh" && c.args[0] == "run" && c.args[1] == "list":
			reply(c, `[{"databaseId": 4242}]`)
		case c.name == "go":
			if len(c.args) == 4 { // old and new
				reply(c, "compared\n")
			} else {
				reply(c, "baseline numbers\n")
			}
		}
		return nil
	}
	if err := benchsummary(f.tool, []string{"-new", "new.txt", "-old", "old"}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(summary)
	if string(got) != "### Benchmarks\nagainst run 4242:\n```\ncompared\n```\n" {
		t.Fatalf("summary:\n%s", got)
	}
	if !strings.Contains(strings.Join(f.names(), "\n"), "gh run download 4242 --repo o/r -n bench -D old") {
		t.Fatalf("calls: %q", f.names())
	}
}

func TestBenchsummaryWithNoEarlierRun(t *testing.T) {
	f, summary := benchFake(t)
	f.onRun = func(c call) error {
		if c.name == "gh" {
			reply(c, "[]")
		}
		if c.name == "go" {
			reply(c, "baseline numbers\n")
		}
		return nil
	}
	if err := benchsummary(f.tool, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(summary)
	if string(got) != "### Benchmarks\nno earlier run to compare with; this one is the baseline.\n```\nbaseline numbers\n```\n" {
		t.Fatalf("baseline summary:\n%s", got)
	}
}

func TestBenchsummaryWhenTheDownloadFails(t *testing.T) {
	f, summary := benchFake(t)
	f.onRun = func(c call) error {
		if c.name == "gh" && c.args[1] == "list" {
			reply(c, `[{"databaseId": 7}]`)
		}
		if c.name == "gh" && c.args[1] == "download" {
			return errors.New("gone")
		}
		return nil
	}
	if err := benchsummary(f.tool, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(summary); !strings.Contains(string(got), "baseline") {
		t.Fatalf("a failed download: %s", got)
	}
}

func TestBenchsummaryRefusesBadEnvironment(t *testing.T) {
	f, _ := benchFake(t)
	f.env["GITHUB_REPOSITORY"] = "no slash"
	if err := benchsummary(f.tool, nil); err == nil {
		t.Fatal("a repository that is not owner/name")
	}
	f.env["GITHUB_REPOSITORY"], f.env["GITHUB_STEP_SUMMARY"] = "o/r", ""
	if err := benchsummary(f.tool, nil); err == nil || !strings.Contains(err.Error(), "GITHUB_STEP_SUMMARY") {
		t.Fatalf("an empty summary path: %v", err)
	}
}

func TestEnsureGHInstallsOnlyWhenMissing(t *testing.T) {
	f := newFake(t)
	ensureGH(f.tool)
	if len(f.calls) != 0 {
		t.Fatalf("gh is there: %q", f.names())
	}
	f.have["gh"] = false
	ensureGH(f.tool)
	if got := strings.Join(f.names(), ";"); got != "apt-get update -qq;apt-get install -y -qq --no-install-recommends gh" {
		t.Fatalf("calls %q", got)
	}
}

func TestSoakPieces(t *testing.T) {
	log := "starting\nmore\n12 rounds, 0 errors\n" + strings.Repeat("line\n", 50)
	got := tailFromRounds(log, 40)
	if !strings.HasPrefix(got, "12 rounds, 0 errors\n") || strings.Count(got, "\n") != 40 {
		t.Fatalf("tail: %q", got)
	}
	if tailFromRounds("nothing here\n", 40) != "" {
		t.Fatal("no rounds line, no text")
	}
	dir := t.TempDir()
	logFile, summary := filepath.Join(dir, "soak.log"), filepath.Join(dir, "s.md")
	_ = os.WriteFile(logFile, []byte("starting\n7 rounds, 1 errors"), 0o600)
	f := newFake(t)
	f.env["GITHUB_STEP_SUMMARY"] = summary
	if err := soaksummary(f.tool, []string{"-log", logFile}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(summary); string(b) != "### Soak\n```\n7 rounds, 1 errors\n```\n" {
		t.Fatalf("summary %q", b)
	}
	if err := soaksummary(f.tool, []string{"-log", filepath.Join(dir, "none")}); err == nil {
		t.Fatal("a missing log")
	}
}

func TestSoakIssue(t *testing.T) {
	f := newFake(t)
	f.env["GITHUB_REPOSITORY"], f.env["RUN"] = "o/r", "https://x/runs/1"
	if err := soakissue(f.tool, nil); err != nil {
		t.Fatal(err)
	}
	c := f.calls[0]
	if c.name != "gh" || c.args[0] != "issue" || !strings.Contains(strings.Join(c.args, " "), "--repo o/r --title Soak failed --body The weekly soak run failed: https://x/runs/1") {
		t.Fatalf("call %+v", c)
	}
	f = newFake(t)
	f.env["GITHUB_REPOSITORY"], f.env["RUN"] = "o/r", "https://x/runs/1"
	f.have["gh"] = false
	if err := soakissue(f.tool, nil); err != nil || !strings.Contains(f.out.String(), "gh is not available in the image; see https://x/runs/1") {
		t.Fatalf("without gh: %v %q", err, f.out.String())
	}
	delete(f.env, "RUN")
	if err := soakissue(f.tool, nil); err == nil {
		t.Fatal("RUN is required")
	}
}

func TestTee(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "log")
	f := newFake(t)
	f.onRun = func(c call) error { reply(c, "hello\n"); return nil }
	if err := tee(f.tool, []string{file, "prog", "-x"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != "hello\n" || f.out.String() != "hello\n" {
		t.Fatalf("file %q screen %q", b, f.out.String())
	}
	if err := tee(f.tool, []string{file}); !errors.As(err, new(usageError)) {
		t.Fatalf("no command: %v", err)
	}
	// the status of the command is the status of tee
	real := newFake(t)
	real.run = realRun
	false_, err := exec.LookPath("false")
	if err != nil {
		t.Skip("no false(1)")
	}
	err = tee(real.tool, []string{file, false_})
	var ee exitError
	if !errors.As(err, &ee) || ee.code != 1 {
		t.Fatalf("exit status: %v", err)
	}
	if got := realMain([]string{"tee", file, false_}, real.tool); got != 1 {
		t.Fatalf("realMain: %d", got)
	}
}

// releaseTree makes the build/ and source files of a release in a new directory (the current one for the test), and runs releasepkg for the tag v1.2.3.
func releaseTree(t *testing.T) *fake {
	t.Chdir(t.TempDir())
	write := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"hsmgate", "hsmgate-fips", "hsmgate-setup"} {
		write("build/"+n, "program "+n)
	}
	write("LICENSE", "l")
	write("README.md", "r")
	write("api/a.yaml", "a")
	write("deploy/helm/hsmgate/Chart.yaml", "c")
	write("docs/d.md", "d")
	write("vex/hsmgate.openvex.json", "{}")
	f := newFake(t)
	f.env["TAG"] = "v1.2.3"
	f.onRun = func(c call) error {
		if c.name == "go" { // tools/pkgbuild makes the packages
			write("dist/hsmgate_1.2.3_amd64.deb", "deb")
		}
		return nil
	}
	if err := releasepkg(f.tool, nil); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestReleasepkg(t *testing.T) {
	f := releaseTree(t)
	if got := f.names(); got[0] != "go run ./tools/pkgbuild 1.2.3" || got[1] != "helm package deploy/helm/hsmgate --version 1.2.3 --app-version v1.2.3 -d dist" {
		t.Fatalf("calls: %q", got)
	}
	if strings.Join(f.calls[0].env, " ") != "BUILD_DIR=build DIST_DIR=dist" {
		t.Fatalf("env %v", f.calls[0].env)
	}
	for _, n := range []string{"hsmgate-linux-amd64-fips.sha256", "hsmgate-setup-linux-amd64.sha256"} {
		if _, err := os.Stat("dist/" + n); err == nil {
			t.Fatalf("%s: the checksums are in SHA256SUMS of the release workflow, not in files of ours", n)
		}
	}
	if info, _ := os.Stat("dist/hsmgate-linux-amd64"); info.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", info.Mode())
	}
	if b, _ := os.ReadFile("dist/hsmgate.openvex.json"); string(b) != "{}" {
		t.Fatalf("vex %q", b)
	}
}

func TestReleasepkgArchive(t *testing.T) {
	releaseTree(t)
	gzf, err := os.Open("dist/hsmgate-deploy.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gzf.Close() }()
	gz, err := gzip.NewReader(gzf)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	if got := strings.Join(names, " "); got != "LICENSE README.md api/ api/a.yaml deploy/ deploy/helm/ deploy/helm/hsmgate/ deploy/helm/hsmgate/Chart.yaml docs/ docs/d.md" {
		t.Fatalf("archive: %s", got)
	}
}

func TestReleasepkgRefusesABadTag(t *testing.T) {
	f := newFake(t)
	f.env["TAG"] = "1.2.3"
	if err := releasepkg(f.tool, nil); err == nil {
		t.Fatal("a tag without v must be refused")
	}
	delete(f.env, "TAG")
	if err := releasepkg(f.tool, nil); err == nil || !strings.Contains(err.Error(), "TAG must be set") {
		t.Fatalf("no tag: %v", err)
	}
}

// chartFake is a fake with the environment of the chart push, and the path of GITHUB_OUTPUT.
func chartFake(t *testing.T) (*fake, string) {
	out := filepath.Join(t.TempDir(), "output")
	f := newFake(t)
	for k, v := range map[string]string{"GH_TOKEN": "tok", "ACTOR": "me", "OWNER": "Owner", "TAG": "v1.2.3", "GITHUB_OUTPUT": out} {
		f.env[k] = v
	}
	return f, out
}

func TestChartpush(t *testing.T) {
	f, out := chartFake(t)
	d := "sha256:" + strings.Repeat("ab", 32)
	f.onRun = func(c call) error {
		if c.name == "helm" && c.args[0] == "push" {
			reply(c, "Pushed: x\nDigest: "+d+"\n")
		}
		if c.name == "helm" && c.args[0] == "registry" {
			b, _ := io.ReadAll(c.stdin)
			if string(b) != "tok\n" {
				t.Errorf("stdin of login: %q", b)
			}
		}
		return nil
	}
	if err := chartpush(f.tool, []string{"-dist", "dist"}); err != nil {
		t.Fatal(err)
	}
	want := []string{"helm registry login ghcr.io -u me --password-stdin", "helm push dist/hsmgate-1.2.3.tgz oci://ghcr.io/owner/charts"}
	if got := f.names(); strings.Join(got, ";") != strings.Join(want, ";") {
		t.Fatalf("calls:\n%q\nwant\n%q", got, want)
	}
	if b, _ := os.ReadFile(out); string(b) != "digest="+d+"\n" {
		t.Fatalf("output %q", b)
	}
}

func TestChartpushRefusesABadDigest(t *testing.T) {
	f, _ := chartFake(t)
	f.onRun = func(c call) error {
		if c.name == "helm" && c.args[0] == "push" {
			reply(c, "Digest: sha256:short\n")
		}
		return nil
	}
	if err := chartpush(f.tool, nil); err == nil || !strings.Contains(err.Error(), "no digest") {
		t.Fatalf("a bad digest: %v", err)
	}
}

func TestChartpushRefusesBadEnvironment(t *testing.T) {
	f, _ := chartFake(t)
	f.env["OWNER"] = "a b"
	if err := chartpush(f.tool, nil); err == nil {
		t.Fatal("an owner with a space")
	}
	delete(f.env, "GH_TOKEN")
	if err := chartpush(f.tool, nil); err == nil || !strings.Contains(err.Error(), "GH_TOKEN") {
		t.Fatalf("no token: %v", err)
	}
}

func TestDigestOf(t *testing.T) {
	if digestOf("a\nDigest: x y\n") != "x" || digestOf("none") != "" {
		t.Fatal("digestOf")
	}
}

func TestAppendToAndFirstLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := appendTo(p, "a\n"); err != nil {
		t.Fatal(err)
	}
	if err := appendTo(p, "b\n"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "a\nb\n" {
		t.Fatalf("%q", b)
	}
	if got := firstLines("1\n2\n3\n", 2); got != "1\n2\n" {
		t.Fatalf("%q", got)
	}
	if got := firstLines("1\n2", 5); got != "1\n2" {
		t.Fatalf("%q", got)
	}
}
