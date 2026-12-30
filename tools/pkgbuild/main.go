// Command build makes the packages: deb and rpm (nfpm) and the AppImage, from the programs in build/ (hsmgate, hsmgate-setup).
//
//	go run ./tools/pkgbuild VERSION            for example 0.8.1 (no leading v); the files go to dist/
//
// BUILD_DIR (default build) is where the programs are, DIST_DIR (default dist) where the files go, ARCH (default amd64) the architecture of the deb and rpm.
// Run it from the root of the repository. Needs: the programs in build/ (see "Build" in .github/workflows/ci.yml for how a release builds them), Go (for
// nfpm), and for the AppImage the file(1) command and the network (appimagetool is itself an AppImage: it runs with --appimage-extract-and-run, so FUSE is not
// needed). The tools are pinned: nfpm by its version, appimagetool by a hash that is written here and checked every time it is used.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	nfpmVersion         = "v2.48.0"
	appimagetoolURL     = "https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage"
	appimagetoolSHA256  = "ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0"
	appimagetoolCache   = "appimagetool-1.9.1-x86_64.AppImage"
	nfpmConfig          = "packaging/nfpm.yaml"
	downloadTimeoutSecs = 300
)

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "build: "+format+"\n", a...)
	os.Exit(1)
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// fill puts the three placeholders of nfpm.yaml in: nfpm expands environment variables only in some fields (not in the paths of the files).
func fill(config, buildDir, version, arch string) string {
	return strings.NewReplacer("${BUILD_DIR}", buildDir, "${VERSION}", version, "${ARCH}", arch).Replace(config)
}

// checkSum reports whether data has the SHA-256 that is given (hex).
func checkSum(data []byte, want string) error {
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("sha256 is %s, expected %s", got, want)
	}
	return nil
}

func download(url string) ([]byte, error) {
	c := &http.Client{Timeout: downloadTimeoutSecs * time.Second}
	resp, err := c.Get(url) // #nosec G107 -- a pinned address, the hash of what comes back is checked
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // the body was read; a failed close changes nothing
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

// tool returns the path of appimagetool: the cached copy when its hash is right, else a new download (checked before it is used).
func tool(url, sha, dir string) (string, error) {
	path := filepath.Join(dir, appimagetoolCache)
	if b, err := os.ReadFile(path); err == nil && checkSum(b, sha) == nil { // #nosec G304 -- a fixed name in the temporary directory
		return path, os.Chmod(path, 0o755) // #nosec G302 -- it is a program
	}
	b, err := download(url)
	if err != nil {
		return "", err
	}
	if err := checkSum(b, sha); err != nil {
		return "", fmt.Errorf("the download of appimagetool is not the pinned one: %w", err)
	}
	if err := os.WriteFile(path, b, 0o755); err != nil { // #nosec G306 -- it is a program
		return "", err
	}
	return path, nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	b, err := os.ReadFile(src) // #nosec G304 -- paths of this repository
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, mode) // #nosec G306 -- the mode is given by the caller
}

func run(dir string, stdin []byte, env []string, name string, args ...string) {
	cmd := exec.Command(name, args...) // #nosec G204 -- fixed programs, arguments made here
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	if err := cmd.Run(); err != nil {
		fail("%s %s: %v", name, strings.Join(args, " "), err)
	}
}

// buildHelper builds a small static program of the packages into the build directory.
func buildHelper(buildDir, name, pkg, goarch string) {
	out := filepath.Join(buildDir, name)
	run("", nil, []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + goarch}, "go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", out, pkg)
}

func main() {
	if len(os.Args) != 2 {
		fail("usage: go run ./tools/pkgbuild VERSION (for example 0.8.1)")
	}
	version := strings.TrimPrefix(os.Args[1], "v")
	arch := env("ARCH", "amd64")
	buildDir, distDir := env("BUILD_DIR", "build"), env("DIST_DIR", "dist")
	checkInputs(buildDir)
	if err := os.MkdirAll(distDir, 0o755); err != nil { // #nosec G301 -- the output directory
		fail("%v", err)
	}

	// small programs of the packages, built here from this repository: AppRun of the AppImage (cmd/apprun), the installer of the SELinux module
	// (cmd/hsmgate-selinux) and the maintainer scripts of the deb and the rpm (cmd/hsmgate-maint). Static, so that they need nothing on the machine; the same flags as every build of the project.
	buildHelper(buildDir, "apprun", "./cmd/apprun", "amd64")
	buildHelper(buildDir, "hsmgate-selinux", "./cmd/hsmgate-selinux", arch)
	buildHelper(buildDir, "hsmgate-maint", "./cmd/hsmgate-maint", arch)

	debAndRpm(buildDir, distDir, version, arch)
	appImage(buildDir, distDir, version)
	listDist(distDir)
}

// checkInputs stops unless it is run from the root of the repository and the two programs of the build job are there and executable.
func checkInputs(buildDir string) {
	if _, err := os.Stat(nfpmConfig); err != nil {
		fail("run it from the root of the repository (%s is not here)", nfpmConfig)
	}
	for _, f := range []string{"hsmgate", "hsmgate-setup"} {
		fi, err := os.Stat(filepath.Join(buildDir, f))
		if err != nil || fi.Mode()&0o111 == 0 {
			fail("missing or not executable: %s: build the programs first", filepath.Join(buildDir, f))
		}
	}
}

// debAndRpm makes the deb and the rpm with nfpm from the configuration of the repository.
func debAndRpm(buildDir, distDir, version, arch string) {
	fmt.Println("== deb and rpm")
	raw, err := os.ReadFile(nfpmConfig)
	if err != nil {
		fail("%v", err)
	}
	config := []byte(fill(string(raw), buildDir, version, arch))
	for _, kind := range []string{"deb", "rpm"} {
		run("", config, nil, "go", "run", "github.com/goreleaser/nfpm/v2/cmd/nfpm@"+nfpmVersion, "package", "--config", "/dev/stdin", "--packager", kind, "--target", distDir+"/")
	}
}

// appImage lays out the AppDir in a temporary directory and makes the AppImage with appimagetool.
func appImage(buildDir, distDir, version string) {
	fmt.Println("== AppImage")
	if _, err := exec.LookPath("file"); err != nil {
		fail("the AppImage needs the file(1) command (apt install file)")
	}
	tmp, err := os.MkdirTemp("", "hsmgate-build")
	if err != nil {
		fail("%v", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }() // clean-up of a temporary path; a leftover is harmless
	appimagetool, err := tool(appimagetoolURL, appimagetoolSHA256, env("TMPDIR", os.TempDir()))
	if err != nil {
		fail("%v", err)
	}
	appdir := filepath.Join(tmp, "hsmgate.AppDir")
	doc := filepath.Join(appdir, "usr/share/doc/hsmgate")
	for _, d := range []string{filepath.Join(appdir, "usr/bin"), doc} {
		if err := os.MkdirAll(d, 0o755); err != nil { // #nosec G301 -- a directory of the image
			fail("%v", err)
		}
	}
	files := []struct {
		src, dst string
		mode     os.FileMode
	}{
		{filepath.Join(buildDir, "hsmgate"), filepath.Join(appdir, "usr/bin/hsmgate"), 0o755},
		{filepath.Join(buildDir, "hsmgate-setup"), filepath.Join(appdir, "usr/bin/hsmgate-setup"), 0o755},
		{filepath.Join(buildDir, "apprun"), filepath.Join(appdir, "AppRun"), 0o755},
		{"packaging/appimage/hsmgate.desktop", filepath.Join(appdir, "hsmgate.desktop"), 0o644},
		{"packaging/appimage/hsmgate.png", filepath.Join(appdir, "hsmgate.png"), 0o644},
		{"deploy/hsmgate.example.yaml", filepath.Join(doc, "hsmgate.example.yaml"), 0o644},
		{"deploy/hsmgate.minimal.yaml", filepath.Join(doc, "hsmgate.minimal.yaml"), 0o644},
		{"README.md", filepath.Join(doc, "README.md"), 0o644},
		{"LICENSE", filepath.Join(doc, "LICENSE"), 0o644},
	}
	for _, f := range files {
		if err := copyFile(f.src, f.dst, f.mode); err != nil {
			fail("%v", err)
		}
	}
	out := filepath.Join(distDir, fmt.Sprintf("hsmgate-%s-x86_64.AppImage", version))
	abs, err := filepath.Abs(out)
	if err != nil {
		fail("%v", err)
	}
	run("", nil, []string{"ARCH=x86_64"}, appimagetool, "--appimage-extract-and-run", "--no-appstream", appdir, abs)
}

// listDist prints the size and the path of each file of the output directory.
func listDist(distDir string) {
	entries, _ := os.ReadDir(distDir)
	for _, e := range entries {
		if fi, err := e.Info(); err == nil {
			fmt.Printf("%10d  %s\n", fi.Size(), filepath.Join(distDir, e.Name()))
		}
	}
}
