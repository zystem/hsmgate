package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zystem/hsmgate/internal/say"
)

var (
	tagName = regexp.MustCompile(`^v[0-9][0-9A-Za-z._+-]*$`)
	digest  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	account = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
)

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src) // #nosec G304 -- paths of the release the workflow builds
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()                                      // opened to read only: nothing to flush
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode) // #nosec G304 -- as above
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}

// sha256File writes NAME.sha256 with the line `sha256sum NAME` printed: the hash, two spaces, the name as given.
func sha256File(path string) error {
	f, err := os.Open(path) // #nosec G304 -- as above
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // opened to read only: nothing to flush
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	return os.WriteFile(path+".sha256", []byte(hex.EncodeToString(h.Sum(nil))+"  "+path+"\n"), 0o644) // #nosec G306 -- a public checksum
}

// tarGz writes the files and directories (the names as given, below the current directory) as a .tar.gz.
func tarGz(out string, names []string) error {
	f, err := os.Create(out) // #nosec G304 -- as above
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, root := range names {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			link := ""
			if info.Mode()&os.ModeSymlink != 0 {
				if link, err = os.Readlink(p); err != nil {
					return err
				}
			} else if !info.Mode().IsRegular() && !info.IsDir() {
				return nil
			}
			h, err := tar.FileInfoHeader(info, link)
			if err != nil {
				return err
			}
			h.Name = filepath.ToSlash(p)
			if info.IsDir() {
				h.Name += "/"
			}
			h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			in, err := os.Open(p) // #nosec G304,G122 -- the files of the repository
			if err != nil {
				return err
			}
			defer func() { _ = in.Close() }() // opened to read only: nothing to flush
			_, err = io.Copy(tw, in)
			return err
		})
		if err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return f.Close()
}

// releasepkg: ci releasepkg, with TAG (v1.2.3) in the environment; reads build/ and writes dist/
func releasepkg(t *tool, args []string) error {
	fs := t.flags("releasepkg")
	buildDir := fs.String("build", "build", "the directory of the programs of the build job")
	dist := fs.String("dist", "dist", "the directory of the release files")
	if err := parse(fs, args); err != nil {
		return err
	}
	tag, err := t.need("TAG")
	if err != nil {
		return err
	}
	if !tagName.MatchString(tag) {
		return fmt.Errorf("TAG %q is not a version tag (v1.2.3)", tag)
	}
	version := strings.TrimPrefix(tag, "v")
	if err := os.MkdirAll(*dist, 0o755); err != nil {
		return err
	}
	// the artifact download does not keep the execute bit, and tools/pkgbuild checks for it
	for _, n := range []string{"hsmgate", "hsmgate-fips", "hsmgate-setup"} {
		if err := os.Chmod(filepath.Join(*buildDir, n), 0o755); err != nil {
			return err
		}
	}
	for _, c := range [][2]string{{"hsmgate", "hsmgate-linux-amd64"}, {"hsmgate-fips", "hsmgate-linux-amd64-fips"}, {"hsmgate-setup", "hsmgate-setup-linux-amd64"}} {
		if err := copyFile(filepath.Join(*buildDir, c[0]), filepath.Join(*dist, c[1]), 0o755); err != nil {
			return err
		}
	}
	if err := sha256File(filepath.Join(*dist, "hsmgate-setup-linux-amd64")); err != nil {
		return err
	}
	// the deb, the rpm and the AppImage (the same program as the Packages workflow; nfpm and appimagetool are pinned in it)
	if err := t.show("", []string{"BUILD_DIR=" + *buildDir, "DIST_DIR=" + *dist}, "go", "run", "./tools/pkgbuild", version); err != nil {
		return fmt.Errorf("tools/pkgbuild: %w", err)
	}
	for _, n := range []string{"hsmgate-linux-amd64", "hsmgate-linux-amd64-fips"} {
		if err := sha256File(filepath.Join(*dist, n)); err != nil {
			return err
		}
	}
	if err := tarGz(filepath.Join(*dist, "hsmgate-deploy.tar.gz"), []string{"LICENSE", "README.md", "api", "deploy", "docs"}); err != nil {
		return err
	}
	if err := copyFile("vex/hsmgate.openvex.json", filepath.Join(*dist, "hsmgate.openvex.json"), 0o644); err != nil {
		return err
	}
	// the Helm chart, with the version of the tag (the chart takes the image of the same tag by default)
	return t.show("", nil, "helm", "package", "deploy/helm/hsmgate", "--version", version, "--app-version", tag, "-d", *dist)
}

// signed are the files of a release that get a signature (the patterns are those of the release's files).
var signed = []string{
	"hsmgate-linux-amd64", "hsmgate-linux-amd64-fips", "hsmgate-setup-linux-amd64", "hsmgate_*.deb", "hsmgate-*.rpm", "hsmgate-*.AppImage",
	"hsmgate-deploy.tar.gz", "hsmgate-*.tgz", "hsmgate.spdx.json", "hsmgate.openvex.json",
}

// signfiles: ci signfiles [-dist dist]: cosign sign-blob (keyless) of each file, with its bundle NAME.sigstore.json
func signfiles(t *tool, args []string) error {
	fs := t.flags("signfiles")
	dist := fs.String("dist", "dist", "the directory of the release files")
	if err := parse(fs, args); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, pat := range signed {
		matches, err := filepath.Glob(filepath.Join(*dist, pat))
		if err != nil {
			return err
		}
		if len(matches) == 0 {
			return fmt.Errorf("no file matches %s", filepath.Join(*dist, pat))
		}
		for _, f := range matches {
			if seen[f] {
				continue
			}
			seen[f] = true
			if err := t.show("", nil, "cosign", "sign-blob", "--yes", "--bundle", f+".sigstore.json", f); err != nil {
				return fmt.Errorf("cosign sign-blob %s: %w", f, err)
			}
		}
	}
	return nil
}

// digestOf is the digest that `helm push` prints on a line "Digest: sha256:...".
func digestOf(output string) string {
	for _, l := range strings.Split(output, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "Digest:" {
			return f[1]
		}
	}
	return ""
}

// chartpush: ci chartpush, with GH_TOKEN, ACTOR, OWNER and TAG in the environment, and GITHUB_OUTPUT
//
// Logs in to ghcr.io, pushes the chart package of dist/, signs it by its digest and writes `digest=...` to GITHUB_OUTPUT.
func chartpush(t *tool, args []string) error {
	fs := t.flags("chartpush")
	dist := fs.String("dist", "dist", "the directory of the release files")
	if err := parse(fs, args); err != nil {
		return err
	}
	var v [5]string
	for i, n := range []string{"GH_TOKEN", "ACTOR", "OWNER", "TAG", "GITHUB_OUTPUT"} {
		var err error
		if v[i], err = t.need(n); err != nil {
			return err
		}
	}
	token, actor, owner, tag, out := v[0], v[1], strings.ToLower(v[2]), v[3], v[4]
	if !account.MatchString(actor) || !account.MatchString(owner) || !tagName.MatchString(tag) {
		return fmt.Errorf("ACTOR, OWNER or TAG has a form that is not expected")
	}
	err := t.run(call{name: "helm", args: []string{"registry", "login", "ghcr.io", "-u", actor, "--password-stdin"}, stdin: strings.NewReader(token + "\n"), stdout: t.stdout, stderr: t.stderr})
	if err != nil {
		return fmt.Errorf("helm registry login: %w", err)
	}
	pushed, err := t.combined("", nil, "helm", "push", filepath.Join(*dist, "hsmgate-"+strings.TrimPrefix(tag, "v")+".tgz"), "oci://ghcr.io/"+owner+"/charts")
	say.P(t.stdout, pushed)
	if err != nil {
		return fmt.Errorf("helm push: %w", err)
	}
	d := digestOf(pushed)
	if !digest.MatchString(d) {
		return fmt.Errorf("no digest in the output of helm push (got %q)", d)
	}
	if err := appendTo(out, "digest="+d+"\n"); err != nil {
		return err
	}
	return t.show("", nil, "cosign", "sign", "--yes", "ghcr.io/"+owner+"/charts/hsmgate@"+d)
}

// attested are the files that have a build provenance attestation: the signed ones but the SBOM and the VEX document (they carry the cosign signature only).
var attested = signed[:len(signed)-2]

const attestTries = 5

var attestWait = 10 * time.Second

// attestfiles: ci attestfiles [-dist dist], with GITHUB_REPOSITORY (OWNER/NAME) in the environment.
//
// For each attested file: `gh attestation download` (the bundle, written next to the file as sha256-<digest>.jsonl) renamed to NAME.intoto.jsonl, which the release
// then carries as an asset, and `gh attestation verify` of the file against that bundle, from this repository and signed by the release workflow. A file whose
// attestation does not verify fails the release.
func attestfiles(t *tool, args []string) error {
	fs := t.flags("attestfiles")
	dist := fs.String("dist", "dist", "the directory of the release files")
	if err := parse(fs, args); err != nil {
		return err
	}
	repo, err := t.need("GITHUB_REPOSITORY")
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, pat := range attested {
		matches, err := filepath.Glob(filepath.Join(*dist, pat))
		if err != nil {
			return err
		}
		if len(matches) == 0 {
			return fmt.Errorf("no file matches %s", filepath.Join(*dist, pat))
		}
		for _, f := range matches {
			if seen[f] {
				continue
			}
			seen[f] = true
			if err := attestOne(t, *dist, filepath.Base(f), repo); err != nil {
				return err
			}
		}
	}
	return nil
}

func attestOne(t *tool, dist, name, repo string) error {
	sum, err := fileSHA256(filepath.Join(dist, name))
	if err != nil {
		return err
	}
	// the attestation is made a moment before: the service may not list it yet. Each failure is printed; the verification below is never repeated.
	for try := 1; ; try++ {
		err = t.show(dist, nil, "gh", "attestation", "download", name, "-R", repo)
		if err == nil {
			break
		}
		if try == attestTries {
			return fmt.Errorf("gh attestation download %s (%d tries): %w", name, try, err)
		}
		say.F(t.stderr, "attestation of %s not available yet (try %d of %d): %v\n", name, try, attestTries, err)
		time.Sleep(attestWait)
	}
	bundle := name + ".intoto.jsonl"
	if err := os.Rename(filepath.Join(dist, "sha256-"+sum+".jsonl"), filepath.Join(dist, bundle)); err != nil {
		return fmt.Errorf("the attestation bundle of %s: %w", name, err)
	}
	if err := t.show(dist, nil, "gh", "attestation", "verify", name, "-R", repo, "--bundle", bundle, "--signer-workflow", repo+"/.github/workflows/release.yml"); err != nil {
		return fmt.Errorf("gh attestation verify %s: %w", name, err)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- a file of the release directory
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }() // opened to read only: nothing to flush
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
