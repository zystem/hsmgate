package main

import (
	"debug/buildinfo"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zystem/hsmgate/internal/say"
)

// imagevuln: ci imagevuln -image hsmgate:ci [-retry-net PATH]
//
// Takes the program out of the image (docker create, docker cp, docker rm) and looks in it for known vulnerabilities.
func imagevuln(t *tool, args []string) error {
	fs := t.flags("imagevuln")
	image := fs.String("image", "", "the image")
	inside := fs.String("path", "/usr/local/bin/hsmgate", "the program inside the image")
	retry := fs.String("retry-net", "", "the retry-net program that runs govulncheck again when the network fails")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *image == "" || strings.HasPrefix(*image, "-") {
		return usageError{"-image must name an image"}
	}
	work, err := os.MkdirTemp("", "imagevuln")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }() // clean-up of a temporary path; a leftover is harmless
	dest := filepath.Join(work, "hsmgate-image")

	out, err := t.output("", nil, "docker", "create", *image)
	if err != nil {
		return fmt.Errorf("docker create: %w", err)
	}
	id := strings.TrimSpace(out)
	if id == "" {
		return fmt.Errorf("docker create printed no container id")
	}
	cpErr := t.show("", nil, "docker", "cp", id+":"+*inside, dest)
	if rmErr := t.quiet("", nil, "docker", "rm", id); rmErr != nil {
		say.Ln(t.stderr, "docker rm:", rmErr)
	}
	if cpErr != nil {
		return fmt.Errorf("docker cp: %w", cpErr)
	}
	bi, err := buildinfo.ReadFile(dest)
	if err != nil {
		return err
	}
	say.F(t.stdout, "%s: %s\n", dest, bi.GoVersion)
	govuln := []string{"go", "run", "golang.org/x/vuln/cmd/govulncheck@v1.9.0", "-mode=binary", dest}
	if *retry != "" {
		return t.show("", nil, *retry, govuln...)
	}
	return t.show("", nil, govuln[0], govuln[1:]...)
}
