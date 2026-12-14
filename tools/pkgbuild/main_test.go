package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFillPutsThePlaceholdersIn(t *testing.T) {
	got := fill("src: ${BUILD_DIR}/hsmgate\nversion: ${VERSION}\narch: ${ARCH}\nkeep: ${OTHER}\n", "build", "1.2.3", "arm64")
	want := "src: build/hsmgate\nversion: 1.2.3\narch: arm64\nkeep: ${OTHER}\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRealConfigHasNoPlaceholderLeft(t *testing.T) {
	b, err := os.ReadFile("../../packaging/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if out := fill(string(b), "build", "1.2.3", "amd64"); strings.Contains(out, "${BUILD_DIR}") || strings.Contains(out, "${VERSION}") || strings.Contains(out, "${ARCH}") {
		t.Fatal("a placeholder of nfpm.yaml is not filled in")
	}
}

func TestToolIsCheckedAgainstItsHash(t *testing.T) {
	good := []byte("the pinned tool")
	sum := sha256.Sum256(good)
	want := hex.EncodeToString(sum[:])
	body := good
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; _, _ = w.Write(body) }))
	defer srv.Close()

	dir := t.TempDir()
	// the right file: downloaded once, then taken from the cache
	p, err := tool(srv.URL, want, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tool(srv.URL, want, dir); err != nil || hits != 1 {
		t.Fatalf("second use: err %v, %d downloads; want the cache (1)", err, hits)
	}
	if fi, _ := os.Stat(p); fi.Mode()&0o111 == 0 {
		t.Fatal("the tool is not executable")
	}
	// a cached file that is not the pinned one is not used: it is downloaded again
	if err := os.WriteFile(p, []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := tool(srv.URL, want, dir); err != nil || hits != 2 {
		t.Fatalf("tampered cache: err %v, %d downloads; want a new download (2)", err, hits)
	}
	// a download that is not the pinned one is refused and not kept
	body = []byte("something else")
	dir2 := t.TempDir()
	if _, err := tool(srv.URL, want, dir2); err == nil {
		t.Fatal("a download with the wrong hash was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir2, appimagetoolCache)); err == nil {
		t.Fatal("a download with the wrong hash was written")
	}
}
