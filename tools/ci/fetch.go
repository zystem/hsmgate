package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/zystem/hsmgate/internal/say"
)

const maxDownload = 200 << 20

// download gets a URL, trying again when the network or the server fails (as curl --retry 5 --retry-all-errors did).
func download(url string, tries int, delay time.Duration) ([]byte, error) {
	var last error
	for i := 0; i < tries; i++ {
		if i > 0 {
			time.Sleep(delay << (i - 1))
		}
		resp, err := http.Get(url) // #nosec G107 -- the address is the one the workflow gives
		if err != nil {
			last = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
		_ = resp.Body.Close()
		switch {
		case err != nil:
			last = err
		case resp.StatusCode != http.StatusOK:
			last = fmt.Errorf("%s: %s", url, resp.Status)
		case len(body) > maxDownload:
			return nil, fmt.Errorf("%s is bigger than %d bytes", url, maxDownload)
		default:
			return body, nil
		}
	}
	return nil, last
}

// fileFromTarGz returns the file called name (at the top of the archive) and its mode.
func fileFromTarGz(data []byte, name string) ([]byte, os.FileMode, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, 0, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, 0, fmt.Errorf("%s is not in the archive", name)
		}
		if err != nil {
			return nil, 0, err
		}
		if h.Typeflag == tar.TypeReg && path.Clean(h.Name) == name {
			body, err := io.ReadAll(io.LimitReader(tr, maxDownload))
			return body, os.FileMode(h.Mode).Perm(), err
		}
	}
}

// fetch: ci fetch -url U -sha256 H [-extract NAME] -to PATH
//
// With -extract the file is taken out of the .tar.gz and written as PATH/NAME; without it the download is written as PATH.
func fetch(t *tool, args []string) error {
	fs := t.flags("fetch")
	url := fs.String("url", "", "what to download")
	sum := fs.String("sha256", "", "its SHA-256, in hex")
	extract := fs.String("extract", "", "the one file to take out of the .tar.gz")
	to := fs.String("to", "", "the file to write, or with -extract the directory")
	tries := fs.Int("tries", 5, "how many times to try")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *url == "" || *sum == "" || *to == "" {
		return usageError{"-url, -sha256 and -to are required"}
	}
	if !strings.HasPrefix(*url, "https://") {
		return usageError{"-url must be an https address"}
	}
	if strings.ContainsAny(*extract, "/\\") || *extract == ".." {
		return usageError{"-extract is a name at the top of the archive"}
	}
	data, err := download(*url, *tries, 2*time.Second)
	if err != nil {
		return err
	}
	got := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(got[:]), *sum) {
		return fmt.Errorf("%s: SHA-256 is %x, expected %s", *url, got, *sum)
	}
	say.F(t.stdout, "%s: SHA-256 ok\n", path.Base(*url))
	dest, mode := *to, os.FileMode(0o644)
	if *extract != "" {
		data, mode, err = fileFromTarGz(data, *extract)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(*to, 0o755); err != nil {
			return err
		}
		dest = filepath.Join(*to, *extract)
	}
	if err := os.WriteFile(dest, data, mode); err != nil {
		return err
	}
	return os.Chmod(dest, mode)
}
