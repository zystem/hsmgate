package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// checkPINFile (the path of `hsmgate check`) reads the file and says so, and says why a file that cannot be read would leave the token locked. It has no token to send to:
// what is shown here is that the message never holds the PIN.
func TestCheckPINFileReadsAndSendsNothing(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "pin")
	if err := os.WriteFile(good, []byte("648219\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	checkPINFile(&out, "card", good)
	if got := out.String(); !strings.Contains(got, "token card: its pin_file can be read; the PIN was not tried") || strings.Contains(got, "648219") {
		t.Errorf("readable file: %q", got)
	}
	out.Reset()
	checkPINFile(&out, "card", filepath.Join(dir, "missing"))
	if got := out.String(); !strings.Contains(got, "warning: token card would stay locked") {
		t.Errorf("missing file: %q", got)
	}
}
