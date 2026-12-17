// Package say writes text for a person: a terminal, a log stream, a page. A write that fails there has no one to tell (the terminal is gone, the client has left), so the
// error is dropped here, in one place and with its reason, and not at every call. Where a failed write matters (a file that holds results, an audit line) do not use it:
// check the error.
package say

import (
	"fmt"
	"io"
)

// F is fmt.Fprintf whose error is dropped.
func F(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...) // nobody to tell if the screen is gone
}

// Ln is fmt.Fprintln whose error is dropped.
func Ln(w io.Writer, a ...any) {
	_, _ = fmt.Fprintln(w, a...) // nobody to tell if the screen is gone
}

// P is fmt.Fprint whose error is dropped.
func P(w io.Writer, a ...any) {
	_, _ = fmt.Fprint(w, a...) // nobody to tell if the screen is gone
}
