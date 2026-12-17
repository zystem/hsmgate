package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/zystem/hsmgate/internal/say"
)

var roundsLine = regexp.MustCompile(`^[0-9]* rounds,`)

// tailFromRounds is the text from the line "N rounds, ..." to the end, at most max lines.
func tailFromRounds(log string, max int) string {
	lines := strings.SplitAfter(log, "\n")
	for i, l := range lines {
		if roundsLine.MatchString(l) {
			return firstLines(strings.Join(lines[i:], ""), max)
		}
	}
	return ""
}

// soaksummary: ci soaksummary [-log soak-out.log]: the end of the soak log, appended to GITHUB_STEP_SUMMARY
func soaksummary(t *tool, args []string) error {
	fs := t.flags("soaksummary")
	logFile := fs.String("log", "soak-out.log", "the log of the run")
	if err := parse(fs, args); err != nil {
		return err
	}
	summary, err := t.need("GITHUB_STEP_SUMMARY")
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*logFile) // #nosec G304 -- the file the workflow names
	if err != nil {
		return err
	}
	text := tailFromRounds(string(data), 40)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return appendTo(summary, "### Soak\n```\n"+text+"```\n")
}

// soakissue: ci soakissue: opens an issue for a failed scheduled run (RUN is the address of the run). Without gh it only says where to look.
func soakissue(t *tool, args []string) error {
	if err := parse(t.flags("soakissue"), args); err != nil {
		return err
	}
	repo, err := t.need("GITHUB_REPOSITORY")
	if err != nil {
		return err
	}
	if !repoName.MatchString(repo) {
		return fmt.Errorf("GITHUB_REPOSITORY %q is not owner/name", repo)
	}
	run, err := t.need("RUN")
	if err != nil {
		return err
	}
	ensureGH(t)
	body := "The weekly soak run failed: " + run + " (the samples, the heap profiles and the report are in the artifact 'soak')."
	if _, err := t.lookPath("gh"); err == nil {
		if err := t.show("", nil, "gh", "issue", "create", "--repo", repo, "--title", "Soak failed", "--body", body); err == nil {
			return nil
		}
	}
	say.Ln(t.stdout, "gh is not available in the image; see "+run)
	return nil
}

// tee: ci tee FILE command [args...]: runs the command with what it prints on the screen and in FILE, and ends with the command's status.
func tee(t *tool, args []string) error {
	if len(args) < 2 || strings.HasPrefix(args[0], "-") {
		return usageError{"usage: ci tee FILE command [args...]"}
	}
	f, err := os.Create(args[0]) // #nosec G304 -- the file the workflow names
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // opened to read only: nothing to flush
	w := io.MultiWriter(t.stdout, f)
	err = t.run(call{name: args[1], args: args[2:], stdout: w, stderr: w})
	if err == nil {
		return nil
	}
	if code := exitCode(err); code > 0 {
		return exitError{code}
	}
	return err
}
