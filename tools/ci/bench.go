package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const benchstat = "golang.org/x/perf/cmd/benchstat@v0.0.0-20261009192801-be2c69fb417e"

var repoName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// lastRun is the id of the last successful run of the workflow, or "" when there is none (or gh cannot say).
func lastRun(t *tool, repo, workflow string) string {
	out, err := t.output("", nil, "gh", "run", "list", "--repo", repo, "--workflow", workflow, "--status", "success", "--limit", "1", "--json", "databaseId")
	if err != nil {
		return ""
	}
	var runs []struct {
		ID int64 `json:"databaseId"`
	}
	if json.Unmarshal([]byte(out), &runs) != nil || len(runs) == 0 || runs[0].ID == 0 {
		return ""
	}
	return strconv.FormatInt(runs[0].ID, 10)
}

// benchsummary: ci benchsummary [-new new.txt] [-old old]
//
// Compares the numbers of this run with those of the last successful run of the workflow Benchmarks (its artifact "bench") and appends the
// comparison to GITHUB_STEP_SUMMARY. Nothing fails on a difference (shared runners are noisy).
func benchsummary(t *tool, args []string) error {
	fs := t.flags("benchsummary")
	newFile := fs.String("new", "new.txt", "the numbers of this run")
	oldDir := fs.String("old", "old", "where the artifact of the last run is put")
	if err := parse(fs, args); err != nil {
		return err
	}
	repo, err := t.need("GITHUB_REPOSITORY")
	if err != nil {
		return err
	}
	if !repoName.MatchString(repo) {
		return fmt.Errorf("GITHUB_REPOSITORY %q is not owner/name", repo)
	}
	summary, err := t.need("GITHUB_STEP_SUMMARY")
	if err != nil {
		return err
	}
	ensureGH(t)
	var b strings.Builder
	b.WriteString("### Benchmarks\n")
	compared := false
	if _, err := t.lookPath("gh"); err == nil {
		if id := lastRun(t, repo, "Benchmarks"); id != "" &&
			t.quiet("", nil, "gh", "run", "download", id, "--repo", repo, "-n", "bench", "-D", *oldDir) == nil {
			compared = true
			fmt.Fprintf(&b, "against run %s:\n```\n", id)
			text, _ := t.combined("", nil, "go", "run", benchstat, filepath.Join(*oldDir, filepath.Base(*newFile)), *newFile)
			b.WriteString(firstLines(text, 60))
		}
	}
	if !compared {
		b.WriteString("no earlier run to compare with; this one is the baseline.\n```\n")
		text, _ := t.combined("", nil, "go", "run", benchstat, *newFile)
		b.WriteString(firstLines(text, 60))
	}
	b.WriteString("```\n")
	return appendTo(summary, b.String())
}
