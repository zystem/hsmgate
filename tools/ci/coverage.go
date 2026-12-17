package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/zystem/hsmgate/internal/say"
)

var totalLine = regexp.MustCompile(`(?m)^total:\s.*?([0-9.]+)%\s*$`)

// totalCoverage reads the number of the "total:" line of `go tool cover -func`.
func totalCoverage(text string) (float64, error) {
	m := totalLine.FindStringSubmatch(text)
	if m == nil {
		return 0, fmt.Errorf("no total line in the output of go tool cover")
	}
	return strconv.ParseFloat(m[1], 64)
}

// coverage: ci coverage -min 80 [-dir tui] [-profile cover.out]
func coverage(t *tool, args []string) error {
	fs := t.flags("coverage")
	min := fs.Float64("min", 0, "the lowest statement coverage allowed, in percent")
	dir := fs.String("dir", "", "the module (the directory of the profile); the current directory by default")
	profile := fs.String("profile", "cover.out", "the profile written by go test -coverprofile")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *min <= 0 || *min > 100 {
		return usageError{"-min must be a percent above 0 and not above 100"}
	}
	out, err := t.output(*dir, nil, "go", "tool", "cover", "-func="+*profile)
	if err != nil {
		return fmt.Errorf("go tool cover: %w", err)
	}
	total, err := totalCoverage(out)
	if err != nil {
		return err
	}
	say.F(t.stdout, "statement coverage: %s%%\n", strings.TrimRight(strconv.FormatFloat(total, 'f', 1, 64), "0"))
	if total < *min {
		return fmt.Errorf("statement coverage %.1f%% is below %.1f%%", total, *min)
	}
	return nil
}

// gotest: ci gotest [go test flags]: every package except those under /tools/ (the tools are tested on their own).
func gotest(t *tool, args []string) error {
	list, err := t.output("", nil, "go", "list", "./...")
	if err != nil {
		return fmt.Errorf("go list: %w", err)
	}
	var pkgs []string
	for _, p := range strings.Fields(list) {
		if !strings.Contains(p, "/tools/") {
			pkgs = append(pkgs, p)
		}
	}
	if len(pkgs) == 0 {
		return fmt.Errorf("no packages to test")
	}
	return t.show("", nil, "go", append(append([]string{"test"}, args...), pkgs...)...)
}
