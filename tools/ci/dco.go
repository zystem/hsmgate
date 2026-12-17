package main

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/zystem/hsmgate/internal/say"
)

var (
	sha       = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
	signedOff = regexp.MustCompile(`(?im)^Signed-off-by: .+ <.+@.+>$`)
)

// needsSignoff says whether a commit must carry a Signed-off-by line: a bot's does not.
func needsSignoff(authorEmail string) bool { return !strings.Contains(authorEmail, "[bot]") }

// dco: ci dco, with BASE and HEAD in the environment (the commits of BASE..HEAD, merges not counted)
func dco(t *tool, args []string) error {
	if err := parse(t.flags("dco"), args); err != nil {
		return err
	}
	base, err := t.need("BASE")
	if err != nil {
		return err
	}
	head, err := t.need("HEAD")
	if err != nil {
		return err
	}
	if !sha.MatchString(base) || !sha.MatchString(head) {
		return fmt.Errorf("BASE and HEAD must be commit hashes")
	}
	list, err := t.output("", nil, "git", "rev-list", "--no-merges", base+".."+head)
	if err != nil {
		return fmt.Errorf("git rev-list: %w", err)
	}
	bad := 0
	for _, c := range strings.Fields(list) {
		author, err := t.output("", nil, "git", "log", "-1", "--format=%ae", c)
		if err != nil {
			return fmt.Errorf("git log: %w", err)
		}
		if !needsSignoff(strings.TrimSpace(author)) {
			continue
		}
		body, err := t.output("", nil, "git", "log", "-1", "--format=%B", c)
		if err != nil {
			return fmt.Errorf("git log: %w", err)
		}
		if !signedOff.MatchString(body) {
			say.F(t.stdout, "::error::commit %s has no Signed-off-by line (use git commit -s)\n", c)
			bad++
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d commit(s) without a Signed-off-by line", bad)
	}
	return nil
}
