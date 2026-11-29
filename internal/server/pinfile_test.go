package server

import (
	"testing"

	"github.com/zystem/hsmgate/internal/config"
)

func TestReloadMayNotChangeThePINFileOfAToken(t *testing.T) {
	with := func(name, file string) *config.Config {
		return &config.Config{Tokens: []config.Token{{Name: name, Type: "pkcs11", PinFile: file}}}
	}
	for _, c := range []struct {
		old, next *config.Config
		ok        bool
	}{
		{with("card", "/p"), with("card", "/p"), true},
		{with("card", "/p"), with("card", ""), false},
		{with("card", "/p"), with("card", "/q"), false},
		{with("card", ""), with("card", "/p"), false},
		{with("card", "/p"), with("other", "/q"), true}, // another token: opened anew, the old one stops waiting
		{with("card", "/p"), &config.Config{}, true},
	} {
		if err := samePINFiles(c.old, c.next); (err == nil) != c.ok {
			t.Errorf("%+v -> %+v: %v", c.old.Tokens, c.next.Tokens, err)
		}
	}
}
