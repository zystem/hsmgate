package backend

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
)

// manyFake shows several tokens.
type manyFake struct {
	*fakeModule
	tokens []pkcs11.TokenInfo
}

func (m *manyFake) GetSlotList(bool) ([]uint, error) {
	var s []uint
	for i := range m.tokens {
		s = append(s, uint(i))
	}
	return s, nil
}
func (m *manyFake) GetTokenInfo(s uint) (pkcs11.TokenInfo, error) { return m.tokens[s], nil }

func info(label, serial string) pkcs11.TokenInfo {
	return pkcs11.TokenInfo{Label: label, SerialNumber: serial}
}

func TestNoPINIsSentByItselfWhenTokensAreAmbiguous(t *testing.T) {
	two := []pkcs11.TokenInfo{info("cinim (UserPIN)", "S1"), info("cinim (UserPIN)", "S2")}
	f := &manyFake{newFake(), two}
	p := newPKCS11(PKCS11Config{TokenLabel: "cinim", Keys: map[string]string{"k": "01"}}, f)
	p.look = time.Hour
	defer p.Close()
	src := &pinSource{pin: "123456"}
	waiting, err := p.UnlockFrom(src.read, func(error) {})
	if !waiting || !errors.Is(err, ErrAmbiguousToken) || src.reads != 0 || f.logins != 0 {
		t.Fatalf("waiting %v, %v, reads %d, logins %d", waiting, err, src.reads, f.logins)
	}
	f.peer = f.priv.PublicKey().Bytes()
	f.secret = make([]byte, 32)
	if _, err := p.Derive("k", f.peer); !errors.Is(err, ErrLocked) || f.logins != 0 {
		t.Fatalf("%v, logins %d", err, f.logins)
	}
	f.tokens = two[:1] // the other card is taken away
	if p.lookForToken() || p.State() != "ready" || f.logins != 1 {
		t.Errorf("state %s, logins %d", p.State(), f.logins)
	}
	// and a PIN that is kept is not sent either when a second card appears and the session is lost
	f.tokens = two
	p.mu.Lock()
	p.dropSession()
	p.mu.Unlock()
	if _, err := p.Derive("k", f.peer); !errors.Is(err, ErrLocked) || f.logins != 1 {
		t.Errorf("%v, logins %d", err, f.logins)
	}
	// an operator who unlocks decides
	if err := p.Unlock([]byte("123456")); err != nil || f.logins != 2 {
		t.Errorf("%v, logins %d", err, f.logins)
	}
}

func TestSerialAndExactLabelSettleWhichToken(t *testing.T) {
	for _, c := range []struct {
		label, serial string
		tokens        []pkcs11.TokenInfo
		slot          uint
		many          bool
	}{
		{"cinim", "", []pkcs11.TokenInfo{info("cinim (UserPIN)", "S1"), info("cinim", "S2")}, 1, false},
		{"cinim", "S2", []pkcs11.TokenInfo{info("cinim", "S1"), info("cinim", "S2")}, 1, false},
		{"card (Sign)", "S1", []pkcs11.TokenInfo{info("card (Auth)", "S1"), info("card (Sign)", "S1")}, 1, false},
		{"", "S1", []pkcs11.TokenInfo{info("card (Auth)", "S1"), info("card (Sign)", "S1")}, 0, true},
		{"card", "", []pkcs11.TokenInfo{info("card (Auth)", "S1"), info("card (Sign)", "S1")}, 0, true},
	} {
		f := &manyFake{newFake(), c.tokens}
		p := newPKCS11(PKCS11Config{TokenLabel: c.label, TokenSerial: c.serial}, f)
		p.mu.Lock()
		err := p.ensureSession()
		p.mu.Unlock()
		if err != nil || p.slot != c.slot || p.ambiguous != c.many {
			t.Errorf("label %q serial %q: %v, slot %d, ambiguous %v", c.label, c.serial, err, p.slot, p.ambiguous)
		}
	}
}

func TestAPINTheTokenDidNotLookAtIsNotKept(t *testing.T) {
	f := newFake()
	p := newPKCS11(cfg(), &alreadyFake{f})
	if err := p.Unlock([]byte("000000")); err != nil || p.State() != "ready" || p.pin != nil {
		t.Errorf("%v, %s, kept %q", err, p.State(), p.pin)
	}
}

type alreadyFake struct{ *fakeModule }

func (alreadyFake) Login(pkcs11.SessionHandle, uint, string) error {
	return pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN)
}

func TestOneLibraryForEveryPathOfAModule(t *testing.T) {
	dir := t.TempDir()
	real, link := filepath.Join(dir, "module.so"), filepath.Join(dir, "alias.so")
	if err := os.WriteFile(real, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	a := libraryOf(real)
	if libraryOf(link) != a || libraryOf(dir+"/./module.so") != a {
		t.Error("two libraries for one file")
	}
	// the file replaced (an upgrade): the name the process loaded it by is still the same library
	next := filepath.Join(dir, "next")
	if err := os.WriteFile(next, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, real); err != nil {
		t.Fatal(err)
	}
	if libraryOf(real) != a {
		t.Error("a replaced file made a second library for the same name")
	}
}
