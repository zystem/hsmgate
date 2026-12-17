package backend

import (
	"errors"
	"testing"

	"github.com/miekg/pkcs11"
)

func unlocked(t *testing.T) (*PKCS11, *fakeModule) {
	t.Helper()
	f := newFake()
	p := newPKCS11(PKCS11Config{TokenLabel: "cinim", Keys: map[string]string{"k": "01"}}, f)
	p.lib.pause = 0
	if err := p.Unlock([]byte("123456")); err != nil {
		t.Fatal(err)
	}
	f.peer = f.priv.PublicKey().Bytes()
	f.secret = make([]byte, 32)
	return p, f
}

// A module that no longer works (pcsc-lite restarted under the service) is started again, and the token opens with the PIN it had.
func TestBrokenModuleIsStartedAgain(t *testing.T) {
	p, f := unlocked(t)
	f.broken = true
	if _, err := p.Derive("k", f.peer); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("the call that met the broken module: %v", err)
	}
	if f.finalized != 1 || f.initialized != 1 {
		t.Fatalf("finalised %d, initialised %d", f.finalized, f.initialized)
	}
	if _, err := p.Derive("k", f.peer); err != nil {
		t.Fatalf("the next call: %v", err)
	}
	if p.State() != "ready" || f.logins != 2 {
		t.Errorf("state %s, logins %d", p.State(), f.logins)
	}
}

// The other tokens of the module lose their sessions with the restart: they open new ones and do not close a number that may be another's now.
func TestRestartReachesTheOtherTokensOfTheModule(t *testing.T) {
	a, f := unlocked(t)
	b := newPKCS11(PKCS11Config{TokenLabel: "cinim", Keys: map[string]string{"k": "01"}}, f)
	b.lib = a.lib
	if err := b.Unlock([]byte("123456")); err != nil {
		t.Fatal(err)
	}
	f.broken = true
	_, _ = a.Derive("k", f.peer) // the module is broken: this call meets it; what it answers is checked by the lines that follow
	opens, closes := f.opens, f.closes
	if _, err := b.Derive("k", f.peer); err != nil {
		t.Fatalf("the other token: %v", err)
	}
	if f.opens != opens+1 || f.closes != closes || f.finalized != 1 {
		t.Errorf("opens %d (was %d), closes %d (was %d), finalised %d", f.opens, opens, f.closes, closes, f.finalized)
	}
}

// A token that was locked when the module broke: the unlock that meets it fails, the next one works.
func TestUnlockAfterABrokenModule(t *testing.T) {
	f := newFake()
	p := newPKCS11(PKCS11Config{TokenLabel: "cinim"}, f)
	p.lib.pause = 0
	f.broken = true
	if err := p.Unlock([]byte("123456")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("the first unlock: %v", err)
	}
	if err := p.Unlock([]byte("123456")); err != nil {
		t.Fatalf("the second unlock: %v", err)
	}
}

// A refused PIN stays refused when the module is started again: no further try is spent.
func TestRestartTriesNoRefusedPIN(t *testing.T) {
	f := newFake()
	p := newPKCS11(PKCS11Config{TokenLabel: "cinim", Keys: map[string]string{"k": "01"}}, f)
	p.lib.pause = 0
	if err := p.Unlock([]byte("000000")); !errors.Is(err, ErrPINRefused) {
		t.Fatal(err)
	}
	p.lib.restart(f, p.lib.gen)
	if _, err := p.Derive("k", make([]byte, 65)); !errors.Is(err, ErrLocked) || f.logins != 1 {
		t.Errorf("%v, logins %d", err, f.logins)
	}
}

// Restarts are not made faster than the pause.
func TestRestartsArePaced(t *testing.T) {
	p, f := unlocked(t)
	p.lib.pause = restartPause
	for i := 0; i < 3; i++ {
		f.broken = true
		_, _ = p.Derive("k", f.peer) // the module is broken: this call meets it; what it answers is checked by the lines that follow
	}
	if f.finalized != 1 {
		t.Errorf("finalised %d times", f.finalized)
	}
}

var _ module = (*pkcs11.Ctx)(nil)
