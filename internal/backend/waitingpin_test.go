package backend

import (
	"errors"
	"testing"
	"time"
)

type pinSource struct {
	pin   string
	reads int
}

func (s *pinSource) read() ([]byte, error) { s.reads++; return []byte(s.pin), nil }

// absentFake is a token that is not in the reader yet; the PIN waits for it. look is how often it is looked for.
func absentFake(look time.Duration) (*PKCS11, *fakeModule) {
	f := newFake()
	f.present = false
	p := newPKCS11(PKCS11Config{TokenLabel: "cinim", Keys: map[string]string{"k": "01"}}, f)
	p.lib.pause, p.look = 0, look
	f.peer = f.priv.PublicKey().Bytes()
	f.secret = make([]byte, 32)
	return p, f
}

// plug puts the token in while the watcher may be looking: under the lock of the token, as every call of the module is.
func plug(p *PKCS11, f *fakeModule) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f.present = true
}

func logins(p *PKCS11, f *fakeModule) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return f.logins
}

func TestPINWaitsForTheTokenAndIsTriedByTheCallThatNeedsIt(t *testing.T) {
	p, f := absentFake(time.Hour)
	defer p.Close()
	src := &pinSource{pin: "123456"}
	var told []error
	waiting, err := p.UnlockFrom(src.read, func(e error) { told = append(told, e) })
	if !waiting || !errors.Is(err, ErrUnavailable) || src.reads != 0 || f.logins != 0 {
		t.Fatalf("waiting %v, %v, reads %d, logins %d", waiting, err, src.reads, f.logins)
	}
	if _, err := p.Derive("k", f.peer); !errors.Is(err, ErrUnavailable) || p.State() != "absent" {
		t.Fatalf("without the token: %v, %s", err, p.State())
	}
	plug(p, f)
	if _, err := p.Derive("k", f.peer); err != nil {
		t.Fatalf("with the token: %v", err)
	}
	if p.State() != "ready" || src.reads != 1 || logins(p, f) != 1 || len(told) != 1 || told[0] != nil {
		t.Errorf("state %s, reads %d, logins %d, told %v", p.State(), src.reads, f.logins, told)
	}
}

func TestPINIsTriedWhenTheTokenAppearsWithNoCall(t *testing.T) {
	p, f := absentFake(time.Millisecond)
	defer p.Close()
	told := make(chan error, 1)
	if waiting, _ := p.UnlockFrom((&pinSource{pin: "123456"}).read, func(e error) { told <- e }); !waiting {
		t.Fatal("not waiting")
	}
	plug(p, f)
	select {
	case err := <-told:
		if err != nil || p.State() != "ready" {
			t.Fatalf("%v, %s", err, p.State())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the token was not looked for")
	}
}

func TestWaitingPINThatIsWrongIsTriedOnce(t *testing.T) {
	p, f := absentFake(time.Millisecond)
	defer p.Close()
	src := &pinSource{pin: "000000"}
	told := make(chan error, 8)
	_, _ = p.UnlockFrom(src.read, func(e error) { told <- e }) // no token is there yet: the call answers that and waits; what happens to the PIN is checked next
	plug(p, f)
	if err := <-told; !errors.Is(err, ErrPINRefused) {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := p.Derive("k", f.peer); !errors.Is(err, ErrLocked) {
			t.Fatalf("%v", err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if logins(p, f) != 1 || p.State() != "locked" {
		t.Errorf("logins %d, state %s", f.logins, p.State())
	}
}

func TestAPINFileOfATokenThatIsThereIsTriedAtOnce(t *testing.T) {
	for _, pin := range []string{"123456", "000000"} {
		p, f := absentFake(time.Millisecond)
		f.present = true
		src := &pinSource{pin: pin}
		waiting, err := p.UnlockFrom(src.read, func(error) { t.Error("told although nothing waited") })
		if waiting || src.reads != 1 || f.logins != 1 || (pin == "123456") != (err == nil) {
			t.Errorf("pin %s: waiting %v, %v, reads %d, logins %d", pin, waiting, err, src.reads, f.logins)
		}
		p.Close()
	}
}

// An operator who unlocks goes before the PIN that waits, and it is not tried after theirs; while the token is not there it goes on waiting.
func TestUnlockByAnOperatorTakesThePlaceOfTheWaitingPIN(t *testing.T) {
	p, f := absentFake(time.Hour)
	defer p.Close()
	src := &pinSource{pin: "000000"}
	_, _ = p.UnlockFrom(src.read, nil) // no token is there yet: the call answers that and waits; what happens to the PIN is checked next
	if err := p.Unlock([]byte("123456")); !errors.Is(err, ErrUnavailable) || p.source == nil {
		t.Fatalf("without the token: %v", err)
	}
	plug(p, f)
	if err := p.Unlock([]byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Derive("k", f.peer); err != nil || src.reads != 0 || f.logins != 1 {
		t.Errorf("%v, reads %d, logins %d", err, src.reads, f.logins)
	}
}

func TestARetiredTokenTriesNoWaitingPIN(t *testing.T) {
	p, f := absentFake(time.Millisecond)
	src := &pinSource{pin: "123456"}
	_, _ = p.UnlockFrom(src.read, nil) // no token is there yet: the call answers that and waits; what happens to the PIN is checked next
	p.Close()
	plug(p, f)
	time.Sleep(20 * time.Millisecond)
	if p.lookForToken() || logins(p, f) != 0 {
		t.Errorf("logins %d", f.logins)
	}
}

func TestStopWaitingForgetsThePIN(t *testing.T) {
	p, f := absentFake(time.Millisecond)
	defer p.Close()
	src := &pinSource{pin: "123456"}
	_, _ = p.UnlockFrom(src.read, nil) // no token is there yet: the call answers that and waits; what happens to the PIN is checked next
	p.StopWaiting()
	plug(p, f)
	time.Sleep(20 * time.Millisecond)
	if p.lookForToken() || logins(p, f) != 0 {
		t.Errorf("logins %d", f.logins)
	}
}
