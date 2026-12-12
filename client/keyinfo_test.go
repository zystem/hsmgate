package client

import (
	"context"
	"errors"
	"testing"
)

func TestKeyInfoAndHealth(t *testing.T) {
	p := newPKI(t)
	f := newFake(t, p)
	c, _ := New(p.config(f))
	defer c.Close()
	ctx := context.Background()
	info, err := c.KeyInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "k1" || info.LatestVersion != 2 || info.MinDecryptionVersion != 1 || info.TokenState != "ready" || info.Fingerprints[1] != "aa" || info.Fingerprints[2] != "bb" || len(info.Fingerprints) != 2 {
		t.Fatalf("KeyInfo: %+v", info)
	}
	if err := c.Health(ctx); err != nil {
		t.Fatalf("Health: %v", err)
	}
}

func TestHealthIsNotTriedAgain(t *testing.T) {
	p := newPKI(t)
	f := newFake(t, p)
	f.fail = func(int32) (int, string, string) { return 503, "true", "" }
	c, _ := New(p.config(f))
	defer c.Close()
	err := c.Health(context.Background())
	var e *Error
	if !errors.As(err, &e) || e.Status != 503 || !Transient(err) {
		t.Fatalf("Health of a service that is busy: %v", err)
	}
	if f.calls.Load() != 1 {
		t.Errorf("a readiness check was made %d times", f.calls.Load())
	}
}
