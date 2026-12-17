package audit

import (
	"io"
	"os"
	"testing"
	"time"
)

// fillPipe writes into w until a write would block, so that the next line waits for a reader. It returns how many bytes went in.
func fillPipe(t *testing.T, w *os.File) int {
	t.Helper()
	if err := w.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatalf("the pipe takes no deadline: %v", err)
	}
	n := 0
	chunk := make([]byte, 4096)
	for {
		k, err := w.Write(chunk)
		n += k
		if err != nil {
			break
		}
	}
	if err := w.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	return n
}

// A reader that stops reading (a log collector that hangs) must not hang the calls: the first line waits for the time limit and fails, the next ones fail at once while that line
// is still stuck, and when the reader goes on the log works again.
func TestAStalledReaderFailsTheWriteInsteadOfHangingIt(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }() // clean-up at the end of the test
	defer func() { _ = w.Close() }() // clean-up at the end of the test
	full := fillPipe(t, w)

	l := New(w)
	l.SetWriteTimeout(300 * time.Millisecond)
	var seen []error
	l.Observer = func(_ Event, err error) { seen = append(seen, err) }

	write := func() (time.Duration, error) {
		start := time.Now()
		done := make(chan error, 1)
		go func() { done <- l.Write(Event{Op: "decrypt", Result: "ok"}) }()
		select {
		case err := <-done:
			return time.Since(start), err
		case <-time.After(5 * time.Second):
			t.Fatal("the write hangs: the calls would hang with it")
			return 0, nil
		}
	}

	d1, err1 := write()
	if err1 == nil || l.Healthy() {
		t.Fatalf("a line that was not written was taken as written: %v, healthy %v", err1, l.Healthy())
	}
	if d1 < 300*time.Millisecond {
		t.Errorf("the first write gave up after %v, before its time limit", d1)
	}
	d2, err2 := write()
	if err2 == nil {
		t.Fatal("a second line was taken as written while the first is stuck")
	}
	if d2 > 100*time.Millisecond {
		t.Errorf("while a line is stuck the next one waited %v instead of failing at once", d2)
	}

	// the reader goes on: the stuck line is written late, the log is healthy again, and a new line goes through
	if _, err := io.CopyN(io.Discard, r, int64(full)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !l.Healthy() {
		if time.Now().After(deadline) {
			t.Fatal("the log did not recover after the reader went on")
		}
		time.Sleep(10 * time.Millisecond)
	}
	go func() { _, _ = io.Copy(io.Discard, r) }()
	if _, err3 := write(); err3 != nil {
		t.Fatalf("after the reader went on a line failed: %v", err3)
	}
	if len(seen) != 3 || seen[0] == nil || seen[1] == nil || seen[2] != nil {
		t.Errorf("the observer saw %v, want two failures and a success", seen)
	}
}

// A write that ends within the limit is not touched by it.
func TestAWriteWithinTheLimitSucceeds(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }() // clean-up at the end of the test
	defer func() { _ = w.Close() }() // clean-up at the end of the test
	go func() { _, _ = io.Copy(io.Discard, r) }()
	l := New(w)
	l.SetWriteTimeout(time.Second)
	for i := 0; i < 1000; i++ {
		if err := l.Write(Event{Op: "encrypt", Result: "ok"}); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
	}
	if !l.Healthy() {
		t.Error("unhealthy after good writes")
	}
}

// The cost of the time limit on a line (a goroutine and a timer), with a destination that takes everything at once.
func BenchmarkLogWrite(b *testing.B) {
	l := New(io.Discard)
	for i := 0; i < b.N; i++ {
		if err := l.Write(Event{Op: "encrypt", Result: "ok"}); err != nil {
			b.Fatal(err)
		}
	}
}
