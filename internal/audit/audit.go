// Package audit writes one JSON line per decision, refused ones included. Never a key, a plaintext, a PIN or a ciphertext.
package audit

import (
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

type Event struct {
	Time      time.Time `json:"time"`
	RequestID string    `json:"request_id,omitempty"`
	Client    string    `json:"client"`
	Face      string    `json:"face"`
	Key       string    `json:"key,omitempty"`
	Op        string    `json:"op"`
	Context   string    `json:"context,omitempty"`   // public by rule; JSON escaping keeps a hostile value on its line
	TLSGroup  string    `json:"tls_group,omitempty"` // the key exchange of the connection the call came on; empty without TLS
	Result    string    `json:"result"`
}

// DefaultWriteTimeout is how long a line may take to be written when nothing else is set (audit.write_timeout_seconds).
const DefaultWriteTimeout = 10 * time.Second

var (
	// ErrWriteTimeout: the line was not taken within the time limit (the reader of standard output stopped reading, or the disk does not answer). The line may still be
	// written later; the call it belongs to has failed.
	ErrWriteTimeout = errors.New("the audit line was not written within the time limit")
	// ErrWriteStuck: an earlier line is still waiting to be written, so this one is not tried.
	ErrWriteStuck = errors.New("an earlier audit line is still waiting to be written")
)

type Log struct {
	w       io.Writer
	now     func() time.Time
	timeout time.Duration
	slot    chan struct{} // held while a line is being written: one write at a time, in order

	mu     sync.Mutex // guards failed and stuck, and calls of Observer and Late
	failed bool
	stuck  bool // a line whose caller gave up is still being written
	// Observer, when set, sees every event after it was written, with the error of the write (the metrics count them).
	Observer func(Event, error)
	// Late, when set, is told when a line that timed out has been written after all, or has failed: how long it took in all, and the error of the write.
	Late func(Event, time.Duration, error)
}

func New(w io.Writer) *Log {
	return &Log{w: w, now: time.Now, timeout: DefaultWriteTimeout, slot: make(chan struct{}, 1)}
}

// SetWriteTimeout sets how long a line may take to be written; d <= 0 means DefaultWriteTimeout. Call it before the log is used.
func (l *Log) SetWriteTimeout(d time.Duration) {
	if d <= 0 {
		d = DefaultWriteTimeout
	}
	l.timeout = d
}

// Write returns an error when the line could not be written within the time limit; the log is then unhealthy until a write succeeds. A write that blocks (a reader that
// stopped reading) does not hang the caller: after the limit the caller gets ErrWriteTimeout and, while that line is still stuck, every later line gets ErrWriteStuck at once.
func (l *Log) Write(e Event) error {
	e.Time = l.now().UTC()
	b, _ := json.Marshal(e)
	line := append(b, '\n')

	l.mu.Lock()
	stuck := l.stuck
	l.mu.Unlock()
	if stuck {
		return l.finish(e, ErrWriteStuck)
	}
	timer := time.NewTimer(l.timeout)
	defer timer.Stop()
	select {
	case l.slot <- struct{}{}:
	case <-timer.C: // waited behind slow writes for the whole limit
		return l.finish(e, ErrWriteTimeout)
	}

	start := time.Now()
	res := make(chan error, 1)
	gaveUp := false // guarded by l.mu
	go func() {
		_, err := l.w.Write(line)
		l.mu.Lock()
		if gaveUp {
			l.stuck = false
			l.failed = err != nil
			if l.Late != nil {
				l.Late(e, time.Since(start), err)
			}
		} else {
			res <- err
		}
		l.mu.Unlock()
		<-l.slot
	}()

	select {
	case err := <-res:
		return l.finish(e, err)
	case <-timer.C:
	}
	l.mu.Lock()
	select {
	case err := <-res: // it ended while the timer fired
		l.mu.Unlock()
		return l.finish(e, err)
	default:
	}
	gaveUp = true
	l.stuck = true
	l.mu.Unlock()
	return l.finish(e, ErrWriteTimeout)
}

// finish records the outcome of a line and tells the observer.
func (l *Log) finish(e Event, err error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failed = err != nil
	if l.Observer != nil {
		l.Observer(e, err)
	}
	return err
}

// Healthy reports whether the last write succeeded. A service that cannot write down what it does stops doing it.
func (l *Log) Healthy() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.failed
}
