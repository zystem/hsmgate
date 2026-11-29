package backend

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/pkcs11"
)

// library is what the tokens of one PKCS#11 module share: C_Initialize and C_Finalize act on the whole module in the process. An operation on a token holds mu for reading, a
// restart of the module holds it for writing, so no call is inside the module while it is finalised; gen tells a token that the session it holds died with an earlier start.
type library struct {
	mu    sync.RWMutex
	gen   uint64
	last  time.Time
	pause time.Duration // the shortest time between two restarts
}

const restartPause = time.Second

var libraries = struct {
	sync.Mutex
	m map[string]*library
}{m: map[string]*library{}}

// libraryOf gives the one library of a module, whatever the path that names it: the file behind a path (links followed) is known by its device and inode. The name is
// remembered too, so that a module file replaced by an upgrade stays one library for the process that loaded it.
func libraryOf(module string) *library {
	libraries.Lock()
	defer libraries.Unlock()
	names := []string{module}
	if strings.ContainsRune(module, '/') {
		if st, err := os.Stat(module); err == nil {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				names = append(names, fmt.Sprintf("file %d:%d", sys.Dev, sys.Ino))
			}
		}
	}
	var l *library
	for _, n := range names {
		if l = libraries.m[n]; l != nil {
			break
		}
	}
	if l == nil {
		l = &library{pause: restartPause}
	}
	for _, n := range names {
		libraries.m[n] = l
	}
	return l
}

// broken says that the module itself no longer works in this process, not only the session: found with pcsc-lite restarted under the service, where OpenSC answers
// CKR_GENERAL_ERROR to every ECDH and every login until the module is started again (docs/tokens/smartcard-hsm.md, "A card that goes away").
func broken(err error) bool {
	return isErr(err, pkcs11.CKR_GENERAL_ERROR) || isErr(err, pkcs11.CKR_CRYPTOKI_NOT_INITIALIZED)
}

// restart finalises and initialises the module, unless another token already did it since the caller's generation, or it was done a moment ago.
func (l *library) restart(m module, seen uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.gen != seen || time.Since(l.last) < l.pause {
		return
	}
	// the errors are not looked at: a module that does not start answers the next call with CKR_CRYPTOKI_NOT_INITIALIZED, and that restarts it again
	_ = m.Finalize()
	_ = m.Initialize()
	l.gen++
	l.last = time.Now()
}
