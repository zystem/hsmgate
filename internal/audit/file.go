package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// File is the audit file: opened for append (mode 0640, so that a log shipper in the group can read it), reopened on request (after an outside tool such as logrotate
// renamed it) and, when maxBytes is set, rotated by the service itself: path -> path.1 -> path.2 ... up to `keep` older files, the oldest dropped.
type File struct {
	mu       sync.Mutex
	path     string
	f        *os.File
	size     int64
	maxBytes int64
	keep     int
	// Warn, when set, is told (at most once a minute) that a rotation failed and the file is still in use: the file then grows past its limit until the cause is gone.
	Warn     func(error)
	lastWarn time.Time
	sync     bool
	dirDirty bool                                // a file was opened or renamed in the directory since its last successful fsync: with sync on, nothing is written until one succeeds
	syncFile func(*os.File) error                // the fsync of the file; a test replaces it
	syncDir  func(string) error                  // the fsync of the directory, after a file was created or renamed in it; a test replaces it
	midLine  bool                                // the file does not end with a newline: the next line must not be glued to what is there
	write    func(*os.File, []byte) (int, error) // the write of a line; a test replaces it
}

// SetSync makes every Write wait until the line is on the disk (fsync) before it returns, and the directory is synced after a rotation: a line that was answered for survives a
// power loss and not only the crash of the process. It costs the time of an fsync for every line. Off by default (the line is then in the cache of the kernel when the answer goes).
//
// The name of the file must be on the disk as well as its content: after a file is created, renamed or reopened the directory is synced before the next line is written, and while
// that fails every Write fails. Turning sync on does it at once and returns its error (the service does not start on a directory that cannot be synced).
func (a *File) SetSync(on bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sync = on
	if !on {
		return nil
	}
	a.dirDirty = true // the file may have just been created
	return a.dirBarrier()
}

// dirBarrier syncs the directory if something changed in it since the last time that succeeded; a failure leaves it pending. With the lock held.
func (a *File) dirBarrier() error {
	if !a.sync || !a.dirDirty {
		return nil
	}
	if err := a.dirSync(); err != nil {
		return fmt.Errorf("sync the directory of the audit file: %w", err)
	}
	a.dirDirty = false
	return nil
}

func (a *File) dirSync() error {
	if a.syncDir != nil {
		return a.syncDir(filepath.Dir(a.path))
	}
	d, err := os.Open(filepath.Dir(a.path)) // #nosec G304 -- the directory of the operator's audit file
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }() // opened to read only: nothing to flush
	return d.Sync()
}

func (a *File) fsync() error {
	if a.syncFile != nil {
		return a.syncFile(a.f)
	}
	return a.f.Sync()
}

// OpenFile opens (creating if needed) the file. maxBytes 0 means no rotation by the service; keep is how many older files are kept when it rotates (at least 1).
func OpenFile(path string, maxBytes int64, keep int) (*File, error) {
	if keep < 1 {
		keep = 1
	}
	a := &File{path: path, maxBytes: maxBytes, keep: keep}
	if err := a.open(); err != nil {
		return nil, err
	}
	return a, nil
}

// fileMode lets a log shipper in the group of the service read the log.
const fileMode = 0o640

// openAppend opens the path for append. A file that it creates gets fileMode whatever the umask is (the systemd unit has 0077); a file that exists keeps its mode.
func openAppend(path string) (*os.File, error) {
	const flags = os.O_APPEND | os.O_CREATE | os.O_WRONLY
	f, err := os.OpenFile(path, flags|os.O_EXCL, fileMode) // #nosec G302 G304 -- the group may read the log (a shipper); the path is the operator's
	if errors.Is(err, fs.ErrExist) {
		return os.OpenFile(path, flags, fileMode) // #nosec G302 G304 -- the same
	}
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(fileMode); err != nil { // #nosec G302 -- the same
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// endsMidLine reports whether the last byte of the open file (st) is not a newline: a write that was cut short by a power loss or a full disk. The file is read through the
// path, and only if that is still the same file. When the end cannot be seen it is taken to be unfinished: an empty line costs nothing, a line glued to a piece is lost.
func endsMidLine(path string, st os.FileInfo) bool {
	if st.Size() == 0 {
		return false
	}
	r, err := os.Open(path) // #nosec G304 -- the operator's audit file
	if err != nil {
		return true
	}
	defer func() { _ = r.Close() }() // opened to read only: nothing to flush
	if got, err := r.Stat(); err != nil || !os.SameFile(got, st) {
		return true
	}
	var last [1]byte
	if _, err := r.ReadAt(last[:], st.Size()-1); err != nil {
		return true
	}
	return last[0] != '\n'
}

func (a *File) open() error {
	f, err := openAppend(a.path)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	a.f, a.size = f, st.Size()
	a.midLine = st.Mode().IsRegular() && endsMidLine(a.path, st)
	a.dirDirty = true // it may have been created, or another file now has the name
	return nil
}

// Reopen closes the file and opens the path again: what a rename by logrotate needs. On an error the old file stays open and in use.
func (a *File) Reopen() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.f
	if err := a.open(); err != nil {
		a.f = old
		return err
	}
	return old.Close()
}

// Write appends p, first rotating when it would pass the size limit. A failed rename leaves the file in use (and is tried again at the next write); a rotation that
// renamed the file and then could not open a new one returns the error, and the next write tries to open it again.
func (a *File) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.makeRoom(len(p)); err != nil {
		return 0, err
	}
	// before the line is written: it is not answered for while the name of the file it goes to may be lost
	if err := a.dirBarrier(); err != nil {
		return 0, err
	}
	if err := a.endLine(); err != nil {
		return 0, err
	}
	n, err := a.writeBytes(p)
	a.size += int64(n)
	if n > 0 {
		a.midLine = p[n-1] != '\n' // a write that was cut short
	}
	if err == nil && a.sync {
		err = a.fsync() // an error here is an error of the write: the caller does not answer (the audit is written before the answer)
	}
	return n, err
}

// makeRoom opens the file if it is not open and rotates it when a line of n bytes would pass the size limit. A failed rename leaves the file in use (a warning, at most
// one a minute); a rotation that left no file open is an error.
func (a *File) makeRoom(n int) error {
	if a.f == nil {
		if err := a.open(); err != nil {
			return err
		}
	}
	if a.maxBytes > 0 && a.size > 0 && a.size+int64(n) > a.maxBytes {
		if err := a.rotate(); err != nil {
			if a.f == nil {
				return err
			}
			if a.Warn != nil && time.Since(a.lastWarn) > time.Minute {
				a.lastWarn = time.Now()
				a.Warn(err)
			}
		}
	}
	return nil
}

// endLine ends an unfinished line first, so that the next one can be read.
func (a *File) endLine() error {
	if !a.midLine {
		return nil
	}
	n, err := a.writeBytes([]byte{'\n'})
	a.size += int64(n)
	if err != nil {
		return err
	}
	a.midLine = false
	return nil
}

func (a *File) writeBytes(p []byte) (int, error) {
	if a.write != nil {
		return a.write(a.f, p)
	}
	return a.f.Write(p)
}

func (a *File) rotate() error {
	for i := a.keep; i >= 1; i-- {
		from := a.path
		if i > 1 {
			from = fmt.Sprintf("%s.%d", a.path, i-1)
		}
		to := fmt.Sprintf("%s.%d", a.path, i)
		if err := os.Rename(from, to); err != nil {
			if !os.IsNotExist(err) {
				return err // the file is still in use
			}
		} else {
			a.dirDirty = true
		}
	}
	old := a.f
	a.f, a.size = nil, 0
	_ = old.Close()
	return a.open() // the directory is synced by the Write that follows (dirBarrier)
}

// Close closes the file.
func (a *File) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f == nil {
		return nil
	}
	err := a.f.Close()
	a.f = nil
	return err
}
