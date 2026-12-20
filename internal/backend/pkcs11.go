package backend

import (
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/miekg/pkcs11"
)

// module is the part of a PKCS#11 library that is used; *pkcs11.Ctx is one, a fake is another (tests).
type module interface {
	GetSlotList(tokenPresent bool) ([]uint, error)
	GetTokenInfo(slot uint) (pkcs11.TokenInfo, error)
	OpenSession(slot uint, flags uint) (pkcs11.SessionHandle, error)
	CloseSession(sh pkcs11.SessionHandle) error
	Login(sh pkcs11.SessionHandle, userType uint, pin string) error
	Logout(sh pkcs11.SessionHandle) error
	FindObjectsInit(sh pkcs11.SessionHandle, temp []*pkcs11.Attribute) error
	FindObjects(sh pkcs11.SessionHandle, max int) ([]pkcs11.ObjectHandle, bool, error)
	FindObjectsFinal(sh pkcs11.SessionHandle) error
	GetAttributeValue(sh pkcs11.SessionHandle, o pkcs11.ObjectHandle, a []*pkcs11.Attribute) ([]*pkcs11.Attribute, error)
	DeriveKey(sh pkcs11.SessionHandle, m []*pkcs11.Mechanism, base pkcs11.ObjectHandle, a []*pkcs11.Attribute) (pkcs11.ObjectHandle, error)
	DestroyObject(sh pkcs11.SessionHandle, o pkcs11.ObjectHandle) error
	SignInit(sh pkcs11.SessionHandle, m []*pkcs11.Mechanism, o pkcs11.ObjectHandle) error
	Sign(sh pkcs11.SessionHandle, message []byte) ([]byte, error)
	Initialize(opts ...pkcs11.InitializeOption) error
	Finalize() error
}

// lookEvery is how often a token that is not there is looked for while a PIN waits for it.
const lookEvery = 3 * time.Second

// ErrAmbiguousToken says why a PIN is not sent without an operator: it could go to the wrong card.
var ErrAmbiguousToken = errors.New("more than one token matches, so no PIN is sent by itself: set token_serial (or the full token_label)")

// PKCS11Config describes a PKCS#11 token; Keys maps a label (as the configuration names it) to the CKA_ID of the key pair, in hex.
type PKCS11Config struct {
	Module      string
	TokenLabel  string // the first token when empty and TokenSerial is empty too
	TokenSerial string
	Keys        map[string]string
}

// ErrAlreadyUnlocked says that the token is logged in; its PIN is not asked again.
var ErrAlreadyUnlocked = errors.New("the token is already unlocked")

// ErrPINRefused says that the token refused the PIN. It is not tried again by the service; an operator unlocks again, knowing the card blocks after a few wrong tries.
var ErrPINRefused = errors.New("the token refused the PIN")

// PKCS11 is a view of a token for one generation of the configuration: the label -> CKA_ID map is its own, the session, the login and the PIN are shared
// with the other views of the same token (a reload makes a new view and the old one keeps serving the requests that began with it).
type PKCS11 struct {
	*core
	keys map[string]string

	pmu    sync.Mutex
	points map[string][]byte
	epoch  uint64 // the session the cached points were read in
}

type core struct {
	cfg PKCS11Config // Keys is not used here: each view has its own
	m   module

	mu       sync.Mutex
	slot     uint
	sh       pkcs11.SessionHandle
	open     bool
	loggedIn bool
	pin      []byte // kept in memory only, after a login that succeeded: to log in again if the session is lost
	refused  bool   // the token refused the PIN: no automatic tries
	absent   bool
	closed   bool   // Close was called: the token is retired and opens no session again
	epoch    uint64 // counts sessions: public keys read in an earlier one are read again (the card may have been replaced)

	lib    *library // shared with the other tokens of the same module
	gen    uint64   // the start of the module that the session belongs to
	broken bool     // the module answered that it no longer works: it is started again when this operation is over

	source func() ([]byte, error) // reads a PIN that waits for the token to be there; nil once it was tried (see UnlockFrom)
	tried  func(error)            // told how that try ended
	look   time.Duration          // how often the token is looked for while the PIN waits

	ambiguous bool // more than one token in the readers matched when the session was opened: no PIN is sent by itself
}

// OpenPKCS11 loads the module. The token is looked for at the first call, so the service can start with the card out.
func OpenPKCS11(cfg PKCS11Config) (*PKCS11, error) {
	ctx := pkcs11.New(cfg.Module)
	if ctx == nil {
		return nil, fmt.Errorf("cannot load %s", cfg.Module)
	}
	lib := libraryOf(cfg.Module)
	lib.mu.Lock() // no other token of the module is inside it, or restarts it, while it is initialised
	err := ctx.Initialize()
	lib.mu.Unlock()
	if err != nil {
		if e, ok := err.(pkcs11.Error); !ok || e != pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED {
			return nil, fmt.Errorf("C_Initialize: %w", err)
		}
	}
	p := newPKCS11(cfg, ctx)
	p.lib = lib
	return p, nil
}

func newPKCS11(cfg PKCS11Config, m module) *PKCS11 {
	return &PKCS11{core: &core{cfg: cfg, m: m, lib: &library{pause: restartPause}, look: lookEvery}, keys: cfg.Keys, points: map[string][]byte{}}
}

// View makes a view of the same token with another label -> CKA_ID map; nothing changes for the views that exist.
func (p *PKCS11) View(keys map[string]string) *PKCS11 {
	return &PKCS11{core: p.core, keys: keys, points: map[string][]byte{}}
}

// SameToken reports whether a configuration names the token this one was opened for? (module, label and serial cannot change in a reload)
func (p *PKCS11) SameToken(c PKCS11Config) bool {
	return p.cfg.Module == c.Module && p.cfg.TokenLabel == c.TokenLabel && p.cfg.TokenSerial == c.TokenSerial
}

func (p *core) State() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.absent:
		return "absent"
	case !p.loggedIn:
		return "locked"
	}
	return "ready"
}

// Unlock logs in with the PIN: one attempt. After a refusal the service stays locked until an operator calls this again.
func (p *core) Unlock(pin []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.enter()()
	p.refused = false
	// the PIN of the operator is the one that is tried: a PIN that waits must not go first. It goes on waiting if the token is not reached.
	waiting := p.source
	p.source = nil
	if err := p.ensureSession(); err != nil {
		p.source = waiting
		return err
	}
	if p.loggedIn {
		// a PIN given to a token that is logged in would be taken for good by C_Login and remembered for the next login: do not touch it
		return ErrAlreadyUnlocked
	}
	return p.login(pin)
}

// UnlockFrom logs in with the PIN that read gives, once: now if the token is there, otherwise when it is first seen (it is looked for every few seconds, and by each call
// that needs it). The PIN is read at that moment, and after that one try it is not read again, whatever the answer; done is told the answer. The error says why the token
// was not unlocked now, and waiting that the try is still to come.
func (p *core) UnlockFrom(read func() ([]byte, error), done func(error)) (waiting bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.enter()()
	var result error
	p.source = read
	p.tried = func(e error) { result = e }
	err = p.ensureSession()
	if p.source == nil {
		p.tried = nil
		return false, result
	}
	if err == nil && p.ambiguous {
		err = ErrAmbiguousToken
	}
	p.tried = done
	go p.watch(p.look)
	return true, err
}

// watch looks for the token while a PIN waits for it.
func (p *core) watch(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for range t.C {
		if !p.lookForToken() {
			return
		}
	}
}

// lookForToken opens a session if the token is there, which tries the PIN that waits; it answers whether the PIN still waits.
func (p *core) lookForToken() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.source == nil || p.closed {
		return false
	}
	defer p.enter()()
	if p.ambiguous && !p.loggedIn {
		p.dropSession() // look again: the other token may be gone
	}
	_ = p.ensureSession() // the token not being there is what is waited for; what a try with the PIN answered goes to tried
	return p.source != nil
}

// StopWaiting forgets a PIN that waits for the token: the configuration that named it is gone.
func (p *core) StopWaiting() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.source = nil
}

// lockedError is the answer of a token that is open and not logged in. With several matching tokens the session is dropped, so that the next call looks again.
func (p *core) lockedError() error {
	if p.ambiguous {
		p.dropSession()
		return fmt.Errorf("%w: %v", ErrLocked, ErrAmbiguousToken)
	}
	return ErrLocked
}

// tryWaiting reads the PIN that waited and tries it: the one try. A refusal is not an error of the session: the token is locked.
func (p *core) tryWaiting() error {
	read := p.source
	p.source = nil
	pin, err := read()
	if err == nil {
		err = p.login(pin)
		clear(pin)
	}
	if p.tried != nil {
		p.tried(err)
	}
	if errors.Is(err, ErrUnavailable) {
		return err
	}
	return nil
}

func (p *core) login(pin []byte) error {
	p.source = nil // a PIN has reached the token: one that waits is not tried after it
	err := p.m.Login(p.sh, pkcs11.CKU_USER, string(pin))
	switch {
	case err == nil:
		p.loggedIn = true
		p.pin = append(p.pin[:0], pin...)
		return nil
	case isErr(err, pkcs11.CKR_USER_ALREADY_LOGGED_IN):
		p.loggedIn = true // the token did not look at this PIN: it is not kept, and one kept from an earlier login stays
		return nil
	case isErr(err, pkcs11.CKR_PIN_INCORRECT), isErr(err, pkcs11.CKR_PIN_LOCKED), isErr(err, pkcs11.CKR_PIN_LEN_RANGE):
		p.refused = true
		for i := range p.pin { // a PIN kept from an earlier login is forgotten, and wiped first
			p.pin[i] = 0
		}
		p.pin = nil
		return fmt.Errorf("%w: %v", ErrPINRefused, err)
	}
	p.note(err)
	p.dropSession()
	return unavailable(err)
}

// Close logs out and forgets the PIN.
func (p *core) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.enter()()
	p.closed = true
	p.source = nil
	if p.open {
		_ = p.m.Logout(p.sh) // clean-up; the session is dropped or renewed next
		p.dropSession()
	}
	for i := range p.pin {
		p.pin[i] = 0
	}
	p.pin = nil
}

func isErr(err error, want pkcs11.Error) bool {
	e, ok := err.(pkcs11.Error)
	return ok && e == want
}

func unavailable(err error) error { return fmt.Errorf("%w: %v", ErrUnavailable, err) }

// enter is called with mu held, before an operation that calls the module; the function it returns is called when the operation is over. A session of an earlier start of
// the module is forgotten without being closed: its number may belong to another session now.
func (p *core) enter() (leave func()) {
	p.lib.mu.RLock()
	if p.gen != p.lib.gen {
		if p.open {
			p.open, p.loggedIn = false, false
			p.epoch++
		}
		p.gen = p.lib.gen
	}
	return func() {
		p.lib.mu.RUnlock()
		if p.broken {
			p.broken = false
			p.lib.restart(p.m, p.gen)
		}
	}
}

// note remembers that the module no longer works.
func (p *core) note(err error) {
	if broken(err) {
		p.broken = true
	}
}

func (p *core) dropSession() {
	if p.open {
		_ = p.m.CloseSession(p.sh) // clean-up; the session is dropped or renewed next
	}
	p.open, p.loggedIn = false, false
	p.epoch++ // what was read in that session is no longer known to come from the card that is there now
}

// ensureSession opens a session on the token (a removed token or a closed session is opened again), and logs in again with the remembered PIN if there is one.
func (p *core) ensureSession() error {
	if p.open {
		return nil
	}
	if p.closed {
		return fmt.Errorf("%w: the token was retired by a reload or a shutdown", ErrUnavailable)
	}
	found, err := p.matchingSlots()
	if err != nil {
		return err
	}
	found = narrow(found, p.cfg.TokenLabel)
	p.slot, p.ambiguous = found[0].slot, len(found) > 1
	sh, err := p.m.OpenSession(p.slot, pkcs11.CKF_SERIAL_SESSION)
	if err != nil {
		p.note(err)
		return unavailable(err)
	}
	p.sh, p.open, p.absent, p.loggedIn = sh, true, false, false
	p.epoch++
	if p.ambiguous {
		return nil // open for the public keys; a PIN is given only by an operator
	}
	if len(p.pin) > 0 && !p.refused {
		return p.login(p.pin)
	}
	if p.source != nil {
		return p.tryWaiting()
	}
	return nil
}

// matchingSlots are the slots whose token is the one of the configuration (by serial number, else by label); none is an error that says the token is absent.
func (p *core) matchingSlots() ([]tokenSlot, error) {
	slots, err := p.m.GetSlotList(true)
	if err != nil {
		p.note(err)
		return nil, unavailable(err)
	}
	var found []tokenSlot
	for _, s := range slots {
		info, err := p.m.GetTokenInfo(s)
		if err != nil {
			p.note(err)
			continue
		}
		label, serial := strings.TrimSpace(info.Label), strings.TrimSpace(info.SerialNumber)
		if (p.cfg.TokenSerial != "" && serial == p.cfg.TokenSerial) || (p.cfg.TokenSerial == "" && labelMatches(p.cfg.TokenLabel, label)) {
			found = append(found, tokenSlot{s, label})
		}
	}
	if len(found) == 0 {
		p.absent = true
		return nil, fmt.Errorf("%w: no matching token in the reader", ErrUnavailable)
	}
	return found, nil
}

type tokenSlot struct {
	slot  uint
	label string
}

// labelMatches: no label asks for any token; a module may add the name of the PIN to the label ("name (UserPIN)").
func labelMatches(want, got string) bool {
	return want == "" || got == want || strings.HasPrefix(got, want+" ")
}

// narrow reduces several matches by the label where that is possible: the tokens of one serial (one card with two PINs) by the configured label, and an exact label before
// a label with something added.
func narrow(found []tokenSlot, label string) []tokenSlot {
	if label == "" {
		return found
	}
	for _, keep := range []func(string) bool{func(l string) bool { return labelMatches(label, l) }, func(l string) bool { return l == label }} {
		var some []tokenSlot
		for _, f := range found {
			if keep(f.label) {
				some = append(some, f)
			}
		}
		if len(some) > 0 {
			found = some
		}
	}
	return found
}

func (p *PKCS11) find(label string, class uint) (pkcs11.ObjectHandle, error) {
	id, ok := p.keys[label]
	if !ok {
		return 0, fmt.Errorf("no key %q", label)
	}
	raw, err := hex.DecodeString(id)
	if err != nil {
		return 0, fmt.Errorf("key %q: id is not hex", label)
	}
	tmpl := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, class), pkcs11.NewAttribute(pkcs11.CKA_ID, raw)}
	if err := p.m.FindObjectsInit(p.sh, tmpl); err != nil {
		return 0, p.sessionErr(err)
	}
	objs, _, err := p.m.FindObjects(p.sh, 1)
	_ = p.m.FindObjectsFinal(p.sh) // clean-up; the session is dropped or renewed next
	if err != nil {
		return 0, p.sessionErr(err)
	}
	if len(objs) == 0 {
		return 0, fmt.Errorf("the token has no such key (id %s)", id)
	}
	return objs[0], nil
}

// sessionErr: errors that mean the session, the login or the token is gone are "unavailable"; the session is dropped so that the next call opens it again.
func (p *core) sessionErr(err error) error {
	p.note(err)
	for _, c := range []pkcs11.Error{pkcs11.CKR_SESSION_CLOSED, pkcs11.CKR_SESSION_HANDLE_INVALID, pkcs11.CKR_USER_NOT_LOGGED_IN, pkcs11.CKR_DEVICE_REMOVED,
		pkcs11.CKR_TOKEN_NOT_PRESENT, pkcs11.CKR_DEVICE_ERROR, pkcs11.CKR_TOKEN_NOT_RECOGNIZED, pkcs11.CKR_DEVICE_MEMORY,
		pkcs11.CKR_GENERAL_ERROR, pkcs11.CKR_CRYPTOKI_NOT_INITIALIZED} {
		if isErr(err, c) {
			if isErr(err, pkcs11.CKR_DEVICE_REMOVED) || isErr(err, pkcs11.CKR_TOKEN_NOT_PRESENT) {
				p.absent = true
			}
			p.dropSession()
			return unavailable(err)
		}
	}
	return err
}

// Point reads the public key (no PIN) and keeps it.
func (p *PKCS11) Point(label string) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.enter()()
	p.pmu.Lock()
	defer p.pmu.Unlock()
	if p.epoch != p.core.epoch {
		p.points, p.epoch = map[string][]byte{}, p.core.epoch // a new session: the card may be another one
	}
	if pt, ok := p.points[label]; ok {
		return pt, nil
	}
	if err := p.ensureSession(); err != nil {
		return nil, err
	}
	if p.epoch != p.core.epoch {
		p.points, p.epoch = map[string][]byte{}, p.core.epoch
	}
	o, err := p.find(label, pkcs11.CKO_PUBLIC_KEY)
	if err != nil {
		return nil, err
	}
	a, err := p.m.GetAttributeValue(p.sh, o, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil)})
	if err != nil {
		return nil, p.sessionErr(err)
	}
	pt := a[0].Value
	// CKA_EC_POINT is a DER OCTET STRING around the point (04 41 04 ...); some modules give the point itself
	if len(pt) == 67 && pt[0] == 0x04 && pt[1] == 0x41 {
		pt = pt[2:]
	}
	if len(pt) != 65 || pt[0] != 0x04 {
		return nil, fmt.Errorf("key %q is not an uncompressed P-256 point", label)
	}
	p.points[label] = append([]byte{}, pt...)
	return p.points[label], nil
}

// Sign is CKM_ECDSA over a digest of 32 bytes on the token; the raw r||s of the token is returned as ASN.1 DER.
func (p *PKCS11) Sign(label string, digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("the digest must be 32 bytes")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.enter()()
	if p.refused {
		return nil, fmt.Errorf("%w: %v (not tried again; an operator must unlock)", ErrLocked, ErrPINRefused)
	}
	if err := p.ensureSession(); err != nil {
		return nil, err
	}
	if !p.loggedIn {
		return nil, p.lockedError()
	}
	o, err := p.find(label, pkcs11.CKO_PRIVATE_KEY)
	if err != nil {
		return nil, err
	}
	if err := p.m.SignInit(p.sh, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, o); err != nil {
		return nil, p.sessionErr(err)
	}
	raw, err := p.m.Sign(p.sh, digest)
	if err != nil {
		return nil, p.sessionErr(err)
	}
	if len(raw) != 64 {
		return nil, fmt.Errorf("the token gave a signature of %d bytes, not 64", len(raw))
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])})
}

// Derive is ECDH1-DERIVE on the token with no KDF: the 32 bytes of the shared secret. A point the token refuses is final (not ErrUnavailable).
func (p *PKCS11) Derive(label string, peer []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.enter()()
	if p.refused {
		return nil, fmt.Errorf("%w: %v (not tried again; an operator must unlock)", ErrLocked, ErrPINRefused)
	}
	if err := p.ensureSession(); err != nil {
		return nil, err
	}
	if !p.loggedIn {
		return nil, p.lockedError()
	}
	o, err := p.find(label, pkcs11.CKO_PRIVATE_KEY)
	if err != nil {
		return nil, err
	}
	mech := []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDH1_DERIVE, pkcs11.NewECDH1DeriveParams(pkcs11.CKD_NULL, nil, peer))}
	tmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_GENERIC_SECRET),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, false),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, true),
	}
	k, err := p.m.DeriveKey(p.sh, mech, o, tmpl)
	if err != nil {
		err = p.sessionErr(err)
		if errors.Is(err, ErrUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("the token refused the point: %w", err)
	}
	defer func() {
		if err := p.m.DestroyObject(p.sh, k); err != nil {
			p.dropSession() // a derived secret that cannot be destroyed is not left in a session that stays open
		}
	}()
	a, err := p.m.GetAttributeValue(p.sh, k, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil)})
	if err != nil {
		return nil, p.sessionErr(err)
	}
	if len(a[0].Value) != 32 {
		return nil, unavailable(fmt.Errorf("the token gave a shared secret of %d bytes, not 32", len(a[0].Value)))
	}
	return a[0].Value, nil
}

// Identity names the physical token behind a view: views of one token share it. A reload compares these, not names, to know which tokens are gone.
func (p *PKCS11) Identity() any { return p.core }
