// Package index is the flat-file record index: one JSON file per blob under
// <data>/index/, all of it held in memory, every change written atomically.
// Beside it, <data>/removed/ holds one small file per sha that was held once
// and is not any more (removed.go).
//
// Flat files rather than SQLite because the only queries are "by hash" and
// "by owner" over thousands of rows, and a backup is `tar` of the data dir.
package index

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Einlanzerous/trestle/internal/durable"
)

var (
	// ErrNotFound covers unknown, expired and not-yours alike: the API does
	// not confirm who else uploaded what.
	ErrNotFound = errors.New("index: not found")
	// ErrQuota is an upload that would take its owner past the quota.
	ErrQuota = errors.New("index: quota exceeded")
	// ErrBlocked is an upload of a sha an admin purged and still refuses.
	ErrBlocked = errors.New("index: sha is blocked")
)

// Record is the on-disk and in-memory shape of one blob's metadata.
type Record struct {
	SHA256      string    `json:"sha256"`
	Bytes       int64     `json:"bytes"`
	ContentType string    `json:"content_type"`
	Ext         string    `json:"ext"`
	CreatedAt   time.Time `json:"created_at"`
	// ExpiresAt is the latest of the owners' expiries, so it is how long the
	// blob and its URL live.
	ExpiresAt *time.Time `json:"expires_at"`
	Owners    []string   `json:"owners"`
	// OwnerExpiresAt is each owner's own expiry, null for permanent. It is
	// written only when the owners differ; absent, every owner has
	// ExpiresAt, which is what a record written before SERV-258 means.
	OwnerExpiresAt map[string]*time.Time `json:"owner_expires_at,omitempty"`
}

// Expired is what every read path checks, so an expired blob is gone the
// moment it expires; the sweep only reclaims the disk.
func (r Record) Expired(now time.Time) bool {
	return r.ExpiresAt != nil && !now.Before(*r.ExpiresAt)
}

// Owns reports whether name is among the record's owners. The records the
// Index hands out carry only owners whose own expiry has not passed.
func (r Record) Owns(name string) bool { return slices.Contains(r.Owners, name) }

// ExpiryOf is when name's own claim ends; nil is never.
func (r Record) ExpiryOf(name string) *time.Time {
	if e, ok := r.OwnerExpiresAt[name]; ok {
		return e
	}
	return r.ExpiresAt
}

// ownedBy is Owns for a stored record, where an owner's claim may have
// lapsed while another owner keeps the blob.
func (r Record) ownedBy(name string, now time.Time) bool {
	return r.Owns(name) && !passed(r.ExpiryOf(name), now)
}

func passed(e *time.Time, now time.Time) bool { return e != nil && !now.Before(*e) }

// claims is every owner's own expiry, the form changes are made in.
func (r Record) claims() map[string]*time.Time {
	m := make(map[string]*time.Time, len(r.Owners))
	for _, o := range r.Owners {
		m[o] = r.ExpiryOf(o)
	}
	return m
}

// withClaims returns r with its owners and expiries rebuilt from claims,
// keeping the order owners first appeared in. claims must not be empty.
func (r Record) withClaims(claims map[string]*time.Time) Record {
	owners := make([]string, 0, len(claims))
	for _, o := range r.Owners {
		if _, ok := claims[o]; ok {
			owners = append(owners, o)
		}
	}
	for o := range claims {
		if !slices.Contains(owners, o) {
			owners = append(owners, o)
		}
	}
	var latest *time.Time
	for i, o := range owners {
		if i == 0 {
			latest = claims[o]
		} else {
			latest = laterExpiry(latest, claims[o])
		}
	}
	r.Owners, r.ExpiresAt, r.OwnerExpiresAt = owners, latest, nil
	for _, o := range owners {
		if !sameTime(claims[o], latest) {
			r.OwnerExpiresAt = claims
			break
		}
	}
	return r
}

// live is r without the owners whose claims have lapsed. It is only asked of
// a record that has not expired, so at least one owner remains.
func (r Record) live(now time.Time) Record {
	claims := r.claims()
	for o, e := range claims {
		if passed(e, now) {
			delete(claims, o)
		}
	}
	return r.clone().withClaims(claims)
}

func (r Record) clone() Record {
	r.Owners = slices.Clone(r.Owners)
	r.ExpiresAt = copyTime(r.ExpiresAt)
	if r.OwnerExpiresAt != nil {
		m := make(map[string]*time.Time, len(r.OwnerExpiresAt))
		for o, e := range r.OwnerExpiresAt {
			m[o] = copyTime(e)
		}
		r.OwnerExpiresAt = m
	}
	return r
}

func copyTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// Upload is what one POST contributes to a record.
type Upload struct {
	SHA256      string
	Bytes       int64
	ContentType string
	Ext         string
	Owner       string
	ExpiresAt   *time.Time // nil: permanent
}

// Index is safe for concurrent use. One mutex covers the map, the files and
// the blob side-effects passed in as callbacks, so an upload, a delete and a
// sweep of the same hash are serialised end to end.
//
// Every change is durable before the call that made it returns: a record
// write is fsynced and so is index/ after its rename, and a removal fsyncs
// index/ before the blob it guarded is deleted (GENZO-30). The in-memory map
// changes only once the disk change is durable, so a failed fsync leaves the
// map at the old state and a retry writes (and syncs) again.
type Index struct {
	dir     string
	gone    string // <data>/removed
	fs      durable.FS
	mu      sync.Mutex
	recs    map[string]*Record
	removed map[string]*Removal
	// stale holds every hash whose rename or unlink in index/ succeeded but
	// whose fsync of index/ failed: disk may now differ from memory in either
	// direction (a removed record still in memory, a rewritten one not yet
	// in it). Add never answers from memory alone for such a hash; it
	// rewrites and syncs the record, which clears it.
	stale map[string]bool
}

// Open creates dir if needed and loads every record in it. A record that
// does not parse refuses the boot rather than being skipped: writes are
// atomic, so a bad file was put there by hand, and silently dropping it
// would drop someone's ownership.
func Open(dir string) (*Index, error) { return OpenFS(dir, durable.OS{}) }

// OpenFS is Open with the filesystem calls that order durability going
// through fsys; tests pass a recorder.
func OpenFS(dir string, fsys durable.FS) (*Index, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("index: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("index: %w", err)
	}
	ix := &Index{
		dir: dir, gone: filepath.Join(filepath.Dir(dir), "removed"), fs: fsys,
		recs: map[string]*Record{}, removed: map[string]*Removal{}, stale: map[string]bool{},
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			// A temp file from a write that never reached its rename.
			_ = os.Remove(filepath.Join(dir, name))
			continue
		}
		hash, ok := strings.CutSuffix(name, ".json")
		if !ok || e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("index: %w", err)
		}
		var r Record
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("index: %s: %w", name, err)
		}
		if r.SHA256 != hash {
			return nil, fmt.Errorf("index: %s holds a record for %q", name, r.SHA256)
		}
		ix.recs[hash] = &r
	}
	// What was just loaded is what the index now answers from, and a process
	// that died between a rename and its directory fsync can have left a
	// record that is visible but not yet durable. Make it durable before
	// answering from it, and make index/'s own entry durable in case it was
	// just created.
	if err := fsys.SyncDir(dir); err != nil {
		return nil, fmt.Errorf("index: %w", err)
	}
	if err := ix.loadRemovals(); err != nil {
		return nil, err
	}
	if err := fsys.SyncDir(filepath.Dir(dir)); err != nil {
		return nil, fmt.Errorf("index: %w", err)
	}
	return ix, nil
}

// Get returns the live record for hash.
func (ix *Index) Get(hash string, now time.Time) (Record, bool) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	r, ok := ix.liveLocked(hash, now)
	if !ok {
		return Record{}, false
	}
	return r.live(now), true
}

// liveLocked is the one test of "are these bytes held": a record that is
// neither expired nor under a purge.
func (ix *Index) liveLocked(hash string, now time.Time) (*Record, bool) {
	r, ok := ix.recs[hash]
	if !ok || r.Expired(now) || ix.purgedLocked(r) {
		return nil, false
	}
	return r, true
}

// Hashes returns every record's hash, expired or not: an expired record's
// blob is the sweep's to delete, not an orphan.
func (ix *Index) Hashes() []string {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	out := make([]string, 0, len(ix.recs))
	for h := range ix.recs {
		out = append(out, h)
	}
	return out
}

// Owned returns owner's live records, newest first.
func (ix *Index) Owned(owner string, now time.Time) []Record {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	var out []Record
	for h := range ix.recs {
		if r, ok := ix.liveLocked(h, now); ok && r.ownedBy(owner, now) {
			out = append(out, r.live(now))
		}
	}
	slices.SortFunc(out, func(a, b Record) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.SHA256, b.SHA256)
	})
	return out
}

// Add merges u into the index and reports whether a live record already
// existed. commit runs under the lock after the block and quota checks pass
// and before the record is written, so the blob is only moved into place for
// an upload that will be recorded, and never races a delete or sweep of the
// same hash.
//
// An upload only extends: it can push the caller's own expiry out or make it
// permanent, never bring it in, and it does not touch anyone else's.
func (ix *Index) Add(u Upload, quota int64, now time.Time, commit func() error) (Record, bool, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()

	if t, ok := ix.removed[u.SHA256]; ok && t.Blocked(now) {
		return Record{}, false, ErrBlocked
	}
	// Expired is gone, whether or not the sweep has run: the old owners and
	// dates must not carry over to bytes someone uploads afresh.
	cur, existed := ix.liveLocked(u.SHA256, now)

	var next Record
	claims := map[string]*time.Time{}
	if existed {
		next = cur.clone()
		claims = cur.live(now).claims()
	} else {
		next = Record{
			SHA256:      u.SHA256,
			Bytes:       u.Bytes,
			ContentType: u.ContentType,
			Ext:         u.Ext,
			CreatedAt:   now.UTC().Truncate(time.Second),
		}
	}

	if had, ok := claims[u.Owner]; ok {
		claims[u.Owner] = laterExpiry(had, u.ExpiresAt)
	} else {
		// A shared blob counts fully against each owner, deliberately; an
		// owner re-uploading its own bytes adds nothing, so extending an
		// expiry works even at the quota.
		if ix.usedLocked(u.Owner, now)+next.Bytes > quota {
			return Record{}, false, ErrQuota
		}
		claims[u.Owner] = u.ExpiresAt
	}
	next = next.withClaims(claims)

	if err := commit(); err != nil {
		return Record{}, false, err
	}
	if !existed || !sameRecord(*cur, next) || ix.stale[next.SHA256] {
		if err := ix.writeLocked(next); err != nil {
			return Record{}, false, err
		}
		ix.recs[next.SHA256] = &next
	}
	// The record is durable first: it outranks a stale removal record, so a
	// crash between the two leaves the upload served.
	if err := ix.forgetRemovalLocked(next.SHA256); err != nil {
		return Record{}, false, err
	}
	return next.clone(), existed, nil
}

// SetExpiry sets owner's own expiry on hash, earlier or later; nil is never.
// No other owner's claim moves, so the blob lives as long as the latest.
func (ix *Index) SetExpiry(hash, owner string, exp *time.Time, now time.Time) (Record, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	cur, ok := ix.liveLocked(hash, now)
	if !ok || !cur.ownedBy(owner, now) {
		return Record{}, ErrNotFound
	}
	claims := cur.live(now).claims()
	claims[owner] = exp
	next := cur.clone().withClaims(claims)
	if !sameRecord(*cur, next) || ix.stale[hash] {
		if err := ix.writeLocked(next); err != nil {
			return Record{}, err
		}
		ix.recs[hash] = &next
	}
	return next.clone(), nil
}

// Tally is what a bulk expiry found for one token.
type Tally struct {
	Permanent int   // permanent uploads, the ones it changes
	Bytes     int64 // their size
	// Shared is how many of Permanent stay served after the new date
	// because an owner outside this run keeps them.
	Shared   int
	Expiring int // uploads that already have an expiry, left alone
}

// ExpirePermanent gives exp to every permanent claim of the tokens selected
// reports true for, and counts per token what it found. With apply false it
// only counts, for every token. It stops at the first failed write; running
// it again finishes the job, since a claim already given a date is left
// alone.
func (ix *Index) ExpirePermanent(selected func(owner string) bool, exp time.Time, apply bool, now time.Time) (map[string]Tally, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	out := map[string]Tally{}
	for _, hash := range slices.Sorted(maps.Keys(ix.recs)) {
		cur, ok := ix.liveLocked(hash, now)
		if !ok {
			continue
		}
		claims := cur.live(now).claims()
		kept := false // by a permanent or later claim this run leaves
		for o, e := range claims {
			if !selected(o) && (e == nil || e.After(exp)) {
				kept = true
			}
		}
		changed := false
		for o, e := range claims {
			if !selected(o) {
				continue
			}
			t := out[o]
			if e != nil {
				t.Expiring++
			} else {
				t.Permanent++
				t.Bytes += cur.Bytes
				if kept {
					t.Shared++
				}
				claims[o] = copyTime(&exp)
				changed = true
			}
			out[o] = t
		}
		if !apply || !changed {
			continue
		}
		next := cur.clone().withClaims(claims)
		if err := ix.writeLocked(next); err != nil {
			return out, err
		}
		ix.recs[hash] = &next
	}
	return out, nil
}

// laterExpiry enforces "expiry only ever extends": nil is permanent and
// beats any time, otherwise the later time wins. A URL already pasted
// somewhere must not be shortened by a stranger re-uploading the same bytes.
func laterExpiry(a, b *time.Time) *time.Time {
	if a == nil || b == nil {
		return nil
	}
	if b.After(*a) {
		return b
	}
	return a
}

func sameRecord(a, b Record) bool {
	return slices.Equal(a.Owners, b.Owners) && sameTime(a.ExpiresAt, b.ExpiresAt) &&
		maps.EqualFunc(a.OwnerExpiresAt, b.OwnerExpiresAt, sameTime)
}

func (ix *Index) usedLocked(owner string, now time.Time) int64 {
	var n int64
	for h := range ix.recs {
		if r, ok := ix.liveLocked(h, now); ok && r.ownedBy(owner, now) {
			n += r.Bytes
		}
	}
	return n
}

// Disown removes owner from hash's record, and reports whether that was the
// last live owner. If it was, the removal record is written and made
// durable, then the record file is removed and index/ fsynced, and only then
// does onLast run (under the lock) to delete the blob: a crash or power loss
// part way leaves the upload as it was, or an orphan blob, which costs disk,
// rather than a record pointing at nothing or a removal nobody remembers.
func (ix *Index) Disown(hash, owner string, now time.Time, onLast func() error) (bool, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	cur, ok := ix.liveLocked(hash, now)
	if !ok || !cur.ownedBy(owner, now) {
		return false, ErrNotFound
	}
	claims := cur.live(now).claims()
	delete(claims, owner)
	if len(claims) > 0 {
		next := cur.clone().withClaims(claims)
		if err := ix.writeLocked(next); err != nil {
			return false, err
		}
		ix.recs[hash] = &next
		return false, nil
	}
	if err := ix.recordRemovalsLocked(Removal{SHA256: hash, Ext: cur.Ext, Reason: Deleted, At: stamp(now)}); err != nil {
		return false, err
	}
	if err := ix.removeLocked(hash); err != nil {
		return false, err
	}
	return true, onLast()
}

// sweepBatch bounds how long a sweep holds the lock: a removal record is a
// file and an fsync each, and every read and upload waits on the same lock.
const sweepBatch = 100

// Sweep removes every record expired or purged at now, calling del for each
// blob under the lock so an upload of the same bytes cannot land in between.
// It works in batches of sweepBatch, releasing the lock between them. It
// keeps going past a failing unlink or del and returns the first error with
// what it removed.
func (ix *Index) Sweep(now time.Time, del func(hash string) error) ([]Record, error) {
	var removed []Record
	var first error
	for batch := range slices.Chunk(ix.dead(now), sweepBatch) {
		got, err := ix.sweep(batch, now, del)
		removed = append(removed, got...)
		first = firstErr(first, err)
		// Nothing gone means the disk is refusing; the next sweep retries.
		if err != nil && len(got) == 0 {
			break
		}
	}
	return removed, first
}

func (ix *Index) deadLocked(r *Record, now time.Time) bool {
	return r.Expired(now) || ix.purgedLocked(r)
}

// dead is every hash to sweep at now, sorted so the filesystem calls are
// predictable and the test can assert them.
func (ix *Index) dead(now time.Time) []string {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	var out []string
	for hash, r := range ix.recs {
		if ix.deadLocked(r, now) {
			out = append(out, hash)
		}
	}
	slices.Sort(out)
	return out
}

// sweep removes one batch. The removal records are made durable first, then
// the record files are unlinked and index/ is fsynced once for all of them,
// before any blob is deleted: a power loss can then bring back a blob without
// its record (an orphan reconcile reclaims), never a record without its blob,
// nor a removal without its removal record.
func (ix *Index) sweep(hashes []string, now time.Time, del func(hash string) error) ([]Record, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	var dead []string
	var gone []Removal
	for _, hash := range hashes {
		// The lock was free since the list was made: the bytes may have been
		// uploaded again, or removed another way.
		r, ok := ix.recs[hash]
		if !ok || !ix.deadLocked(r, now) {
			continue
		}
		dead = append(dead, hash)
		// A purge's own removal record stands.
		if !ix.purgedLocked(r) {
			gone = append(gone, Removal{SHA256: hash, Ext: r.Ext, Reason: Expired, At: stamp(*r.ExpiresAt)})
		}
	}
	if len(dead) == 0 {
		return nil, nil
	}
	if err := ix.recordRemovalsLocked(gone...); err != nil {
		return nil, err
	}
	var unlinked []string
	var first error
	for _, hash := range dead {
		if err := ix.unlinkLocked(hash); err != nil {
			first = firstErr(first, err)
			continue
		}
		unlinked = append(unlinked, hash)
	}
	if len(unlinked) == 0 {
		return nil, first
	}
	if err := ix.fs.SyncDir(ix.dir); err != nil {
		// Nothing is known durable: keep the records in memory and every
		// blob on disk; the next sweep unlinks (a no-op) and syncs again.
		for _, hash := range unlinked {
			ix.stale[hash] = true
		}
		return nil, firstErr(first, fmt.Errorf("index: %w", err))
	}
	removed := make([]Record, 0, len(unlinked))
	for _, hash := range unlinked {
		removed = append(removed, ix.recs[hash].clone())
		delete(ix.recs, hash)
		delete(ix.stale, hash)
		if err := del(hash); err != nil {
			first = firstErr(first, err)
		}
	}
	return removed, first
}

func firstErr(first, err error) error {
	if first != nil {
		return first
	}
	return err
}

func (ix *Index) file(hash string) string { return filepath.Join(ix.dir, hash+".json") }

// writeLocked is writeFile into index/ followed by an fsync of index/, so a
// crash leaves either the old record or the new one, never half of either,
// and a power loss after it returns cannot bring back the old one.
func (ix *Index) writeLocked(r Record) error {
	if err := ix.writeFile(ix.dir, r.SHA256, r); err != nil {
		return err
	}
	// After a failure here the new record is on disk (it would load at the
	// next boot) but not in memory: the hash is stale until a write or
	// removal of it syncs.
	if err := ix.fs.SyncDir(ix.dir); err != nil {
		ix.stale[r.SHA256] = true
		return fmt.Errorf("index: %w", err)
	}
	delete(ix.stale, r.SHA256)
	return nil
}

// writeFile is temp-file + fsync + rename of v as dir/<hash>.json. The caller
// fsyncs dir.
func (ix *Index) writeFile(dir, hash string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("index: %w", err)
	}
	f, err := os.CreateTemp(dir, "."+hash+".*")
	if err != nil {
		return fmt.Errorf("index: %w", err)
	}
	tmp := f.Name()
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = ix.fs.SyncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = ix.fs.Rename(tmp, filepath.Join(dir, hash+".json"))
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("index: %w", err)
	}
	return nil
}

// removeLocked unlinks hash's record and makes the unlink durable before
// dropping it from memory, so the caller may then delete the blob.
func (ix *Index) removeLocked(hash string) error {
	if err := ix.unlinkLocked(hash); err != nil {
		return err
	}
	if err := ix.fs.SyncDir(ix.dir); err != nil {
		// The record may be gone from disk while memory still answers for
		// it; a re-upload must rewrite it, not find it unchanged.
		ix.stale[hash] = true
		return fmt.Errorf("index: %w", err)
	}
	delete(ix.recs, hash)
	delete(ix.stale, hash)
	return nil
}

func (ix *Index) unlinkLocked(hash string) error {
	if err := ix.fs.Remove(ix.file(hash)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("index: %w", err)
	}
	return nil
}
