package index

// A removal record is what is left of a sha after its record and blob are
// gone: enough to answer its old URL with the placeholder instead of the 404
// a sha that never existed gets, and to keep a purged sha out (SERV-258).
//
// They live in <data>/removed/, not in index/, so a release from before them
// ignores them rather than refusing to boot.
//
// Precedence, when a sha has both (a crash part way through a removal, or a
// release without removal records wrote a record over one): a purge outranks
// a record created before its block ends; otherwise a live record outranks
// the removal record.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Reason is why a sha is gone.
type Reason string

// The three ways bytes leave.
const (
	Expired Reason = "expired"
	Deleted Reason = "deleted"
	Purged  Reason = "purged"
)

// Removal is one removed sha. It never holds content.
type Removal struct {
	SHA256 string `json:"sha256"`
	// Ext is the extension the sha was served under; empty when a sha this
	// instance never held was purged, which leaves its URL a 404.
	Ext    string    `json:"ext,omitempty"`
	Reason Reason    `json:"reason"`
	At     time.Time `json:"removed_at"`
	// The rest is a purge's audit: who, why, on whose uploads, and until
	// when re-upload is refused (null: for good).
	By           string     `json:"by,omitempty"`
	Note         string     `json:"note,omitempty"`
	Owners       []string   `json:"owners,omitempty"`
	BlockedUntil *time.Time `json:"blocked_until,omitempty"`
}

// Blocked reports whether an upload of this sha is refused at now.
func (t Removal) Blocked(now time.Time) bool {
	return t.Reason == Purged && !passed(t.BlockedUntil, now)
}

func stamp(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }

func (ix *Index) purgedLocked(r *Record) bool {
	t, ok := ix.removed[r.SHA256]
	return ok && t.Reason == Purged && (t.BlockedUntil == nil || r.CreatedAt.Before(*t.BlockedUntil))
}

// Lookup returns the removal record of a sha that was held and is not now.
// A sha that is live, or that was never held, has none. An expired record
// the sweep has not reached counts as removed already.
func (ix *Index) Lookup(hash string, now time.Time) (Removal, bool) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if _, ok := ix.liveLocked(hash, now); ok {
		return Removal{}, false
	}
	if r, ok := ix.recs[hash]; ok && !ix.purgedLocked(r) {
		return Removal{SHA256: hash, Ext: r.Ext, Reason: Expired, At: stamp(*r.ExpiresAt)}, true
	}
	if t, ok := ix.removed[hash]; ok && t.Ext != "" {
		return *t, true
	}
	return Removal{}, false
}

// Removed returns every sha with a removal record, for serve's boot
// reconcile: a blob for one of these is a removal that was interrupted, not a
// sign the index is missing.
func (ix *Index) Removed() []string {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	out := make([]string, 0, len(ix.removed))
	for h := range ix.removed {
		out = append(out, h)
	}
	return out
}

// Purge removes hash whoever owns it and records that it may not be uploaded
// again until until (nil: ever). del deletes the blob, and runs whether or
// not there was a record, so a retry after a failure finishes the job. The
// removal record is durable before anything is removed: from then on the
// bytes are not served, whatever else fails.
func (ix *Index) Purge(hash, by, note string, until *time.Time, now time.Time, del func() error) (Removal, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	t := Removal{SHA256: hash, Reason: Purged, At: stamp(now), By: by, Note: note}
	if until != nil {
		u := stamp(*until)
		t.BlockedUntil = &u
	}
	if old, ok := ix.removed[hash]; ok {
		t.Ext, t.Owners = old.Ext, old.Owners
	}
	r, held := ix.recs[hash]
	if held {
		t.Ext, t.Owners = r.Ext, r.clone().Owners
	}
	if err := ix.recordRemovalsLocked(t); err != nil {
		return Removal{}, err
	}
	if held {
		if err := ix.removeLocked(hash); err != nil {
			return Removal{}, err
		}
	}
	return t, del()
}

// recordRemovalsLocked writes the removal records and fsyncs removed/ once.
// Memory changes only when all of them are durable.
func (ix *Index) recordRemovalsLocked(ts ...Removal) error {
	if len(ts) == 0 {
		return nil
	}
	for _, t := range ts {
		if err := ix.writeFile(ix.gone, t.SHA256, t); err != nil {
			return err
		}
	}
	if err := ix.fs.SyncDir(ix.gone); err != nil {
		return fmt.Errorf("index: %w", err)
	}
	for _, t := range ts {
		ix.removed[t.SHA256] = &t
	}
	return nil
}

// forgetRemovalLocked drops the removal record of a sha that is held again.
func (ix *Index) forgetRemovalLocked(hash string) error {
	if _, ok := ix.removed[hash]; !ok {
		return nil
	}
	err := ix.fs.Remove(filepath.Join(ix.gone, hash+".json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("index: %w", err)
	}
	if err := ix.fs.SyncDir(ix.gone); err != nil {
		return fmt.Errorf("index: %w", err)
	}
	delete(ix.removed, hash)
	return nil
}

// loadRemovals reads removed/, creating it. Like a record, a removal record
// that does not parse refuses the boot: skipping a purge would let the bytes
// back in.
func (ix *Index) loadRemovals() error {
	if err := os.MkdirAll(ix.gone, 0o750); err != nil {
		return fmt.Errorf("index: %w", err)
	}
	entries, err := os.ReadDir(ix.gone)
	if err != nil {
		return fmt.Errorf("index: %w", err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			_ = os.Remove(filepath.Join(ix.gone, name))
			continue
		}
		hash, ok := strings.CutSuffix(name, ".json")
		if !ok || e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(ix.gone, name))
		if err != nil {
			return fmt.Errorf("index: %w", err)
		}
		var t Removal
		if err := json.Unmarshal(b, &t); err != nil {
			return fmt.Errorf("index: removed/%s: %w", name, err)
		}
		if t.SHA256 != hash {
			return fmt.Errorf("index: removed/%s holds a record for %q", name, t.SHA256)
		}
		ix.removed[hash] = &t
	}
	if err := ix.fs.SyncDir(ix.gone); err != nil {
		return fmt.Errorf("index: %w", err)
	}
	return nil
}
