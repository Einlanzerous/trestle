package index

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Einlanzerous/trestle/internal/durable/durabletest"
)

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func open(t *testing.T, root string) *Index {
	t.Helper()
	ix, err := Open(filepath.Join(root, "index"))
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

// A crash between a removal record and the record's unlink leaves both on
// disk. Which one counts depends on why.
func TestCrashBetweenRemovalRecordAndUnlink(t *testing.T) {
	h := hash('a')
	for _, tc := range []struct {
		reason   Reason
		exp      *time.Time
		wantLive bool
	}{
		// The delete was never answered, so the upload stands and can be
		// deleted again.
		{Deleted, nil, true},
		// Expired is gone whatever else is on disk.
		{Expired, at(-time.Minute), false},
		// A purge holds from the moment its removal record is durable.
		{Purged, nil, false},
	} {
		t.Run(string(tc.reason), func(t *testing.T) {
			root := t.TempDir()
			ix := open(t, root)
			add(t, ix, h, "alice", 1, tc.exp, t0.Add(-time.Hour))
			if err := ix.recordRemovalsLocked(Removal{SHA256: h, Ext: "png", Reason: tc.reason, At: t0}); err != nil {
				t.Fatal(err)
			}

			again := open(t, root)
			if _, live := again.Get(h, t0); live != tc.wantLive {
				t.Fatalf("live = %v, want %v", live, tc.wantLive)
			}
			if tm, gone := again.Lookup(h, t0); gone == tc.wantLive || (gone && tm.Reason != tc.reason) {
				t.Fatalf("Lookup = %+v, %v", tm, gone)
			}
			if tc.reason == Purged {
				if _, _, err := again.Add(Upload{SHA256: h, Bytes: 1, Ext: "png", Owner: "alice"}, 1<<30, t0, noop); !errors.Is(err, ErrBlocked) {
					t.Fatalf("Add = %v", err)
				}
				if _, err := again.Disown(h, "alice", t0, noop); !errors.Is(err, ErrNotFound) {
					t.Fatalf("Disown = %v", err)
				}
				if again.usedLocked("alice", t0) != 0 || len(again.Owned("alice", t0)) != 0 {
					t.Fatal("a purged record still counts")
				}
				// The sweep finishes the job and keeps the purge's record.
				var deleted []string
				if _, err := again.Sweep(t0, func(x string) error { deleted = append(deleted, x); return nil }); err != nil || !slices.Equal(deleted, []string{h}) {
					t.Fatalf("sweep deleted %v, %v", deleted, err)
				}
				if tm, _ := open(t, root).Lookup(h, t0); tm.Reason != Purged {
					t.Fatalf("after sweep = %+v", tm)
				}
			}
		})
	}
}

// A removal whose record cannot be made durable removes nothing: otherwise a
// restart would answer 404 for a URL that should show the placeholder.
func TestNothingGoesUnlessTheRemovalRecordIsDurable(t *testing.T) {
	for name, remove := range map[string]func(s *store, h string) error{
		"delete": func(s *store, h string) error {
			_, err := s.ix.Disown(h, "alice", t0, func() error { return s.del(h) })
			return err
		},
		"sweep": func(s *store, _ string) error { _, err := s.ix.Sweep(t0.Add(time.Hour), s.del); return err },
		"purge": func(s *store, h string) error {
			_, err := s.ix.Purge(h, "ops", "x", nil, t0, func() error { return s.del(h) })
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			h, err := s.upload(t, "bytes", "alice", at(time.Minute), t0)
			if err != nil {
				t.Fatal(err)
			}
			s.rec.FailSyncDir = map[string]error{"removed": errors.New("EIO")}
			s.rec.Reset()
			if err := remove(s, h); err == nil {
				t.Fatal("succeeded with removed/ unsynced")
			}
			for _, op := range s.rec.Ops() {
				if strings.HasPrefix(op, "unlink index/") || strings.HasPrefix(op, "unlink blobs/") {
					t.Fatalf("removed before the removal record was durable: %q", s.rec.Ops())
				}
			}
			s.rec.FailSyncDir = nil
			if err := remove(s, h); err != nil {
				t.Fatal(err)
			}
			if tm, ok := open(t, s.rec.Root).Lookup(h, t0.Add(time.Hour)); !ok || tm.Ext != "png" {
				t.Fatalf("retried removal left %+v, %v", tm, ok)
			}
		})
	}
}

func TestPurgeAndReuploadOrder(t *testing.T) {
	s := newStore(t)
	h, err := s.upload(t, "bytes", "alice", nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	s.rec.Reset()
	until := t0.Add(time.Minute)
	if _, err := s.ix.Purge(h, "ops", "why", &until, t0, func() error { return s.del(h) }); err != nil {
		t.Fatal(err)
	}
	expectOps(t, s.rec, h,
		"fsync removed/<tmp>",
		"rename removed/<tmp> -> removed/<h>.json",
		"fsyncdir removed",
		"unlink index/<h>.json",
		"fsyncdir index",
		"unlink blobs/<hh>/<h>",
	)
	// The removal record goes only after the new record is durable.
	if _, err := s.upload(t, "bytes", "alice", nil, until); err != nil {
		t.Fatal(err)
	}
	ops := s.rec.Ops()
	want := []string{"fsyncdir index", "unlink removed/" + h + ".json", "fsyncdir removed"}
	if len(ops) < 3 || !slices.Equal(ops[len(ops)-3:], want) {
		t.Fatalf("re-upload calls: %q", ops)
	}
	if _, ok := open(t, s.rec.Root).Get(h, until); !ok {
		t.Fatal("re-upload not live after restart")
	}
}

func TestSweepRecordsEveryExpiry(t *testing.T) {
	root := t.TempDir()
	ix := open(t, root)
	add(t, ix, hash('a'), "alice", 1, at(time.Minute), t0)
	add(t, ix, hash('b'), "alice", 1, at(time.Minute), t0)
	if _, err := ix.Sweep(t0.Add(time.Minute), func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	again := open(t, root)
	for _, h := range []string{hash('a'), hash('b')} {
		if tm, ok := again.Lookup(h, t0.Add(time.Minute)); !ok || tm.Reason != Expired || tm.Ext != "png" {
			t.Fatalf("Lookup(%s) = %+v, %v", h[:4], tm, ok)
		}
	}
	if _, ok := again.Lookup(hash('c'), t0); ok {
		t.Fatal("a sha never held has a removal record")
	}
}

func TestOpenRefusesACorruptRemovalRecord(t *testing.T) {
	for name, body := range map[string]string{
		"not json":  "{",
		"wrong sha": `{"sha256":"` + hash('b') + `","reason":"purged","removed_at":"2026-01-01T00:00:00Z"}`,
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			open(t, root)
			if err := os.WriteFile(filepath.Join(root, "removed", hash('a')+".json"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(filepath.Join(root, "index")); err == nil {
				t.Fatal("opened over a removal record it could not read")
			}
		})
	}
}

// Records written before owners had their own expiry load as they are, and a
// record whose owners agree is still written in that shape.
func TestOldRecordsAndTheirShape(t *testing.T) {
	root := t.TempDir()
	h := hash('a')
	old := `{
  "sha256": "` + h + `",
  "bytes": 5,
  "content_type": "image/png",
  "ext": "png",
  "created_at": "2026-09-22T00:00:00Z",
  "expires_at": "2027-09-22T00:00:00Z",
  "owners": ["alice", "bob"]
}
`
	if err := os.MkdirAll(filepath.Join(root, "index"), 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "index", h+".json")
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := durabletest.New(root)
	ix, err := OpenFS(filepath.Join(root, "index"), rec)
	if err != nil {
		t.Fatal(err)
	}
	if string(readFile(t, path)) != old {
		t.Fatal("loading rewrote an old record")
	}
	then := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(2027, 9, 22, 0, 0, 0, 0, time.UTC)
	got, ok := ix.Get(h, then)
	if !ok || !got.ExpiryOf("alice").Equal(end) || !got.ExpiryOf("bob").Equal(end) {
		t.Fatalf("old record = %+v", got)
	}

	// One owner shortens: now the record needs both, and expires_at, which
	// is all an older release reads, stays at the latest.
	soon := then.Add(time.Hour)
	if _, err := ix.SetExpiry(h, "alice", &soon, then); err != nil {
		t.Fatal(err)
	}
	var disk struct {
		ExpiresAt time.Time            `json:"expires_at"`
		Owners    []string             `json:"owners"`
		PerOwner  map[string]time.Time `json:"owner_expires_at"`
	}
	if err := json.Unmarshal(readFile(t, path), &disk); err != nil {
		t.Fatal(err)
	}
	if !disk.ExpiresAt.Equal(end) || len(disk.Owners) != 2 || !disk.PerOwner["alice"].Equal(soon) || !disk.PerOwner["bob"].Equal(end) {
		t.Fatalf("on disk = %+v", disk)
	}
	// Back in step: the old shape again.
	if _, err := ix.SetExpiry(h, "alice", &end, then); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(readFile(t, path)), "owner_expires_at") {
		t.Fatal("owners that agree are still written one by one")
	}
}

func TestShorteningTheOnlyLongOwnerShortensTheBlob(t *testing.T) {
	ix := open(t, t.TempDir())
	add(t, ix, hash('a'), "alice", 1, at(time.Hour), t0)
	add(t, ix, hash('a'), "bob", 1, nil, t0)
	if r, err := ix.SetExpiry(hash('a'), "bob", at(time.Minute), t0); err != nil || !r.ExpiresAt.Equal(*at(time.Hour)) {
		t.Fatalf("blob expiry = %v, %v; want alice's hour", r.ExpiresAt, err)
	}
	if _, ok := ix.Get(hash('a'), *at(30 * time.Minute)); !ok {
		t.Fatal("alice's claim cut short by bob")
	}
	if _, ok := ix.Get(hash('a'), *at(time.Hour)); ok {
		t.Fatal("live past every claim")
	}
}

// A large sweep lets the lock go between batches, and a batch looks again at
// each hash, which may have been uploaded afresh in the gap.
func TestSweepWorksInBatches(t *testing.T) {
	s := newStore(t)
	for i := range sweepBatch*2 + 1 {
		if _, err := s.upload(t, fmt.Sprint("expires ", i), "alice", at(time.Minute), t0); err != nil {
			t.Fatal(err)
		}
	}
	later := t0.Add(time.Minute)
	listed := s.ix.dead(later)
	again, err := s.upload(t, "expires 0", "alice", nil, later)
	if err != nil {
		t.Fatal(err)
	}
	s.rec.Reset()
	if got, err := s.ix.sweep([]string{again}, later, s.del); err != nil || len(got) != 0 || len(s.rec.Ops()) != 0 {
		t.Fatalf("swept a hash uploaded again since it was listed: %v %v %q", got, err, s.rec.Ops())
	}

	removed, err := s.ix.Sweep(later, s.del)
	if err != nil || len(removed) != len(listed)-1 {
		t.Fatalf("sweep: removed=%d of %d, err=%v", len(removed), len(listed)-1, err)
	}
	syncs := 0
	for _, op := range s.rec.Ops() {
		if op == "fsyncdir index" {
			syncs++
		}
	}
	if syncs != 2 {
		t.Fatalf("%d batches for %d records, want 2", syncs, len(removed))
	}
}
