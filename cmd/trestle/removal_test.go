package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Einlanzerous/trestle/internal/config"
)

const opsTok = "cli-admin-token-not-a-secret"

// cli stands up a server with an admin token and one uploaded file, and
// points the client's environment at it.
func cli(t *testing.T, admin bool) (d deps, hash, url, path string) {
	t.Helper()
	d = testDeps(t)
	if admin {
		admins, err := config.ParseTokens("ops=" + tokenHash(opsTok))
		if err != nil {
			t.Fatal(err)
		}
		d.cfg.AdminTokens = admins
		if d, err = setup(d.cfg, d.logger); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(d.router)
	t.Cleanup(srv.Close)
	t.Setenv("TRESTLE_URL", srv.URL)
	t.Setenv("TRESTLE_TOKEN", agentTok)
	t.Setenv("TRESTLE_ADMIN_TOKEN", opsTok)
	path = filepath.Join(t.TempDir(), "shot.png")
	if err := os.WriteFile(path, png, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if err := runUpload([]string{path}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(png)
	hash = hex.EncodeToString(sum[:])
	// The URL alone on stdout; the id and expiry beside it on stderr.
	if out.String() != "https://media.example.test/m/"+hash+".png\n" || errOut.String() != "trestle: id "+hash+", expires never\n" {
		t.Fatalf("upload printed %q and %q", out.String(), errOut.String())
	}
	return d, hash, strings.TrimSpace(out.String()), path
}

func run1(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	var err error
	switch args[0] {
	case "delete":
		err = runDelete(args[1:], &out)
	case "expire":
		err = runExpire(args[1:], &out)
	case "purge":
		err = runPurge(args[1:], &out)
	case "bulk-expire":
		err = runBulkExpire(args[1:], &out)
	}
	if err != nil && (strings.Contains(err.Error(), agentTok) || strings.Contains(err.Error(), opsTok)) {
		t.Fatalf("a token in an error: %v", err)
	}
	return out.String(), err
}

func TestTargetHash(t *testing.T) {
	h := strings.Repeat("ab", 32)
	for _, ok := range []string{h, "https://x.test/m/" + h + ".png", "https://x.test/m/" + h, "http://x.test/m/" + h + ".mp4?v=1#t"} {
		if got, err := targetHash(ok); err != nil || got != h {
			t.Errorf("targetHash(%q) = %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{"", "abc", h[:63], strings.ToUpper(h), "https://x.test/" + h, "https://x.test/m/nothash.png", "https://camo.githubusercontent.com/deadbeef/" + h} {
		if _, err := targetHash(bad); err == nil {
			t.Errorf("targetHash(%q) accepted", bad)
		}
	}
}

func TestDeleteCommand(t *testing.T) {
	d, hash, url, _ := cli(t, false)
	out, err := run1(t, "delete", url)
	if err != nil || out != hash+": removed; no token holds these bytes now\n" {
		t.Fatalf("delete = %q, %v", out, err)
	}
	if _, ok := d.index.Get(hash, time.Now()); ok {
		t.Fatal("still held")
	}
	if _, err := run1(t, "delete", hash); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("second delete = %v", err)
	}
	for _, args := range [][]string{{"delete"}, {"delete", "nonsense"}, {"delete", hash, hash}} {
		if _, err := run1(t, args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

// An older server's 204 carries no Trestle-Blob header, so the command must
// not claim the bytes went.
func TestDeleteAgainstAServerThatDoesNotSay(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	t.Setenv("TRESTLE_URL", srv.URL)
	t.Setenv("TRESTLE_TOKEN", agentTok)
	out, err := run1(t, "delete", strings.Repeat("ab", 32))
	if err != nil || !strings.Contains(out, "did not say") || strings.Contains(out, "removed;") {
		t.Fatalf("delete = %q, %v", out, err)
	}
}

func TestExpireCommand(t *testing.T) {
	d, hash, url, _ := cli(t, false)
	out, err := run1(t, "expire", url, "30d")
	rec, _ := d.index.Get(hash, time.Now())
	if err != nil || rec.ExpiresAt == nil || out != hash+": expires "+when(rec.ExpiresAt)+"\n" {
		t.Fatalf("expire = %q, %v (%v)", out, err, rec.ExpiresAt)
	}
	if out, err := run1(t, "expire", hash, "never"); err != nil || out != hash+": expires never\n" {
		t.Fatalf("expire never = %q, %v", out, err)
	}
	for _, args := range [][]string{{"expire", url}, {"expire", url, "soon"}, {"expire", "nonsense", "1d"}} {
		if _, err := run1(t, args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestPurgeCommand(t *testing.T) {
	_, hash, url, path := cli(t, true)
	if _, err := run1(t, "purge", url); err == nil || !strings.Contains(err.Error(), "--reason") {
		t.Fatalf("purge without a reason = %v", err)
	}
	out, err := run1(t, "purge", url, "--reason", "wrong screenshot")
	if err != nil || out != hash+": purged (held by agent); re-upload refused for good\n" {
		t.Fatalf("purge = %q, %v", out, err)
	}
	if err := runUpload([]string{path}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "403 purged") {
		t.Fatalf("re-upload = %v", err)
	}
	t.Setenv("TRESTLE_ADMIN_TOKEN", agentTok)
	if _, err := run1(t, "purge", hash, "--reason", "x"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("purge with an upload token = %v", err)
	}
	t.Setenv("TRESTLE_ADMIN_TOKEN", "")
	if _, err := run1(t, "purge", hash, "--reason", "x"); err == nil || !strings.Contains(err.Error(), "TRESTLE_ADMIN_TOKEN") {
		t.Fatalf("purge with no admin token = %v", err)
	}
}

func TestAdminCommandsAgainstAServerWithNoAdmin(t *testing.T) {
	d, hash, _, _ := cli(t, false)
	for _, args := range [][]string{{"purge", hash, "--reason", "x"}, {"bulk-expire", "1d", "--token", "agent", "--apply"}} {
		if _, err := run1(t, args...); err == nil || !strings.Contains(err.Error(), "TRESTLE_ADMIN_TOKENS") {
			t.Errorf("%v = %v, want a hint naming TRESTLE_ADMIN_TOKENS", args, err)
		}
	}
	if rec, ok := d.index.Get(hash, time.Now()); !ok || rec.ExpiresAt != nil {
		t.Fatalf("changed: %+v", rec)
	}
}

func TestBulkExpireCommand(t *testing.T) {
	d, hash, _, _ := cli(t, true)
	record := filepath.Join(d.cfg.DataDir, "index", hash+".json")
	before, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"bulk-expire", "90d"}, {"bulk-expire", "90d", "--token", "agent"}} {
		out, err := run1(t, args...)
		if err != nil || !strings.HasPrefix(out, "DRY RUN, nothing changed.") || !strings.Contains(out, "  agent: 1 permanent (") {
			t.Fatalf("%v = %q, %v", args, out, err)
		}
		if after, _ := os.ReadFile(record); !bytes.Equal(before, after) {
			t.Fatal("a dry run rewrote the record")
		}
	}
	if _, err := run1(t, "bulk-expire", "90d", "--apply"); err == nil {
		t.Fatal("--apply without --token accepted")
	}
	out, err := run1(t, "bulk-expire", "--token", "agent", "90d", "--apply")
	if err != nil || !strings.HasPrefix(out, "Applied: permanent uploads now expire ") {
		t.Fatalf("apply = %q, %v", out, err)
	}
	if rec, _ := d.index.Get(hash, time.Now()); rec.ExpiresAt == nil {
		t.Fatal("not applied")
	}
}

// In the container the admin commands need only the token: the URL is this
// host's loopback on the server's port.
func TestAdminClientDefaultsToLoopback(t *testing.T) {
	t.Setenv("TRESTLE_URL", "")
	t.Setenv("TRESTLE_ADMIN_TOKEN", opsTok)
	for port, want := range map[string]string{"": "http://127.0.0.1:4014", "5000": "http://127.0.0.1:5000"} {
		t.Setenv("TRESTLE_PORT", port)
		c, err := adminClient("purge")
		if err != nil || c.base != want {
			t.Errorf("port %q: %q, %v", port, c.base, err)
		}
	}
}

// Orphan blobs with a removal record are interrupted removals: they go, and
// they do not look like a missing index.
func TestReconcileAfterInterruptedRemovals(t *testing.T) {
	d := testDeps(t)
	srv := httptest.NewServer(d.router)
	defer srv.Close()
	var hashes []string
	for i := range 6 {
		data := append(append([]byte{}, png...), byte(i))
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/uploads?ttl=1h", bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+agentTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("upload: %v %v", err, resp)
		}
		_ = resp.Body.Close()
		sum := sha256.Sum256(data)
		hashes = append(hashes, hex.EncodeToString(sum[:]))
	}
	// A sweep that died after the records went and before any blob did.
	if _, err := d.index.Sweep(time.Now().Add(2*time.Hour), func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	d, err := setup(d.cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := reconcile(context.Background(), d); err != nil {
		t.Fatalf("reconcile refused over removed blobs: %v", err)
	}
	for _, h := range hashes {
		if _, err := os.Stat(filepath.Join(d.cfg.DataDir, "blobs", h[:2], h)); !os.IsNotExist(err) {
			t.Fatalf("blob %s survived", h)
		}
		if _, ok := d.index.Lookup(h, time.Now()); !ok {
			t.Fatalf("no removal record for %s", h)
		}
	}
}
