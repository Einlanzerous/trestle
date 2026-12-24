package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Einlanzerous/trestle/internal/blob"
	"github.com/Einlanzerous/trestle/internal/config"
	"github.com/Einlanzerous/trestle/internal/index"
	"github.com/Einlanzerous/trestle/internal/sniff"
)

const adminTok = "test-admin-token-not-a-secret"

const day = 24 * time.Hour

func withAdmin(t *testing.T) func(*Deps) {
	t.Helper()
	admins, err := config.ParseTokens("ops=" + sha([]byte(adminTok)))
	if err != nil {
		t.Fatal(err)
	}
	return func(d *Deps) { d.Admins = admins }
}

func aliceDefault(d *Deps) { d.DefaultTTLs = map[string]time.Duration{"alice": 90 * day} }

func isPlaceholder(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusOK && rec.Header().Get(headerRemoved) == "true" &&
		bytes.Equal(rec.Body.Bytes(), placeholderPNG)
}

// adminDo is a request from loopback, where the admin routes answer.
func (e *env) adminDo(method, target, token, remote string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = remote
	req.Header.Set("Authorization", "Bearer "+token)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	e.bodies.WriteString(rec.Body.String())
	if strings.Contains(e.logs.String()+rec.Body.String(), adminTok) {
		e.t.Fatal("the admin token reached a log line or a response body")
	}
	return rec
}

func (e *env) purge(sha256, query string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.adminDo(http.MethodPost, "/v1/admin/purge/"+sha256+query, adminTok, "127.0.0.1:5000")
}

func (e *env) sweep() {
	e.t.Helper()
	blobs, err := blob.NewLocal(e.root)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.index.Sweep(e.now(), func(h string) error { return blobs.Delete(e.t.Context(), h) }); err != nil {
		e.t.Fatal(err)
	}
}

// restart rebuilds the router over the same data dir, as a new process would.
func (e *env) restart(mutate ...func(*Deps)) {
	e.t.Helper()
	blobs, err := blob.NewLocal(e.root)
	if err != nil {
		e.t.Fatal(err)
	}
	ix, err := index.Open(filepath.Join(e.root, "index"))
	if err != nil {
		e.t.Fatal(err)
	}
	d := e.deps
	d.Index, d.Blobs = ix, blobs
	for _, m := range mutate {
		m(&d)
	}
	e.index, e.h = ix, NewRouter(d)
}

func (e *env) blobExists(hash string) bool {
	_, err := os.Stat(filepath.Join(e.root, "blobs", hash[:2], hash))
	return err == nil
}

func TestPlaceholderIsAPNG(t *testing.T) {
	typ, ok := sniff.AllowList(nil).Detect(placeholderPNG[:min(len(placeholderPNG), sniff.HeadSize)])
	if !ok || typ.MIME != "image/png" {
		t.Fatalf("expired.png sniffs as %q; it is served as image/png", typ.MIME)
	}
}

// Expired, deleted and purged all answer with the one picture; a sha that was
// never held is still a 404.
func TestRemovedServesThePlaceholder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		data   []byte
		ext    string
		remove func(e *env, id string)
	}{
		{"expired, not yet swept", file(pngHead, 700, 1), "png", func(e *env, _ string) { e.advance(2 * time.Hour) }},
		{"expired and swept", file(pngHead, 700, 2), "png", func(e *env, id string) {
			e.advance(2 * time.Hour)
			e.sweep()
			if e.blobExists(id) {
				e.t.Fatal("sweep left the blob")
			}
		}},
		{"deleted", file(pngHead, 700, 3), "png", func(e *env, id string) {
			rec := e.do(http.MethodDelete, "/v1/uploads/"+id, aliceTok, nil)
			if rec.Code != http.StatusNoContent || rec.Header().Get(headerBlob) != "removed" || e.blobExists(id) {
				e.t.Fatalf("delete = %d %v", rec.Code, rec.Header())
			}
		}},
		{"purged", file(pngHead, 700, 4), "png", func(e *env, id string) {
			if rec := e.purge(id, "?reason=leak"); rec.Code != http.StatusOK || e.blobExists(id) {
				e.t.Fatalf("purge = %d %s", rec.Code, rec.Body)
			}
		}},
		{"a deleted video", file([]byte("\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"), 900, 5), "mp4", func(e *env, id string) {
			e.do(http.MethodDelete, "/v1/uploads/"+id, aliceTok, nil)
		}},
		{"a deleted svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), "svg", func(e *env, id string) {
			e.do(http.MethodDelete, "/v1/uploads/"+id, aliceTok, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, withAdmin(t))
			up := e.upload(aliceTok, "?ttl=1h", tc.data, http.StatusCreated)
			tc.remove(e, up.ID)
			other := "jpg"
			check := func() {
				for _, p := range []string{"/m/" + up.ID, "/m/" + up.ID + "." + tc.ext} {
					// The old bytes' ETag, a resumed download and a
					// revalidation must all get the whole picture.
					rec := e.do(http.MethodGet, p, "", nil,
						"If-None-Match", `"`+up.ID+`"`, "If-Modified-Since", e.now().Format(http.TimeFormat), "Range", "bytes=10-20")
					if !isPlaceholder(rec) {
						t.Fatalf("GET %s = %d %v", p, rec.Code, rec.Header())
					}
					h := rec.Header()
					for name, want := range map[string]string{
						"Content-Type":                  "image/png",
						"Cache-Control":                 "public, max-age=300",
						"X-Content-Type-Options":        "nosniff",
						"Cross-Origin-Resource-Policy":  "cross-origin",
						"Access-Control-Allow-Origin":   "*",
						"Access-Control-Expose-Headers": "Trestle-Removed",
						"Content-Disposition":           `inline; filename="removed.png"`,
					} {
						if h.Get(name) != want {
							t.Errorf("%s = %q, want %q", name, h.Get(name), want)
						}
					}
					if h.Get("Last-Modified") != "" {
						t.Error("placeholder carries Last-Modified")
					}
					head := e.do(http.MethodHead, p, "", nil)
					if head.Code != http.StatusOK || head.Header().Get(headerRemoved) != "true" || head.Body.Len() != 0 {
						t.Fatalf("HEAD %s = %d %v", p, head.Code, head.Header())
					}
				}
				for _, p := range []string{"/m/" + up.ID + "." + other, "/m/" + strings.Repeat("0", 64), "/m/" + strings.Repeat("0", 64) + ".png"} {
					if rec := e.do(http.MethodGet, p, "", nil); rec.Code != http.StatusNotFound || rec.Header().Get(headerRemoved) != "" {
						t.Fatalf("GET %s = %d, want 404", p, rec.Code)
					}
				}
				// The authenticated read never passes a picture off as the data.
				if rec := e.do(http.MethodGet, "/v1/blobs/"+up.ID, aliceTok, nil); rec.Code != http.StatusNotFound {
					t.Fatalf("GET /v1/blobs after removal = %d", rec.Code)
				}
			}
			check()
			e.restart()
			check()
			e.sweep()
			e.restart()
			check()
		})
	}
}

// A swapped picture must not be answered 304 to a cache holding the old one.
func TestPlaceholderETagFollowsThePicture(t *testing.T) {
	if etagOf([]byte("one picture")) == etagOf([]byte("another")) {
		t.Fatal("different pictures share an ETag")
	}
	e := newEnv(t)
	up := e.upload(aliceTok, "", file(pngHead, 700, 31), http.StatusCreated)
	e.do(http.MethodDelete, "/v1/uploads/"+up.ID, aliceTok, nil)
	tag := e.do(http.MethodGet, "/m/"+up.ID, "", nil).Header().Get("ETag")
	if tag != etagOf(placeholderPNG) {
		t.Fatalf("ETag = %q", tag)
	}
	if rec := e.do(http.MethodGet, "/m/"+up.ID, "", nil, "If-None-Match", tag); rec.Code != http.StatusNotModified {
		t.Fatalf("revalidating the current picture = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "/m/"+up.ID, "", nil, "If-None-Match", etagOf([]byte("an older picture"))); !isPlaceholder(rec) {
		t.Fatalf("revalidating an older picture = %d", rec.Code)
	}
}

func TestPrivateInstanceHasNoPlaceholder(t *testing.T) {
	e := newEnv(t, private)
	rec := e.do(http.MethodPost, "/v1/uploads", aliceTok, bytes.NewReader(file(pngHead, 600, 1)))
	var up struct{ ID string }
	if err := json.Unmarshal(rec.Body.Bytes(), &up); err != nil || up.ID == "" {
		t.Fatal(rec.Body)
	}
	e.do(http.MethodDelete, "/v1/uploads/"+up.ID, aliceTok, nil)
	for _, p := range []string{"/m/" + up.ID + ".png", "/v1/blobs/" + up.ID} {
		if rec := e.do(http.MethodGet, p, aliceTok, nil); rec.Code != http.StatusNotFound || rec.Header().Get(headerRemoved) != "" {
			t.Fatalf("GET %s = %d %v", p, rec.Code, rec.Header())
		}
	}
}

func TestReuploadRevivesADeletedOrExpiredSha(t *testing.T) {
	e := newEnv(t)
	data := file(pngHead, 700, 6)
	up := e.upload(aliceTok, "?ttl=1h", data, http.StatusCreated)
	for _, remove := range []func(){
		func() { e.do(http.MethodDelete, "/v1/uploads/"+up.ID, aliceTok, nil) },
		func() { e.advance(2 * time.Hour) },
		func() { e.advance(2 * time.Hour); e.sweep() },
	} {
		remove()
		again := e.upload(aliceTok, "?ttl=1h", data, http.StatusCreated)
		if again.Existed || again.URL != up.URL {
			t.Fatalf("re-upload = %+v", again)
		}
		e.restart()
		if rec := e.do(http.MethodGet, "/m/"+up.ID+".png", "", nil); !bytes.Equal(rec.Body.Bytes(), data) {
			t.Fatalf("re-uploaded URL = %d %v", rec.Code, rec.Header())
		}
	}
}

func TestDefaultTTL(t *testing.T) {
	for i, tc := range []struct {
		name, token, query string
		want               time.Duration // 0 is permanent
	}{
		{"default applies", aliceTok, "", 90 * day},
		{"ttl overrides, shorter", aliceTok, "?ttl=30d", 30 * day},
		{"ttl overrides, longer", aliceTok, "?ttl=400d", 400 * day},
		{"never overrides", aliceTok, "?ttl=never", 0},
		{"a token without a default", bobTok, "", 0},
		{"never without a default", bobTok, "?ttl=never", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, aliceDefault)
			up := e.upload(tc.token, tc.query, file(pngHead, 600, byte(i)), http.StatusCreated)
			if tc.want == 0 {
				if up.ExpiresAt != nil || up.BlobExpiresAt != nil {
					t.Fatalf("expires %v, want permanent", up.ExpiresAt)
				}
				return
			}
			if up.ExpiresAt == nil || !up.ExpiresAt.Equal(e.now().Add(tc.want)) {
				t.Fatalf("expires %v, want %v from now", up.ExpiresAt, tc.want)
			}
			e.advance(tc.want)
			if rec := e.do(http.MethodGet, "/m/"+up.ID+".png", "", nil); !isPlaceholder(rec) {
				t.Fatalf("after the ttl: %d %v", rec.Code, rec.Header())
			}
		})
	}
}

func TestDefaultTTLOnReuploadOnlyExtends(t *testing.T) {
	e := newEnv(t, aliceDefault)
	data := file(pngHead, 600, 7)
	first := e.upload(aliceTok, "", data, http.StatusCreated)
	e.advance(60 * day)
	if r := e.upload(aliceTok, "", data, http.StatusCreated); !r.ExpiresAt.Equal(e.now().Add(90 * day)) {
		t.Fatalf("re-upload did not renew the default: %v (first %v)", r.ExpiresAt, first.ExpiresAt)
	}
	if r := e.upload(aliceTok, "?ttl=1h", data, http.StatusCreated); !r.ExpiresAt.Equal(e.now().Add(90 * day)) {
		t.Fatalf("a shorter re-upload brought the expiry in: %v", r.ExpiresAt)
	}
	// A permanent record from before the default stays permanent.
	old := file(pngHead, 600, 8)
	e.upload(aliceTok, "?ttl=never", old, http.StatusCreated)
	if r := e.upload(aliceTok, "", old, http.StatusCreated); r.ExpiresAt != nil {
		t.Fatalf("a default ttl shortened a permanent upload: %v", r.ExpiresAt)
	}
	// Multipart's ttl field counts as naming one.
	body, ct := multipartBody(t, file(pngHead, 600, 9), "never")
	rec := e.do(http.MethodPost, "/v1/uploads", aliceTok, body, "Content-Type", ct)
	var up uploadResp
	if err := json.Unmarshal(rec.Body.Bytes(), &up); err != nil || rec.Code != http.StatusCreated || up.ExpiresAt != nil {
		t.Fatalf("multipart ttl=never = %d %s", rec.Code, rec.Body)
	}
}

func (e *env) expire(token, id, ttl string, want int) uploadResp {
	e.t.Helper()
	rec := e.do(http.MethodPatch, "/v1/uploads/"+id+"?ttl="+ttl, token, nil)
	if rec.Code != want {
		e.t.Fatalf("PATCH ttl=%s = %d %s, want %d", ttl, rec.Code, rec.Body, want)
	}
	var r uploadResp
	if want == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
			e.t.Fatal(err)
		}
	}
	return r
}

func TestExpireMovesOnlyTheCallersClaim(t *testing.T) {
	e := newEnv(t)
	data := file(pngHead, 700, 10)
	up := e.upload(aliceTok, "", data, http.StatusCreated)
	e.upload(bobTok, "", data, http.StatusCreated)

	got := e.expire(aliceTok, up.ID, "1h", http.StatusOK)
	if !got.ExpiresAt.Equal(e.now().Add(time.Hour)) || got.BlobExpiresAt != nil {
		t.Fatalf("expire = %+v, want alice's claim 1h and the blob permanent through bob", got)
	}
	e.advance(2 * time.Hour)
	e.restart()
	if rec := e.do(http.MethodGet, "/m/"+up.ID+".png", "", nil); !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatalf("bob's URL broke with alice's expiry: %d %v", rec.Code, rec.Header())
	}
	// Alice's claim has lapsed: gone from every owner-scoped route.
	for _, m := range []struct{ method, path string }{
		{http.MethodGet, "/v1/uploads/" + up.ID}, {http.MethodGet, "/v1/blobs/" + up.ID},
		{http.MethodDelete, "/v1/uploads/" + up.ID}, {http.MethodPatch, "/v1/uploads/" + up.ID + "?ttl=never"},
	} {
		if rec := e.do(m.method, m.path, aliceTok, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s on a lapsed claim = %d", m.method, m.path, rec.Code)
		}
	}
	if rec := e.do(http.MethodGet, "/v1/uploads", aliceTok, nil); strings.Contains(rec.Body.String(), up.ID) {
		t.Fatalf("a lapsed claim is listed: %s", rec.Body)
	}
	// Bob was the last: with alice lapsed, their delete removes the bytes.
	rec := e.do(http.MethodDelete, "/v1/uploads/"+up.ID, bobTok, nil)
	if rec.Header().Get(headerBlob) != "removed" || e.blobExists(up.ID) {
		t.Fatalf("last live owner's delete = %d %v", rec.Code, rec.Header())
	}
}

func TestExpireShortenLengthenAndRefusals(t *testing.T) {
	e := newEnv(t)
	up := e.upload(aliceTok, "", file(pngHead, 700, 11), http.StatusCreated)
	e.expire(bobTok, up.ID, "1h", http.StatusNotFound)
	e.expire(aliceTok, up.ID, "", http.StatusBadRequest)
	e.expire(aliceTok, up.ID, "soon", http.StatusBadRequest)
	e.expire(aliceTok, up.ID, "1h", http.StatusOK)
	if r := e.expire(aliceTok, up.ID, "30d", http.StatusOK); !r.BlobExpiresAt.Equal(e.now().Add(30 * day)) {
		t.Fatalf("lengthen = %+v", r)
	}
	if r := e.expire(aliceTok, up.ID, "never", http.StatusOK); r.ExpiresAt != nil || r.BlobExpiresAt != nil {
		t.Fatalf("never = %+v", r)
	}
	e.expire(aliceTok, up.ID, "1h", http.StatusOK)
	e.advance(time.Hour)
	// Removal is final: an expired upload cannot be brought back by expire.
	e.expire(aliceTok, up.ID, "never", http.StatusNotFound)
}

func TestDeleteOfASharedBlobKeepsIt(t *testing.T) {
	e := newEnv(t)
	data := file(pngHead, 700, 12)
	up := e.upload(aliceTok, "", data, http.StatusCreated)
	e.upload(bobTok, "", data, http.StatusCreated)
	rec := e.do(http.MethodDelete, "/v1/uploads/"+up.ID, aliceTok, nil)
	if rec.Code != http.StatusNoContent || rec.Header().Get(headerBlob) != "kept" {
		t.Fatalf("delete of a shared blob = %d %v", rec.Code, rec.Header())
	}
	if rec := e.do(http.MethodGet, "/m/"+up.ID+".png", "", nil); !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatal("bob's URL broke")
	}
}

func TestPurgeRemovesEveryOwnerAndBlocksReupload(t *testing.T) {
	e := newEnv(t, withAdmin(t))
	data := file(pngHead, 700, 13)
	up := e.upload(aliceTok, "", data, http.StatusCreated)
	e.upload(bobTok, "", data, http.StatusCreated)

	rec := e.purge(up.ID, "?reason=customer+data")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"owners":["alice","bob"]`) {
		t.Fatalf("purge = %d %s", rec.Code, rec.Body)
	}
	if e.blobExists(up.ID) {
		t.Fatal("blob survived the purge")
	}
	logs := e.logs.String()
	if !strings.Contains(logs, `"msg":"purged"`) || !strings.Contains(logs, "customer data") || !strings.Contains(logs, up.ID) {
		t.Fatalf("no audit line: %s", logs)
	}
	refused := func() {
		for _, tok := range []string{aliceTok, bobTok} {
			r := e.do(http.MethodPost, "/v1/uploads", tok, bytes.NewReader(data))
			if r.Code != http.StatusForbidden || errCode(t, r) != "purged" {
				t.Fatalf("re-upload after purge = %d %s", r.Code, r.Body)
			}
		}
		if e.blobExists(up.ID) || countFiles(t, filepath.Join(e.root, "tmp")) != 0 {
			t.Fatal("a refused upload left bytes on disk")
		}
		if r := e.do(http.MethodGet, "/m/"+up.ID+".png", "", nil); !isPlaceholder(r) {
			t.Fatalf("purged URL = %d %v", r.Code, r.Header())
		}
	}
	refused()
	e.advance(1000 * day)
	e.sweep()
	e.restart()
	refused()
}

func TestPurgeForAWhile(t *testing.T) {
	e := newEnv(t, withAdmin(t))
	data := file(pngHead, 700, 14)
	up := e.upload(aliceTok, "", data, http.StatusCreated)
	if rec := e.purge(up.ID, "?reason=x&for=30d"); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}
	e.advance(29 * day)
	e.upload(aliceTok, "", data, http.StatusForbidden)
	e.advance(day)
	// The block has lapsed; the sha is still shown as removed until re-uploaded.
	if rec := e.do(http.MethodGet, "/m/"+up.ID+".png", "", nil); !isPlaceholder(rec) {
		t.Fatalf("after the block: %d", rec.Code)
	}
	e.upload(aliceTok, "", data, http.StatusCreated)
	e.restart()
	if rec := e.do(http.MethodGet, "/m/"+up.ID+".png", "", nil); !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatalf("re-upload after the block is not served: %d %v", rec.Code, rec.Header())
	}
}

func TestPurgeOfAShaNeverHeldBlocksItAndStays404(t *testing.T) {
	e := newEnv(t, withAdmin(t))
	data := file(pngHead, 700, 15)
	hash := sha(data)
	if rec := e.purge(hash, "?reason=known+bad"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"owners":[]`) {
		t.Fatalf("purge = %d %s", rec.Code, rec.Body)
	}
	e.upload(aliceTok, "", data, http.StatusForbidden)
	if rec := e.do(http.MethodGet, "/m/"+hash+".png", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("never-held sha = %d, want 404", rec.Code)
	}
}

func TestPurgeAfterDeleteKeepsThePlaceholder(t *testing.T) {
	e := newEnv(t, withAdmin(t))
	data := file(pngHead, 700, 16)
	up := e.upload(aliceTok, "", data, http.StatusCreated)
	e.do(http.MethodDelete, "/v1/uploads/"+up.ID, aliceTok, nil)
	e.purge(up.ID, "?reason=x")
	if rec := e.do(http.MethodGet, "/m/"+up.ID+".png", "", nil); !isPlaceholder(rec) {
		t.Fatalf("purged after delete = %d", rec.Code)
	}
	e.upload(aliceTok, "", data, http.StatusForbidden)
}

func TestAdminGate(t *testing.T) {
	e := newEnv(t, withAdmin(t))
	data := file(pngHead, 700, 17)
	up := e.upload(aliceTok, "", data, http.StatusCreated)
	target := "/v1/admin/purge/" + up.ID + "?reason=x"
	for _, tc := range []struct {
		name, token, remote string
		hdr                 []string
		want                int
	}{
		{"an upload token", aliceTok, "127.0.0.1:1", nil, 401},
		{"no token", "", "127.0.0.1:1", nil, 401},
		{"off loopback", adminTok, "192.0.2.1:1", nil, 403},
		{"a container bridge", adminTok, "172.18.0.1:1", nil, 403},
		{"proxied", adminTok, "127.0.0.1:1", []string{"X-Forwarded-For", "203.0.113.9"}, 403},
		{"through cloudflare", adminTok, "[::1]:1", []string{"Cf-Connecting-Ip", "203.0.113.9"}, 403},
	} {
		if rec := e.adminDo(http.MethodPost, target, tc.token, tc.remote, tc.hdr...); rec.Code != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, rec.Code, tc.want)
		}
		for _, p := range []string{"/v1/admin/expire?ttl=1h&token=alice&apply=true"} {
			if rec := e.adminDo(http.MethodPost, p, tc.token, tc.remote, tc.hdr...); rec.Code != tc.want {
				t.Errorf("%s on expire: %d, want %d", tc.name, rec.Code, tc.want)
			}
		}
	}
	for _, q := range []string{"", "?reason=", "?reason=a%0Ab", "?reason=" + strings.Repeat("a", 201), "?reason=x&for=soon"} {
		if rec := e.purge(up.ID, q); rec.Code != http.StatusBadRequest {
			t.Errorf("purge%s = %d, want 400", q, rec.Code)
		}
	}
	if !e.blobExists(up.ID) {
		t.Fatal("a refused request removed the blob")
	}
	if rec := e.adminDo(http.MethodPost, target, adminTok, "[::1]:1"); rec.Code != http.StatusOK {
		t.Fatalf("loopback v6 = %d %s", rec.Code, rec.Body)
	}
}

func TestNoAdminTokenMeansNoAdminRoutes(t *testing.T) {
	e := newEnv(t)
	up := e.upload(aliceTok, "", file(pngHead, 700, 18), http.StatusCreated)
	for _, p := range []string{"/v1/admin/purge/" + up.ID + "?reason=x", "/v1/admin/expire?ttl=1h&token=alice&apply=true"} {
		for _, tok := range []string{"", aliceTok, adminTok} {
			if rec := e.adminDo(http.MethodPost, p, tok, "127.0.0.1:1"); rec.Code != http.StatusNotFound {
				t.Errorf("POST %s = %d, want 404", p, rec.Code)
			}
		}
	}
	if !e.blobExists(up.ID) {
		t.Fatal("blob gone")
	}
}

// snapshot is every file under root with its bytes and modification time.
func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		b, err := io.ReadAll(f)
		out[p] = info.ModTime().String() + " " + string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (e *env) bulk(query string) (bulkResponse, int) {
	e.t.Helper()
	rec := e.adminDo(http.MethodPost, "/v1/admin/expire"+query, adminTok, "127.0.0.1:1")
	var r bulkResponse
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
			e.t.Fatal(err)
		}
	}
	return r, rec.Code
}

func TestBulkExpire(t *testing.T) {
	e := newEnv(t, withAdmin(t))
	only := e.upload(aliceTok, "", file(pngHead, 700, 20), http.StatusCreated)
	dated := e.upload(aliceTok, "?ttl=5d", file(pngHead, 800, 21), http.StatusCreated)
	shared := file(pngHead, 900, 22)
	both := e.upload(aliceTok, "", shared, http.StatusCreated)
	e.upload(bobTok, "", shared, http.StatusCreated)
	bobs := e.upload(bobTok, "", file(pngHead, 1000, 23), http.StatusCreated)

	want := map[string]tallyView{
		"alice": {Permanent: 2, Bytes: 1600, Shared: 1, Expiring: 1},
	}
	before := snapshot(t, e.root)
	dry, code := e.bulk("?ttl=90d&token=alice")
	if code != http.StatusOK || dry.Applied || !reflect.DeepEqual(dry.Tokens, want) {
		t.Fatalf("dry run = %d %+v", code, dry)
	}
	all, _ := e.bulk("?ttl=90d")
	if got := all.Tokens["bob"]; got != (tallyView{Permanent: 2, Bytes: 1900}) {
		t.Fatalf("dry run over every token: bob = %+v", got)
	}
	if off, _ := e.bulk("?ttl=90d&token=alice&apply=false"); off.Applied {
		t.Fatal("apply=false applied")
	}
	if typo, _ := e.bulk("?ttl=90d&token=alcie"); typo.Tokens["alcie"] != (tallyView{}) || len(typo.Tokens) != 1 {
		t.Fatalf("misspelt token = %+v", typo.Tokens)
	}
	for _, bad := range []string{"", "?ttl=never", "?ttl=90d&apply=true", "?ttl=90d&token=alice&apply=yes"} {
		if _, code := e.bulk(bad); code != http.StatusBadRequest {
			t.Errorf("bulk%s = %d, want 400", bad, code)
		}
	}
	if after := snapshot(t, e.root); !reflect.DeepEqual(before, after) {
		t.Fatalf("a dry run or a refusal changed the data dir")
	}
	for _, r := range e.index.Owned("alice", e.now()) {
		if r.SHA256 != dated.ID && r.ExpiryOf("alice") != nil {
			t.Fatal("a dry run changed memory")
		}
	}

	done, code := e.bulk("?ttl=90d&token=alice&apply=true")
	if code != http.StatusOK || !done.Applied || !reflect.DeepEqual(done.Tokens, want) {
		t.Fatalf("apply = %d %+v", code, done)
	}
	e.restart()
	expiry := func(token, id string) *time.Time {
		rec := e.do(http.MethodGet, "/v1/uploads/"+id, token, nil)
		var r uploadResp
		if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil || rec.Code != 200 {
			t.Fatal(rec.Body)
		}
		return r.ExpiresAt
	}
	at := e.now().Add(90 * day)
	if got := expiry(aliceTok, only.ID); got == nil || !got.Equal(at) {
		t.Fatalf("alice's permanent upload expires %v, want %v", got, at)
	}
	if got := expiry(aliceTok, dated.ID); !got.Equal(*dated.ExpiresAt) {
		t.Fatalf("an upload that already had an expiry moved: %v", got)
	}
	if expiry(bobTok, both.ID) != nil || expiry(bobTok, bobs.ID) != nil {
		t.Fatal("bob was not selected and changed")
	}
	if again, _ := e.bulk("?ttl=1h&token=alice&apply=true"); again.Tokens["alice"].Permanent != 0 {
		t.Fatalf("a second run changed %+v", again.Tokens)
	}
	e.advance(90 * day)
	if rec := e.do(http.MethodGet, "/m/"+only.ID+".png", "", nil); !isPlaceholder(rec) {
		t.Fatal("bulk-expired upload still served")
	}
	if rec := e.do(http.MethodGet, "/m/"+both.ID+".png", "", nil); !bytes.Equal(rec.Body.Bytes(), shared) {
		t.Fatal("bob's shared upload went with alice's")
	}
}

func multipartBody(t *testing.T, data []byte, ttl string) (io.Reader, string) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "shot.png")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(data)
	_ = mw.WriteField("ttl", ttl)
	_ = mw.Close()
	return &body, mw.FormDataContentType()
}

// removedOnOpen deletes the upload between the handler's record lookup and
// its blob open.
type removedOnOpen struct {
	blob.Store
	remove func()
}

func (s removedOnOpen) Open(ctx context.Context, hash string) (io.ReadSeekCloser, int64, error) {
	s.remove()
	return s.Store.Open(ctx, hash)
}

func TestRemovalBetweenLookupAndOpen(t *testing.T) {
	for _, tc := range []struct{ name, path, token string }{
		{"public gets the placeholder", "/m/", ""},
		{"the bearer read stays 404", "/v1/blobs/", aliceTok},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			up := e.upload(aliceTok, "", file(pngHead, 700, 30), http.StatusCreated)
			e.restart(func(d *Deps) {
				ix, blobs := d.Index, d.Blobs
				d.Blobs = removedOnOpen{blobs, func() {
					_, _ = ix.Disown(up.ID, "alice", e.now(), func() error { return blobs.Delete(context.Background(), up.ID) })
				}}
			})
			rec := e.do(http.MethodGet, tc.path+up.ID, tc.token, nil)
			if tc.token == "" && !isPlaceholder(rec) || tc.token != "" && rec.Code != http.StatusNotFound {
				t.Fatalf("GET %s = %d %v", tc.path, rec.Code, rec.Header())
			}
		})
	}
}
