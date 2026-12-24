package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Einlanzerous/trestle/internal/blob"
	"github.com/Einlanzerous/trestle/internal/ttl"
)

// maxNote bounds a purge's reason, which is kept and logged.
const maxNote = 200

// admin gates the routes that reach past one token's own uploads: the request
// must come from this host's loopback, unproxied, with an admin token. In a
// container that means `docker exec`; a published port does not arrive as
// loopback, and nor does anything through Traefik.
func (a *api) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !fromLoopback(r) {
			writeError(w, http.StatusForbidden, "loopback_only", "admin routes answer on loopback only")
			return
		}
		name := matchToken(a.Admins, r.Header.Get("Authorization"))
		if name == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="trestle-admin"`)
			writeError(w, http.StatusUnauthorized, "unauthorized", "a valid admin token is required")
			return
		}
		info(r).token = name
		next(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, name)))
	}
}

func fromLoopback(r *http.Request) bool {
	// A proxy on this host would arrive from loopback carrying someone else.
	for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Real-Ip", "Cf-Connecting-Ip"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type purgeResponse struct {
	SHA256       string     `json:"sha256"`
	Owners       []string   `json:"owners"`
	BlockedUntil *time.Time `json:"blocked_until"`
}

// purge is POST /v1/admin/purge/{sha256}?reason=…[&for=30d]: every owner's
// claim and the blob, now, and no re-upload until `for` has passed (never
// without it). A sha not held can be blocked too.
func (a *api) purge(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("sha256")
	if !blob.ValidHash(hash) {
		writeError(w, http.StatusBadRequest, "bad_request", "not a sha256")
		return
	}
	q := r.URL.Query()
	note := strings.TrimSpace(q.Get("reason"))
	if note == "" || len(note) > maxNote || strings.ContainsFunc(note, unicode.IsControl) {
		writeError(w, http.StatusBadRequest, "bad_reason", "reason is required: one line of at most 200 bytes")
		return
	}
	now := a.Now()
	var until *time.Time
	if s := q.Get("for"); s != "" && s != "ever" {
		d, err := ttl.Parse(s)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_ttl", err.Error())
			return
		}
		t := now.Add(d).UTC()
		until = &t
	}
	// Past this point the request's cancellation must not stop the blob
	// going.
	ctx := context.WithoutCancel(r.Context())
	t, err := a.Index.Purge(hash, caller(r), note, until, now, func() error { return a.Blobs.Delete(ctx, hash) })
	if err != nil {
		a.internal(w, "purge", err)
		return
	}
	// The audit line: the sha and the reason, never the content.
	a.Logger.Info("purged", "sha256", hash, "reason", note, "admin", t.By, "owners", t.Owners, "blocked_until", t.BlockedUntil)
	info(r).hash = hash
	owners := t.Owners
	if owners == nil {
		owners = []string{}
	}
	writeJSON(w, http.StatusOK, purgeResponse{SHA256: hash, Owners: owners, BlockedUntil: t.BlockedUntil})
}

type tallyView struct {
	Permanent int   `json:"permanent"`
	Bytes     int64 `json:"bytes"`
	Shared    int   `json:"shared"`
	Expiring  int   `json:"expiring"`
}

type bulkResponse struct {
	Applied   bool                 `json:"applied"`
	ExpiresAt time.Time            `json:"expires_at"`
	Tokens    map[string]tallyView `json:"tokens"`
}

// bulkExpire is POST /v1/admin/expire?ttl=90d[&token=name…][&apply=true]:
// give the named tokens' permanent uploads an expiry, counted from now.
// Without apply=true it changes nothing and reports the counts.
func (a *api) bulkExpire(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d, err := ttl.Parse(q.Get("ttl"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_ttl", err.Error())
		return
	}
	apply := false
	if v := q.Get("apply"); v != "" {
		if apply, err = strconv.ParseBool(v); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "apply is not true or false")
			return
		}
	}
	names := map[string]bool{}
	for _, n := range q["token"] {
		names[n] = true
	}
	// An apply names its tokens: "everything" is never the default for a
	// change that ends in a delete. A dry run may name none and count all.
	if apply && len(names) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "apply needs at least one token name")
		return
	}
	now := a.Now()
	exp := now.Add(d).UTC().Truncate(time.Second)
	found, err := a.Index.ExpirePermanent(func(owner string) bool { return len(names) == 0 || names[owner] }, exp, apply, now)
	if err != nil {
		a.internal(w, "bulk expire", errors.Join(err, errors.New("some uploads may have been changed; run it again")))
		return
	}
	out := bulkResponse{Applied: apply, ExpiresAt: exp, Tokens: map[string]tallyView{}}
	// A token asked for and found holding nothing is reported as zeroes, so
	// a misspelt name shows.
	for n := range names {
		out.Tokens[n] = tallyView{}
	}
	for n, t := range found {
		out.Tokens[n] = tallyView(t)
	}
	if apply {
		a.Logger.Info("bulk expiry applied", "admin", caller(r), "expires_at", exp, "tokens", out.Tokens)
	}
	writeJSON(w, http.StatusOK, out)
}
