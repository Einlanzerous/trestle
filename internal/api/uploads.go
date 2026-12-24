package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/Einlanzerous/trestle/internal/blob"
	"github.com/Einlanzerous/trestle/internal/index"
	"github.com/Einlanzerous/trestle/internal/sniff"
	"github.com/Einlanzerous/trestle/internal/ttl"
)

// errSecondFile refuses a multipart body with more than one file part:
// keeping the first and dropping the rest would answer 201 for bytes that
// were never stored.
var errSecondFile = errors.New("multipart body has more than one file part")

// multipartSlack is headroom over the largest cap for multipart framing and
// the ttl field, so a file exactly at the cap is not refused for its
// envelope.
const multipartSlack = 64 << 10

type uploadView struct {
	ID          string    `json:"id"`
	SHA256      string    `json:"sha256"`
	URL         *string   `json:"url"`
	Bytes       int64     `json:"bytes"`
	ContentType string    `json:"content_type"`
	CreatedAt   time.Time `json:"created_at"`
	// ExpiresAt is when the caller's own claim ends; BlobExpiresAt is when
	// the bytes and their URL go, later when another token holds them too.
	ExpiresAt     *time.Time `json:"expires_at"`
	BlobExpiresAt *time.Time `json:"blob_expires_at"`
}

type uploadResponse struct {
	uploadView
	Existed bool `json:"existed"`
}

// view deliberately omits owners: the API does not confirm who else uploaded
// the same bytes.
//
// url is null on a private instance: there is no /m/ to fetch from, and a
// string that looks like a URL would get pasted somewhere and 404.
func (a *api) view(r index.Record, owner string) uploadView {
	var u *string
	if !a.Private {
		s := a.PublicBaseURL + "/m/" + r.SHA256 + "." + r.Ext
		u = &s
	}
	return uploadView{
		ID:            r.SHA256,
		SHA256:        r.SHA256,
		URL:           u,
		Bytes:         r.Bytes,
		ContentType:   r.ContentType,
		CreatedAt:     r.CreatedAt,
		ExpiresAt:     r.ExpiryOf(owner),
		BlobExpiresAt: r.ExpiresAt,
	}
}

// upload is POST /v1/uploads: raw bytes, or multipart/form-data with a
// `file` part, and an optional ttl as a query parameter or form field.
//
// The body is never read whole. It is capped at the largest type cap while
// streaming, sniffed from its first 512 bytes (415 before a byte reaches
// disk), then capped at the sniffed type's own limit, hashed as it is
// written to a temp file, and committed only once the index accepts it.
func (a *api) upload(w http.ResponseWriter, r *http.Request) {
	owner := caller(r)
	lifetime := r.URL.Query().Get("ttl")
	if _, err := parseTTL(lifetime, time.Time{}); err != nil {
		writeError(w, http.StatusBadRequest, "bad_ttl", err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, a.Caps.Max()+multipartSlack)

	var src io.Reader = r.Body
	var mr *multipart.Reader
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == "multipart/form-data" {
		var err error
		if mr, err = r.MultipartReader(); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "malformed multipart body")
			return
		}
		part, formTTL, err := nextFilePart(mr)
		if err != nil {
			a.readFailed(w, err)
			return
		}
		if part == nil {
			writeError(w, http.StatusBadRequest, "bad_request", "multipart body has no file part")
			return
		}
		if formTTL != "" {
			lifetime = formTTL
		}
		src = part
	}

	head := make([]byte, sniff.HeadSize)
	n, err := io.ReadFull(src, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		a.readFailed(w, err)
		return
	}
	head = head[:n]
	if n == 0 {
		writeError(w, http.StatusBadRequest, "empty_body", "the upload has no bytes")
		return
	}
	typ, ok := a.Allowed.Detect(head)
	if !ok {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_type",
			fmt.Sprintf("detected %s; allowed: %s", typ.MIME, a.Allowed.Names()))
		return
	}

	limit := a.Caps.For(typ)
	body := http.MaxBytesReader(w, io.NopCloser(io.MultiReader(bytes.NewReader(head), src)), limit)
	bw, err := a.Blobs.NewWriter(r.Context())
	if err != nil {
		a.internal(w, "open temp blob", err)
		return
	}
	defer func() { _ = bw.Abort() }()

	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(bw, h), body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large",
				fmt.Sprintf("%s uploads are capped at %d bytes", typ.MIME, limit))
			return
		}
		a.readFailed(w, err)
		return
	}

	// A ttl field may follow the file part; it has to be read before the
	// upload is recorded.
	if mr != nil {
		formTTL, err := trailingTTL(mr)
		if errors.Is(err, errSecondFile) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if err != nil {
			a.readFailed(w, err)
			return
		}
		if formTTL != "" {
			lifetime = formTTL
		}
	}
	now := a.Now()
	expiresAt, err := a.uploadExpiry(owner, lifetime, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_ttl", err.Error())
		return
	}

	hash := hex.EncodeToString(h.Sum(nil))
	info(r).hash = hash
	quota := a.quotaFor(owner)
	rec, existed, err := a.Index.Add(index.Upload{
		SHA256:      hash,
		Bytes:       size,
		ContentType: typ.MIME,
		Ext:         typ.Ext,
		Owner:       owner,
		ExpiresAt:   expiresAt,
	}, quota, now, func() error { return bw.Commit(hash) })
	if errors.Is(err, index.ErrBlocked) {
		writeError(w, http.StatusForbidden, "purged",
			"an administrator purged these bytes; they may not be uploaded again")
		return
	}
	if errors.Is(err, index.ErrQuota) {
		writeError(w, http.StatusRequestEntityTooLarge, "quota_exceeded",
			fmt.Sprintf("this upload would take the token past its %d-byte quota", quota))
		return
	}
	if err != nil {
		a.internal(w, "record upload", err)
		return
	}
	info(r).owners = rec.Owners
	writeJSON(w, http.StatusCreated, uploadResponse{uploadView: a.view(rec, owner), Existed: existed})
}

// uploadExpiry is what an upload's ttl asks for. Only an upload that names
// none takes the token's default: an explicit ttl, `never` included,
// overrides it.
func (a *api) uploadExpiry(owner, lifetime string, now time.Time) (*time.Time, error) {
	if d, ok := a.DefaultTTLs[owner]; ok && lifetime == "" {
		t := now.Add(d).UTC()
		return &t, nil
	}
	return parseTTL(lifetime, now)
}

// nextFilePart advances to the `file` part, collecting a ttl field seen on
// the way. A nil part means the body ended without one.
func nextFilePart(mr *multipart.Reader) (*multipart.Part, string, error) {
	var ttl string
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return nil, ttl, nil
		}
		if err != nil {
			return nil, "", err
		}
		switch p.FormName() {
		case "file":
			return p, ttl, nil
		case "ttl":
			if ttl, err = readField(p); err != nil {
				return nil, "", err
			}
		}
	}
}

// trailingTTL reads the parts after the file for a ttl field.
func trailingTTL(mr *multipart.Reader) (string, error) {
	var ttl string
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return ttl, nil
		}
		if err != nil {
			return "", err
		}
		switch p.FormName() {
		case "file":
			return "", errSecondFile
		case "ttl":
			if ttl, err = readField(p); err != nil {
				return "", err
			}
		}
	}
}

func readField(p *multipart.Part) (string, error) {
	b, err := io.ReadAll(io.LimitReader(p, 64))
	return strings.TrimSpace(string(b)), err
}

// parseTTL turns a ttl into an absolute expiry. Empty and `never` are
// permanent (nil); a token's default is applied by uploadExpiry, not here.
func parseTTL(s string, now time.Time) (*time.Time, error) {
	if s == "" || s == ttl.Never {
		return nil, nil
	}
	d, err := ttl.Parse(s)
	if err != nil {
		return nil, err
	}
	t := now.Add(d).UTC()
	return &t, nil
}

func (a *api) readFailed(w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large",
			fmt.Sprintf("uploads are capped at %d bytes", a.Caps.Max()))
		return
	}
	a.Logger.Warn("upload read failed", "error", err)
	writeError(w, http.StatusBadRequest, "bad_request", "could not read the upload body")
}

func (a *api) internal(w http.ResponseWriter, what string, err error) {
	a.Logger.Error(what, "error", err)
	writeError(w, http.StatusInternalServerError, "internal", "internal error")
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	owner := caller(r)
	recs := a.Index.Owned(owner, a.Now())
	out := make([]uploadView, 0, len(recs))
	for _, rec := range recs {
		out = append(out, a.view(rec, owner))
	}
	writeJSON(w, http.StatusOK, map[string]any{"uploads": out})
}

// get and delete answer 404, not 403, for a record the caller does not own:
// /m/ already reveals existence by hash, but the API does not confirm who
// else uploaded what.
func (a *api) get(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, ok := a.Index.Get(id, a.Now())
	if !ok || !rec.Owns(caller(r)) {
		writeError(w, http.StatusNotFound, "not_found", "no such upload")
		return
	}
	info(r).hash = id
	writeJSON(w, http.StatusOK, a.view(rec, caller(r)))
}

// setExpiry is PATCH /v1/uploads/{id}?ttl=30d|never: the caller's own expiry,
// earlier or later than before. No other owner's moves.
func (a *api) setExpiry(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	lifetime := r.URL.Query().Get("ttl")
	if lifetime == "" {
		writeError(w, http.StatusBadRequest, "bad_ttl", "ttl is required: a Go duration, an Nd day count or `never`")
		return
	}
	now := a.Now()
	expiresAt, err := parseTTL(lifetime, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_ttl", err.Error())
		return
	}
	rec, err := a.Index.SetExpiry(id, caller(r), expiresAt, now)
	if errors.Is(err, index.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "no such upload")
		return
	}
	if err != nil {
		a.internal(w, "set expiry", err)
		return
	}
	ri := info(r)
	ri.hash, ri.owners = id, rec.Owners
	writeJSON(w, http.StatusOK, a.view(rec, caller(r)))
}

func (a *api) delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !blob.ValidHash(id) {
		writeError(w, http.StatusNotFound, "not_found", "no such upload")
		return
	}
	removed, err := a.Index.Disown(id, caller(r), a.Now(), func() error {
		return a.Blobs.Delete(r.Context(), id)
	})
	if errors.Is(err, index.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "no such upload")
		return
	}
	if err != nil {
		a.internal(w, "delete upload", err)
		return
	}
	info(r).hash = id
	// Whether the bytes went or another token still holds them: the URL keeps
	// serving in the second case, which a 204 alone would hide.
	if removed {
		w.Header().Set(headerBlob, "removed")
	} else {
		w.Header().Set(headerBlob, "kept")
	}
	w.WriteHeader(http.StatusNoContent)
}
