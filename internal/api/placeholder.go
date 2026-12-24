package api

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/Einlanzerous/trestle/internal/index"
)

// placeholderPNG is what every removed image, video included, now shows. To
// change the picture, replace expired.png with another PNG and rebuild.
//
//go:embed expired.png
var placeholderPNG []byte

const (
	// headerRemoved marks the placeholder, so a program reading a URL can
	// tell it from the bytes it asked for: the status is 200 either way.
	headerRemoved = "Trestle-Removed"
	// headerBlob is DELETE's answer to "are the bytes gone?".
	headerBlob = "Trestle-Blob"
	// placeholderCache is short and not immutable: a removed sha can be
	// uploaded again, and the picture can be swapped.
	placeholderCache = "public, max-age=300"
)

// placeholderETag is taken from the picture, so a cache that revalidates an
// old one is not told it is still current after a swap.
var placeholderETag = etagOf(placeholderPNG)

func etagOf(b []byte) string {
	sum := sha256.Sum256(b)
	return `"removed-` + hex.EncodeToString(sum[:8]) + `"`
}

// servePlaceholder answers a removed sha's /m/ URL. The status is 200 because
// GitHub's image proxy shows a broken image for anything else, and the type is
// the picture's own, whatever extension the URL carries (invariant 2).
func (a *api) servePlaceholder(w http.ResponseWriter, r *http.Request, t index.Removal) {
	info(r).hash = t.SHA256
	info(r).removed = t.Reason

	h := w.Header()
	h.Set("Content-Type", "image/png")
	h.Set("Cache-Control", placeholderCache)
	h.Set("ETag", placeholderETag)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "cross-origin")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Expose-Headers", headerRemoved)
	h.Set("Content-Disposition", `inline; filename="removed.png"`)
	h.Set(headerRemoved, "true")
	// A range or a resume belongs to the bytes that were here; splicing part
	// of this picture onto them would help nobody.
	r.Header.Del("Range")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(placeholderPNG))
}
