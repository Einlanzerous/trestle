package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Einlanzerous/trestle/internal/blob"
	"github.com/Einlanzerous/trestle/internal/config"
)

// The subcommands that talk to a running serve. Errors quote the server's
// error body, never a token.

// client is where a command sends its requests and as whom.
type client struct {
	cmd   string // the subcommand, which errors are prefixed with
	base  string
	token string
}

// ownerClient is for the commands that act on the caller's own uploads.
func ownerClient(cmd string) (client, error) {
	c := client{cmd: cmd, base: strings.TrimRight(strings.TrimSpace(os.Getenv("TRESTLE_URL")), "/")}
	if c.base == "" {
		return c, fmt.Errorf("%s: TRESTLE_URL is required (e.g. http://127.0.0.1:4014)", cmd)
	}
	if c.token = strings.TrimSpace(os.Getenv("TRESTLE_TOKEN")); c.token == "" {
		return c, fmt.Errorf("%s: TRESTLE_TOKEN is required", cmd)
	}
	return c, nil
}

// adminClient defaults the URL to this host's loopback, the only place the
// admin routes answer, so `docker exec` needs only the token.
func adminClient(cmd string) (client, error) {
	c := client{cmd: cmd, base: strings.TrimRight(strings.TrimSpace(os.Getenv("TRESTLE_URL")), "/")}
	if c.base == "" {
		port := strings.TrimSpace(os.Getenv("TRESTLE_PORT"))
		if port == "" {
			port = fmt.Sprint(config.DefaultPort)
		}
		c.base = "http://127.0.0.1:" + port
	}
	if c.token = strings.TrimSpace(os.Getenv("TRESTLE_ADMIN_TOKEN")); c.token == "" {
		return c, fmt.Errorf("%s: TRESTLE_ADMIN_TOKEN is required", cmd)
	}
	return c, nil
}

// send makes the request and returns the response's headers and body when the
// status is want.
func (c client) send(ctx context.Context, h *http.Client, method, path string, query url.Values, body io.Reader, size int64, want int) (http.Header, []byte, error) {
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: TRESTLE_URL: %w", c.cmd, err)
	}
	if body != nil {
		req.ContentLength = size
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := h.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", c.cmd, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", c.cmd, err)
	}
	if resp.StatusCode != want {
		var e struct{ Error, Message string }
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return nil, nil, &apiError{cmd: c.cmd, status: resp.StatusCode, code: e.Error, message: e.Message}
		}
		return nil, nil, &apiError{cmd: c.cmd, status: resp.StatusCode}
	}
	return resp.Header, b, nil
}

type apiError struct {
	cmd           string
	status        int
	code, message string
}

func (e *apiError) Error() string {
	if e.code == "" {
		return fmt.Sprintf("%s: unexpected status %d %s", e.cmd, e.status, http.StatusText(e.status))
	}
	return fmt.Sprintf("%s: %d %s: %s", e.cmd, e.status, e.code, e.message)
}

// parseArgs parses flags wherever they sit: flag stops at the first
// positional, and `upload shot.png --ttl 30d` is the natural order.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var out []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return out, nil
		}
		out = append(out, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// targetHash is the sha256 a command was pointed at: the hash itself, or a
// /m/ URL as pasted into a PR. Only the hash is used; requests go to
// TRESTLE_URL whatever host the URL names.
func targetHash(s string) (string, error) {
	if blob.ValidHash(s) {
		return s, nil
	}
	if u, err := url.Parse(s); err == nil {
		if file, ok := strings.CutPrefix(u.Path, "/m/"); ok {
			hash, _, _ := strings.Cut(file, ".")
			if blob.ValidHash(hash) {
				return hash, nil
			}
		}
	}
	return "", fmt.Errorf("%q is neither a sha256 nor a /m/ URL", s)
}

type uploaded struct {
	// Printed is the public URL, or, from a private instance whose url is
	// null, the sha256: the handle the caller reads the blob back by.
	Printed       string
	SHA256        string
	ExpiresAt     *time.Time
	BlobExpiresAt *time.Time
}

func when(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}

// runUpload prints the URL on stdout and nothing else, so `url=$(…)` keeps
// working; the id and the expiry go to stderr.
func runUpload(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	lifetime := fs.String("ttl", "", "expire after this long: a Go duration, Nd days or never (default: the token's, if it has one)")
	files, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(files) != 1 {
		return errors.New("upload: expected exactly one file")
	}
	c, err := ownerClient("upload")
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	u, err := upload(ctx, http.DefaultClient, c.base, c.token, files[0], *lifetime)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(stdout, u.Printed); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stderr, "trestle: id %s, expires %s\n", u.SHA256, when(u.ExpiresAt))
	return nil
}

// upload POSTs the file's raw bytes.
func upload(ctx context.Context, h *http.Client, base, token, path, lifetime string) (uploaded, error) {
	var none uploaded
	f, err := os.Open(path)
	if err != nil {
		return none, fmt.Errorf("upload: %w", err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return none, fmt.Errorf("upload: %w", err)
	}
	q := url.Values{}
	if lifetime != "" {
		q.Set("ttl", lifetime)
	}
	c := client{cmd: "upload", base: base, token: token}
	_, body, err := c.send(ctx, h, http.MethodPost, "/v1/uploads", q, f, st.Size(), http.StatusCreated)
	if err != nil {
		return none, err
	}
	var ok struct {
		URL           *string    `json:"url"`
		SHA256        string     `json:"sha256"`
		ExpiresAt     *time.Time `json:"expires_at"`
		BlobExpiresAt *time.Time `json:"blob_expires_at"`
	}
	if err := json.Unmarshal(body, &ok); err != nil {
		return none, errors.New("upload: response carried no url")
	}
	u := uploaded{SHA256: ok.SHA256, ExpiresAt: ok.ExpiresAt, BlobExpiresAt: ok.BlobExpiresAt}
	switch {
	case ok.URL == nil:
		if !blob.ValidHash(ok.SHA256) {
			return none, errors.New("upload: response carried neither a url nor a sha256")
		}
		u.Printed = ok.SHA256
	case *ok.URL == "":
		return none, errors.New("upload: response carried no url")
	default:
		u.Printed = *ok.URL
	}
	return u, nil
}

func runDelete(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("delete: expected one <url|sha256>")
	}
	hash, err := targetHash(args[0])
	if err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	c, err := ownerClient("delete")
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	hdr, _, err := c.send(ctx, http.DefaultClient, http.MethodDelete, "/v1/uploads/"+hash, nil, nil, 0, http.StatusNoContent)
	if err != nil {
		return err
	}
	// A server from before this header answers 204 alone, and may still be
	// serving the bytes for another token.
	msg := "your claim is gone; the server did not say whether the bytes are still served"
	switch hdr.Get("Trestle-Blob") {
	case "removed":
		msg = "removed; no token holds these bytes now"
	case "kept":
		msg = "your claim is gone, but another token holds these bytes, so they are still served"
	}
	_, err = fmt.Fprintf(stdout, "%s: %s\n", hash, msg)
	return err
}

func runExpire(args []string, stdout io.Writer) error {
	if len(args) != 2 {
		return errors.New("expire: expected <url|sha256> <ttl|never>")
	}
	hash, err := targetHash(args[0])
	if err != nil {
		return fmt.Errorf("expire: %w", err)
	}
	c, err := ownerClient("expire")
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	_, body, err := c.send(ctx, http.DefaultClient, http.MethodPatch, "/v1/uploads/"+hash, url.Values{"ttl": {args[1]}}, nil, 0, http.StatusOK)
	if err != nil {
		return err
	}
	var v struct {
		ExpiresAt     *time.Time `json:"expires_at"`
		BlobExpiresAt *time.Time `json:"blob_expires_at"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return fmt.Errorf("expire: %w", err)
	}
	msg := "expires " + when(v.ExpiresAt)
	if when(v.ExpiresAt) != when(v.BlobExpiresAt) {
		msg += "; another token holds these bytes, so they are served until " + when(v.BlobExpiresAt)
	}
	_, err = fmt.Fprintf(stdout, "%s: %s\n", hash, msg)
	return err
}

// hintAdmin explains the 404 a server with no admin token answers.
func hintAdmin(err error) error {
	var e *apiError
	if errors.As(err, &e) && e.status == http.StatusNotFound && e.code == "" {
		return fmt.Errorf("%w (the server has no TRESTLE_ADMIN_TOKENS, so it has no admin routes)", err)
	}
	return err
}

func runPurge(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("purge", flag.ContinueOnError)
	reason := fs.String("reason", "", "why, for the audit line (required)")
	block := fs.String("for", "", "refuse re-upload for this long (default: for good)")
	targets, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(targets) != 1 || strings.TrimSpace(*reason) == "" {
		return errors.New("purge: expected one <url|sha256> and --reason")
	}
	hash, err := targetHash(targets[0])
	if err != nil {
		return fmt.Errorf("purge: %w", err)
	}
	c, err := adminClient("purge")
	if err != nil {
		return err
	}
	q := url.Values{"reason": {*reason}}
	if *block != "" {
		q.Set("for", *block)
	}
	ctx, stop := signalContext()
	defer stop()
	_, body, err := c.send(ctx, http.DefaultClient, http.MethodPost, "/v1/admin/purge/"+hash, q, nil, 0, http.StatusOK)
	if err != nil {
		return hintAdmin(err)
	}
	var v struct {
		Owners       []string   `json:"owners"`
		BlockedUntil *time.Time `json:"blocked_until"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return fmt.Errorf("purge: %w", err)
	}
	owners := strings.Join(v.Owners, ", ")
	if owners == "" {
		owners = "nobody"
	}
	until := "for good"
	if v.BlockedUntil != nil {
		until = "until " + when(v.BlockedUntil)
	}
	_, err = fmt.Fprintf(stdout, "%s: purged (held by %s); re-upload refused %s\n", hash, owners, until)
	return err
}

type tokenNames []string

func (t *tokenNames) String() string     { return strings.Join(*t, ",") }
func (t *tokenNames) Set(v string) error { *t = append(*t, v); return nil }

// runBulkExpire is a dry run unless --apply says otherwise.
func runBulkExpire(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("bulk-expire", flag.ContinueOnError)
	var names tokenNames
	fs.Var(&names, "token", "a token whose permanent uploads to expire; repeatable (a dry run without it counts every token)")
	apply := fs.Bool("apply", false, "make the change; without it nothing is written")
	ttls, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(ttls) != 1 {
		return errors.New("bulk-expire: expected one <ttl>")
	}
	if *apply && len(names) == 0 {
		return errors.New("bulk-expire: --apply needs at least one --token")
	}
	c, err := adminClient("bulk-expire")
	if err != nil {
		return err
	}
	q := url.Values{"ttl": {ttls[0]}, "token": names}
	if *apply {
		q.Set("apply", "true")
	}
	ctx, stop := signalContext()
	defer stop()
	_, body, err := c.send(ctx, http.DefaultClient, http.MethodPost, "/v1/admin/expire", q, nil, 0, http.StatusOK)
	if err != nil {
		return hintAdmin(err)
	}
	var v struct {
		Applied   bool      `json:"applied"`
		ExpiresAt time.Time `json:"expires_at"`
		Tokens    map[string]struct {
			Permanent int   `json:"permanent"`
			Bytes     int64 `json:"bytes"`
			Shared    int   `json:"shared"`
			Expiring  int   `json:"expiring"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return fmt.Errorf("bulk-expire: %w", err)
	}
	head, verb := "DRY RUN, nothing changed. --apply would give", "would get"
	if v.Applied {
		head, verb = "Applied:", "got"
	}
	if v.Applied {
		_, err = fmt.Fprintf(stdout, "%s permanent uploads now expire %s\n", head, when(&v.ExpiresAt))
	} else {
		_, err = fmt.Fprintf(stdout, "%s permanent uploads the expiry %s\n", head, when(&v.ExpiresAt))
	}
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(v.Tokens)) {
		t := v.Tokens[name]
		if _, err := fmt.Fprintf(stdout, "  %s: %d permanent (%d bytes) %s it, %d of them still served afterwards through another token; %d already expiring, left alone\n",
			name, t.Permanent, t.Bytes, verb, t.Shared, t.Expiring); err != nil {
			return err
		}
	}
	if len(v.Tokens) == 0 {
		_, err = fmt.Fprintln(stdout, "  no uploads")
	}
	return err
}
