# Delete, expire, purge and the "image expired" placeholder

**Ticket:** SERV-258. Amends the design of record
([`serv-134-trestle-v1.md`](serv-134-trestle-v1.md)).

## The problem

Uploads could be given a TTL and dropped by `DELETE`, but nobody kept the id,
nothing expired on its own, one owner could not take down shared bytes, and a
removed image showed as broken in every old PR.

## Ownership and expiry

Each owner now has its **own** expiry. The record's `expires_at` is the latest
of them, so the blob and its URL live as long as the longest-lived owner.

- An **upload** only extends: it can push the caller's expiry out or make it
  permanent, never bring it in. This matters between runs of one consumer as
  much as between consumers: every agent on the box shares one token, and a
  later `--ttl 1h` upload of the same screenshot must not cut short a URL an
  earlier run posted.
- **`expire`** (`PATCH /v1/uploads/{id}?ttl=`) sets the caller's own expiry,
  earlier or later. It never touches another owner's.
- **`delete`** drops the caller's claim. `DELETE` answers `Trestle-Blob:
  removed` or `kept`, so the CLI can say whether the URL still serves.
- An owner whose expiry has passed, while another keeps the blob, is treated
  as not owning it: not listed, not readable, not counted against its quota.

In the API, `expires_at` is now the caller's own claim and `blob_expires_at`
is the URL's. With one owner they are equal.

On disk, `owner_expires_at` (name → time or null) is written only when owners
differ. A record without it means every owner has `expires_at`, which is what
every record written before this means, so old records load unchanged and are
not rewritten.

## Default TTL

`TRESTLE_DEFAULT_TTL_BY_TOKEN=name=ttl,…`. An upload from a listed token that
names no `ttl` gets that one; `--ttl` overrides it, and `--ttl never` keeps the
upload. A token not listed uploads permanently. There is deliberately no
instance-wide default: a private instance holding a photo library must not
acquire one by accident.

The ticket suggested putting it inside `TRESTLE_TOKENS`. It is a variable of
its own instead, shaped like `TRESTLE_QUOTA_BYTES_BY_TOKEN`: `TRESTLE_TOKENS`
is a vault secret and a retention policy should be readable in compose, and a
release that does not know the variable ignores it, where a new
`TRESTLE_TOKENS` syntax would refuse to boot on rollback.

## Removal records

`<data>/removed/<sha256>.json` holds what is left of a removed sha: the
extension it was served under, the reason (`expired`, `deleted`, `purged`),
when, and for a purge who, why, whose and until when. Never content. They are
kept for good (a few hundred bytes each).

They are written **before** anything is removed: removal record (file and
`removed/` fsynced), then the index record's unlink and `index/` fsync, then
the blob. So a crash never forgets that a sha was removed. When a crash (or a
rollback) leaves both a removal record and an index record:

- a **purge** wins over any index record created before its block ends;
- otherwise a **live index record wins**. A delete interrupted there was never
  answered 204, and an upload removes the removal record only after its own
  record is durable.

A sweep does this in batches of 100 and lets the index lock go between them,
since each removal record costs an fsync and every read waits on that lock.
A full disk stops removals altogether: see `deploy/README.md`.

Boot reconcile deletes a blob that has a removal record and no index record,
and leaves it out of the "index is missing" guard: a sweep interrupted across
many expiries would otherwise refuse the boot.

Removals from before this release left no trace, so those URLs stay 404.

## The placeholder

`internal/api/expired.png`, one file, embedded at build. Replace it with
another PNG to change the picture.

`/m/` answers a removed sha, when the extension matches or is absent, with:

- **200**, because GitHub's image proxy shows a broken image for a 404 or 410;
- `Content-Type: image/png` whatever the URL ends in (`.svg`, `.mp4`). The type
  stays honest (invariant 2) and nothing of an SVG or a video is served
  (invariant 4). A linked video shows the picture in the browser; a `<video>`
  element would not play it;
- `Cache-Control: public, max-age=300`, not immutable, since the same bytes can
  be uploaded again;
- `Trestle-Removed: true` (CORS-exposed), so code can tell it from the image
  it asked for. The reason is in the log line, not the header;
- an `ETag` of its own, taken from the picture's bytes so a swap is seen, no
  `Last-Modified`, and ranges ignored, so a client holding the old bytes gets
  the whole picture.

A sha never held is 404. A wrong extension is 404. `GET /v1/blobs/{sha256}`
stays 404 for removed bytes, and a private instance has no `/m/`: an
authenticated read never returns a picture as if it were the data.

## Cached copies

Removal stops the origin at once. It cannot reach copies already cached:

| served as | cached for up to |
|---|---|
| permanent upload | a year (`max-age=31536000, immutable`) |
| upload with an expiry | the time that was left |
| placeholder | five minutes |

Those caches are Cloudflare's edge, GitHub's camo and browsers. For a takedown
that matters, also purge the URL in Cloudflare and send `curl -X PURGE` to the
camo URL the PR shows. A browser's copy cannot be recalled. A default TTL
bounds how long a forgotten screenshot can linger; shortening the permanent
`max-age` was not done here.

## Purge and bulk expiry

Both are admin routes, mounted only when `TRESTLE_ADMIN_TOKENS` is set, and
answer only a **loopback** peer with no proxy headers. Under Docker a published
port does not arrive as loopback, so they are run with `docker exec`, which
also keeps them out of reach of anything routed through Traefik. An admin hash
equal to an upload token's refuses the boot.

`purge` removes every claim and the blob, and refuses re-upload (403
`purged`), for good unless `--for` names a time. A sha never held can be
blocked too. It logs one audit line (`purged`, sha, reason, admin, owners); the
removal record keeps the same.

`bulk-expire` gives the named tokens' **permanent** uploads an expiry counted
from now, and leaves uploads that already have one. It is a dry run unless
`--apply`, and `--apply` needs `--token`. It holds the index lock while it
writes. It cannot know where a URL was pasted: a README image goes with the
rest unless it is given `trestle expire <url> never` before the date.

## Rolling back

A release from before this ignores `removed/` and `owner_expires_at`:

- removed URLs answer 404 again, not the placeholder;
- **a purge is not enforced**: the bytes can be uploaded again and are served.
  Rolling forward again, the purge wins: the placeholder returns and the sweep
  deletes the re-uploaded record and blob;
- it reads `expires_at` as every owner's expiry, so nothing dies early. A
  record it rewrites loses the per-owner times, which only lengthens claims;
- no default TTL, no admin routes.

## Not done

- No undelete, by decision.
- No upload limits.
- Version-aware expiry is SERV-496. It can add fields to the record beside
  `owner_expires_at`.
