# Deploying Trestle

The compose blocks and routers live in `construct-server` (`trestle`, public,
and `trestle-genzo`, private). Both run one image under one `TRESTLE_TAG`, so a
promote or rollback moves both. This file is what a block has to decide; the
[README](../README.md#configuration-env-only) lists every variable.

- **Default TTL** (`TRESTLE_DEFAULT_TTL_BY_TOKEN`): for tokens that upload PR
  screenshots only. Never on `trestle-genzo`, or on any token whose uploads are
  an app's data.
- **Admin token** (`TRESTLE_ADMIN_TOKENS`): a hash line of its own, from the
  vault; `trestle token mint --name ops`. Leave unset for no admin routes.
  `purge` and `bulk-expire` answer on the container's loopback, so they are run
  with `docker exec`.
- **Routers**: `/v1/admin/*` must never be routed. It refuses anything that is
  not loopback regardless.
- **Full disk**: every removal writes its removal record before it unlinks
  anything, so with no space left `delete`, `purge` and the sweep all fail and
  free nothing, and a purge that failed is not enforced. Make room elsewhere on
  the filesystem (a removal needs a few hundred bytes), then run them again.
- **Data**: `removed/` is part of the data dir and of its backup. Losing it
  turns placeholders back into 404s and lifts every purge.
- **Rollback** to a release before SERV-258 stops enforcing purges and serves
  404 for removed URLs. See the
  [decision record](../docs/decisions/serv-258-delete-expire-placeholder.md#rolling-back).
