# TODO — cairn (server)

## Next

- [x] **Fixed 2026-11-23** (`_reap_detached` writes the host state file on success; test added). Bug: a removable drive can forget its last sync, so its plug-me-in reminder never
      starts.** A cairn sync writes `.cairn-lastbackup` on the drive and posts per-dataset stamps to the API
      (`removable_links`, the scorecard), but the card's date when unplugged comes only from the host file
      `~/.local/state/cairn/removable-<name>.json`, written by a collection cycle that sees the drive still
      mounted (`_removable_last_backup`, every 15 min). Unplug within ~15 min of the sync finishing and the
      card says "detached · never backed up by cairn" with no 45-day nudge. Fix: `_reap_detached` (agent.py)
      writes the state file on success; and/or the card falls back to the newest `removable_links` stamp.

- [x] **applog adopted** 2026-10-19 (0.47.0, live; demo too): `phase1/activity.py` declarations, ASGI middleware,
      `--no-access-log`, `/log` page + `GET /api/v1/backup/log` (admin), `POST /api/v1/backup/events` (any role),
      jobs for heartbeat/digest/db-backup/seed-tokens, json-file log rotation in cairn-deploy/cairn-demo.
      Token `last_used_ts` is stamped on an untraced connection (else every poll is a "change").
- Done 2026-10-18 (0.46.1): share-link tokens moved to `/login#token=`; legacy `?token=` redacted in the access
  log (applog BUGS.md row 1). `share-ro` and `share-ro-2026-10-08` (written to the journal and NPM logs
  before the fix) were revoked 2026-10-19; mint a fresh share token for anyone who used them.
