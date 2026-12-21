# Updating

Nessus Report Generator is published as a Docker image at `ghcr.io/angganovryanputra/nessus-report`. An update pulls a newer image and restarts the container. `./data` and `.env` are mounted from the host, so both are kept.

## What is kept

| Kept across updates | Where |
| --- | --- |
| Database, branding assets, generated output, backups | `./data` |
| Configuration and secrets (`SECRET_KEY`, `UPDATER_TOKEN`, accounts) | `.env` |

Only the image changes. Old images are removed by the updater after a successful update (`WATCHTOWER_CLEANUP`).

## Update from the app

1. Sign in as an admin and open *Settings › Updates* (`/settings/updates`).
2. The page shows the running version and commit, your channel, and the newest build GitHub reports (cached for 10 minutes; **Check again** refreshes it).
3. Click **Update now**. The app:
   - refuses with a list of the active jobs while PDF jobs are pending or running, unless you tick *update anyway* (interrupted jobs are requeued on the next boot);
   - writes `data/backups/pre-update-<UTC>.zip` (database snapshot plus `assets/`), keeping the newest 5, and stops if the backup fails;
   - records an `update.apply` audit event;
   - asks the updater sidecar to pull the new image and restart the app.
4. The page polls `/healthz` and reloads when the commit changes. If nothing changes after 3 minutes it shows a rollback hint (see below).

If the machine cannot reach GitHub, the page says "cannot check right now". Nothing else in the app is affected.

## Update from a terminal

```sh
docker compose pull
docker compose up -d
docker compose ps        # wait for (healthy)
```

## Channels and pinning

`IMAGE_TAG` in `.env` selects the image and the channel the Updates page follows.

| `IMAGE_TAG` | Follows | In-app update |
| --- | --- | --- |
| `latest` (default) | every green build of `main` | enabled |
| `stable` | tagged releases (`vX.Y.Z`) | enabled |
| `sha-<7>` or `X.Y.Z` | one fixed build | disabled ("Pinned to IMAGE_TAG=...; change .env to update.") |

Change the tag in `.env`, then run `docker compose up -d`. Compose reads `.env` for the image tag, so this is the only step.

## Roll back

If a new version misbehaves or fails its healthcheck:

1. Find the previous commit: the audit log entry `update.apply` records `from=<sha7>`, and the footer of the old version showed `v<version> (<sha7>)`. Released versions can use `IMAGE_TAG=X.Y.Z` instead.
2. Edit `.env`: `IMAGE_TAG=sha-<old7>`.
3. `docker compose up -d`

The data is normally compatible: schema changes are additive columns. If the data itself needs to go back (rare), restore the pre-update backup:

```sh
docker compose down
rm -f data/app.db-wal data/app.db-shm                # stale SQLite WAL files, if present
unzip data/backups/pre-update-<UTC>.zip -d data      # overwrites app.db and assets/
docker compose up -d
```

Keep a copy of `./data` before restoring if you are unsure.

## Migrating from an older `--build` install

Installs made before the pull-based compose file built the image locally (`docker compose up -d --build`). Switch once:

```sh
cd nessus-report
git pull
./scripts/setup.sh          # adds UPDATER_TOKEN to .env; nothing else is changed
docker compose pull
docker compose up -d
```

Add the new keys from `.env.example` (`IMAGE_TAG`, `UPDATE_CHECK`, `UPDATE_REPO`, `UPDATER_URL`, `GITHUB_TOKEN`) to `.env` if you want to change them; the defaults work without them. The old local image `nessus-report:latest` is no longer used and can be removed with `docker image rm nessus-report:latest`.

On Windows run `setup.sh` in Git Bash or WSL.

To keep building locally for development, use `docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build`; see [CONTRIBUTING.md](../CONTRIBUTING.md).

## Private repository or image

If the GHCR package is private:

1. Create a personal access token with the `read:packages` scope and run `docker login ghcr.io` on the Mini PC.
2. In `docker-compose.yml`, uncomment the `config.json` mount under the `updater` service so it can pull with your login:
   - Linux or macOS: just uncomment the `${HOME}/.docker/config.json:/config.json:ro` line.
   - Windows Docker Desktop: `${HOME}` is not set and compose does not expand `%USERPROFILE%`. Replace the commented `${HOME}/.docker/config.json:/config.json:ro` line with an absolute path using forward slashes, `C:/Users/<YourName>/.docker/config.json:/config.json:ro`, and uncomment it.
3. For the update check against a private repository, set `GITHUB_TOKEN` in `.env` to a fine-grained, read-only token for that repository (Contents: read). Without it the Updates page cannot see the newest build.
4. Also set `UPDATE_REPO` if the repository is not `angganovryanputra/nessus-report`.
5. `docker compose up -d` to apply.

`docker compose pull` on the host uses your own `docker login`; the mount is only for the updater.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `UPDATER_TOKEN is empty - run scripts/setup.sh` | Run `./scripts/setup.sh`, then `docker compose up -d`. |
| "Updater is unreachable" or a timeout | `docker compose ps` should list `updater` as running. Check `docker compose logs updater`. `UPDATER_URL` must be `http://updater:8080` unless you renamed the service. |
| 401 from the updater | The app and the updater hold different `UPDATER_TOKEN` values, usually because `.env` changed after the containers started. Both read the same `.env`; run `docker compose up -d` to recreate them. |
| Update button disabled, "Pinned to IMAGE_TAG=..." | You follow a fixed build. Set `IMAGE_TAG=latest` or `stable` and run `docker compose up -d`. |
| Button disabled, token message | `UPDATER_TOKEN` is empty in `.env`; run `./scripts/setup.sh`. |
| Update did not finish after 3 minutes | `docker compose logs updater nessus-report`, then roll back as above. |
| "cannot check right now" | No route to `api.github.com`, or a private repository without `GITHUB_TOKEN`. Updating from a terminal still works. |
| `pull access denied` / `unauthorized` | The image is private: see the section above. |
