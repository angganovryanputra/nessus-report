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
2. The page shows the running version and commit, your channel, and the image GHCR serves for your `IMAGE_TAG` right now: its commit, version and build date come from the image's OCI labels, so "Update available" only appears once that image is published (cached for 10 minutes; **Check again** refreshes it).
3. Click **Update now**. The app:
   - refuses with a list of the active jobs while PDF jobs are pending or running, unless you tick *update anyway* (interrupted jobs are requeued on the next boot);
   - writes `data/backups/pre-update-<UTC>.zip` (database snapshot plus `assets/`), keeping the newest 5, and stops if the backup fails;
   - records an `update.apply` audit event;
   - asks the updater sidecar to pull the new image and restart the app.
4. The page polls `/healthz` and reloads when the commit changes. If nothing changes after 3 minutes it shows a rollback hint (see below) and keeps checking every 10 seconds for up to 15 minutes.

If the updater answers straight away instead of restarting the app, nothing newer was pulled and the page says "No newer image was available" (audit event `update.no_change`). A failed request to the updater is audited as `update.failed`.

If the machine cannot reach `ghcr.io`, the page says "cannot check right now". Nothing else in the app is affected.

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
| `stable` | version tags (`vX.Y.Z`, no prereleases) | enabled |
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

Installs made before the pull-based compose file built the image locally (`docker compose up -d --build`). Switch once, but only after the image exists: the first Release run on `main` must have finished and the GHCR package must be public, or private access set up as below (see [CI_CD.md](CI_CD.md#first-deploy)). Then:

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
3. For the update check, set `GITHUB_TOKEN` in `.env` to a token with `read:packages` (the PAT from step 1 is fine). The app only sends it to the GHCR token endpoint. Without it the Updates page cannot read the private image and says "cannot check right now".
4. Also set `UPDATE_REPO` if the image is not `ghcr.io/angganovryanputra/nessus-report`.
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
| Update did not finish after 3 minutes | The page keeps checking for up to 15 minutes. Meanwhile run `docker compose logs updater nessus-report`; if it is stuck, roll back as above. |
| "No newer image was available" | The updater found nothing newer to pull. A build that was just pushed may still be publishing, or its CI/Release run failed: check the repository's Actions tab, then try again in a few minutes. |
| "cannot check right now" | No route to `ghcr.io`, or a private image without a `read:packages` `GITHUB_TOKEN` ("GHCR refused access" / "GHCR rejected GITHUB_TOKEN"). Updating from a terminal still works. |
| `pull access denied` / `unauthorized` | The image is private: see the section above. |
