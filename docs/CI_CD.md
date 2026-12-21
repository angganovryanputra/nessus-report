# CI/CD

Two GitHub Actions workflows in `.github/workflows/`: **CI** (`ci.yml`) tests every change, **Release** (`release.yml`) publishes the Docker image to GHCR.

## Job graph

```text
push to main / pull request
        |
        v
  CI ---- test        compileall, ruff check, pytest (Python 3.13)
     \--- actionlint  lints the workflow files
        |
        | success, push to main, same repository
        v
  Release / publish   checkout the tested commit
                      build image (linux/amd64) with version, commit and date baked in
                      smoke test: run it, GET /healthz, commit must match
                      push :sha-<7>, and :latest only if the commit is still the tip of main

push of a tag vX.Y.Z
        |
        v
  Release / publish   same build and smoke test
                      push :X.Y.Z, :X.Y and :stable (prereleases vX.Y.Z-rc.N: :X.Y.Z-rc.N only)
```

The Release workflow starts from the `workflow_run` event of CI, so it only publishes a commit after CI succeeded on it. Runs for pull requests, other branches and forks never publish.

## Image tags

Image: `ghcr.io/angganovryanputra/nessus-report`. Platform `linux/amd64` only.

| Trigger | Tags pushed |
| --- | --- |
| Green push to `main` | `sha-<7>`, and `latest` if main has not moved on |
| Tag `vX.Y.Z` | `X.Y.Z`, `X.Y`, `stable` |
| Tag `vX.Y.Z-<pre>` (for example `v1.2.0-rc.1`) | `X.Y.Z-<pre>` only |

Tags never move `latest`: `latest` always means the newest green `main`. Main builds run one at a time (a single concurrency group), and a run whose commit is no longer the tip of `main` pushes only `sha-<7>`, so `latest` never goes backwards. Users on `IMAGE_TAG=stable` get version tags only; see [UPDATING.md](UPDATING.md).

The app's update check reads these tags straight from GHCR (the `org.opencontainers.image.revision` label of the image), so no GitHub Release object is needed: pushing the tag is enough.

## Cut a release

1. Bump `version` in `pyproject.toml` (for example `0.2.0`).
2. Move the `[Unreleased]` entries in `CHANGELOG.md` under a new `## [0.2.0] - <date>` heading.
3. Commit and push to `main`; wait for CI to go green and for the Release run to finish.
4. Tag that exact commit and push the tag:

   ```sh
   git tag v0.2.0
   git push origin v0.2.0
   ```

Tag releases in increasing version order. `stable` follows whichever tag was pushed last, so pushing an older maintenance tag (say `v0.1.5` after `v0.2.0`) moves `stable` backwards.

Tag only commits that already passed CI on `main`. A tag push publishes after the smoke test but does not wait for CI on that commit. The version shown in the app comes from the tag (`0.2.0`); on `main` builds it comes from `pyproject.toml`.

## Repository settings

- **Workflow permissions:** the Release workflow asks for `packages: write` and `contents: read` itself, so the repository default (read-only) is fine. No personal access token is needed; it logs in to GHCR with `GITHUB_TOKEN`.
- **After the first publish:** open the package under the repository's *Packages*, check that it is linked to the repository, and set its visibility. A public package needs no login on the Mini PC. For a private one follow the private section of [UPDATING.md](UPDATING.md).
- **Private repository:** the package is private by default. The Mini PC needs `docker login ghcr.io` with a `read:packages` token, and the update check needs `GITHUB_TOKEN` set to a `read:packages` token too (the same PAT is fine).
- Optional: protect `main` and require the `test` and `actionlint` checks, so only green commits reach the release job.

## First deploy

Existing installs that still build locally must not switch to the pull-based compose file before an image exists. In order:

1. Merge to `main`.
2. Wait for CI and then the first Release run to finish (`latest` and `sha-<7>` appear under the repository's *Packages*).
3. Make the GHCR package public, or set up private access (`docker login ghcr.io`, the updater's `config.json` mount and `GITHUB_TOKEN`, see [UPDATING.md](UPDATING.md#private-repository-or-image)).
4. Then migrate each install as described in [UPDATING.md](UPDATING.md#migrating-from-an-older---build-install).

## Verify locally

```sh
# lint workflow files (same check as the actionlint job)
actionlint

# run the same lint and tests as CI
ruff check src tests scripts
pytest -q

# build and run the image from your working tree instead of pulling
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
curl -fsS http://127.0.0.1:8080/healthz
```

A dev build reports the version `dev` / commit `dev` unless you pass the build args (`APP_VERSION`, `GIT_SHA`, `BUILD_DATE`); the Updates page then says there is nothing to update.

## Security notes

- Pull requests from forks run CI with a read-only token and cannot publish; Release ignores any run that is not a push to this repository.
- The updater sidecar is the only service with the Docker socket, publishes no port and requires `UPDATER_TOKEN`. The app container has no socket.
- Tag pushes skip the CI gate (smoke test only). Restrict who can push tags, and tag only commits that are green on `main`.
- `/healthz` and the footer show the version and commit without a login.
- CI runs with a read-only `GITHUB_TOKEN` (`permissions: contents: read`).
- Actions are pinned by major version (`@v4`, `@v5`, `@v6`); the actionlint image and the updater image are pinned to exact versions.
