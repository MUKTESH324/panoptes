# Releasing Panoptes

Releases are automated. Pushing a version tag builds the distributions, publishes
them to [PyPI](https://pypi.org/project/panoptes-scanner/) via **Trusted
Publishing** (OIDC — no stored token), and attaches the artifacts to a GitHub
Release. The workflow is [`.github/workflows/release.yml`](.github/workflows/release.yml).

## One-time setup (PyPI Trusted Publisher)

Configure PyPI to trust this repository's release workflow:

1. Go to **https://pypi.org/manage/project/panoptes-scanner/settings/publishing/**
2. Under **"Add a new publisher"** → **GitHub**, enter:
   - **Owner:** `MUKTESH324`
   - **Repository name:** `panoptes`
   - **Workflow name:** `release.yml`
   - **Environment name:** *(leave blank)*
3. Save.

After this, the account-wide API token used for the first manual upload can be
**deleted** — the workflow no longer needs it.

## Cutting a release

1. Bump the version in [`pyproject.toml`](pyproject.toml) (`version = "X.Y.Z"`).
2. Move the `[Unreleased]` notes in [`CHANGELOG.md`](CHANGELOG.md) under a new
   `## [X.Y.Z] - <date>` heading and update the link references at the bottom.
3. Commit:
   ```bash
   git commit -am "Release vX.Y.Z"
   git push origin main
   ```
4. Tag and push the tag:
   ```bash
   git tag -a vX.Y.Z -m "Panoptes vX.Y.Z"
   git push origin vX.Y.Z
   ```
5. Watch the **Release** workflow in the Actions tab. When green, the version is
   live on PyPI (`pip install -U panoptes-scanner`) and a GitHub Release exists.

## Versioning

Panoptes follows [Semantic Versioning](https://semver.org/). Pre-1.0, breaking
changes may land in minor releases; they are always noted in the changelog.
