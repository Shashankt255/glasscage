# Releasing GLASSCAGE

Pushing a version tag (`vX.Y.Z`) runs `.github/workflows/release.yml`: the release
checks, then an upload of the same files to PyPI through Trusted Publishing. No PyPI
token is stored in the repository or in GitHub secrets.

## One-time setup

1. **PyPI.** Sign in and open <https://pypi.org/manage/account/publishing/>. Until the
   first release, `glasscage` does not exist on PyPI, so add a *pending* publisher:

   | Field | Value |
   |---|---|
   | PyPI project name | `glasscage` |
   | Owner | `Shashankt255` |
   | Repository name | `glasscage` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

   A pending publisher does not reserve the name. If someone else registers `glasscage`
   first, the publisher stops working, so cut the first release soon after adding it.
2. **GitHub.** In *Settings → Environments*, create `pypi` and add yourself as a required
   reviewer, so every upload waits for your approval. You can also limit it to tags
   matching `v*`.

## Cutting a release

1. On a branch, set the new version in `pyproject.toml`, `glasscage/__init__.py`,
   `CITATION.cff` (and its `date-released`) and `docs/README.md`; add a `## [X.Y.Z]`
   section to `CHANGELOG.md`; write `docs/releases/vX.Y.Z.md`. Merge it.
   `tests/test_version.py` fails if the version files disagree.
2. Tag the merge commit and push the tag:

   ```bash
   git tag -a vX.Y.Z -m "GLASSCAGE X.Y.Z"
   git push origin vX.Y.Z
   ```

3. Watch the `release` workflow. When `build` passes, `publish` waits for approval in the
   `pypi` environment; approve it to upload.
4. Create the GitHub Release from the tag:

   ```bash
   gh release create vX.Y.Z --verify-tag --title "GLASSCAGE X.Y.Z" \
     --notes-file docs/releases/vX.Y.Z.md
   ```

   To attach files (for example `sbom.json` from the workflow's `sbom` artifact), pass
   them to this same command. With immutable releases enabled, assets cannot be added or
   removed once the release is published.

## When something fails

- **"tag … does not match"**: the tag and the version files disagree. Delete the tag
  (`git push --delete origin vX.Y.Z`), fix the files, and tag again.
- **`publish` fails with `invalid-publisher`**: the PyPI publisher fields must match
  exactly, including the workflow file name (`release.yml`) and the environment (`pypi`).
- **A broken file reached PyPI**: a file name can never be uploaded twice, even after
  deletion. Yank the release on PyPI if needed and fix forward with the next patch
  version.
