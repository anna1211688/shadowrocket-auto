# Subscription publication recovery

The publisher keeps the existing `gh-pages` history and pushes a normal fast-forward commit. It does not force-push. A failed validation, failed branch lookup, or rejected push must stop the publication rather than replace the currently published revision.

## Before declaring a release

1. Open the GitHub Actions run and confirm the collection job and publication validation succeeded.
2. Confirm the publish job completed successfully and identify the resulting `gh-pages` commit.
3. Check that the expected subscription files exist on `gh-pages`.
4. If any required step failed, treat the previous published revision as the current version; do not announce the failed run as a release.

## Recovery

- If a new publication is incorrect, identify the last known-good commit in the `gh-pages` history.
- Prefer reverting the bad publication commit with a new commit on `gh-pages`, then verify the restored files.
- Do not use force-push as a routine rollback method. Preserve history so the failed and recovery revisions remain auditable.
- If the branch history is unexpectedly missing or diverged, stop automated publication and have a maintainer inspect the branch before restoring it.
- Keep any incident notes free of subscription contents, node credentials, tokens, and private user data.

## Important limitation

This workflow preserves prior published history and avoids force-push, but it does not provide an automatic health judgment about whether each individual proxy endpoint is safe or reliable. Recovery is based on publication history and artifact validation, not live endpoint testing.
