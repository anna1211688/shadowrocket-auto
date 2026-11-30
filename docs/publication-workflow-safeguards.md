# Publication workflow safeguards

The scheduled subscription workflow supports manual dispatch. A manual run from a feature branch may be useful for controlled validation, but must not publish artifacts or write a quality report to that branch.

The `publish` job is therefore restricted to `refs/heads/main`. The collection job can complete on another ref, but the write-capable publication job is skipped. This is a branch guard, not a source-permission check and not a substitute for reviewing GitHub Actions permissions and branch protection.

## Operational checks

- Confirm the workflow run's ref is `main` before expecting a publication.
- Treat a skipped publish job on a non-main ref as intentional.
- A failed artifact validation must stop publication; do not bypass the guard to force a release.
- Review the run summary and job conclusions before announcing a new public subscription.
- Keep publication tokens confined to the write-capable job and never pass them to collection or validation scripts.
