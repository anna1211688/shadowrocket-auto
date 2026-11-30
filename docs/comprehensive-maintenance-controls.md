# Comprehensive Maintenance and Risk Controls

## Goals

This checklist prioritizes maintainability, transparency, privacy, and CI safety. It does not authorize broader harvesting, automated probing, or redistribution of third-party connection data.

## GitHub Actions controls (owner verification required)

- Keep workflow permissions minimal and grant write access only to a publication job that needs it.
- Keep credentials unavailable to collection, parsing, and test steps.
- Pin third-party Actions to reviewed commit SHAs and periodically review those pins.
- Require branch protection for the default branch: pull requests, CI checks, and review where practical.
- Restrict who can edit workflows and repository secrets.
- Avoid running privileged workflows on untrusted pull-request code.
- Review workflow logs and artifacts for accidental disclosure.
- Use bounded timeouts, concurrency controls, and limited artifact retention.
- Revisit publication tokens and permissions regularly.

## Public output checklist

Before publishing:

- Confirm the source terms permit the intended reuse and distribution.
- Remove personal data, tokens, credentials belonging to the project owner, and unnecessary metadata.
- Avoid presenting availability measurements as trust or safety guarantees.
- Keep generated reports small and aggregate where possible.
- Retain a clear removal and incident process.
- If rights are unclear, suspend the source pending review.

## Incident response

1. Stop or disable the publishing workflow if unsafe output is suspected.
2. Restrict or remove affected artifacts and links.
3. Determine whether credentials, personal data, or prohibited data were exposed.
4. Rotate affected secrets and credentials; consider cached copies and Git history.
5. Preserve only minimal safe diagnostic evidence.
6. Notify affected parties where appropriate and legally required.
7. Resume only after a documented review.

## Release / maintenance cadence

- On every change: run the project's existing tests and required CI checks.
- Monthly: review workflow permissions, action pins, dependencies, reports, source terms, and open security alerts.
- Quarterly: review incident procedures, repository access, branch protections, retention, and license choices.
- When terms change or complaints arrive: promptly re-evaluate and suspend affected sources.

## Project licensing and responsibility

Do not assume source data or project code is free to reuse solely because it is publicly accessible. The repository owner should choose a code license and document data-source terms, attribution, disclaimers, and removal contact after obtaining appropriate advice.

## Review status

These are recommended controls. Repository settings, branch protection, and actual runtime behavior require owner verification in GitHub and CI; this document alone does not confirm that they are enabled.
