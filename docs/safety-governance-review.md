# Safety and governance review (2026-12-01)

## Scope and limitations

This review inspected repository documentation, selected workflow definitions, dependency configuration, and test files. It was a static review only: no code was executed, no external proxy endpoints were contacted, and no full test or security scan was run.

## Confirmed observations

- The repository automates discovery, collection, testing, aggregation, and public distribution of third-party proxy connection data.
- The main scheduled workflow runs hourly and publishes public subscription artifacts.
- Public artifacts may contain third-party connection credentials. Base64-encoded data is not encrypted.
- Workflow permissions are separated between collection and publication jobs, and the collection job disables persisted checkout credentials.
- The repository includes unit tests, CodeQL, dependency auditing, and Dependabot configuration.
- These controls reduce some risks but do not establish that the collected endpoints are trustworthy, lawful to use, or safe for users.
- The public quality report and discovered-source information should be treated as potentially sensitive metadata and reviewed for unintended disclosure.
- The repository currently does not declare a license in the inspected metadata. Reuse rights should not be assumed.

## Risk register

| Risk | Status | Recommended governance response |
|---|---|---|
| Untrusted third-party endpoints | Inherent | Do not use the service for sensitive traffic; explain trust limitations plainly |
| Publicly exposed connection credentials | Inherent | Avoid retaining or redistributing data without permission; remove exposures and rotate affected credentials where applicable |
| Misleading health/quality signals | Inherent | Describe checks as technical observations, not trust or safety certification |
| Data-source rights and terms | Unresolved | Review source terms and applicable law before redistributing content |
| Public report metadata | Review required | Keep reports aggregate, bounded, and free of credentials or personal data |
| Software reuse/license | Unresolved | Choose and add a license only after the owner decides the intended reuse terms |
| Workflow compromise | Partially mitigated | Maintain least privilege, pinned actions, independent review, and failure-response procedures |

## Safety boundary

This repository is a public-data project, not a trust certification service. A successful connectivity or performance test cannot establish the endpoint operator's identity, intent, privacy practices, or security.

This review intentionally does not recommend increasing collection scale, endpoint discovery, circumvention success, proxy selection, or connectivity testing.

## Follow-up checklist

- [ ] Owner reviews the data-source rights and redistribution terms.
- [ ] Owner decides and publishes the project license.
- [ ] Owner reviews public report contents and retention.
- [ ] Owner verifies workflow protections and Actions settings in GitHub's UI.
- [ ] Owner confirms that all user-facing descriptions distinguish availability from security.
- [ ] Owner reviews incident-response procedures before continued public distribution.
