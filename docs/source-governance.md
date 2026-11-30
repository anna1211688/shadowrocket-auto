# Public Source Pool Expansion — Governance Checklist

This document defines a review process for considering additional public data sources. It is not a list of scrape targets and does not authorize automated access.

## Source approval criteria

Before a source is considered, a maintainer should document:

- The source's owner and canonical URL.
- The applicable license, terms of service, and whether automated access is permitted.
- Whether the content is intended for public redistribution and whether it includes third-party credentials or personal data.
- Any stated request limits, robots directives, API terms, or attribution requirements.
- A contact or removal-request route, where available.
- A review date and a responsible maintainer.

## Safe intake and handling

- Prefer official APIs, explicitly licensed datasets, and sources that clearly permit reuse.
- Do not bypass access controls, CAPTCHAs, login requirements, rate limits, or anti-abuse protections.
- Do not use private, leaked, or access-controlled material.
- Minimize retention of source metadata and avoid publishing unrelated personal information.
- Treat any credentials or connection details as sensitive, untrusted data; public output is not a safe place for secrets.
- Remove or suspend sources when permission is unclear, complaints are received, or policy terms change.

## Source register template

| Field | Value |
|---|---|
| Source name | TBD |
| Canonical URL | TBD |
| Owner / contact | TBD |
| License / permission | TBD |
| Automated access permitted | TBD |
| Redistribution permitted | TBD |
| Attribution requirements | TBD |
| Request limits / terms | TBD |
| Data types / privacy risks | TBD |
| Review date | TBD |
| Maintainer | TBD |
| Status (pending / approved / suspended) | pending |

## Review boundary

Approval of a source is a governance decision only. It does not automatically authorize collection, endpoint probing, aggregation, or redistribution. Any implementation change requires a separate review of privacy, security, legal terms, and operational impact.
