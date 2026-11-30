# Source registry review and revocation procedure

The registry is a record of documented reuse permissions, not an access authorization mechanism and not proof that a source is safe. Validation is offline and does not contact source owners or endpoints.

## Approval workflow

1. Submit a proposed registry entry through a pull request. Keep it pending and out of the approved registry until evidence has been reviewed.
2. Record the canonical URL, owner/contact, permission basis, license/terms, allowed redistribution, privacy/data risks, attribution, review and expiry dates, and responsible reviewer.
3. Keep supporting permission evidence in a suitable private or public record without publishing private correspondence, tokens, or personal data.
4. Require a human reviewer to confirm that redistribution is explicitly allowed and that the entry is still current. Do not treat public availability alone as permission.
5. If evidence is uncertain, do not approve the entry.

## Suspension and revocation

- On a complaint, terms change, expiry, or uncertainty, suspend or remove the entry promptly and stop any separately authorized processing that relies on it.
- Record a brief audit note: source identifier, date, reason category, decision owner, and follow-up. Avoid retaining unnecessary personal data or confidential complaint details.
- Reinstatement requires fresh review and documented evidence; do not automatically restore a suspended source.
- Coordinate removal of any affected published artifacts where feasible, and record the response without exposing credentials or private data.

## Scope and integration limits

The registry validator and audit workflow only check metadata. They do not verify the truth of permission claims, govern every existing collector input, initiate collection, probe endpoints, filter or rank nodes, or automatically block the subscription publishing workflow. The existing collector and publishing pipeline must be separately reviewed and modified before the registry can be described as an enforced release gate. Do not represent this registry as controlling existing pipeline inputs until that work is completed and tested.

## Review record template

- Source ID:
- Decision (approve / suspend / revoke / reject):
- Evidence reviewed (non-sensitive reference):
- Reviewer:
- Review date:
- Expiry:
- Reason / follow-up:
