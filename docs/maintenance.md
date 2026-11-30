# Maintenance and operational checks

## Routine checks
- Review workflow failures and unexpected run-duration changes.
- Review dependency update pull requests before merging.
- Inspect generated reports for growth and unintended sensitive content.
- Verify output artifacts are generated atomically and failures preserve prior valid outputs.
- Keep test fixtures synthetic and free of credentials.

## Incident response
1. Disable the affected workflow if it is publishing unsafe output.
2. Remove exposure from current artifacts and assess repository history and caches.
3. Rotate affected credentials where applicable.
4. Preserve minimal diagnostic information without sensitive payloads.
5. Re-enable after review and tests.

## Data handling
Do not place secrets, private URLs, access tokens, or personal information in generated reports. Prefer aggregate metrics, bounded report sizes, and retention policies.
