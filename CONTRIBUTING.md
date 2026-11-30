# Contributing

- Submit changes through pull requests; avoid direct commits to the default branch.
- Use synthetic data in tests. Do not commit live connection credentials, personal data, tokens, or private URLs.
- Avoid including third-party endpoint details in issue reports or tests.
- Workflow, dependency, publication, and data-handling changes should explain risks and scope.
- Run the offline suite: `python -m unittest discover -s tests -v`.
- Public availability of source data does not imply permission to reuse or redistribute it.
