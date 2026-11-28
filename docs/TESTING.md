# Unit testing

Run `cargo test` or `cargo test -- --nocapture`. Dependencies must already be available for `cargo test --offline`. No live NVD requests or API key are required by these tests.

Tests are in `src/tests/` and included as child modules to access private helpers. Existing inline tests are retained.

| Module | Coverage |
|---|---|
| cli | defaults, aliases, quoting, atomic validation, clearing |
| cpe | glob matching, escaping, padding, strict projection, API parameters |
| search | ranking, deduplication, release discovery, strict CPE, deterministic order |
| nvd | nested vulnerability match IDs, negation, missing data |
| session | adoption, preserved constraints, view validation |
| ui | help sections and prompt consistency |

Run a module with `cargo test search::regression_tests`.

Not covered: HTTP retries, pagination, cache hits, full interactive session transitions, CVE output and live NVD integration. Those require a mock transport or session I/O refactor. The suite has not been compiled or executed in the packaging environment.
