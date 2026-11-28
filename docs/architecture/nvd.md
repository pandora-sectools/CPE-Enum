# NVD access and caching

The NVD module owns HTTP requests, API key handling, pagination, throttling and bounded retries. Use the CPE API for dictionary discovery and CVE API for vulnerabilities; reverse CVE searches resolve vulnerable match criteria and version ranges. Exclude environmental-only criteria from vulnerable-product discovery.

Use keyword queries to discover likely identities, but do not claim keyword results exhaust the CPE dictionary. Apply strict pattern constraints locally. Distinguish API errors, exhausted searches, bounded/incomplete searches and over-limit results.

## Session cache

Cache query responses with their query parameters, pagination coverage and completeness. Reuse exhaustive cached candidates for narrowing and projection. Never treat a partial cache as exhaustive. Broadening a query or requesting an attribute not covered by the cache may require another bounded request. Identical successful queries should reuse cached results; explicit `search` may refresh.

| Action | Network behaviour |
|---|---|
| Initial discovery | Bounded API query |
| Display existing results | None |
| ?v / ?p / ?r | Only fetch missing coverage |
| Narrow exhaustive cache | Local filtering |
| Broaden beyond cache | New bounded query |
| Execute `view` | Retrieve CVEs |

Retain defaults of 100 displayed CPEs and five candidate pages; zero max-pages means unlimited under the prior CLI contract. Stop when the distinct projected result limit is exceeded. Report a lower bound, not an invented exact count. CVE retrieval is not capped by these CPE limits.

For selected wildcard projections, use an appropriate supported NVD match query or resolve concrete backing CPEs and deduplicate CVEs by identifier. Verify API parameter restrictions with live integration tests. A CVE association does not prove a deployed instance is vulnerable.

No persistent database, asynchronous runtime or background worker is required for this release.
