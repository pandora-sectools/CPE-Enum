# cpe-enum architecture

Status: proposed v0.4.2 design, not a claim of implementation. The v0.3.x workflow is the baseline being replaced.

The CLI discovers NVD CPE identities, supports progressive refinement, and retrieves CVEs only on the explicit `view` command. Keep the implementation synchronous, single-threaded and database-free.

## Design documents

- [Modules and dependencies](modules.md)
- [Session and command lifecycle](session.md)
- [Search, ranking and projection](search.md)
- [NVD access and caching](nvd.md)
- [Testing and migration](testing.md)

## Principles

One controller, one command loop, one authoritative set of user criteria. No automatic fallback, recursive search, nested discovery menu or automatic selection. Search returns data rather than printing or prompting. Discovery changes the displayed projection, not the user's criteria. Explicit confirmation is required before CVE retrieval.
