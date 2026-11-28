# Testing and migration

Use local fixtures and a small source interface to separate session tests from live NVD requests.

```rust
trait VulnerabilitySource {
    fn search_cpes(&self, query: &SearchCriteria) -> anyhow::Result<SearchResults>;
    fn search_cves(&self, cpe: &Cpe) -> anyhow::Result<Vec<Cve>>;
}
```

Interfaces are illustrative; the final design may require mutable access for caching. Mock the source and count requests. Keep pure matching and projection tests separate from session and HTTP tests.

## Regression checklist

- CLI and interactive initialisation produce equivalent criteria.
- Quoted and multiple assignments work; malformed input is atomic.
- Short aliases, clearing and retention work.
- Native `*` and user `$` have distinct semantics; strict CPE matching is preserved.
- DataTables ranks target-software matches correctly; exact identities outrank approximate ones.
- A nonexistent release returns zero results and waits; no automatic fallback or recursion.
- A single identity is never automatically selected.
- `?` advances to releases after identity resolution; `?r` expands only releases.
- Projection deduplicates before enforcing result limits.
- Repeated display commands do not make unnecessary requests.
- Numbering is deterministic; refinement invalidates stale selections.
- Invalid numbers, incomplete searches and over-limit lists cannot trigger CVE retrieval.
- CVEs are fetched only after explicit confirmation; pagination and deduplication work.
- Reverse CVE constraints and vulnerable criteria are preserved.
- API errors differ from zero results; cache completeness is respected.

## Migration from v0.3.x

| Remove | Replace with |
|---|---|
| Automatic alternative-vendor fallback | Planned smart discovery and explicit refinement |
| Separate discovery menus | Unified session |
| Nested interactive loops | Single command dispatcher |
| Repeated identical API queries | Session cache |
| Independent wildcard implementations | Shared CPE operations |
| Separate discovery algorithms | Shared projection |
| Monolithic main.rs | Focused modules |
| Search printing to terminal | Structured results and UI module |

Acceptance requires `cargo test`, `cargo build --release`, and live NVD smoke tests for keyword discovery, strict CPE lookup, reverse CVE lookup and CVE retrieval. This documentation does not establish that those tests have been implemented or passed.

## v0.4.1 regression requirements

- Numeric selection adopts criteria without enumerating CVEs.
- `criteria` is read-only; `view` retrieves CVEs and keeps the session open.
- Selection clears stale field overrides and invalidates numbered rows.
- Invalid or failed view returns to the prompt.
