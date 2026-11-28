# v0.4.3

- Add 27 offline regression tests across six modules; retain existing tests.
- No intended production behavior changes.
- Compilation and execution not verified in packaging environment.

# v0.4.2

- Reorganised interactive help into General, Search criteria, Queries, Wildcards and Examples.
- Updated recurring prompt to match help terminology.
- Centralised UI text in ui.rs constants and added a documentation consistency test.
- Updated usage and architecture documentation. No search logic changes.

# v0.4.1

- Numeric selection adopts the selected CPE and refreshes discovery, rather than enumerating CVEs.
- `view` explicitly retrieves CVEs and returns to the prompt. Requires concrete vendor and product and no unresolved `$` wildcard.
- `criteria` replaces `show`; displays CPE, CVE and keyword filters.
- Grouped interactive prompt; removed undocumented `find` and `search` commands in favour of displayed controls.
- Preserves CVE and keyword criteria on selection; CVE constraint filters view results.
- Added selection regression test and updated architecture documentation.

Source release only: Rust compilation, tests and live API behavior are unverified.
