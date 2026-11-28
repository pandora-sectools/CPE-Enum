# Usage
Start with `cpe-enum --product datatables`, `--keyword datatables`, `--cve CVE-2021-41773`, or no arguments. Refine using `v:jquery p:datatables r:1.10.$`. Plain product names are smart matching hints; explicit CPE patterns and `$` patterns are strict. `*` means unspecified. Quote `$` on the shell. `?` lists identities or drills into releases for a single identity; `?v`, `?p`, `?r` request a specific view. Select a displayed number to adopt its CPE. `criteria` displays current filters; `view` retrieves CVEs and returns to the prompt. `reset`, `help`, `quit` are supported. Defaults: `--max-results 100`, `--max-pages 5` (0 unlimited). Incomplete or oversized lists cannot be selected. Keyword results are limited to NVD keyword candidates. API responses are cached in memory. No automatic fallback.

## Interactive prompt

```text
Queries:  ? | ?v | ?p | ?r
Criteria: k: | cpe: | cve: | v: | p: | r:
Select:   <number>
General:  criteria | view | reset | help | quit
>
```

## Help screen

```text
cpe-enum - NVD CPE and CVE enumeration

Discover CPEs using the current search criteria. Refine the search
by entering criteria or selecting a numbered CPE. Use 'view' to
retrieve CVEs matching the current criteria.

General:
    help           Display this help screen
    view           Display CVEs matching the current CPE
    reset          Reset all search criteria
    criteria       Display current search criteria
    <number>       Adopt a numbered CPE as search criteria
    quit           Exit cpe-enum

Search criteria:
    k:<keyword>    Search keyword
    cpe:<pattern>  CPE pattern
    cve:<ID>       CVE identifier
    v:<vendor>     Vendor name
    p:<product>    Product name
    r:<release>    Product release

Queries:
    ?              Discover the next unresolved CPE attribute
    ?v             Discover matching vendors
    ?p             Discover matching products
    ?r             Discover matching releases

Wildcards:
    *              Any value (unspecified CPE attribute)
    $              Zero or more characters (partial matching)

Examples:
    p:ubuntu_linux
    v:canonical p:ubuntu_linux r:24.04$
    p:$datatables$
    k:"Microsoft Exchange"
    cve:CVE-2024-1234

Multiple search criteria can be entered on the same line.
Use an empty value to clear an individual criterion (e.g. r:).
Selecting a CPE updates the criteria without retrieving CVEs.
Use view with a concrete vendor and product; the session stays open.
```
