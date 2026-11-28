# Search, ranking and projection

All unspecified CPE attributes default to `*`. The user search wildcard `$` matches zero or more characters; native CPE `*` remains unspecified. Explicit CPE patterns and explicit `$` constraints are strict. Smart discovery uses ordinary vendor/product hints to rank plausible identities rather than assuming that the user knows NVD naming conventions. This intentionally differs from strict literal matching in earlier releases; do not silently rewrite the criteria.

## Ranking

Prioritise exact CPE, exact vendor/product, exact product, matching release, target software, partial product name and title keyword matches. Use deterministic tie-breaking by canonical CPE. Release constraints must not be silently dropped. CVE constraints restrict the candidate set. Scores and thresholds are implementation decisions to validate with fixtures.

For DataTables, `jquery` can be a target software hint rather than the registered vendor. The identity `sprymedia:datatables` targeting jQuery should rank above unrelated tutorial products. Node.js DataTables is another identity. Do not automatically search alternative vendors after zero results; use one planned discovery query per command (with bounded pagination), then wait for input.

## Progressive discovery

Keep concrete dictionary candidates and project them to the requested specificity. Deduplicate projected rows before applying the display limit. Preserve identity attributes needed to distinguish products, including target software where relevant. Collapse unrelated attributes to `*`.

```rust
enum CpeField { Vendor, Product, Release }
fn project(candidates: &[Cpe], field: CpeField) -> Vec<Cpe> {
    // Preserve relevant constraints, collapse unrelated attributes,
    // deduplicate and sort deterministically.
    todo!()
}
```

`?` discovers unresolved identities first; when one product identity remains, it advances to releases instead of redisplaying the identity. Explicit `?v`, `?p`, `?r` override this progression. If a release is already resolved, display the final selectable CPE. Discovery is a view, not a permanent criteria mutation.

Illustrative interaction (not live NVD results):

```text
$ cpe-enum --product datatables
3 matching product identities
> ?
1: cpe:2.3:a:sprymedia:datatables:*:*:*:*:*:jquery:*:*
2: cpe:2.3:a:datatables:datatables.net:*:*:*:*:*:node.js:*:*
3: [tutorial product]
> v:jquery
1 matching product identity
> ?r
1: cpe:2.3:a:sprymedia:datatables:1.10.0:*:*:*:*:jquery:*:*
2: cpe:2.3:a:sprymedia:datatables:1.10.1:*:*:*:*:jquery:*:*
> 1
Retrieving CVEs...
```

Retain the concrete backing candidates for each projected CPE. Never pass a user `$` pattern directly to NVD. A projected wildcard CPE is not necessarily a registered dictionary entry.
