# Session and command lifecycle

CLI arguments and interactive refinements initialise the same session. Keep user criteria separate from discovered candidates and numbered display rows.

```rust
struct Session {
    criteria: SearchCriteria,
    candidates: SearchResults,
    displayed: Vec<Cpe>,
    client: NvdClient,
    settings: Settings,
}
enum Command {
    Refine(CriteriaPatch),
    Discover(Option<CpeField>),
    Select(usize),
    Criteria, View, Reset, Help, Quit,
}
```

A patch changes only specified fields. Parse and validate the entire line before committing. Empty values reset the corresponding field. Support quotes, multiple assignments, long names and aliases.

| Input | Action |
|---|---|
| v:, p:, r: | Vendor, product, release refinement |
| cpe:, c: | CPE pattern |
| cve:, cv: | CVE constraint |
| k: | Keyword discovery in the same session |
| ? | Next unresolved discovery level |
| ?v, ?p, ?r | Explicit vendor, product, release projection |
| number | Adopt a displayed CPE as criteria |
| criteria, view, reset, help, quit | Session controls |

```text
Queries:  ? | ?v | ?p | ?r
Criteria: k: | cpe: | cve: | v: | p: | r:
Select:   <number>
General:  criteria | view | reset | help | quit
>
```

One loop reads a command, dispatches it, and returns to the prompt. Successful selection updates criteria and invalidates numbered rows. Only `view` retrieves CVEs and returns to the prompt; quit exits. Errors return to the same loop, not a nested menu. No automatic fallbacks.

```mermaid
flowchart TD
 A[Initial criteria] --> B[Search and rank]
 B --> C[Summary and prompt]
 C --> D{Command}
 D -->|Refine| B
 D -->|Discover| E[Project and number candidates]
 E --> C
 D -->|Valid number| F[Adopt CPE as criteria]
 F --> B
 D -->|View| H[Retrieve CVEs]
 H --> C
 D -->|Quit| G[Exit]
 D -->|Other or invalid| C
```

A refinement invalidates stale numbered rows. Numbers refer only to the latest displayed list. A single product identity may be displayed directly but never auto-selected. A failed or incomplete search must not masquerade as a complete empty result. Reject selection from over-limit or incomplete lists under the existing safety policy. EOF exits cleanly.
