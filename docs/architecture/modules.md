# Modules and dependencies

Proposed repository layout:

```text
cpe-enum/
  Cargo.toml
  README.md
  docs/
    USAGE.md
    architecture/
      README.md
      modules.md
      session.md
      search.md
      nvd.md
      testing.md
  src/
    main.rs
    cli.rs
    session.rs
    cpe.rs
    search.rs
    nvd.rs
    ui.rs
  tests/
    fixtures/
    cpe_tests.rs
    search_tests.rs
    session_tests.rs
    nvd_tests.rs
```

| Module | Responsibility |
|---|---|
| main | Parse arguments, initialise client and run session |
| cli | CLI arguments and interactive command parsing |
| session | Own state, execute commands, validate selection |
| cpe | Parse, validate, match and project CPE attributes |
| search | Candidate discovery, ranking, filtering and deduplication |
| nvd | HTTP, pagination, rate limits and response cache |
| ui | Terminal input, prompts, help and output |

```mermaid
flowchart TD
 main --> session
 main --> cli
 session --> cli
 session --> ui
 session --> search
 search --> cpe
 search --> nvd
 nvd --> NVD[NIST NVD API]
```

Only the session controller decides what happens next. Neither search nor NVD code may prompt or call the session. Keep main small:

```rust
mod cli;
mod cpe;
mod nvd;
mod search;
mod session;
mod ui;

fn main() -> anyhow::Result<()> {
    let args = cli::parse();
    let client = nvd::Client::new(&args)?;
    session::Session::new(args, client).run()
}
```

Illustrative interfaces, not compiled source. If integration tests need direct module access, expose a small library entry point (`lib.rs`) and keep the binary as a thin wrapper.
