# cpe-enum v0.4.3
Rust CLI for NVD CPE discovery and CVE enumeration.

```sh
cargo test
cargo build --release
./target/release/cpe-enum --product datatables
```
Use `?` to list identities or drill into releases, `?v`, `?p`, `?r` for explicit discovery, and a displayed number to adopt its CPE; use `view` to retrieve CVEs without exiting. No automatic fallback or selection. Set `NVD_API_KEY` optionally. See [usage](docs/USAGE.md) and [architecture](docs/architecture/README.md).

Source release: compilation and live API testing not verified. Keyword discovery is not exhaustive across the dictionary; page limits also constrain results. Architecture documents describe the target design, not a certification of implementation completeness.

## Tests

Run `cargo test` for offline unit tests. See [testing guide](docs/TESTING.md).
