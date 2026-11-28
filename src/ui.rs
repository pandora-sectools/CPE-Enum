use anyhow::Result;
use std::io::{self, Write};

const PROMPT: &str = r#"
--------------------------------------------------------
General:  criteria | view | reset | help | quit
Criteria: k: | cpe: | cve: | v: | p: | r:
Queries:  ? | ?v | ?p | ?r
Select:   <number>
--------------------------------------------------------

> "#;

const HELP: &str = r#"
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
Use view with a concrete vendor and product; the session stays open."#;

pub fn prompt() -> Result<String> {
    print!("{}", PROMPT);
    io::stdout().flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Ok("quit".into());
    }
    Ok(line.trim().into())
}

pub fn help() {
    println!("{}", HELP);
}

pub fn list(rows: &[String]) {
    for (i, row) in rows.iter().enumerate() {
        println!("{}: {}", i + 1, row);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn controls_are_documented() {
        for control in ["?v", "?p", "?r", "criteria", "view", "reset", "help", "quit", "<number>"] {
            assert!(PROMPT.contains(control));
            assert!(HELP.contains(control));
        }
        assert!(HELP.contains("Wildcards:"));
    }
}

#[cfg(test)]
#[path = "tests/ui.rs"]
mod regression_tests;
