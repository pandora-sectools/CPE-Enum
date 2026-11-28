use anyhow::{Result,bail,Context};
use clap::Parser;
#[derive(Parser, Debug, Clone, PartialEq, Eq)]
#[command(about = "Find NVD CPEs and list associated CVEs")]
pub struct Search {
    /// Restrict CPE discovery to vulnerable matches for this CVE.
    #[arg(long)] pub cve: Option<String>,
    /// Discover product identities independently of strict filters.
    #[arg(long)] pub keyword: Option<String>,
    #[arg(long)] pub cpe: Option<String>,
    #[arg(long)] pub vendor: Option<String>,
    #[arg(long)] pub product: Option<String>,
    #[arg(long, alias = "version")] pub release: Option<String>,
    /// Maximum number of CPEs to display before requiring refinement.
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..))]
    pub max_results: u32,
    /// Maximum NVD CPE pages per search (0 = unlimited).
    #[arg(long, default_value_t = 5)]
    pub max_pages: usize,
}

impl Search {
    pub fn refine(&mut self,line:&str)->Result<()> {
        let mut next=self.clone();
        let mut tokens=Vec::new(); let mut token=String::new(); let mut quote=None;
        for c in line.chars() {
            if let Some(q)=quote { if c==q { quote=None; } else { token.push(c); } }
            else if c=='\'' || c=='"' { quote=Some(c); }
            else if c.is_whitespace() { if !token.is_empty() { tokens.push(std::mem::take(&mut token)); } }
            else { token.push(c); }
        }
        if quote.is_some() { bail!("Unclosed quote"); }
        if !token.is_empty() { tokens.push(token); }
        if tokens.is_empty() { bail!("Use field:value"); }
        for token in tokens {
            let (key,v)=token.split_once(':').context("Expected field:value")?;
            let value=Some(if v.is_empty() { "*".into() } else { v.to_owned() });
            match key.to_lowercase().as_str() {
                "cpe"|"c"=> { next.cpe=if v.is_empty() || v=="*" {None} else {value}; next.vendor=None; next.product=None; next.release=None; },
                "keyword"|"k"=>next.keyword=if v.is_empty() || v=="*" {None} else {value}, "vendor"|"v"=>next.vendor=value, "product"|"p"=>next.product=value, "release"|"version"|"r"=>next.release=value,
                "cve"|"cv"=>next.cve=if v.is_empty() || v=="*" {None} else {value}, _=>bail!("Unknown field {key}")
            }
        }
        next.pattern()?; *self=next; Ok(())
    }
}

pub fn parse() -> Search { Search::parse_from(std::env::args().map(|a| if a == "-cpe" { "--cpe".into() } else { a })) }

#[cfg(test)]
#[path = "tests/cli.rs"]
mod regression_tests;
