use anyhow::{Result,bail};
use crate::cli::Search;
// Split a formatted CPE without splitting escaped colons.
pub fn fields(s: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut escaped = false;
    for c in s.chars() {
        if c == ':' && !escaped { out.push(String::new()); }
        else { out.last_mut().unwrap().push(c); }
        escaped = c == '\\' && !escaped;
    }
    out
}
// Glob matching is anchored to the entire field. Only '$' is a search wildcard.
pub fn glob_matches(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let value: Vec<char> = value.to_lowercase().chars().collect();
    let mut dp = vec![false; value.len() + 1];
    dp[0] = true;
    for c in pattern {
        if c == '$' {
            for j in 1..=value.len() { dp[j] = dp[j] || dp[j-1]; }
        } else {
            for j in (1..=value.len()).rev() { dp[j] = dp[j-1] && c == value[j-1]; }
            dp[0] = false;
        }
    }
    dp[value.len()]
}
pub fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' { out.push(chars.next().unwrap_or(c)); } else { out.push(c); }
    }
    out
}
impl Search {
    pub fn pattern(&self) -> Result<Vec<String>> {
        let mut f = vec!["*".to_owned(); 13];
        f[0] = "cpe".into(); f[1] = "2.3".into();
        if let Some(cpe) = &self.cpe {
            let parts = fields(cpe);
            if parts.len() < 3 || parts.len() > 13 || parts[0] != "cpe" || parts[1] != "2.3" { bail!("Expected CPE 2.3 pattern"); }
            for (i, v) in parts.into_iter().enumerate().skip(2) { f[i] = if v.is_empty() { "*".into() } else { v }; }
        }
        for (i,v) in [(3,&self.vendor),(4,&self.product),(5,&self.release)] {
            if let Some(v) = v { f[i] = if v.is_empty() { "*".into() } else { v.to_lowercase() }; }
        }
        for v in &f[2..] {
            if v != "*" && (v.contains('*') || !v.chars().all(|c| c.is_ascii_alphanumeric() || "_.-$".contains(c))) { bail!("Invalid CPE field {v}; use $ for search wildcards, * for unspecified fields"); }
        }
        if !matches!(f[2].as_str(), "*" | "a" | "o" | "h" | "$") { bail!("Invalid CPE part"); }
        if let Some(id) = &self.cve {
            let id = id.to_ascii_uppercase(); let p: Vec<_> = id.split('-').collect();
            if id != "*" && (p.len()!=3 || p[0]!="CVE" || p[1].len()!=4 || p[2].len()<4 || !p[1..].iter().all(|v| v.bytes().all(|b| b.is_ascii_digit()))) { bail!("Invalid CVE identifier"); }
        }
        Ok(f)
    }
    pub fn active(&self) -> bool { self.keyword.is_some() || self.cve.as_deref().is_some_and(|v| v != "*") || self.pattern().map_or(true, |f| f[2..].iter().any(|v| v != "*")) }
    pub fn show(&self) { if let Ok(f)=self.pattern() { println!("\nCurrent CPE: {}", f.join(":")); } println!("CVE: {}",self.cve.as_deref().unwrap_or("*")); println!("Keyword: {}",self.keyword.as_deref().unwrap_or("*")); }
    pub fn params(&self) -> Result<Vec<(String,String)>> {
        let mut f=self.pattern()?;
        for v in &mut f[2..] { if v.contains('$') { *v="*".into(); } }
        Ok(if f[2..].iter().any(|v| v!="*") { vec![("cpeMatchString".into(),f.join(":"))] } else { vec![] })
    }
    pub fn project(&self, cpe: &str) -> Option<String> {
        let mut p=self.pattern().ok()?; let f=fields(cpe);
        if f.len()!=13 { return None; }
        for i in 2..13 {
            if p[i]=="*" { continue; }
            if !glob_matches(&p[i], &unescape(&f[i])) { return None; }
            if p[i].contains('$') { if f[i] == "*" || f[i] == "-" { return None; } p[i]=f[i].clone(); }
        }
        Some(p.join(":"))
    }
}

#[cfg(test)]
#[path = "tests/cpe.rs"]
mod regression_tests;
