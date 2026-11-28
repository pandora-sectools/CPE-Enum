use anyhow::{Result,bail,Context};
use reqwest::blocking::Client;
use serde_json::Value;
use std::{time::{Duration,Instant},thread};
use crate::cli::Search;
// Walk NVD applicability configurations, excluding environmental-only matches.
pub fn vulnerable_ids(value: &Value, ids: &mut std::collections::BTreeSet<String>) {
    if let Some(items) = value.as_array() {
        for item in items { vulnerable_ids(item, ids); }
    } else if let Some(obj) = value.as_object() {
        if value["negate"].as_bool() == Some(true) { return; }
        if value["vulnerable"].as_bool() == Some(true) {
            if let Some(id) = value["matchCriteriaId"].as_str() { ids.insert(id.to_owned()); }
        }
        for child in obj.values() { vulnerable_ids(child, ids); }
    }
}
pub struct Nvd { client: Client, key: Option<String>, last: Option<Instant>, cache: std::collections::HashMap<String,Value> }
impl Nvd {
    pub fn new() -> Result<Self> {
        Ok(Self { client: Client::builder().timeout(Duration::from_secs(90)).build()?, key: std::env::var("NVD_API_KEY").ok().filter(|s| !s.is_empty()), last: None, cache: Default::default() })
    }
    pub fn get(&mut self, endpoint: &str, params: &[(String, String)]) -> Result<Value> {
        let cache_key = format!("{endpoint}:{params:?}");
        if let Some(v)=self.cache.get(&cache_key) { return Ok(v.clone()); }
        let delay = Duration::from_millis(if self.key.is_some() { 700 } else { 6100 });
        for attempt in 0..5 {
            if let Some(last) = self.last { thread::sleep(delay.saturating_sub(last.elapsed())); }
            self.last = Some(Instant::now());
            let mut req = self.client.get(format!("https://services.nvd.nist.gov/rest/json/{endpoint}/2.0")).query(params);
            if let Some(key) = &self.key { req = req.header("apiKey", key); }
            let res = req.send().context("NVD request failed")?;
            let status = res.status();
            if (status.as_u16() == 429 || status.is_server_error()) && attempt < 4 {
                let wait = res.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok()).unwrap_or(6 * (1 << attempt));
                eprintln!("NVD returned {status}; retrying in {wait}s"); thread::sleep(Duration::from_secs(wait)); continue;
            }
            if !status.is_success() {
                let message = res.headers().get("message").and_then(|v| v.to_str().ok()).unwrap_or("");
                bail!("NVD HTTP {status}: {message}");
            }
            let value: Value = res.json().context("Invalid NVD JSON")?; self.cache.insert(cache_key,value.clone()); return Ok(value);
        }
        bail!("NVD retries exhausted")
    }
    pub fn pages(&mut self, endpoint: &str, array: &str, params: &[(String, String)], size: usize) -> Result<Vec<Value>> {
        let mut out = Vec::new(); let mut start = 0;
        loop {
            let mut p = params.to_vec();
            p.push(("startIndex".into(), start.to_string()));
            p.push(("resultsPerPage".into(), size.to_string()));
            let data = self.get(endpoint, &p)?;
            let total = data["totalResults"].as_u64().context("Missing totalResults")? as usize;
            let items = data[array].as_array().context("Missing results array")?;
            if items.is_empty() { if start < total { bail!("Incomplete NVD pagination"); } break; }
            start += items.len(); out.extend(items.iter().cloned());
            eprintln!("Retrieved {start}/{total} {array}");
            if start >= total { break; }
        }
        Ok(out)
    }
    pub fn search_cve(&mut self, search: &Search, id: &str) -> Result<(Vec<String>, bool)> {
        let id = id.trim().to_ascii_uppercase();
        let parts: Vec<_> = id.split('-').collect();
        if parts.len() != 3 || parts[0] != "CVE" || parts[1].len() != 4 || parts[2].len() < 4 || !parts[1..].iter().all(|p| p.bytes().all(|b| b.is_ascii_digit())) {
            bail!("Expected a CVE ID such as CVE-2021-41773");
        }
        let data = self.get("cves", &[("cveId".into(), id)])?;
        let items = data["vulnerabilities"].as_array().context("Missing vulnerabilities")?;
        let mut ids = std::collections::BTreeSet::new();
        for item in items { vulnerable_ids(&item["cve"]["configurations"], &mut ids); }
        let mut names = std::collections::BTreeSet::new();
        let mut requests = 0usize;
        for match_id in ids {
            if search.max_pages != 0 && requests >= search.max_pages {
                return Ok((names.into_iter().collect(), false));
            }
            let data = self.get("cpematch", &[("matchCriteriaId".into(), match_id)])?;
            requests += 1;
            let strings = data["matchStrings"].as_array().context("Missing matchStrings")?;
            if strings.is_empty() { bail!("NVD match criterion unavailable; cannot complete CVE search"); }
            for entry in strings {
                let m = &entry["matchString"];
                if let Some(matches) = m["matches"].as_array() {
                    for item in matches {
                        if let Some(name) = item["cpeName"].as_str() {
                            names.insert(name.to_owned());
                            
                    
                        }
                    }
                } else { eprintln!("No dictionary CPE expansion for criterion {}", m["criteria"]); }
            }
        }
        Ok((names.into_iter().collect(), true))
    }
    pub fn candidates(&mut self, search:&Search, params:&[(String,String)]) -> Result<(Vec<String>,bool)> {
        if let Some(id)=&search.cve { if id!="*" { return self.search_cve(search,id); } }
        let mut out=Vec::new(); let mut start=0usize; let mut pages=0;
        loop { let mut p=params.to_vec(); p.push(("startIndex".into(),start.to_string())); p.push(("resultsPerPage".into(),"1000".into()));
            let data=self.get("cpes",&p)?; let total=data["totalResults"].as_u64().context("Missing totalResults")? as usize;
            let items=data["products"].as_array().context("Missing products")?;
            if items.is_empty() && start<total { bail!("Incomplete NVD pagination"); }
            for item in items { if item["cpe"]["deprecated"].as_bool()!=Some(true) { if let Some(n)=item["cpe"]["cpeName"].as_str(){out.push(n.to_owned());} } }
            start+=items.len(); pages+=1; if start>=total{return Ok((out,true));} if search.max_pages!=0 && pages>=search.max_pages{return Ok((out,false));}
        }
    }
}

#[cfg(test)]
#[path = "tests/nvd.rs"]
mod regression_tests;
