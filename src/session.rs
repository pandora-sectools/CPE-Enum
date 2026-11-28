use crate::{cli::Search,cpe::fields,nvd::Nvd,search,ui};
use anyhow::Result;
pub fn run(mut s:Search,mut n:Nvd)->Result<()> {
 s.pattern()?;let mut raw=Vec::new();let mut complete=false;let mut displayed=Vec::new();let mut rows=Vec::new();let mut refresh=true;
 loop {
 if refresh {refresh=false;displayed.clear();raw.clear();rows.clear();complete=false;s.show();if s.active(){match search::fetch(&mut n,&s){Ok((v,c))=>{raw=v;complete=c;rows=search::project(&s,&raw,None)?;summary(&rows,complete,s.max_results);},Err(e)=>eprintln!("Search failed: {e:#}")}}else{println!("Enter a search criterion to begin.");}}
 let line=ui::prompt()?;match line.as_str(){"quit"|"q"|"exit"=>return Ok(()),"help"=>ui::help(),"criteria"=>s.show(),"view"=>{if let Err(e)=view(&s,&mut n){eprintln!("View failed: {e:#}");}},"reset"=>{s.cpe=None;s.cve=None;s.vendor=None;s.product=None;s.release=None;s.keyword=None;refresh=true;},
 "?"|"?v"|"?p"|"?r"=>{let field=match line.as_str(){"?v"=>Some(3),"?p"=>Some(4),"?r"=>Some(5),_ if rows.len()==1 && fields(&rows[0])[5]=="*"=>Some(5),_=>None};let view=search::project(&s,&raw,field)?;displayed.clear();summary(&view,complete,s.max_results);if view.len()<=s.max_results as usize && complete {ui::list(&view);displayed=view;}},
 _=>{if let Ok(i)=line.parse::<usize>(){if let Some(selected)=i.checked_sub(1).and_then(|j|displayed.get(j)){let selected=selected.clone(); match adopt(&mut s,&selected) { Ok(())=>{displayed.clear();refresh=true;}, Err(e)=>eprintln!("Selection failed: {e:#}") }}else{eprintln!("Invalid selection; use ? to list results");}}else{let input=line;let old=s.clone();match s.refine(&input){Ok(())=>{refresh=s!=old;},Err(e)=>eprintln!("{e}")}}}}
 }
}
fn summary(rows:&[String],complete:bool,limit:u32){if rows.len()>limit as usize{println!("At least {} matching CPEs\n\ntoo many results ! please refine your search",rows.len());}else if !complete{println!("{} matching CPEs (search incomplete; refine)",rows.len());}else{println!("{} matching CPEs",rows.len());if rows.len()==1{println!("{}",rows[0]);}}}

fn adopt(s:&mut Search, selected:&str)->Result<()> {
 let mut next=s.clone(); next.cpe=Some(selected.to_owned()); next.vendor=None; next.product=None; next.release=None; next.pattern()?; *s=next; Ok(())
}
fn view(s:&Search,n:&mut Nvd)->Result<()> {
 let f=s.pattern()?;
 if f[3]=="*" || f[4]=="*" || f[2..].iter().any(|v|v.contains('$')) { anyhow::bail!("Select or refine to a concrete vendor and product before view"); }
 let selected=f.join(":"); let selected=selected.as_str();
let f=fields(selected);let param=if f[2..6].iter().all(|v|v!="*"&&v!="-"){"cpeName"}else{"virtualMatchString"};let mut cves=n.pages("cves","vulnerabilities",&[(param.into(),selected.to_owned())],2000)?;if let Some(id)=&s.cve { if id!="*" { cves.retain(|v|v["cve"]["id"].as_str().is_some_and(|x|x.eq_ignore_ascii_case(id))); } } cves.sort_by_key(|v|v["cve"]["id"].as_str().unwrap_or("").to_owned());cves.dedup_by(|a,b|a["cve"]["id"]==b["cve"]["id"]);println!("{} CVEs found",cves.len());for item in cves{let c=&item["cve"];let id=c["id"].as_str().unwrap_or("Unknown");let desc=c["descriptions"].as_array().and_then(|a|a.iter().find(|v|v["lang"]=="en")).and_then(|v|v["value"].as_str()).unwrap_or("");println!("{id}\n{desc}\nhttps://nvd.nist.gov/vuln/detail/{id}\n");} Ok(())
}
#[cfg(test)] mod tests {
 use super::*; use clap::Parser;
 #[test] fn selection_adopts_identity_and_clears_overrides() {
 let mut s=Search::parse_from(["cpe-enum","--vendor","jquery","--product","datatables","--keyword","datatables"]);
 let name="cpe:2.3:a:sprymedia:datatables:1.10.1:*:*:*:*:jquery:*:*";
 adopt(&mut s,name).unwrap(); assert_eq!(s.pattern().unwrap().join(":"),name); assert!(s.vendor.is_none()); assert!(s.product.is_none()); assert_eq!(s.keyword.as_deref(),Some("datatables"));
 }
}

#[cfg(test)]
#[path = "tests/session.rs"]
mod regression_tests;
