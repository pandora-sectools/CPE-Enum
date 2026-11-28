use crate::{cli::Search,cpe::{fields,glob_matches,unescape},nvd::Nvd};
use anyhow::Result;
use std::collections::BTreeMap;
pub fn query(s:&Search)->Result<Vec<(String,String)>> {
 let f=s.pattern()?;
 if s.cpe.is_some(){return s.params();}
 let hint=s.keyword.as_deref().or_else(|| [4,3].iter().find_map(|&i| f[i].split('$').filter(|x| *x!="*" && x.len()>=2).max_by_key(|x|x.len())));
 Ok(hint.map(|h|vec![("keywordSearch".into(),h.into())]).unwrap_or(s.params()?))
}
pub fn project(s:&Search, raw:&[String], field:Option<usize>)->Result<Vec<String>> {
 let p=s.pattern()?; let mut out=BTreeMap::<String,i32>::new();
 for name in raw { let f=fields(name); if f.len()!=13 {continue;} let mut score=0; let mut ok=true;
 for i in 2..13 { if p[i]=="*" {continue;} let v=unescape(&f[i]);
 if glob_matches(&p[i],&v){score+=if i==4 {100} else {30};continue;}
 if s.cpe.is_none() && !p[i].contains('$') && i==3 && glob_matches(&p[i],&f[10]) {score+=20;continue;}
 if s.cpe.is_none() && !p[i].contains('$') && i==4 && v.to_lowercase().contains(&p[i].to_lowercase()) {score+=10;continue;}
 ok=false;break;
 } if !ok {continue;}
 let mut projected=f.clone(); for i in 2..13 { if ![2,3,4,10].contains(&i) && p[i]=="*" && field!=Some(i) {projected[i]="*".into();} }
 if field==Some(3) {for i in [4,5,10] {if p[i]=="*" {projected[i]="*".into();}}}
 if field==Some(5) && matches!(f[5].as_str(),"*"|"-"){continue;}
 let entry=out.entry(projected.join(":")).or_insert(score); *entry=(*entry).max(score);
 } let mut rows:Vec<_>=out.into_iter().collect();rows.sort_by(|a,b|b.1.cmp(&a.1).then(a.0.cmp(&b.0)));Ok(rows.into_iter().map(|x|x.0).collect())
}
pub fn fetch(n:&mut Nvd,s:&Search)->Result<(Vec<String>,bool)>{n.candidates(s,&query(s)?)}
#[cfg(test)] mod tests {use super::*;use clap::Parser;
#[test] fn jquery_target_and_release(){let mut s=Search::parse_from(["cpe-enum","--product","datatables","--vendor","jquery"]);let raw=vec!["cpe:2.3:a:sprymedia:datatables:1.10.0:*:*:*:*:jquery:*:*".into(),"cpe:2.3:a:datatables:datatables.net:2.0:*:*:*:*:node.js:*:*".into()];assert_eq!(project(&s,&raw,None).unwrap().len(),1);assert!(project(&s,&raw,Some(5)).unwrap()[0].contains(":1.10.0:"));s.refine("r:1.0.0$").unwrap();assert!(project(&s,&raw,None).unwrap().is_empty());}
#[test] fn malformed_atomic(){let mut s=Search::parse_from(["cpe-enum"]);let old=s.clone();assert!(s.refine("v:jquery r").is_err());assert_eq!(s,old);}
}

#[cfg(test)]
#[path = "tests/search.rs"]
mod regression_tests;
