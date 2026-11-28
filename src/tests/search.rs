use super::*;use clap::Parser;
fn criteria(line:&str)->Search{let mut s=Search::parse_from(["cpe-enum"]);s.refine(line).unwrap();s}
fn raw()->Vec<String>{["cpe:2.3:a:sprymedia:datatables:1.10.0:*:*:*:*:jquery:*:*","cpe:2.3:a:sprymedia:datatables:1.10.1:*:*:*:*:jquery:*:*","cpe:2.3:a:datatables:datatables.net:2.0:*:*:*:*:node.js:*:*"].into_iter().map(str::to_owned).collect()}
#[test] fn exact_product_ranks_first(){let rows=project(&criteria("p:datatables"),&raw(),None).unwrap();assert_eq!(rows.len(),2);assert!(rows[0].contains(":sprymedia:datatables:"));}
#[test] fn discovery_deduplicates_and_expands(){let s=criteria("v:jquery p:datatables");let mut data=raw();data.extend(raw());assert_eq!(project(&s,&data,None).unwrap().len(),1);assert_eq!(project(&s,&data,Some(5)).unwrap().len(),2);}
#[test] fn explicit_cpe_is_strict(){let s=criteria("cpe:cpe:2.3:a:jquery:datatables");assert!(project(&s,&raw(),None).unwrap().is_empty());}
#[test] fn deterministic_order(){let s=criteria("p:datatables");let mut data=raw();let a=project(&s,&data,None).unwrap();data.reverse();assert_eq!(a,project(&s,&data,None).unwrap());}
#[test] fn query_hint(){assert_eq!(query(&criteria("p:$datatables$")).unwrap(),vec![("keywordSearch".into(),"datatables".into())]);assert_eq!(query(&criteria("p:datatables k:jquery")).unwrap(),vec![("keywordSearch".into(),"jquery".into())]);}
#[test] fn unknown_release_not_listed(){let s=criteria("p:datatables");let data=vec!["cpe:2.3:a:sprymedia:datatables:*:*:*:*:*:jquery:*:*".into()];assert!(project(&s,&data,Some(5)).unwrap().is_empty());}
