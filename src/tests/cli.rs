use super::*;
fn blank()->Search { Search::parse_from(["cpe-enum"]) }
#[test] fn defaults(){let s=blank();assert_eq!(s.max_results,100);assert_eq!(s.max_pages,5);assert!(!s.active());}
#[test] fn cli_version_alias(){let s=Search::try_parse_from(["cpe-enum","--version","24.04","--max-pages","0"]).unwrap();assert_eq!(s.release.as_deref(),Some("24.04"));assert_eq!(s.max_pages,0);}
#[test] fn zero_limit_rejected(){assert!(Search::try_parse_from(["cpe-enum","--max-results","0"]).is_err());}
#[test] fn quoted_keyword(){let mut s=blank();s.refine("k:\"Microsoft Exchange\" p:exchange").unwrap();assert_eq!(s.keyword.as_deref(),Some("Microsoft Exchange"));assert_eq!(s.product.as_deref(),Some("exchange"));}
#[test] fn fields_persist_and_clear(){let mut s=blank();s.refine("v:canonical p:ubuntu_linux").unwrap();s.refine("r:24.04$").unwrap();assert_eq!(s.vendor.as_deref(),Some("canonical"));s.refine("r:").unwrap();assert_eq!(s.pattern().unwrap()[5],"*");}
#[test] fn invalid_input_is_atomic(){let mut s=blank();s.refine("p:ubuntu_linux").unwrap();for line in ["v:canonical bogus:x","v:canonical cve:bad","p:\"unclosed","r:24.*","v:canonical r"]{let old=s.clone();assert!(s.refine(line).is_err(),"{line}");assert_eq!(s,old);}}
#[test] fn cpe_replaces_overrides(){let mut s=blank();s.refine("v:old p:old r:1").unwrap();s.refine("cpe:cpe:2.3:a:new:product:2").unwrap();assert_eq!(&s.pattern().unwrap()[3..6], &["new","product","2"]);}
