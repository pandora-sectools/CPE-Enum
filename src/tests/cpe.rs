use super::*;use clap::Parser;
fn blank()->Search{Search::parse_from(["cpe-enum"])}
#[test] fn anchored_globs(){for (p,v,want) in [("24.04$","24.04",true),("24.04$","24.04.1",true),("24.04","24.04.1",false),("$data$","DataTables",true),("a$b","ab",true),("a$b","ac",false),("*","abc",false),("$","",true)]{assert_eq!(glob_matches(p,v),want,"{p} / {v}");}}
#[test] fn escaped_colon(){assert_eq!(fields(r"a:b\:c:d"),vec!["a","b\\:c","d"]);assert_eq!(unescape(r"b\:c"),"b:c");}
#[test] fn pattern_padding(){let mut s=blank();s.refine("cpe:cpe:2.3:o:canonical:ubuntu_linux").unwrap();let f=s.pattern().unwrap();assert_eq!(f.len(),13);assert!(f[5..].iter().all(|x|x=="*"));}
#[test] fn invalid_patterns(){for line in ["cpe:cpe:2.2:a:x:y","cpe:cpe:2.3:z:x:y","p:foo*","cve:CVE-2024-12"]{assert!(blank().refine(line).is_err(),"{line}");}}
#[test] fn api_params_remove_custom_globs(){let mut s=blank();s.refine("v:canonical p:ubuntu_linux r:24.$").unwrap();assert_eq!(s.params().unwrap(),vec![("cpeMatchString".into(),"cpe:2.3:*:canonical:ubuntu_linux:*:*:*:*:*:*:*:*".into())]);}
#[test] fn strict_projection(){let mut s=blank();s.refine("p:ubuntu_linux r:24.$").unwrap();assert_eq!(s.project("cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*").unwrap(),"cpe:2.3:*:*:ubuntu_linux:24.04:*:*:*:*:*:*:*");assert!(s.project("cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*").is_none());assert!(s.project("bad").is_none());}
