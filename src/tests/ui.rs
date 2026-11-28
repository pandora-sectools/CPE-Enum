use super::*;
#[test] fn help_sections(){for section in ["General:","Search criteria:","Queries:","Wildcards:","Examples:"]{assert!(HELP.contains(section));}}
#[test] fn prompt_criteria_fields(){for field in ["k:","cpe:","cve:","v:","p:","r:"]{assert!(PROMPT.contains(field));assert!(HELP.contains(field));}assert!(!PROMPT.contains("show"));assert!(!PROMPT.contains("query |"));}
