use authentication::*;
use std::path::Path;

fn main() {
    let dir = Path::new("/etc/pam.d");
    let services = load_dir(dir);
    println!("pam.d services: {}", services.len());
    let mut total_rules = 0;
    let mut findings_total = 0;
    for (name, rules) in &services {
        total_rules += rules.len();
        let f = audit(rules);
        findings_total += f.len();
        if !f.is_empty() {
            println!("  {name}: {} rules, findings:", rules.len());
            for x in f.iter().take(4) {
                println!("    ! {x}");
            }
        }
    }
    println!("total rules: {total_rules}, findings: {findings_total}");
    // module usage histogram
    let mut mods: std::collections::BTreeMap<String, usize> = Default::default();
    for rules in services.values() {
        for r in rules {
            *mods.entry(r.module.clone()).or_default() += 1;
        }
    }
    println!("top modules:");
    let mut v: Vec<_> = mods.into_iter().collect();
    v.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    for (m, n) in v.iter().take(12) {
        println!("  {m}: {n}");
    }
}
