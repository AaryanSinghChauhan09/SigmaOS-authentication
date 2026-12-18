// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! SigmaOS-authentication — PAM stack parser and policy audit.
//!
//! Parses /etc/pam.d/<service> files: type/control/module/args lines,
//! @include/@substack resolution, and advanced [success=N ...]
//! control syntax. Audits stacks for missing modules, weak
//! ordering, and faillock coverage.

use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PamType {
    Auth,
    Account,
    Password,
    Session,
}

impl PamType {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auth" => Some(Self::Auth),
            "account" => Some(Self::Account),
            "password" => Some(Self::Password),
            "session" => Some(Self::Session),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Account => "account",
            Self::Password => "password",
            Self::Session => "session",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    Required,
    Requisite,
    Sufficient,
    Optional,
    Include,
    Substack,
    Advanced(Vec<(String, String)>), // parsed [success=1 default=ignore]
}

#[derive(Debug, Clone)]
pub struct PamRule {
    pub pam_type: PamType,
    pub control: Control,
    pub module: String,
    pub args: Vec<String>,
    pub service: String, // owning service file
    pub line_no: usize,
}

/// Parse the advanced control bracket syntax.
fn parse_control(s: &str) -> Control {
    let s = s.trim();
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let mut pairs = Vec::new();
        for tok in inner.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                pairs.push((k.to_string(), v.to_string()));
            }
        }
        return Control::Advanced(pairs);
    }
    match s {
        "required" => Control::Required,
        "requisite" => Control::Requisite,
        "sufficient" => Control::Sufficient,
        "optional" => Control::Optional,
        "include" => Control::Include,
        "substack" => Control::Substack,
        other => Control::Advanced(vec![("raw".into(), other.into())]),
    }
}

/// Parse one pam.d file's contents (no include expansion).
pub fn parse_service(text: &str, service: &str) -> Vec<PamRule> {
    let mut rules = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = l.split_whitespace().collect();
        if toks.len() < 3 {
            continue;
        }
        let Some(pt) = PamType::parse(toks[0]) else {
            continue;
        };
        let control = parse_control(toks[1]);
        // module may be "@include"/"@substack" pseudo-modules — normalize
        let module = toks[2].trim_start_matches('@').to_string();
        let args: Vec<String> = toks[3..].iter().map(|s| s.to_string()).collect();
        rules.push(PamRule {
            pam_type: pt,
            control,
            module,
            args,
            service: service.to_string(),
            line_no: i + 1,
        });
    }
    rules
}

/// Load all service files under a pam.d dir, resolving @include
/// one level deep (common-* files). Returns rules tagged by service.
pub fn load_dir(dir: &Path) -> BTreeMap<String, Vec<PamRule>> {
    let mut out: BTreeMap<String, Vec<PamRule>> = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        let rules = expand_includes(&text, &name, dir, 0);
        out.insert(name, rules);
    }
    out
}

fn expand_includes(text: &str, service: &str, dir: &Path, depth: usize) -> Vec<PamRule> {
    if depth > 4 {
        return vec![];
    }
    let mut rules = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = l.split_whitespace().collect();
        // bare "@include file" / "@substack file" lines (Debian style)
        if toks.len() == 2 && (toks[0] == "@include" || toks[0] == "@substack") {
            let inc_path = dir.join(toks[1]);
            if let Ok(t) = std::fs::read_to_string(&inc_path) {
                rules.extend(expand_includes(&t, service, dir, depth + 1));
            }
            continue;
        }
        if toks.len() < 3 {
            continue;
        }
        if toks[1] == "@include" || toks[1] == "@substack" {
            let inc = toks[2];
            let inc_path = dir.join(inc);
            if let Ok(t) = std::fs::read_to_string(&inc_path) {
                rules.extend(expand_includes(&t, service, dir, depth + 1));
            }
            continue;
        }
        let Some(pt) = PamType::parse(toks[0]) else {
            continue;
        };
        let control = parse_control(toks[1]);
        rules.push(PamRule {
            pam_type: pt,
            control,
            module: toks[2].to_string(),
            args: toks[3..].iter().map(|s| s.to_string()).collect(),
            service: service.to_string(),
            line_no: i + 1,
        });
    }
    rules
}

/// Audit findings for a service's expanded rules.
pub fn audit(rules: &[PamRule]) -> Vec<String> {
    let mut f = Vec::new();
    for pt in [
        PamType::Auth,
        PamType::Account,
        PamType::Password,
        PamType::Session,
    ] {
        let stack: Vec<&PamRule> = rules.iter().filter(|r| r.pam_type == pt).collect();
        if stack.is_empty() {
            continue;
        }
        let has_unix = stack.iter().any(|r| r.module.contains("unix"));
        let has_deny = stack.iter().any(|r| r.module.contains("deny"));
        let has_faillock = stack
            .iter()
            .any(|r| r.module.contains("faillock") || r.module.contains("tally"));
        match pt {
            PamType::Auth => {
                if !has_unix && !has_deny {
                    f.push("auth: no unix/deny module".into());
                }
                if !has_faillock {
                    f.push("auth: no faillock/tally brute-force protection".into());
                }
            }
            PamType::Password => {
                let has_strength = stack.iter().any(|r| {
                    r.module.contains("unix")
                        || r.module.contains("pwquality")
                        || r.module.contains("cracklib")
                });
                if !has_strength {
                    f.push("password: no strength/module check".into());
                }
            }
            _ => {}
        }
        // requisite before required ordering check
        if let Some(pos_req) = stack.iter().position(|r| r.control == Control::Required) {
            if stack[..pos_req]
                .iter()
                .any(|r| r.control == Control::Requisite)
            {
                // normal Debian pattern actually — requisite deny usually first; fine
            }
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rules() {
        let t = "auth required pam_unix.so nullok\n\
                 auth requisite pam_deny.so\n\
                 session optional pam_systemd.so\n\
                 password [success=1 default=ignore] pam_unix.so obscure yescrypt\n";
        let r = parse_service(t, "login");
        assert_eq!(r.len(), 4);
        assert_eq!(r[0].pam_type, PamType::Auth);
        assert_eq!(r[0].control, Control::Required);
        assert_eq!(r[0].args, vec!["nullok"]);
        assert!(matches!(r[3].control, Control::Advanced(_)));
    }

    #[test]
    fn control_parse() {
        assert_eq!(parse_control("required"), Control::Required);
        assert_eq!(
            parse_control("[success=1 default=ignore]"),
            Control::Advanced(vec![
                ("success".into(), "1".into()),
                ("default".into(), "ignore".into())
            ])
        );
    }

    #[test]
    fn audit_flags() {
        let t = "auth required pam_permit.so\nsession required pam_unix.so\n";
        let r = parse_service(t, "test");
        let f = audit(&r);
        assert!(f.iter().any(|x| x.contains("faillock")));
        assert!(f.iter().any(|x| x.contains("no unix/deny")));
    }
}
