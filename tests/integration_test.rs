use authentication::{audit, parse_service, Control, PamType};

#[test]
fn parses_and_audits_stack() {
    let rules = parse_service(
        "auth required pam_unix.so nullok\nauth requisite pam_deny.so\n\
         account required pam_unix.so\nsession optional pam_systemd.so\n",
        "sudo",
    );
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0].pam_type, PamType::Auth);
    assert_eq!(rules[0].control, Control::Required);
    let findings = audit(&rules);
    assert!(findings.iter().any(|f| f.contains("faillock")));
}

#[test]
fn weak_stack_flagged() {
    let rules = parse_service("auth optional pam_permit.so\n", "bad");
    let findings = audit(&rules);
    assert!(findings.iter().any(|f| f.contains("no unix/deny")));
}
