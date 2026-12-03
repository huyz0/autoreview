use autoreview_core::run_framework_checks;
use autoreview_test_support::init_repo;

const CSRF_RULE: &str = "scala-play-csrf-bypass-header-without-content-type-protection";
const COOKIE_RULE: &str = "scala-play-session-cookie-secure-disabled";

#[test]
fn reports_isolated_play_configuration_and_skips_ambiguous_overrides() {
    const CSRF_DOTTED: &str = r#"
play.filters.csrf.header.bypassHeaders {
  X-Requested-With = "*"
}
"#;
    const CSRF_NESTED: &str = r#"
play.filters.csrf {
  header.bypassHeaders {
    Csrf-Token = "nocheck"
  }
  contentType.blackList = ["text/plain", "application/x-www-form-urlencoded"]
}
"#;
    const CSRF_SAFE: &str = r#"
play.filters.csrf {
  header.bypassHeaders {
    X-Requested-With = "*"
  }
  contentType.blackList = [
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "text/plain"
  ]
}
"#;
    const CSRF_AMBIGUOUS: &str = r#"
play.filters.csrf {
  header.bypassHeaders {
    X-Requested-With = "*"
  }
}
play.filters.csrf {
  contentType.blackList = ["application/x-www-form-urlencoded", "multipart/form-data", "text/plain"]
}
"#;
    const CSRF_INCLUDE: &str = r#"
include "defaults.conf"
play.filters.csrf.header.bypassHeaders {
  X-Requested-With = "*"
}
"#;
    const CSRF_SUBSTITUTED_BLACKLIST: &str = r#"
play.filters.csrf {
  header.bypassHeaders {
    X-Requested-With = "*"
  }
  contentType.blackList = [
    ${sharedContentTypes}
  ]
}
"#;
    const SESSION_UNSAFE: &str = "session = {\n  secure = false\n}\n";
    const SESSION_SAFE: &str = "session = {\n  secure = true\n}\n";
    const SESSION_AMBIGUOUS: &str = r#"play.http.secret.key = "configured"
session = {
  secure = false
}
session = {
  secure = true
}
"#;
    const SESSION_INCLUDE: &str = r#"include "defaults.conf"
play.http.secret.key = "configured"
session = {
  secure = false
}
"#;
    const SESSION_UNRELATED: &str = "session = {\n  secure = false\n}\n";
    const SESSION_PLAY_CONTEXT: &str = r#"play.http.secret.key = "configured"
session = {
  secure = false
}
"#;
    const SESSION_CANONICAL: &str = "play.http.session.secure = false\n";
    const SESSION_CANONICAL_SAFE: &str = "play.http.session.secure = true\n";

    let cases = [
        ("csrf-dotted.conf", CSRF_DOTTED, CSRF_RULE, 1),
        ("csrf-nested.conf", CSRF_NESTED, CSRF_RULE, 1),
        ("csrf-safe.conf", CSRF_SAFE, CSRF_RULE, 0),
        ("csrf-ambiguous.conf", CSRF_AMBIGUOUS, CSRF_RULE, 0),
        ("csrf-include.conf", CSRF_INCLUDE, CSRF_RULE, 0),
        (
            "csrf-substitution.conf",
            CSRF_SUBSTITUTED_BLACKLIST,
            CSRF_RULE,
            0,
        ),
        ("session-unsafe.conf", SESSION_UNSAFE, COOKIE_RULE, 0),
        ("session-safe.conf", SESSION_SAFE, COOKIE_RULE, 0),
        ("session-ambiguous.conf", SESSION_AMBIGUOUS, COOKIE_RULE, 0),
        ("session-include.conf", SESSION_INCLUDE, COOKIE_RULE, 0),
        ("session-unrelated.conf", SESSION_UNRELATED, COOKIE_RULE, 0),
        ("session-play-context.conf", SESSION_PLAY_CONTEXT, COOKIE_RULE, 1),
        ("session-canonical.conf", SESSION_CANONICAL, COOKIE_RULE, 1),
        (
            "session-canonical-safe.conf",
            SESSION_CANONICAL_SAFE,
            COOKIE_RULE,
            0,
        ),
    ];

    for (path, source, rule, expected) in cases {
        let repo = init_repo(&[(path, source)]);
        let findings = run_framework_checks(repo.path(), &[path.to_owned()]);
        let matching: Vec<_> = findings
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(rule))
            .collect();
        assert_eq!(matching.len(), expected, "unexpected findings for {path}");
    }
}
