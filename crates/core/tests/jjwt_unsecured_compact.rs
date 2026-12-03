use autoreview_core::run_framework_checks;
use autoreview_test_support::init_repo;

const RULE: &str = "java-jjwt-unsecured-compaction";

#[test]
fn reports_unsecured_jjwt_compaction_on_the_same_builder_chain() {
    let path = "Tokens.java";
    let source = r#"
import io.jsonwebtoken.Jwts;
import java.security.Key;

class Tokens {
    String legacy() {
        return Jwts.builder().setSubject("account").compact(); // finding
    }

    String modernClaims() {
        return Jwts.builder().claims().subject("account").and().compact(); // finding
    }

    String throughLocalBuilder() {
        var builder = Jwts.builder().setSubject("account");
        return builder.compact(); // finding
    }

    void signedAndUnsignedInSameMethod(Key key) {
        String signed = Jwts.builder().setSubject("account").signWith(key).compact();
        String unsigned = Jwts.builder().setSubject("account").compact(); // finding
    }
}
"#;
    assert_findings(path, source, &[7, 11, 16, 21]);
}

#[test]
fn keeps_signed_encrypted_unused_and_unproven_builders_clean() {
    let path = "TokenControls.java";
    let source = r#"
import io.jsonwebtoken.Jwts;
import java.security.Key;

class TokenControls {
    String signedInEarlierStatement(Key key) {
        var builder = Jwts.builder().setSubject("account").signWith(key);
        return builder.compact();
    }

    String encrypted(Key key, Object algorithm) {
        return Jwts.builder().content("illustrative", "text/plain")
                .encryptWith(key, algorithm).compact();
    }

    void unusedBuilder() {
        var builder = Jwts.builder().setSubject("account");
    }

    String lookalike() {
        return CustomJwts.builder().compact();
    }

    String reassignedBuilder() {
        var builder = Jwts.builder().setSubject("account");
        builder = replacement();
        return builder.compact();
    }

    String unknownHelper() {
        return buildToken().compact();
    }

    private Object replacement() { return new Object(); }
    private Object buildToken() { return new Object(); }
}
"#;
    assert_findings(path, source, &[]);
}

#[test]
fn distinguishes_stable_aliases_from_builders_signed_through_an_alias() {
    let source = r#"import io.jsonwebtoken.Jwts;
class Alias {
    String unsigned() {
        var builder = Jwts.builder().subject("account");
        var alias = builder;
        return alias.compact();
    }
    String signed(Key key) {
        var builder = Jwts.builder().subject("account");
        var alias = builder;
        builder.signWith(key);
        return alias.compact();
    }
}
"#;
    assert_findings("Alias.java", source, &[6]);
}

#[test]
fn reports_explicit_unsecured_parsing_on_a_proven_jjwt_parser() {
    let path = "Parsers.java";
    let source = r#"import io.jsonwebtoken.Jwts;
class Parsers {
    Object insecure(String token) {
        return Jwts.parser().unsecured().build().parseUnsecuredClaims(token);
    }
    Object viaAlias(String token) {
        var parser = Jwts.parser().requireIssuer("issuer").unsecured().build();
        return parser.parse(token);
    }
    Object signed(String token, Key key) {
        return Jwts.parser().unsecured().verifyWith(key).build().parseSignedClaims(token);
    }
    Object disabled(String token) {
        return Jwts.parser().build().parseUnsecuredClaims(token);
    }
    Object lookalike(String token) {
        return CustomJwts.parser().unsecured().build().parse(token);
    }
}
"#;
    let repo = init_repo(&[(path, source)]);
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some("java-jjwt-unsecured-parser"))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, [4, 8]);
}

fn assert_findings(path: &str, source: &str, expected_lines: &[u32]) {
    let repo = init_repo(&[(path, source)]);
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected_lines, "unexpected findings in {path}");
}
