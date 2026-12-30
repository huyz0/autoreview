use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use autoreview_core::analyzers::gitleaks;
use autoreview_schema::{AgentFinding, Finding, Location, PatchSafety, FIX_META_KEY};

const QUOTES: [char; 3] = ['"', '\'', '`'];

/// Shorter values in quotes are in too many rules by chance.
const MIN_QUOTED: usize = 4;

/// The credentials that a review found written in the source, to keep them out
/// of the suggested patches: a patch also holds the lines around the change,
/// and a model can put any text in it.
#[derive(Default)]
pub(super) struct Credentials {
    /// By file, the lines with a credential. It can be a password that reads
    /// like a word, so they are only looked for in patches of the same file.
    lines: BTreeMap<String, HashSet<String>>,
    /// Keys and tokens, which nothing else in a patch looks like.
    keys: BTreeSet<String>,
}

impl Credentials {
    /// Goes by the findings about a credential in the source. They point to
    /// the credential or to the call that takes it, and to where it is defined.
    pub fn reported_in(findings: &[AgentFinding], root: &Path) -> Self {
        let mut credentials = Self::default();
        let mut sources = HashMap::new();
        for finding in findings.iter().filter(|finding| is_about_a_credential(finding)) {
            for location in std::iter::once(&finding.location).chain(finding.related_locations.iter().flatten()) {
                let source = sources.entry(&location.path).or_insert_with(|| {
                    let bytes = std::fs::read(root.join(&location.path)).unwrap_or_default();
                    String::from_utf8_lossy(&bytes).lines().map(str::to_string).collect::<Vec<_>>()
                });
                let start = location.range.start_line.saturating_sub(1) as usize;
                let end = location.range.end_line.unwrap_or(0).max(location.range.start_line) as usize;
                let is_primary = std::ptr::eq(location, &finding.location);
                let is_yaml = location.path.ends_with(".yaml") || location.path.ends_with(".yml");
                let end = if is_primary && is_yaml && !is_from_gitleaks(finding) { end.max(end_of_yaml_value(source, start)) } else { end }.min(source.len());
                for line in source.get(start..end).unwrap_or_default() {
                    let line = line.trim();
                    // A credential without quotes, as in YAML or a long string,
                    // is where the finding is, or fills lines of its own. A
                    // single line elsewhere can be an import.
                    let is_call = is_code(&location.path) && (line.contains('(') || line.ends_with([',', ';', '{', ')']));
                    let is_bare = is_from_gitleaks(finding) || !is_call && (is_primary || end - start > 1);
                    if is_bare || line.contains(QUOTES) && !is_import(&location.path, line) {
                        credentials.add(&location.path, line);
                    }
                }
            }
        }
        credentials
    }

    fn add(&mut self, path: &str, line: &str) {
        if !line.contains(char::is_alphanumeric) {
            return;
        }
        self.lines.entry(path.to_string()).or_default().insert(line.to_string());
        // Names in code can look like keys: `jwt.SigningMethodHS256`. So there,
        // only from the first text in quotes to the last.
        let quoted = line.find(QUOTES).zip(line.rfind(QUOTES)).filter(|_| is_code(path));
        let values = quoted.map_or(line, |(start, end)| &line[start..end]);
        // `API_KEY=…`, or `user:…@` in a URL.
        let words = values.split(|c: char| c.is_whitespace() || c == '\\' || QUOTES.contains(&c) || ",;:@&=?(){}[]".contains(c));
        self.keys.extend(words.filter(|word| is_key(word)).map(str::to_string));
    }

    /// Takes the patch out of each finding whose patch shows a credential.
    /// Returns how many were taken out.
    pub fn withhold_patches<'a>(&self, findings: impl Iterator<Item = &'a mut Finding>) -> usize {
        let mut withheld = 0;
        for finding in findings {
            let Some(suggestion) = &mut finding.suggestion else { continue };
            if suggestion.patch.as_ref().is_some_and(|patch| self.shown_in(&finding.location.path, patch)) {
                withheld += 1;
                suggestion.patch = None;
                suggestion.safety = PatchSafety::NeedsReview;
                suggestion.description.push_str(" (The patch is left out, as it can show a credential.)");
                if let Some(meta) = &mut finding.meta {
                    meta.remove(FIX_META_KEY);
                }
            }
        }
        withheld
    }

    /// Whether one of them stands on the lines of `location`.
    pub fn is_on(&self, root: &Path, location: &Location) -> bool {
        let Some(lines) = self.lines.get(&location.path) else { return false };
        let source = std::fs::read(root.join(&location.path)).unwrap_or_default();
        let (start, end) = (location.range.start_line.max(1), location.range.end_line.unwrap_or(0).max(location.range.start_line));
        let count = (end + 1).saturating_sub(start) as usize;
        String::from_utf8_lossy(&source).lines().skip(start as usize - 1).take(count).any(|line| lines.contains(line.trim()))
    }

    /// Whether `text`, drafted from the file at `path`, shows one. A rule can
    /// quote a value without the line around it.
    pub fn shown_in_rule(&self, path: &str, text: &str) -> bool {
        let quoted = |line: &String| {
            let values = QUOTES.iter().flat_map(|quote| line.split(*quote).skip(1).step_by(2));
            values.map(str::trim).any(|value| value.len() >= MIN_QUOTED && text.contains(value))
        };
        self.shown_in(path, text) || self.lines.get(path).is_some_and(|lines| lines.iter().any(quoted))
    }

    fn shown_in(&self, path: &str, patch: &str) -> bool {
        let is_header = |line: &&str| line.starts_with("--- ") || line.starts_with("+++ ");
        let is_of = |file: &str| file == path || patch.lines().filter(is_header).any(|line| line.contains(file));
        let mut files = self.lines.iter().filter(|(file, _)| is_of(file));
        let shows_line = files.any(|(_, lines)| {
            patch.lines().any(|line| {
                // Without the sign of the patch, or after the place of a hunk.
                if let Some((_, heading)) = line.strip_prefix("@@").and_then(|rest| rest.split_once("@@")) {
                    // Git cuts it after 80 bytes.
                    let is_cut = heading.len() >= 70;
                    return lines.contains(heading.trim()) || is_cut && lines.iter().any(|line| line.starts_with(heading.trim()));
                }
                lines.contains(line.strip_prefix(['+', '-', ' ']).unwrap_or(line).trim())
            })
        });
        shows_line || self.keys.iter().any(|key| patch.contains(key.as_str()))
    }
}

#[cfg(test)]
pub(super) fn credentials_in(findings: &[AgentFinding], root: &Path) -> Credentials {
    Credentials::reported_in(findings, root)
}

fn is_about_a_credential(finding: &AgentFinding) -> bool {
    let has = |key: &str, start: &str| {
        let value = finding.meta.as_ref().and_then(|meta| meta.get(key));
        let values = value.map_or(&[][..], |value| value.as_array().map_or(std::slice::from_ref(value), Vec::as_slice));
        values.iter().filter_map(|value| value.as_str()).any(|value| value.starts_with(start))
    };
    // Semgrep's rules write "CWE-798: Use of Hard-coded Credentials".
    is_from_gitleaks(finding) || has("cwe", "CWE-798") || has("subcategory", "secrets.hardcoded")
}

/// Where a value in YAML ends that starts in the line `start`, as a finding
/// only gives that line. The lines of a value stand deeper than its key.
fn end_of_yaml_value(source: &[String], start: usize) -> usize {
    let Some(first) = source.get(start) else { return 0 };
    let indent = |line: &str| line.len() - line.trim_start_matches([' ', '-']).len();
    let is_deeper = |line: &str, than: usize| line.trim().is_empty() || indent(line) > than;
    // The key is in the same line, or above: `key: |`, or only `key:`.
    let above = source[..start].iter().rfind(|line| !line.trim().is_empty());
    let opens_block = above.is_some_and(|line| {
        let mark = line.split(" #").next().unwrap_or_default().split_whitespace().next_back().unwrap_or_default();
        matches!(mark.trim_end_matches(|c: char| c == '+' || c == '-' || c.is_ascii_digit()), "|" | ">")
    });
    let is_text = first.trim_start().starts_with(QUOTES) && !first.contains("\": ") && !first.contains("': ");
    let has_key = first.contains(": ") && !is_text;
    let key = if has_key && !opens_block { indent(first) } else {
        let first = first.len() - first.trim_start().len();
        source[..start].iter().rfind(|line| !is_deeper(line, first.saturating_sub(1))).map_or(0, |line| indent(line))
    };
    start + 1 + source[start + 1..].iter().take_while(|line| is_deeper(line, key)).count()
}

/// Whether `line` only names a module, also in a group of Go's imports.
fn is_import(path: &str, line: &str) -> bool {
    line.starts_with("import ") || path.ends_with(".go") && line.contains('/') && line.ends_with('"') && !line.contains(['(', '='])
}

fn is_code(path: &str) -> bool {
    let extension = Path::new(path).extension().and_then(|extension| extension.to_str());
    !matches!(extension, None | Some("yaml" | "yml" | "json" | "sh" | "env" | "tf" | "tfvars" | "properties"))
}

fn is_from_gitleaks(finding: &AgentFinding) -> bool {
    finding.source.rule_id.as_deref() == Some(gitleaks::RULE_ID)
}

/// Whether `word` looks made up by a program: a long part of it mixes letters
/// and digits, unlike `claude-sonnet-20250514` or `asia-northeast1`.
fn is_key(word: &str) -> bool {
    let mixes = |part: &str| {
        let stem = part.trim_end_matches(|c: char| c.is_ascii_digit());
        part.len() >= 8 && stem.contains(|c: char| c.is_ascii_alphabetic()) && (stem.contains(|c: char| c.is_ascii_digit()) || part.len() > stem.len() + 2)
    };
    word.len() >= 12 && word.split(|c: char| !c.is_ascii_alphanumeric()).any(mixes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_core::analyzers::{framework_checks, kubernetes, terraform};

    fn credentials(root: &Path, path: &str) -> Credentials {
        let paths = [path.to_string()];
        let mut findings = framework_checks::review_framework_checks(root, &paths, &[]).findings;
        findings.extend(terraform::run(root, &paths, |_| true).unwrap().findings);
        findings.extend(kubernetes::run(root, &paths).unwrap().findings);
        Credentials::reported_in(&findings, root)
    }

    #[test]
    fn a_patch_that_shows_a_credential_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let key = format!("sk-ant-api03-{}xYz12_-AA", "Ab3dEf6hIj9kLm2n".repeat(5));
        let secret = format!("client = anthropic.Anthropic(api_key=\"{key}\")");
        std::fs::write(dir.path().join("a.py"), format!("import anthropic\r\n\r\n{secret}\r\n")).unwrap();
        let credentials = credentials(dir.path(), "a.py");
        let edit = "@@ -5,2 +5,2 @@\n def f():\n-    return 1\n+    return 2\n";
        for (patch, kept) in [
            (format!("--- a/a.py\n+++ b/a.py\n{edit}"), true),
            ("@@ -1,2 +1,2 @@\n import anthropic\n-a()\n+b()\n".into(), true),
            (format!("@@ -80,3 +80,3 @@\n {secret}\n \n{edit}"), false),
            (format!("@@ -5,2 +5,2 @@ {secret}\n def f():\n-    return 1\n+    return 2\n"), false),
            (format!("@@ -5,2 +5,3 @@\n def f():\n+    headers = {{'x-api-key': '{key}'}}\n     return 1\n"), false),
            (format!("--- a/a.py\n+++ b/a.py\n@@ -5,2 +5,2 @@ {}\n def f():\n-    return 1\n+    return 2\n", &secret[..79]), false),
            (format!("@@ -3 +3 @@\n-{secret}\n+client = anthropic.Anthropic()\n"), false),
        ] {
            let mut findings = [serde_json::from_value(serde_json::json!({
                "id": "f1", "fingerprints": {"primary": "p"}, "source": {"kind": "agent", "tool": "claude-code"},
                "category": "correctness", "severity": "low", "confidence": 1.0, "title": "t", "message": "m",
                "location": {"path": "b.py", "range": {"startLine": 6}, "snippet": "", "side": "new"},
                "suggestion": {"description": "d", "patch": patch, "safety": "safe-autofix"},
                "meta": {"fixVerification": {"label": "verified", "checks": []}, "reproduction": 1}
            }))
            .unwrap()];
            assert_eq!(credentials.withhold_patches(findings.iter_mut()), usize::from(!kept), "{patch}");
            let [finding]: [Finding; 1] = findings;
            let suggestion = finding.suggestion.unwrap();
            assert_eq!(suggestion.patch.is_some(), kept);
            assert_eq!(suggestion.safety == PatchSafety::SafeAutofix, kept);
            assert_eq!(suggestion.description == "d", kept);
            let meta = finding.meta.unwrap();
            assert_eq!(meta.contains_key("fixVerification"), kept);
            assert!(meta.contains_key("reproduction"));
        }
    }

    #[test]
    fn a_short_password_is_no_part_of_another_line() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("s.yaml"), "apiVersion: v1\nkind: Secret\nmetadata:\n  name: a\nstringData:\n  password: post\n").unwrap();
        let credentials = credentials(dir.path(), "s.yaml");
        let line = "+    password: post\n";
        assert!(credentials.shown_in("s.yaml", line));
        assert!(credentials.shown_in("a.yaml", &format!("--- a/s.yaml\n+++ b/s.yaml\n{line}")));
        assert!(!credentials.shown_in("a.yaml", line));
        assert!(!credentials.shown_in("s.yaml", "+    password: postgresql-credentials\n+    kind: Secret\n"));
    }

    #[test]
    fn findings_of_other_tools_count_too() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.py"), "a = 1\n\nMIIb/swordfish\nsign(SigningMethodHS256)\n").unwrap();
        let finding = |rule: &str, lines: [u32; 2], meta: serde_json::Value| {
            serde_json::from_value(serde_json::json!({
                "source": {"kind": "analyzer", "tool": "semgrep", "ruleId": rule}, "category": "security", "severity": "low",
                "confidence": 1.0, "title": "t", "message": "m", "meta": meta,
                "location": {"path": "a.py", "range": {"startLine": lines[0], "endLine": lines[1]}, "snippet": "", "side": "new"},
            }))
            .unwrap()
        };
        for (finding, known) in [
            (finding("a", [2, 3], serde_json::json!({"cwe": "CWE-798: Use of Hard-coded Credentials"})), vec!["MIIb/swordfish"]),
            (finding("a", [3, 3], serde_json::json!({"cwe": ["CWE-798"]})), vec!["MIIb/swordfish"]),
            (finding(gitleaks::RULE_ID, [2, 99], serde_json::json!({})), vec!["MIIb/swordfish", "sign(SigningMethodHS256)"]),
            (finding("a", [0, 0], serde_json::json!({"cwe": ["CWE-798"]})), vec![]),
            (finding("a", [9, 3], serde_json::json!({"cwe": ["CWE-798"]})), vec![]),
            (finding("a", [4, 4], serde_json::json!({"cwe": ["CWE-798"]})), vec![]),
            (finding("a", [3, 3], serde_json::json!({"cwe": ["CWE-79"]})), vec![]),
        ] {
            let credentials = Credentials::reported_in(&[finding], dir.path());
            let lines: BTreeSet<_> = credentials.lines.into_values().flatten().collect();
            assert!(lines.iter().eq(&known), "{lines:?}");
        }
    }

    #[test]
    fn keys_are_told_from_what_stands_beside_them() {
        let key = "sk-ant-api03-Ab3dEf6hIj9kLm2n";
        for (line, found) in [
            (format!("Chat(model=\"claude-sonnet-20250514\", region=\"us-east-1\", key=\"{key}\")"), vec![key]),
            (format!("jwt.New(jwt.SigningMethodHS256).Sign('{key}')"), vec![key]),
            (format!("jwt.encode({{\"sub\": user.id}}, '{{\"k\": \"{key}\"}}', algorithm=\"HS256\")"), vec![key]),
            (format!("sign(\"{{\\\"k\\\": \\\"{key}\\\"}}\")"), vec![key]),
            (format!("export API_KEY={key}"), vec![key]),
            (format!("- {{name: token, value: {key}}}"), vec![key]),
            (format!("\"Authorization\": \"Bearer {key}\", \"url\": \"@modelcontextprotocol/server-github\""), vec![key]),
            ("password: cGFzc3dvcmQxMjM0NTY=".into(), vec!["cGFzc3dvcmQxMjM0NTY"]),
            ("https://hooks.example.com/T0AB12CD3/aBcDeFgHiJkLm8".into(), vec!["//hooks.example.com/T0AB12CD3/aBcDeFgHiJkLm8"]),
            (format!("url: https://bot:{key}@example.com/a?b=c"), vec![key]),
            ("location=\"asia-northeast1\"".into(), vec![]),
            ("password: swordfish".into(), vec![]),
        ] {
            let mut credentials = Credentials::default();
            credentials.add("a.py", &line);
            assert_eq!(Vec::from_iter(credentials.keys), found, "{line}");
        }
    }

    /// Each check for a credential in the source gives the lines with
    /// "swordfish". Others can be about the same call, but have a text too.
    #[test]
    fn a_password_that_reads_like_a_word_is_known_by_its_line() {
        for (path, source) in [
            ("config.py", r#"from flask import Flask
app = Flask(__name__)
app.secret_key = "swordfish"
app.debug = False
"#),
            ("sign.py", r#"import jwt
def token(user):
    return jwt.encode({"sub": user.id}, "swordfish", algorithm="HS256")
"#),
            ("connect.py", r#"def connect(host, password="swordfish"):
    return open_connection(host, password)
"#),
            ("key.py", r#"import jwt
import_key = """
-----BEGIN swordfish KEY-----
MIIb/swordfish
"""
run()
def token(user):
    return jwt.encode({"sub": user.id}, import_key, algorithm="RS256")
"#),
            ("mac.js", r#"const crypto = require("crypto");
function mac(body) {
  return crypto.createHmac("sha256", "swordfish").update(body).digest("hex");
}
"#),
            ("Sign.java", r#"import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
class Sign {
    String token(String id) {
        Algorithm algorithm = Algorithm.HMAC256("swordfish");
        return JWT.create().withSubject(id).sign(algorithm);
    }
}
"#),
            ("sign.js", r#"const jwt = require("jsonwebtoken");
function token(user) {
  return jwt.sign(
    { id: user.id },
    "swordfish",
    { algorithm: "HS256" },
  );
}
"#),
            ("session.js", r#"const session = require("express-session");
app.use(session({
  secret: "swordfish",
  resave: false,
}));
"#),
            ("sign.go", r#"package fixture
import (
	"os"
	"github.com/golang-jwt/jwt/v5"
)
func sign(claims jwt.Claims) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("swordfish"))
}
func clean(claims jwt.Claims, key []byte) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}
"#),
            ("sign.rb", r#"require "jwt"
def token(user)
  key = "swordfish"
  JWT.encode({ id: user.id }, key, "HS256")
end
"#),
            ("key.rb", r#"require "openssl"
def load
  OpenSSL::PKey::RSA.new(File.read("key.pem"), "swordfish")
end
"#),
            ("app/controllers/admin_controller.rb", r#"class AdminController < ActionController::Base
  http_basic_authenticate_with name: "admin", password: "swordfish"
end
"#),
            ("config/environments/production.rb", r#"Rails.application.configure do
  config.secret_key_base = "swordfish"
  config.force_ssl = true
end
"#),
            ("config/secrets.yml", "production:\n  secret_key_base: swordfish\n"),
            ("build.gradle.kts", r#"repositories {
    maven {
        credentials {
            username = "app"
            password = System.getenv("REPO_PASSWORD") ?: "swordfish"
        }
    }
}
"#),
            ("db.tf", r#"resource "aws_db_instance" "literal" {
  username = "app"
  password = "$swordfish"
}
resource "aws_db_instance" "vault" {
  password = data.vault_generic_secret.db_main2024.data["password"]
}
resource "aws_db_instance" "variable" {
  password = var.db_password
}
"#),
            ("secret.yaml", r#"apiVersion: v1
kind: Secret
metadata:
  name: app
stringData:
  LOG_LEVEL: info
  password: swordfish(2)!
  tls.key: |
    -----BEGIN swordfish KEY-----

    MIIb/swordfish
  token: '-----BEGIN swordfish KEY-----

    MIIb/swordfish

    '
  secret: >-2 # ours
      swordfish e
     and swordfish f
  api-key:  &key |

      swordfish a
      swordfish b
  db-password:
    "swordfish c

    swordfish d"
  "admin-password": swordfish g
  # The last key.
  mode: info
"#),
            ("long.tf", r#"resource "aws_db_instance" "literal" {
  password = <<-password
    swordfish
  password
}
"#),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, source).unwrap();
            let credentials = credentials(dir.path(), path);
            for line in source.lines() {
                let is_shown = credentials.shown_in(path, &format!("@@ -1 +1 @@\n {line}\n"));
                if line.contains("swordfish") {
                    assert!(is_shown, "{path}: {line}");
                } else if !line.contains(QUOTES) && !line.contains("password") || is_import(path, line) {
                    assert!(!is_shown, "{path}: {line}");
                }
            }
        }
    }

    #[test]
    fn a_drafted_rule_does_not_quote_a_credential() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("a.js"), "login(\n  'admin', 'winter',\n);\nlogout();\n").unwrap();
        let mut credentials = Credentials::default();
        credentials.add("a.js", "'admin', 'winter',");
        let at = |start: u32, end: Option<u32>| Location { path: "a.js".into(), range: autoreview_schema::LocationRange { start_line: start, end_line: end, ..Default::default() }, side: autoreview_schema::Side::New, snippet: String::new() };
        assert!(credentials.is_on(root.path(), &at(1, Some(3))) && credentials.is_on(root.path(), &at(2, None)));
        assert!(!credentials.is_on(root.path(), &at(1, None)) && !credentials.is_on(root.path(), &at(3, Some(4))));
        assert!(credentials.shown_in_rule("a.js", "rule:\n  pattern: login($A, 'winter')\n"));
        assert!(!credentials.shown_in_rule("a.js", "rule:\n  pattern: login($A, $B)\n"));
        assert!(!credentials.shown_in_rule("b.js", "rule:\n  pattern: login($A, 'winter')\n"));
    }
}
