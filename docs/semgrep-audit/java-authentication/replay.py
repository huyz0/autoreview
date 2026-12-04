"""Replay the pinned Java authentication definitions and independent controls."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

shared = runpy.run_path(str(Path(__file__).resolve().parents[1] / "express-session-cookie-policy/replay.py"))
git, put, commit, safe_environment = (shared[name] for name in ("git", "put", "commit", "safe_environment"))

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
JWT = "java-auth0-unverified-jwt-authentication"
LDAP = "java-jndi-anonymous-bind-with-principal"
DIGEST = "java-spring-password-uses-md5"
RULES = {JWT, LDAP, DIGEST}
PINS = {
    "java-jwt-decode-without-verify": "java/java-jwt/security/audit/jwt-decode-without-verify",
    "anonymous-ldap-bind": "java/lang/security/audit/anonymous-ldap-bind",
    "md5-used-as-password": "java/lang/security/audit/md5-used-as-password",
}
CONTROLS = {
    "controls/Principal.java": """import com.auth0.jwt.JWT;
import com.auth0.jwt.interfaces.JWTVerifier;
import javax.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

class Principal {
    void unchecked(HttpServletRequest request, java.util.List authorities) {
        var input = request.getParameter("token");
        var jwt = JWT.decode(input);
        var authentication = new UsernamePasswordAuthenticationToken(jwt.getSubject(), null, authorities);
        SecurityContextHolder.getContext().setAuthentication(authentication); // finding: jwt
    }

    void claim(HttpServletRequest request, java.util.List authorities) {
        var jwt = JWT.decode(request.getHeader("Credential"));
        var principal = jwt.getClaim("name").asString();
        var context = SecurityContextHolder.getContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(principal, null, authorities)); // finding: jwt
    }

    void alreadyVerified(HttpServletRequest request, JWTVerifier verifier, java.util.List authorities) {
        var input = request.getParameter("token");
        var verified = verifier.verify(input);
        var jwt = JWT.decode(input);
        SecurityContextHolder.getContext().setAuthentication(
            new UsernamePasswordAuthenticationToken(jwt.getSubject(), null, authorities));
    }

    void forDisplay(HttpServletRequest request) {
        var jwt = JWT.decode(request.getParameter("token"));
        System.out.println(jwt.getSubject());
    }

    void locallyProduced(String storedToken, java.util.List authorities) {
        var jwt = JWT.decode(storedToken);
        SecurityContextHolder.getContext().setAuthentication(
            new UsernamePasswordAuthenticationToken(jwt.getSubject(), null, authorities));
    }

    void unauthenticated(HttpServletRequest request) {
        var jwt = JWT.decode(request.getParameter("token"));
        SecurityContextHolder.getContext().setAuthentication(
            new UsernamePasswordAuthenticationToken(jwt.getSubject(), null));
    }
}
""",
    "controls/UserProvision.java": """import java.security.MessageDigest;
import java.util.HexFormat;
import org.apache.commons.codec.digest.DigestUtils;
import org.springframework.security.core.userdetails.User;

class UserProvision {
    void create(String name, String password, java.util.List granted) throws Exception {
        new User(name, DigestUtils.md5Hex(password), granted); // finding: digest
        var digest = MessageDigest.getInstance("MD5");
        var serialized = HexFormat.of().formatHex(digest.digest(password.getBytes()));
        new User(name, serialized, granted); // finding: digest
        new User(name, DigestUtils.sha256Hex(password), granted);
        new User(DigestUtils.md5Hex(name), password, granted);
        System.out.println(DigestUtils.md5Hex(name));
    }
}
""",
    "controls/DirectoryBind.java": """import java.util.Hashtable;
import javax.naming.Context;
import javax.naming.directory.InitialDirContext;

class DirectoryBind {
    void namedClient() throws Exception {
        var environment = new Hashtable<String, String>();
        environment.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        environment.put(Context.PROVIDER_URL, "ldaps://directory.example.invalid");
        environment.put(Context.SECURITY_PRINCIPAL, "uid=service,dc=example");
        environment.put(Context.SECURITY_AUTHENTICATION, "none");
        new InitialDirContext(environment); // finding: ldap
    }

    void intentionalAnonymous() throws Exception {
        var environment = new Hashtable<String, String>();
        environment.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        environment.put(Context.PROVIDER_URL, "ldap://directory.example.invalid");
        environment.put(Context.SECURITY_AUTHENTICATION, "none");
        new InitialDirContext(environment);
    }

    void configuredBind(String credential) throws Exception {
        var environment = new Hashtable<String, String>();
        environment.put("java.naming.factory.initial", "com.sun.jndi.ldap.LdapCtxFactory");
        environment.put("java.naming.provider.url", "ldaps://directory.example.invalid");
        environment.put("java.naming.security.principal", "uid=service,dc=example");
        environment.put("java.naming.security.authentication", "none");
        environment.put(Context.SECURITY_AUTHENTICATION, "simple");
        environment.put(Context.SECURITY_CREDENTIALS, credential);
        new InitialDirContext(environment);
    }

    void escaped() throws Exception {
        var environment = new Hashtable<String, String>();
        environment.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        environment.put(Context.PROVIDER_URL, "ldaps://directory.example.invalid");
        environment.put(Context.SECURITY_PRINCIPAL, "uid=service,dc=example");
        environment.put(Context.SECURITY_AUTHENTICATION, "none");
        configure(environment);
        new InitialDirContext(environment);
    }
}
""",
}


def stage_pins(repo, upstream, env):
    pins = {}
    for rule, stem in PINS.items():
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, env, "show", f"{PIN}:{stem}.java")
        assert re.search(rb"^\s*(?:- )?id: " + rule.encode() + rb"\s*$", definition, re.MULTILINE)
        labels = {"ruleid": [], "ok": []}
        for line, source in enumerate(fixture.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{rule}\s*", source)
            if match:
                labels[match[1]].append(line + 1)
        put(repo, f"pins/{rule}.java", fixture)
        pins[rule] = {"definition_sha256": sha256(definition).hexdigest(),
                      "source_sha256": sha256(fixture).hexdigest(), "annotation_targets": labels}
    return pins


def replay(cli, repo, report, env, base, head):
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(RULES)),
               XDG_CACHE_HOME=str(report.parent / "cache"))
    scan = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=60,
    )
    assert report.is_file(), scan.stderr.decode()
    data = json.loads(report.read_bytes())
    assert scan.returncode == 0 and not data.get("analysisCoverage"), (
        data.get("analysisCoverage"), scan.stderr.decode())
    assert data["target"]["commits"] == {"base": base, "head": head}

    found, evidence = {}, []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in RULES:
            primary = finding["location"]
            path, line = primary["path"], primary["range"]["startLine"]
            found.setdefault(rule, {}).setdefault(path, []).append(line)
            related = [item["range"]["startLine"] for item in finding.get("relatedLocations", [])]
            assert len(related) == (2 if rule == JWT else 1), (rule, path, line, related)
            evidence.append({"rule": rule, "path": path, "line": line, "related_lines": related})
    for paths in found.values():
        for lines in paths.values():
            lines.sort()

    expected = {JWT: {}, LDAP: {}, DIGEST: {}}
    for path, source in CONTROLS.items():
        for kind, rule in (("jwt", JWT), ("ldap", LDAP), ("digest", DIGEST)):
            hits = [i for i, line in enumerate(source.splitlines(), 1)
                    if line.endswith(f"// finding: {kind}")]
            if hits:
                expected[rule][path] = hits
    assert found == expected, (found, expected)
    return sorted(evidence, key=lambda finding: (finding["rule"], finding["path"], finding["line"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-java-auth-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static Java authentication fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins = stage_pins(repo, args.upstream, env)
        for path, source in CONTROLS.items():
            put(repo, path, source)
        head = commit(repo, env, "Stage pinned Java authentication files and controls")
        findings = replay(args.cli, repo, stage / "report.json", env, base, head)
    print(json.dumps({"semgrep_pin": PIN, "cli_sha256": digest, "base": base, "head": head,
                      "pins": pins, "controls_sha256": {
                          p: sha256(s.encode()).hexdigest() for p, s in CONTROLS.items()},
                      "findings": findings}, indent=2))


if __name__ == "__main__":
    main()
