"""Replay pinned Apex URL, endpoint, and Crypto configuration rules."""

import argparse
import json
from pathlib import Path
import re
import sys
import tempfile

sys.dont_write_bytecode = True

from replay_apex import PIN, commit, digest, disable_git_maintenance, git, static, write  # noqa: E402

URL = "apex-fixed-salesforce-instance-url"
HTTP = "apex-http-request-cleartext-endpoint"
KEY = "apex-crypto-hardcoded-encryption-key"
IV = "apex-crypto-hardcoded-initialization-vector"
PINS = {
    "best-practice/ncino/urls/AbsoluteUrls": ("absolute-urls", {URL: [8, 46]}),
    "security/ncino/endpoints/InsecureHttpRequest": ("insecure-http-request", {HTTP: [17]}),
    "security/ncino/encryption/BadCrypto": ("bad-crypto", {KEY: [10, 28, 47, 65], IV: [8, 17, 45, 54]}),
}
CONTROLS = {
    "controls/PlatformConfiguration.cls": """public class PlatformConfiguration {
    String portalUrl = 'https://example.my.salesforce.com/lightning/home'; // expect url
    String signIn = 'https://login.salesforce.com/authorize';
    String lookalike = 'https://na8.salesforce.com.example.invalid/page';
    String root = 'https://na8.salesforce.com/';
    void request() {
        HttpRequest httpRequest = new HttpRequest();
        String endpoint = 'http://catalog.example.invalid/items';
        httpRequest.setEndpoint(endpoint); // expect http
        httpRequest.setEndpoint('https://catalog.example.invalid/items');
        httpRequest.setEndpoint('callout:Catalog/items');
        httpRequest.setEndpoint('http://127.0.0.1/items');
        endpoint = 'https://catalog.example.invalid/v2';
        httpRequest.setEndpoint(endpoint);
    }
    void qualifiedRequest() {
        System.HttpRequest request = new System.HttpRequest();
        request.setEndpoint('HTTP://catalog.example.invalid/items'); // expect http
    }
    Blob encrypt(Blob payload) {
        Blob key = Blob.valueOf('example-key-0001'); // expect key
        return Crypto.encryptWithManagedIV('AES128', key, payload);
    }
    Blob encryptWithRuntimeKey(Blob payload, Blob replacement) {
        Blob key = Blob.valueOf('example-key-0001');
        key = replacement;
        return Crypto.encrypt('AES128', key, Blob.valueOf('example-iv-00001'), payload); // expect iv
    }
}""",
    "controls/ShadowedContracts.cls": """public class ShadowedContracts {
    private class HttpRequest {
        public void setEndpoint(String endpoint) {}
    }
    private class Crypto {
        public static Blob encryptWithManagedIV(String algorithm, Blob key, Blob body) {
            return body;
        }
    }
    void configure(Blob payload) {
        HttpRequest request = new HttpRequest();
        request.setEndpoint('http://catalog.example.invalid/items');
        Crypto.encryptWithManagedIV('AES128', Blob.valueOf('example-key-0001'), payload);
    }
}""",
    "controls/AnnotationOnly.cls": """@IsTest
private class AnnotationOnly {
    static void testFixture() {
        String example = 'https://na8.salesforce.com/sample';
        HttpRequest request = new HttpRequest();
        request.setEndpoint('http://catalog.example.invalid/items');
    }
}""",
}

EDITED_ENDPOINT = """public class ChangedEndpoint {
    void setup() {
        HttpRequest request = new HttpRequest();
        String endpoint = 'https://catalog.example.invalid/items';
        request.setEndpoint(endpoint);
    }
}"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    disable_git_maintenance()
    with tempfile.TemporaryDirectory(prefix="apex-contracts-") as directory:
        temp = Path(directory)
        repo = temp / "snapshot"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        expected, pins = {}, {}
        for stem, (identifier, hits) in PINS.items():
            upstream_path = f"apex/lang/{stem}.cls"
            path = f"pinned/{Path(stem).name}.cls"
            source = git(args.upstream, "show", f"{PIN}:{upstream_path}")
            write(repo, path, source)
            marked = [i + 1 for i, line in enumerate(source.decode().splitlines(), 1)
                      if re.fullmatch(rf"\s*// ruleid: {identifier}", line)]
            pins[upstream_path] = {"sha256": digest(source), "marked_positives": marked}
            for rule, lines in hits.items():
                assert set(lines) <= set(marked), (path, lines, marked)
                expected.setdefault(rule, {})[path] = lines
        rules = {"url": URL, "http": HTTP, "key": KEY, "iv": IV}
        for path, content in CONTROLS.items():
            write(repo, path, content.encode())
            for i, line in enumerate(content.splitlines(), 1):
                if match := re.search(r"// expect (\w+)$", line):
                    expected.setdefault(rules[match[1]], {}).setdefault(path, []).append(i)
        case = static(args.cli, repo, temp, base, "Apex platform contracts",
                      ",".join(rules.values()), {}, expected)
        report = json.loads((temp / "report.json").read_bytes())
        for finding in report["findings"]:
            if finding["source"].get("ruleId") not in rules.values():
                continue
            for location in (finding["location"], *finding.get("relatedLocations", [])):
                assert "://" not in location["snippet"]
                assert "example-key-0001" not in location["snippet"]
        edited_path = "controls/ChangedEndpoint.cls"
        write(repo, edited_path, EDITED_ENDPOINT.encode())
        before = commit(repo, "Add HTTPS endpoint")
        write(repo, edited_path, EDITED_ENDPOINT.replace("https://", "http://").encode())
        changed = static(args.cli, repo, temp, before, "Change only the endpoint declaration",
                         HTTP, {}, {HTTP: {edited_path: [5]}}, changed_lines=True)
    args.receipt.write_text(json.dumps({
        "semgrep_pin": PIN,
        "cli_sha256": digest(args.cli.read_bytes()),
        "pins": pins,
        "controls": {path: digest(source.encode()) for path, source in CONTROLS.items()},
        "case": case,
        "changed_lines": changed,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
