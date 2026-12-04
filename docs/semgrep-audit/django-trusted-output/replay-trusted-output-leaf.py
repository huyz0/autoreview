"""Assert exact static hits for the scoped Django trusted-output candidate."""

import argparse
import ast
from hashlib import file_digest
import json
from pathlib import Path
from textwrap import dedent
import tempfile

import replay


RULE = "python-django-trusted-html-from-request"
OWNED_WRAPPER = dedent('''
    from django.http import HttpRequest, HttpResponse
    from django.urls import path
    from django.utils.html import escape, format_html, html_safe

    class OwnedLabel:
        def __init__(self, text):
            self.label = text

        def __str__(self):
            return self.label

    TrustedLabel = html_safe(OwnedLabel)

    def show(request: HttpRequest):
        return HttpResponse(format_html("<p>{}</p>", TrustedLabel(request.GET.get("label", ""))))  # proposed wrapper

    def escaped(request: HttpRequest):
        raw = request.GET.get("label", "")
        return HttpResponse(format_html("<p>{}</p>", TrustedLabel(escape(raw))))  # quiet escaped wrapper

    class PatchedLabel:
        def __init__(self, text):
            self.label = text

        def __str__(self):
            return self.label

    MutableLabel = html_safe(PatchedLabel)
    alias = MutableLabel
    alias.__html__ = lambda self: escape(self.label)

    def patched(request: HttpRequest):
        return HttpResponse(format_html("<p>{}</p>", MutableLabel(request.GET.get("label", ""))))  # quiet changed protocol

    urlpatterns = [path("show/", show), path("escaped/", escaped), path("patched/", patched)]
''').lstrip("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--detector-commit", required=True)
    parser.add_argument("--expect-native", action="store_true")
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    if not args.expect_native:
        assert digest == replay.CLI_SHA, digest
    else:
        replay.COMPARATORS.add(RULE)
    with tempfile.TemporaryDirectory(prefix="autoreview-django-trusted-output-leaf-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        replay.git(repo, "init", "-q")
        replay.put(repo, "requirements.txt", "Django==5.2\n")
        base = replay.commit(repo, "Django 5.2 fixture dependency")
        upstream = replay.stage_pins(repo, args.upstream)
        controls = replay.stage_controls(repo)
        path = "controls/html_safe_owned_wrapper.py"
        ast.parse(OWNED_WRAPPER, filename=path)
        replay.put(repo, path, OWNED_WRAPPER)
        head = replay.commit(repo, "Django trusted-output source and caller controls")
        result = replay.scan(args.cli, repo, output, base, head)
    wrapped = next(index for index, line in enumerate(OWNED_WRAPPER.splitlines(), 1)
                   if line.endswith("# proposed wrapper"))
    expected = sorted([
        ["controls/safe_subclasses.py", 17],
        ["controls/safe_subclasses.py", 21],
        ["controls/safe_subclasses.py", 25],
        ["controls/html_magic.py", 25],
        [path, wrapped],
    ])
    findings = sorted([item[1:] for item in result["exact_comparators"] if item[0] == RULE])
    assert findings == (expected if args.expect_native else []), {
        "actual": findings,
        "expected": expected,
    }
    print(json.dumps({
        "detector_commit": args.detector_commit,
        "cli_sha256": digest,
        "semgrep_pin": replay.PIN,
        "pinned": upstream,
        "control_paths": sorted(controls.keys() | {path}),
        "expected_candidate_findings": expected,
        "exact_candidate_findings": findings,
        "scan": result,
    }, indent=2))


if __name__ == "__main__":
    main()
