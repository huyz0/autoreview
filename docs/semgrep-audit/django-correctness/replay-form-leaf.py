"""Compare the specific native Django raw POST detector to the pinned rule and controls."""

import argparse
import ast
from hashlib import file_digest
import json
import os
from pathlib import Path
from textwrap import dedent
import tempfile

import fixtures
import replay


RULE = "python-django-raw-post-after-form-validation"
EXTRA = {
    "different_request": """
        def display(request: HttpRequest, another: HttpRequest):
            form = DisplayForm(request.POST)
            if form.is_valid():
                return another.POST["count"]
    """,
    "prefix": """
        def display(request: HttpRequest):
            form = DisplayForm(request.POST, prefix="display")
            if form.is_valid():
                return request.POST["count"]
    """,
    "alternate_post_alias": """
        def display(request: HttpRequest):
            posted = request.POST
            separate = request.POST
            form = DisplayForm(posted)
            if form.is_valid():
                return separate["count"]
    """,
    "field_override": """
        class OverrideForm(forms.Form):
            count = forms.IntegerField()
            def clean(self):
                return {}
        def display(request: HttpRequest):
            form = OverrideForm(request.POST)
            if form.is_valid():
                return request.POST["count"]
    """,
    "different_guard": """
        def display(request: HttpRequest):
            form = DisplayForm(request.POST)
            other = DisplayForm(request.POST)
            if other.is_valid():
                return form.cleaned_data["count"]
            if form.is_valid():
                return request.POST["count"]
    """,
    "form_or_request_may_have_changed": """
        def display(request: HttpRequest, update):
            form = DisplayForm(request.POST)
            if form.is_valid():
                update(form)
                return request.POST["count"]
    """,
    "optional": """
        class OptionalForm(forms.Form):
            count = forms.IntegerField(required=False)
        def display(request: HttpRequest):
            form = OptionalForm(request.POST)
            if form.is_valid():
                return request.POST["count"]
    """,
    "disabled": """
        class DisabledForm(forms.Form):
            count = forms.IntegerField(disabled=True)
        def display(request: HttpRequest):
            form = DisabledForm(request.POST)
            if form.is_valid():
                return request.POST["count"]
    """,
    "without_same_guard": """
        def display(request: HttpRequest):
            form = DisplayForm(request.POST)
            if not form.is_valid():
                return request.POST["count"]
    """,
    "delayed_read": """
        def display(request: HttpRequest):
            form = DisplayForm(request.POST)
            if form.is_valid():
                return lambda: request.POST["count"]
    """,
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--detector-commit", required=True)
    parser.add_argument("--expect-native", action="store_true")
    args = parser.parse_args()
    if args.expect_native:
        os.environ["AUTOREVIEW_FIXTURE_RULE_IDS"] = RULE
    with args.cli.open("rb") as stream:
        digest = file_digest(stream, "sha256").hexdigest()
    replay.UPSTREAM = {fixtures.FORM: replay.UPSTREAM[fixtures.FORM]}
    replay.PROBES = tuple(probe for probe in fixtures.PROBES if probe[0] == fixtures.FORM)
    with tempfile.TemporaryDirectory(prefix="autoreview-django-form-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        replay.git(repo, "init", "-q")
        replay.put(repo, "requirements.txt", "Django==5.2\n")
        base = replay.commit(repo, "Fixture dependency")
        pinned, controls = replay.stage(repo, args.upstream)
        for name, body in EXTRA.items():
            path = f"controls/supplemental_{name}.py"
            source = fixtures.FORM_BASE + dedent(body).lstrip("\n")
            ast.parse(source, filename=path)
            replay.put(repo, path, source)
        head = replay.commit(repo, "Pinned form rule and scoped read controls")
        result = replay.observe(args.cli, repo, output, base, head)
    exact = [
        [rule, path, line]
        for rule, path, line, _ in result["all_findings"]
        if rule == RULE
    ]
    expected = [
        [RULE, path, control["target_line"]]
        for path, control in sorted(controls.items())
        if control["proposed_scope"] == "contextual_hit"
    ] if args.expect_native else []
    assert exact == expected, {"expected": expected, "observed": exact}
    print(json.dumps({
        "detector_commit": args.detector_commit,
        "cli_sha256": digest,
        "semgrep_pin": replay.PIN,
        "pinned": pinned,
        "controls": controls,
        "supplemental_clean": sorted(EXTRA),
        "exact_findings": exact,
        "analysis_coverage": result["coverage"],
        "fixture_head": head,
    }, indent=2))


if __name__ == "__main__":
    main()
