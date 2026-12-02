"""Export selected TWG evidence for AutoReview discovery and diff review."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Source:
    label: str
    url: str
    command: tuple[str, ...]


def https_url(value):
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname or url.username or url.password:
        raise argparse.ArgumentTypeError("expected an HTTPS source URL without credentials")
    if url.query:
        raise argparse.ArgumentTypeError("use a source permalink without query parameters")
    if re.search(r"\s|[<>]", value):
        raise argparse.ArgumentTypeError("URL contains an invalid character")
    return url


def bitbucket_pr(value):
    url = https_url(value)
    match = re.fullmatch(r"/[\w.-]+/[\w.-]+/pull-requests/([1-9][0-9]*)/?", url.path)
    if url.netloc != "bitbucket.org" or not match or url.fragment:
        raise argparse.ArgumentTypeError("expected a Bitbucket Cloud pull request URL")
    return Source(
        f"Bitbucket PR {match[1]}", url.geturl(),
        ("bitbucket", "pull-requests", "get", url.geturl(), "--comments"),
    )


def jira_ticket(value):
    url = https_url(value)
    match = re.fullmatch(r"/browse/([A-Z][A-Z0-9_]*-[1-9][0-9]*)/?", url.path)
    if not match or url.fragment:
        raise argparse.ArgumentTypeError("expected a Jira /browse/PROJECT-123 URL")
    return Source(
        f"Jira {match[1]}", url.geturl(),
        ("--site", url.hostname, "jira", "workitem", "get", match[1]),
    )


def confluence_page(value):
    url = https_url(value)
    if url.path in ("", "/"):
        raise argparse.ArgumentTypeError("expected a Confluence page URL")
    return Source(
        "Confluence page", url.geturl(),
        ("confluence", "content", "get", url._replace(fragment="").geturl(),
         "--detail", "full", "--format", "md", "--body-only"),
    )


def fetch(twg, profile, source):
    args = [twg, "--output", "text"]
    if profile:
        args.extend(("--profile", profile))
    result = subprocess.run(
        [*args, *source.command], check=False, capture_output=True,
        encoding="utf-8", errors="replace", timeout=120,
    )
    if result.returncode:
        raise RuntimeError(f"TWG failed for {source.label} (exit {result.returncode})")
    body = result.stdout.strip()
    if not body:
        raise RuntimeError(f"TWG returned no text for {source.label}")
    return body


def export(output, sources, twg, profile, revision):
    if output.exists():
        raise FileExistsError("choose a new output directory")
    evidence = [(source, fetch(twg, profile, source)) for source in sources]
    output.mkdir()
    index = ["# External review context"]
    if revision:
        index.append(f"\nTarget Git revision {revision}")
    index.append("")
    for position, (source, body) in enumerate(evidence, 1):
        filename = f"{position:04d}-{source.label.lower().replace(' ', '-')}.md"
        (output / filename).write_text(
            f"# {source.label}\n\nSource <{source.url}>\n\n{body}\n", encoding="utf-8",
        )
        index.append(f"- [{source.label}]({filename}) · <{source.url}>")
    (output / "index.md").write_text("\n".join(index) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new local directory")
    parser.add_argument("--current-pr", type=bitbucket_pr, help="current Bitbucket PR URL")
    parser.add_argument("--past-pr", action="append", type=bitbucket_pr, default=[],
                        help="relevant historical Bitbucket PR URL (repeatable)")
    parser.add_argument("--jira", action="append", type=jira_ticket, default=[],
                        help="Jira ticket URL (repeatable)")
    parser.add_argument("--confluence", action="append", type=confluence_page, default=[],
                        help="Confluence page URL (repeatable)")
    parser.add_argument("--revision", help="full Git commit ID to record in the index")
    parser.add_argument("--profile", help="saved TWG profile")
    parser.add_argument("--twg", default="twg", help="TWG executable")
    args = parser.parse_args()
    current = [args.current_pr] if args.current_pr else []
    sources = list(dict.fromkeys([*current, *args.jira, *args.confluence, *args.past_pr]))
    if not sources:
        parser.error("supply at least one source URL")
    if args.revision and not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.revision):
        parser.error("--revision requires a full Git commit ID")
    try:
        export(args.output, sources, args.twg, args.profile, args.revision)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")
    print(args.output)


if __name__ == "__main__":
    main()
