# Export context with Teamwork Graph CLI

Use Python 3.10 or later and an authenticated [Teamwork Graph CLI](https://developer.atlassian.com/cloud/twg-cli/) profile that can read the supplied sources.

```sh
python tools/twg-context/export.py --output /tmp/storage-context \
  --current-pr https://bitbucket.org/workspace/service/pull-requests/123 \
  --jira https://example.atlassian.net/browse/PROJ-123 \
  --confluence https://example.atlassian.net/wiki/spaces/ARCH/pages/12345 \
  --past-pr https://bitbucket.org/workspace/service/pull-requests/87
```

The script reads only the specified URLs and writes a new directory with one
Markdown file per source and an index. Use `--profile` to choose a saved TWG
profile and `--revision` to record the reviewed commit in the index. PR output
includes comments returned by TWG, and the original PR link is retained for
the full discussion. Supply a new directory on a later export to refresh the
point-in-time copies.

For a large archive, select PRs by subsystem, Jira issue, or changed path before
exporting. For a diff review, retain the most relevant sections and use
`autoreview diff --context-dir /tmp/storage-context`. For invariant discovery,
give the directory and the subsystem to the [`discover-invariants`](../../.agents/skills/discover-invariants/SKILL.md) skill in your coding agent. Use
a local directory outside the source repo for internal material.
