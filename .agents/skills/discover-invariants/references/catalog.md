# Invariant catalog

Write one versioned JSON document from the verified candidate records. Use it for machine consumption and to render Markdown from the same records. `sourceCoverage` should contain short notes on reviewed sources and material gaps. Keep each candidate's title short so list output stays small. Place the rule, reason, source links, and verification details in their respective fields.

```json
{
  "schemaVersion": 1,
  "revision": "0123456789abcdef0123456789abcdef01234567",
  "sourceCoverage": ["Reviewed the API contract and the provider test suite."],
  "candidates": [
    {
      "id": "preserve-pagination-cursor",
      "title": "Keep published pagination cursors valid",
      "category": "Backward compatibility",
      "rule": "A new reader must accept cursors produced by the previous release.",
      "conditions": {"paths": ["src/api/**"], "excludePaths": [], "languages": [], "inferred": true},
      "reason": "Clients may request the next page across a rolling upgrade.",
      "sources": [
        {"label": "docs/api.md:10–12", "url": "https://github.com/example/project/blob/0123456789abcdef0123456789abcdef01234567/docs/api.md#L10-L12"}
      ],
      "verification": {"kind": "ci", "detail": "Use a cursor from the previous release in the provider test."}
    }
  ]
}
```

Use a full Git commit ID. Empty `paths` or `languages` mean unrestricted. Specify repository-relative globs with `/` separators. Use `inferred: true` when the scope is inferred. `applicability` is optional text for a qualifier such as `planned`. Use stable verifier labels such as `deterministic`, `agent`, `ci`, `existing`, or `manual`. Source labels carry the exact path and line range when applicable. For PR evidence use a direct permalink.

```sh
autoreview invariants --file invariants.json summary
autoreview invariants --file invariants.json list --category 'Backward compatibility' --limit 10
autoreview invariants --file invariants.json show preserve-pagination-cursor
autoreview invariants --file invariants.json render > invariants.md
```

Save only approved candidates. Put a one-candidate catalog under `.autoreview/invariant-drafts/<id>/invariant.json` and add a `binding` to the candidate when the target exists. Choose one binding shape:

- `{"kind":"pattern","candidateId":"<candidate-dir>","ruleId":"<rule-id>"}` links a drafted pattern to the existing rule lifecycle.
- `{"kind":"rule-pack","packId":"<pack-id>","ruleId":"<rule-id>"}` selects a specific registered rule, including taint, threshold, and call-sequence rules. A single registered pack generated with `rules draft --invariant <id>` is selected automatically when there is no explicit binding. Use an explicit binding if multiple packs were registered for the same invariant.
- `{"kind":"skill","aspect":"<aspect>","proposalId":"<proposal-id>"}` links an AI reviewer instruction to the existing skill proposal.
- `{"kind":"check","checkId":"<id>","reference":"<path or URL>"}` records which existing check covers the candidate. This link by itself does not prove the check ran.

Omit `--file` to query saved candidates and older rule and skill drafts in the current repository. List results are paginated with `total` and `nextOffset`. Open a result with its displayed ID. Approval and rejection still use the respective rule or skill command.

Filter with `--status` for review state, such as `pending`, `shadow`, `applied`, or `rejected`. A `linked` check has a recorded ID and reference. Use `--applicability planned` to find future requirements independently of approval and verification.

`autoreview report --run <runId> invariants --id <id>` reads the verdict for that reviewed commit. A review reports whether the binding found a violation, lacked evidence, was skipped, or was out of scope. These verdicts are advisory. Import trusted CI results for `check` bindings with `diff --invariant-ci-results <file>`, using the same `commit` and `checks` JSON structure as `spec review`.
