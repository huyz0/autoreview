# Save approved invariant candidates

Use the previewed ID and destination. Before writing, check for an existing candidate, active rule, or instruction with the same intent. Treat an identical saved candidate as already saved. Ask before changing an existing candidate with different scope or wording.

Every saved candidate gets a one-candidate [catalog record](catalog.md) at `.autoreview/invariant-drafts/<id>/invariant.json`. Keep the reviewed revision, conditions, and sources from the approved preview. Write the rule or proposal first, then record its binding so the inventory points to the actual artifact. Use `autoreview invariants show <id>` to verify the stored record and its status.

## Pattern rules

Under `.autoreview/rules/candidates/<id>/`, save `rule.yaml` with the candidate's rule ID and `tests/positive/` and `tests/negative/` with the checked fixtures. Use a repository-specific ID and encode scope in the rule where the DSL supports it. Add a `pattern` binding with the candidate directory ID and the YAML rule ID.

Use `autoreview rules bench <id>` to run the fixtures. Before approval, this can run in an isolated scratch checkout with the same source revision. Inspect the reported verdict and test counts. The command can return success even if a fixture fails. Record historical precision as unverified when the bench skips it.

If the user later asks to start shadow evaluation, use `autoreview rules review --approve <id>`. AutoReview checks the candidate again and only supports pattern rules in this lifecycle.

## AI reviewer instructions

Save the proposal to `.autoreview/skills/<aspect>/proposals/<id>.md` using an existing aspect listed by `autoreview skills list`. Add a `skill` binding with its aspect and proposal ID. Include source references, scope, and any clean examples before the instruction heading. Keep the exact instruction on one physical line with its scope and evidence requirement.

```markdown
# Invariant proposal

## Evidence

- Full commit ID, repository-relative path and line range, or PR discussion link

## Drafted instruction line

For changes to the affected component, check the concrete requirement and cite the evidence. Leave the claim undecided when the evidence is missing.
```

Use `autoreview skills review` to confirm the proposal is pending. If the user later asks to apply it, run `autoreview skills review --approve <aspect>:<id>` to append the approved line to the specialist's versioned instructions.

## Existing checks, CI tests, and other deterministic rules

Keep an approved non-pattern draft and any fixtures beside its catalog record. For an existing check, add a `check` binding with its exact rule or CI ID and a source reference. Record its coverage limits in `verification.detail`. Leave unfinished proposals unbound. A later activation can bind a supported check to an actual criterion or register a validated local rule pack.

When a retained finding illustrates the invariant, use `autoreview rules draft <findingId> --run <runId> --invariant <id> --fixed <commit>`. Use `--proposal <yaml>` to verify an authored definition. The unregistered pack preserves the finding, the checkout revisions, and whether a clean example was checked. Open the linked draft with `autoreview invariants show <id>`. After reviewing its scope and validation, use `autoreview rules packs add --shadow <draft-path>` to stage the pack. Pack trust changes are manual.
