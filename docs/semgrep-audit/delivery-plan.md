# Semgrep rule parity delivery plan

## Verified baseline

AutoReview `main` at `12e4309345aab7f1614af7db86d1d05804a59d34` was checked
against `semgrep/semgrep-rules` at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`.
Both ledger verifiers passed with zero pending classifications across 2,152
detector definitions. The original ledger also includes one starter template.
The conditional ledger is the delivery backlog because it records when each
rule applies and how it activates. It contains 1,508 gap or partial mappings.

| Activation | Covered | Partial | Gap | Intentionally unsupported |
| --- | ---: | ---: | ---: | ---: |
| Automatic | 301 | 593 | 396 | 0 |
| Repository policy | 221 | 334 | 76 | 2 |
| Advisory | 6 | 27 | 16 | 45 |
| Inventory | 0 | 0 | 22 | 12 |
| Duplicate | 5 | 2 | 33 | 4 |
| Obsolete | 1 | 5 | 4 | 47 |
| **Total** | **534** | **961** | **547** | **110** |

## Delivery sequence

1. Triage the 1,508 open mappings by upstream path and rule ID. Group shared
   semantics, identify existing analyzers and language support, and link
   duplicate rows to the canonical mapping. Verify obsolete definitions
   against the relevant current APIs. Record a specific evidence-backed reason
   for each scope exception and obtain approval for new exclusions.
2. Close automatic gaps in small batches by analyzer family. Start with
   applicable runtime and security checks with verified fixture evidence.
   Reuse existing parsing, provenance, and flow analysis. Prioritize missing
   findings with the strongest impact and evidence.
3. Close repository-policy gaps and resolve partial automatic and
   repository-policy mappings. Preserve path and technology scope and existing
   configuration defaults. Address missed detections, clean-case failures,
   and unresolved analysis separately so each semantic difference has a clear
   disposition.
4. Deliver advisory and inventory mappings through their documented activation
   paths. Reconcile these rows and all duplicate or obsolete mappings with
   the implemented coverage and approved exceptions.
5. For each batch, replay the pinned positive and clean cases through the
   native CLI. Compare rule IDs and source locations, add independent
   controls where evidence is missing, and check policy-off and excluded-path
   cases for configured rules. Record fixture adaptations and incomplete
   analyzer coverage. Update both ledgers when a mapping changes and record
   the before-and-after counts. Group locally verified batches that share an
   analyzer or rule family in one pull request. Run the workspace checks
   locally and push the grouped update together to conserve GitHub Actions
   runners.
6. On the final merged revision, rerun both ledger verifiers in complete mode,
   the affected native replays, the workspace suite, and strict Clippy.
   Publish the final coverage totals and links to replay evidence and
   approved exceptions.

## Definition of done

- Every in-scope pinned definition has verified native coverage under its
  documented activation, with no unexplained misses on positives or findings
  on clean controls.
- Every duplicate points to a verified canonical mapping. Every obsolete or
  deliberately unsupported definition has an evidence-backed disposition.
  Every remaining semantic difference has explicit approval and supporting
  evidence.
- Both ledgers reconcile to the pin with zero pending rows. The merged
  revision passes the affected static replays, workspace tests, and strict
  Clippy. Any documented test exclusions appear in the final report.
