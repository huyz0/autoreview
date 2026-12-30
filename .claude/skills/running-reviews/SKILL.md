---
name: running-reviews
description: >
  Runs an autoreview code review over a diff and acts on what it finds —
  interpreting the report, explaining why a finding fired, applying a
  suggested patch, and recording verdicts that feed the rule-learning loop.
  Use when asked to "review this branch/PR/diff", "run autoreview", "what
  does autoreview say about X", "check this change before I push", "apply
  that suggestion", or "mark that finding a false positive". Covers the
  diff/explain/apply/feedback/doctor commands, the report layout, cost and
  tier controls, and the feedback taxonomy an agent must get right.
---

Read [`.agents/skills/running-reviews/SKILL.md`](../../../.agents/skills/running-reviews/SKILL.md)
completely and follow it. It is the skill itself, in the folder that all coding
agents share. This file only makes it known to Claude Code. Links in the skill
are relative to its own folder.
