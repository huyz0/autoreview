---
name: authoring-rules
description: >
  Distills a recurring pattern (a bug-fix commit, a PR review comment thread,
  a repeated code-review note, a codebase convention) into a deterministic
  autoreview rule and gets it running. Use when the user asks to "turn this
  into a rule", "add a lint rule for X", "stop this from happening again",
  "codify this review comment", or wants autoreview to catch a pattern it
  currently misses. Covers the rule DSL (pattern/taint/threshold/call-sequence
  kinds), where to look for evidence, how to avoid duplicating an existing
  rule, and the validate/register workflow via the autoreview CLI.
---

Read [`.agents/skills/authoring-rules/SKILL.md`](../../../.agents/skills/authoring-rules/SKILL.md)
completely and follow it. It is the skill itself, in the folder that all coding
agents share. This file only makes it known to Claude Code. Links in the skill
are relative to its own folder.
