# Working on autoreview

autoreview is a code review CLI in Rust. The [README](README.md) says what it
does, and [the directory layout](docs/autoreview-directory-layout.md) describes
the files it reads in a reviewed repository.

## Make it portable

What we build must work for users of every coding agent, not only Claude Code.
This covers features, skills, instruction files, setup steps and docs.

- Prefer the shared formats: `AGENTS.md` for instructions, `.agents/skills/`
  for skills, and plain commands for setup.
- A feature that reads or writes the files of one agent handles those of the
  other common agents too.
- If something works with one agent only, say so in the docs.

In this repository, instructions go in this file. `CLAUDE.md` and `GEMINI.md`
only import it: `CLAUDE.md` for the versions and sessions of Claude Code that
don't read `AGENTS.md` themselves, and `GEMINI.md` for Gemini CLI.
A skill goes in `.agents/skills/<name>/`, with a file of the same name and
description in `.claude/skills/<name>/` that points to it. A test compares them.

## Build and test

```sh
cargo build --workspace --tests
cargo test --workspace
cargo clippy --workspace --tests -- -D warnings
```

- The whole test suite takes long. While you work, run the tests of what you
  change, such as `cargo test -p autoreview-core --lib context::`.
- Don't run `cargo fmt`. The code is formatted by hand, and the start of
  [`ci.yml`](.github/workflows/ci.yml) says why.
- Rules are YAML where they can be. Follow the
  [authoring-rules](.agents/skills/authoring-rules/SKILL.md) skill, and look for
  an existing rule first, both in `crates/core/rules-builtin/` and in
  `crates/core/src/analyzers/`.
