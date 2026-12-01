use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    binary_shell_list, command_finding, empty_builtin_status, shell_position, shell_word, Rule,
    DUPLICATE_STAGE_INSTRUCTION,
};

pub(in crate::analyzers) const RUN_PIPELINE_WITHOUT_PIPEFAIL: Rule = Rule {
    id: "dockerfile-run-pipeline-without-pipefail",
    title: "Dockerfile RUN can hide a failed pipeline command",
    reference: "https://docs.docker.com/build/building/best-practices/#using-pipes",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) fn inspect(
    path: &str,
    instruction: Node<'_>,
    payload: Node<'_>,
    script: &str,
    root: Node<'_>,
    (enabled, known_support): (bool, bool),
) -> Vec<AgentFinding> {
    let mut scan = Scan {
        script,
        known_support,
        operators: Vec::new(),
    };
    let mut state = Some(Setting::from_enabled(enabled));
    let mut cursor = root.walk();
    let mut children = root
        .children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .peekable();
    while let Some(child) = children.next() {
        if child.is_named() && !children.peek().is_some_and(|next| next.kind() == "&") {
            let flow = scan.statement(child, state, 0);
            state = join(flow.success, flow.failure);
        }
    }
    scan.operators
        .into_iter()
        .map(|operator| {
            command_finding(
                path,
                instruction,
                shell_position(payload.start_position(), operator.start_position()),
                &RUN_PIPELINE_WITHOUT_PIPEFAIL,
                operator.kind(),
                "An earlier command in this pipeline can fail while RUN reports success. Enable pipefail in the effective shell before the pipeline, or check each command separately.".into(),
            )
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Setting {
    Enabled,
    Disabled,
    Unknown,
}

impl Setting {
    fn from_enabled(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
}

fn join(left: Option<Setting>, right: Option<Setting>) -> Option<Setting> {
    match (left, right) {
        (None, setting) | (setting, None) => setting,
        (Some(Setting::Disabled), _) | (_, Some(Setting::Disabled)) => Some(Setting::Disabled),
        (Some(Setting::Enabled), Some(Setting::Enabled)) => Some(Setting::Enabled),
        _ => Some(Setting::Unknown),
    }
}

#[derive(Default)]
struct Flow {
    success: Option<Setting>,
    failure: Option<Setting>,
}

impl Flow {
    fn unchanged(setting: Setting) -> Self {
        Self {
            success: Some(setting),
            failure: Some(setting),
        }
    }
}

struct Scan<'script, 'tree> {
    script: &'script str,
    known_support: bool,
    operators: Vec<Node<'tree>>,
}

impl<'tree> Scan<'_, 'tree> {
    fn statement(&mut self, node: Node<'tree>, entry: Option<Setting>, depth: usize) -> Flow {
        let Some(setting) = entry else {
            return Flow::default();
        };
        if depth >= 96 {
            return Flow::unchanged(Setting::Unknown);
        }
        match node.kind() {
            "list" => match binary_shell_list(node) {
                Some((left, "&&", right)) => {
                    let before = self.statement(left, entry, depth + 1);
                    let after = self.statement(right, before.success, depth + 1);
                    Flow {
                        success: after.success,
                        failure: join(before.failure, after.failure),
                    }
                }
                Some((left, "||", right)) => {
                    let before = self.statement(left, entry, depth + 1);
                    let after = self.statement(right, before.failure, depth + 1);
                    Flow {
                        success: join(before.success, after.success),
                        failure: after.failure,
                    }
                }
                _ => Flow::unchanged(Setting::Unknown),
            },
            "pipeline" => {
                if setting == Setting::Disabled {
                    self.operators.extend(
                        node.children(&mut node.walk())
                            .find(|child| matches!(child.kind(), "|" | "|&")),
                    );
                }
                Flow::unchanged(setting)
            }
            "redirected_statement" => {
                let Some(body) = node.child_by_field_name("body") else {
                    return Flow::unchanged(setting);
                };
                let mut flow = self.statement(body, entry, depth + 1);
                flow.failure = join(flow.failure, entry);
                flow
            }
            "negated_command" => {
                let Some(body) = node.named_child(0) else {
                    return Flow::unchanged(Setting::Unknown);
                };
                let flow = self.statement(body, entry, depth + 1);
                Flow {
                    success: flow.failure,
                    failure: flow.success,
                }
            }
            "command" => {
                let mut flow = self.command(node, setting);
                if node.child_by_field_name("redirect").is_some() {
                    flow.failure = join(flow.failure, entry);
                }
                flow
            }
            "subshell" | "test_command" | "variable_assignment" => Flow::unchanged(setting),
            _ => Flow::unchanged(Setting::Unknown),
        }
    }

    fn command(&self, node: Node<'_>, setting: Setting) -> Flow {
        let program = node
            .child_by_field_name("name")
            .and_then(|name| name.named_child(0))
            .and_then(|name| shell_word(name, self.script));
        let mut cursor = node.walk();
        let mut args = node
            .children_by_field_name("argument", &mut cursor)
            .map(|arg| shell_word(arg, self.script))
            .peekable();
        if let Some(status) = program
            .as_deref()
            .and_then(|program| empty_builtin_status(program, args.peek().is_none()))
        {
            return Flow {
                success: status.then_some(setting),
                failure: (!status).then_some(setting),
            };
        }
        match program.as_deref() {
            Some("exit") => return Flow::default(),
            Some("set") => {}
            Some("command" | "builtin")
                if args.peek().and_then(|arg| arg.as_deref()) == Some("set") =>
            {
                args.next();
            }
            Some("." | "source" | "eval" | "alias" | "unalias" | "trap") | None => {
                return Flow::unchanged(Setting::Unknown);
            }
            _ => return Flow::unchanged(setting),
        }
        let mut after = setting;
        let mut saw_pipefail = false;
        let uncertain = |after| Flow {
            success: Some(Setting::Unknown),
            failure: join(Some(setting), Some(after)),
        };
        while let Some(arg) = args.next() {
            let Some(arg) = arg.as_deref() else {
                return uncertain(after);
            };
            let Some(flags) = arg.strip_prefix(['-', '+']) else {
                break;
            };
            if flags.is_empty() || flags == "-" {
                break;
            }
            let short = flags.strip_suffix('o').unwrap_or(flags);
            if !short
                .bytes()
                .all(|flag| matches!(flag, b'e' | b'f' | b'u' | b'v' | b'x'))
            {
                return uncertain(after);
            }
            if flags.ends_with('o') {
                match args.next() {
                    Some(Some(name)) if name == "pipefail" => {
                        after = Setting::from_enabled(arg.starts_with('-'));
                        saw_pipefail = true;
                    }
                    Some(Some(name))
                        if matches!(
                            name.as_ref(),
                            "errexit" | "noglob" | "nounset" | "verbose" | "xtrace"
                        ) => {}
                    None => {}
                    _ => return uncertain(after),
                }
            }
        }
        Flow {
            success: Some(after),
            failure: (!(saw_pipefail && self.known_support)).then_some(setting),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_pipes_and_tracks_preceding_run_local_guards() {
        let source = r#"FROM debian:12
RUN printf x | wc -c > result
RUN false || true
RUN echo 'example | text'
RUN set -o pipefail && printf x | wc -c
RUN printf x | wc -c && set -o pipefail
RUN ["sh", "-c", "printf x | wc -c"]
RUN printf x \
    | wc -c
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN false | true
RUN set +o pipefail && false | true
RUN check && set +o pipefail || false | true
RUN set +o pipefail && set -eo pipefail && false | true
RUN set +o pipefail; false | true
RUN true || false | true
RUN check && set +o pipefail; false | true
RUN true || set +o pipefail; false | true
SHELL ["/bin/bash", "-c"]
RUN false && printf x | wc -c
RUN set -Z -o pipefail || printf x | wc -c
"#;
        assert_eq!(
            findings(source),
            [
                (2, None),
                (6, None),
                (9, Some(8)),
                (12, None),
                (15, None),
                (17, None),
                (21, None)
            ]
        );
    }

    #[test]
    fn inherits_replaces_and_resets_the_effective_stage_shell() {
        let source = r#"FROM alpine:3.21 AS base
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
RUN false | true
FROM base AS changed
RUN false | true
SHELL ["/bin/bash", "-o", "pipefail", "+o", "pipefail", "-c"]
RUN false | true
ONBUILD SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
FROM changed AS child
RUN false | true
FROM --reset=shell child AS reset
RUN false | true
FROM alpine:3.21
SHELL ["/bin/ash", "-c"]
RUN false | true
SHELL ["/bin/ash"]
RUN false | true
FROM --platform=windows/amd64 image:2025 AS windows
RUN echo x | findstr x
FROM --reset=shell windows
RUN echo x | findstr x
SHELL ["powershell", "-Command"]
RUN Write-Output x | Out-Null
FROM --reset=shell changed
RUN false | true
FROM --reset=onbuild changed
RUN false | true
FROM --reset=all changed
RUN false | true
"#;
        assert_eq!(
            findings(source),
            [(7, None), (12, None), (15, None), (27, None), (29, None)]
        );
    }

    fn findings(source: &str) -> Vec<(u32, Option<u32>)> {
        let temp = tempfile::tempdir().unwrap();
        let path = "Dockerfile".to_owned();
        std::fs::write(temp.path().join(&path), source).unwrap();
        let review = super::super::super::run(temp.path(), &[path], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        review
            .findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some(RUN_PIPELINE_WITHOUT_PIPEFAIL.id)
            })
            .map(|finding| {
                let location = &finding.location;
                let line = source
                    .lines()
                    .nth((location.range.start_line - 1) as usize)
                    .unwrap();
                let column = (location.range.start_col.unwrap() - 1) as usize;
                assert_eq!(line.as_bytes()[column], b'|');
                let related = finding
                    .related_locations
                    .as_ref()
                    .and_then(|items| items.first())
                    .map(|location| location.range.start_line);
                (location.range.start_line, related)
            })
            .collect()
    }
}
