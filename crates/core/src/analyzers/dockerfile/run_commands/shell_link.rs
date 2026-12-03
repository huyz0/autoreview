use std::borrow::Cow;

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::{Node, Point};

use super::{command_finding, Rule, DUPLICATE_STAGE_INSTRUCTION};

pub(in crate::analyzers) const RUN_RELINKS_DEFAULT_SHELL: Rule = Rule {
    id: "dockerfile-run-relinks-default-shell",
    category: "maintainability",
    title: "Dockerfile RUN relinks /bin/sh to another shell",
    reference: "https://docs.docker.com/reference/dockerfile/#shell",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) fn inspect(
    path: &str,
    instruction: Node<'_>,
    position: Point,
    args: &[Cow<'_, str>],
) -> Option<AgentFinding> {
    let [options @ .., shell, destination] = args else {
        return None;
    };
    if destination != "/bin/sh"
        || !matches!(
            shell.as_ref(),
            "/bin/bash" | "/usr/bin/bash" | "/bin/zsh" | "/usr/bin/zsh"
        )
    {
        return None;
    }
    let options = match options.split_last() {
        Some((separator, rest)) if separator == "--" => rest,
        _ => options,
    };
    let (mut symbolic, mut force) = (false, false);
    for option in options {
        match option.as_ref() {
            "--symbolic" => symbolic = true,
            "--force" => force = true,
            "--verbose" | "--no-dereference" | "--no-target-directory" => {}
            short if short.starts_with('-') && !short.starts_with("--") => {
                for flag in short[1..].bytes() {
                    match flag {
                        b's' => symbolic = true,
                        b'f' => force = true,
                        b'v' | b'n' | b'T' => {}
                        _ => return None,
                    }
                }
                if short.len() == 1 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if !(symbolic && force) {
        return None;
    }
    let mut finding = command_finding(
        path,
        instruction,
        position,
        &RUN_RELINKS_DEFAULT_SHELL,
        "ln",
        "If the goal is to change the interpreter for Dockerfile instructions, use SHELL. Replacing /bin/sh also changes which interpreter image scripts run.".into(),
    );
    finding.severity = Severity::Low;
    Some(finding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_literal_forced_symbolic_link_in_the_default_shell() {
        let source = r#"FROM debian:12 AS base
RUN ln -sfv /bin/bash /bin/sh
RUN install-zsh && \
    /usr/bin/ln --symbolic -f -- /usr/bin/zsh /bin/sh
RUN ln -s /bin/bash /bin/sh
RUN ln -f /bin/bash /bin/sh
RUN ln -sfi /bin/bash /bin/sh
RUN ln -sf /bin/dash /bin/sh
RUN ln -sf "$SHELL" /bin/sh
RUN ln -sf /bin/zsh /tmp/sh
RUN ["/bin/ln", "-sf", "/bin/bash", "/bin/sh"]
RUN (ln -sf /bin/bash /bin/sh)
RUN sudo ln -sf /bin/bash /bin/sh
SHELL ["/bin/bash", "-c"]
RUN ln -sf /bin/bash /bin/sh
FROM base
RUN ln -sf /bin/bash /bin/sh
"#;
        let temp = tempfile::tempdir().unwrap();
        let path = "Dockerfile".to_owned();
        std::fs::write(temp.path().join(&path), source).unwrap();
        let review = super::super::super::run(temp.path(), &[path], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let findings = review
            .findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some(RUN_RELINKS_DEFAULT_SHELL.id)
            })
            .map(|finding| {
                assert_eq!(finding.severity, Severity::Low);
                assert_eq!(finding.category, "maintainability");
                let related_line = finding
                    .related_locations
                    .as_ref()
                    .and_then(|locations| locations.first())
                    .map(|location| location.range.start_line);
                (
                    finding.location.range.start_line,
                    finding.location.range.start_col,
                    related_line,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(findings, [(2, Some(5), None), (4, Some(5), Some(3))]);
    }
}
