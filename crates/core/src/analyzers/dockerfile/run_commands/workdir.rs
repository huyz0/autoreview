use super::{
    binary_shell_list, command_finding, shell_position, shell_word, single_shell_statement, Rule,
    DUPLICATE_STAGE_INSTRUCTION,
};
use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

pub(in crate::analyzers) const RUN_CD_USE_WORKDIR: Rule = Rule {
    id: "dockerfile-run-cd-use-workdir",
    category: "maintainability",
    title: "Leading cd changes the directory only for this Dockerfile RUN",
    reference: "https://docs.docker.com/build/building/best-practices/#workdir",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) fn inspect(
    path: &str,
    instruction: Node<'_>,
    payload: Node<'_>,
    script: &str,
    root: Node<'_>,
) -> Option<AgentFinding> {
    let mut command = single_shell_statement(root)?;
    while command.kind() == "list" {
        let (left, "&&", _) = binary_shell_list(command)? else {
            return None;
        };
        command = left;
    }
    if command.kind() != "command"
        || command.child_by_field_name("redirect").is_some()
        || command
            .named_children(&mut command.walk())
            .any(|node| node.kind() == "variable_assignment")
    {
        return None;
    }
    let name = command.child_by_field_name("name")?;
    if shell_word(name.named_child(0)?, script)?.as_ref() != "cd" {
        return None;
    }
    let mut cursor = command.walk();
    let mut args = command.children_by_field_name("argument", &mut cursor);
    let directory = shell_word(args.next()?, script)?;
    if args.next().is_some()
        || directory.is_empty()
        || directory == "."
        || directory.starts_with('-')
    {
        return None;
    }
    let mut finding = command_finding(
        path,
        instruction,
        shell_position(payload.start_position(), name.start_position()),
        &RUN_CD_USE_WORKDIR,
        "cd",
        "This cd applies only to this RUN. Use WORKDIR if later instructions should start in the same directory.".into(),
    );
    finding.severity = Severity::Low;
    Some(finding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_cd_marks_only_literal_directory_changes_in_direct_shell_paths() {
        let source = r#"FROM debian:12 AS build
RUN cd /app && make
RUN cd 'working dir'
RUN install-files && cd /app
RUN cd /app || cd /fallback
RUN (cd /app && make)
RUN echo 'cd /app && make'
RUN cd "$WORK_PATH" && make
RUN ["cd", "/app"]
RUN cd - && make
RUN cd /app &
RUN \
    cd /app && \
    make
SHELL ["/bin/bash","-c"]
RUN cd /app && make
FROM build
RUN cd /app && make
"#;
        let temp = tempfile::tempdir().unwrap();
        let path = "Dockerfile".to_owned();
        std::fs::write(temp.path().join(&path), source).unwrap();
        let review = super::super::super::run(temp.path(), &[path], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let findings = review
            .findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RUN_CD_USE_WORKDIR.id))
            .map(|finding| {
                assert_eq!(finding.severity, Severity::Low);
                assert_eq!(finding.category, "maintainability");
                let related = finding
                    .related_locations
                    .as_ref()
                    .and_then(|items| items.first())
                    .map(|location| location.range.start_line);
                (
                    finding.location.range.start_line,
                    finding.location.range.start_col,
                    related,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            findings,
            [
                (2, Some(5), None),
                (3, Some(5), None),
                (13, Some(5), Some(12))
            ]
        );
    }
}
