use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{node_text, source_range, unquoted, Rule, DUPLICATE_STAGE_INSTRUCTION};

pub(in crate::analyzers) const REMOTE_ADD_WITHOUT_CHECKSUM: Rule = Rule {
    id: "dockerfile-remote-add-without-checksum",
    category: "security",
    title: "Dockerfile ADD downloads a remote file without a checksum",
    reference: "https://docs.docker.com/reference/dockerfile/#add---checksum",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) fn inspect(path: &str, source: &str, instruction: Node<'_>) -> Vec<AgentFinding> {
    let mut cursor = instruction.walk();
    if instruction
        .named_children(&mut cursor)
        .any(|child| child.kind() == "param" && node_text(child, source).starts_with("--checksum="))
    {
        return Vec::new();
    }
    let mut operands = instruction
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "path")
        .peekable();
    let mut findings = Vec::new();
    while let Some(operand) = operands.next() {
        if operands.peek().is_none() {
            break;
        }
        let operand_text = unquoted(node_text(operand, source));
        if remote_http_file(operand_text) {
            findings.push(REMOTE_ADD_WITHOUT_CHECKSUM.finding(
                path,
                source_range(operand),
                "ADD",
                "Pin the expected SHA-256 with ADD --checksum so Docker verifies the downloaded content.".into(),
            ));
        }
    }
    findings
}

fn remote_http_file(value: &str) -> bool {
    let Some(address) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    let path = address.split('?').next().unwrap_or(address);
    let authority = path.split('/').next().unwrap_or_default();
    !authority.is_empty()
        && !authority.bytes().any(|byte| byte.is_ascii_whitespace())
        && !address.contains(['$', '#', '\\'])
        && !path.ends_with(".git")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_literal_http_downloads_only_when_the_checksum_flag_is_absent() {
        let source = r#"FROM alpine:3.21
ADD http://example.invalid/a /download
ADD --chown=1000 https://example.invalid/b?signature=test-value /download
ADD --checksum=sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad https://example.invalid/a /download
ADD --checksum=$CHECKSUM https://example.invalid/b /download
ADD archive.tar.gz /download
ADD https://example.invalid/repo.git /src
ADD https://example.invalid/repo.git#main /src
ADD https://$ARTIFACT_HOST/file /download
ADD local https://example.invalid/only-a-destination
COPY https://example.invalid/file /download
ADD local https://example.invalid/c /download/
ADD https:///missing-host /download
"#;
        let temp = tempfile::tempdir().unwrap();
        let path = "Dockerfile".to_owned();
        std::fs::write(temp.path().join(&path), source).unwrap();
        let review = super::super::run(temp.path(), &[path], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let findings = review
            .findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some(REMOTE_ADD_WITHOUT_CHECKSUM.id)
            })
            .map(|finding| {
                assert_eq!(finding.location.snippet, "ADD");
                assert!(!finding.message.contains("test-value"));
                finding.location.range.start_line
            })
            .collect::<Vec<_>>();
        assert_eq!(findings, [2, 3, 12]);
    }
}
