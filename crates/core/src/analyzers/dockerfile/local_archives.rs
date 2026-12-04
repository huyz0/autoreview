use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
};

use autoreview_schema::{
    artifact_config::DockerfileLocalArchiveAddScope, AgentFinding, AnalysisCoverageIssue, Location,
    LocationRange, Side,
};
use globset::GlobSet;
use tree_sitter::Node;

use super::{node_text, source_range, Rule, IMPLICIT_LATEST};
use crate::analyzers::artifact_policy::{match_policy_paths, read_snapshot_file};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "dockerfile-local-tar-add-policy",
    subcategory: "build.archive-handling",
    title: "Dockerfile ADD implicitly unpacks a local tar archive",
    reference: "https://docs.docker.com/reference/dockerfile/#adding-local-tar-archives",
    enabled_by: "artifactChecks.dockerfileLocalArchiveAdds",
    ..IMPLICIT_LATEST
};

pub(super) struct Policies(Vec<(GlobSet, Option<PathBuf>)>);

impl Policies {
    pub(super) fn compile(
        root: &Path,
        scopes: &[DockerfileLocalArchiveAddScope],
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        Self(
            scopes
                .iter()
                .map(|scope| {
                    let paths = match_policy_paths(&scope.paths, &RULE, coverage);
                    let context =
                        local_path(root, Path::new(&scope.context)).filter(|path| path.is_dir());
                    (paths, context)
                })
                .collect(),
        )
    }

    pub(super) fn for_dockerfile(&self, root: &Path, path: &str) -> Option<BuildContext> {
        let mut matching = self.0.iter().filter(|(paths, _)| paths.is_match(path));
        let context = matching.next()?.1.as_ref()?;
        if matching.any(|(_, candidate)| candidate.as_ref() != Some(context))
            || !empty_ignore(root, &context.join(".dockerignore"))
            || !empty_ignore(root, &root.join(format!("{path}.dockerignore")))
        {
            return None;
        }
        Some(BuildContext {
            root: root.to_owned(),
            directory: context.to_owned(),
        })
    }
}

pub(super) struct BuildContext {
    root: PathBuf,
    directory: PathBuf,
}

pub(super) fn inspect(
    context: BuildContext,
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    let mut stage = false;
    let mut findings = Vec::new();
    for instruction in root.named_children(&mut root.walk()) {
        if instruction.kind() == "from_instruction" {
            stage = true;
        }
        if !stage || instruction.kind() != "add_instruction" {
            continue;
        }
        let Some(archive) = operands(instruction, source)
            .filter_map(|src| local_path(&context.directory, Path::new(&src)))
            .find(|archive| archive.is_file() && plain_ustar(archive).is_some())
        else {
            continue;
        };
        let Ok(relative) = archive.strip_prefix(&context.root) else {
            continue;
        };
        let mut finding = RULE.finding(
            path,
            source_range(instruction),
            "ADD local tar",
            "Use COPY to keep this tar archive intact or make the intended extraction explicit."
                .into(),
        );
        finding.related_locations = Some(vec![Location {
            path: relative.to_string_lossy().into_owned(),
            range: LocationRange {
                start_line: 1,
                ..LocationRange::default()
            },
            snippet: "Verified local tar source".into(),
            side: Side::New,
        }]);
        findings.push(finding);
    }
    findings
}

fn operands(instruction: Node<'_>, source: &str) -> impl Iterator<Item = String> {
    let mut cursor = instruction.walk();
    let mut paths = Vec::new();
    if !instruction
        .named_children(&mut cursor)
        .any(|child| matches!(child.kind(), "param" | "heredoc_block"))
    {
        let payload = node_text(instruction, source)[3..].trim();
        if payload.starts_with('[') {
            paths = serde_json::from_str(payload).unwrap_or_default();
        } else {
            paths = instruction
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "path")
                .map(|child| node_text(child, source).to_owned())
                .collect();
        }
    }
    paths.pop();
    paths.into_iter().filter(|value| {
        !value.is_empty()
            && !value.contains(['$', '\\', ':', '*', '?', '[', ']', '"', '\''])
            && !value.chars().any(char::is_control)
    })
}

fn local_path(root: &Path, relative: &Path) -> Option<PathBuf> {
    if relative.as_os_str().is_empty() {
        return None;
    }
    let mut path = root.to_owned();
    for component in relative.components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(label) => path.push(label),
            _ => return None,
        }
        if path.symlink_metadata().ok()?.file_type().is_symlink() {
            return None;
        }
    }
    Some(path)
}

fn empty_ignore(root: &Path, path: &Path) -> bool {
    match path.symlink_metadata() {
        Err(error) => error.kind() == ErrorKind::NotFound,
        Ok(meta) => {
            meta.is_file()
                && path
                    .strip_prefix(root)
                    .ok()
                    .and_then(|relative| read_snapshot_file(root, relative))
                    .is_some_and(|value| {
                        value.lines().all(|line| {
                            let line = line.trim();
                            line.is_empty() || line.starts_with('#')
                        })
                    })
        }
    }
}

fn plain_ustar(path: &Path) -> Option<()> {
    const BLOCK: usize = 512;
    let mut tar = File::open(path).ok()?;
    let length = tar.metadata().ok()?.len();
    let mut block = [0; BLOCK];
    let mut offset = 0u64;
    for index in 0..1024 {
        tar.read_exact(&mut block).ok()?;
        if block.iter().all(|byte| *byte == 0) {
            tar.read_exact(&mut block).ok()?;
            return (index > 0 && block.iter().all(|byte| *byte == 0)).then_some(());
        }
        if block[0] == 0
            || &block[257..265] != b"ustar\x0000"
            || !matches!(block[156], 0 | b'0' | b'5')
        {
            return None;
        }
        let computed = block[..148]
            .iter()
            .chain(&block[156..])
            .map(|byte| u64::from(*byte))
            .sum::<u64>()
            + 8 * u64::from(b' ');
        if octal(&block[148..156])? != computed {
            return None;
        }
        let size = octal(&block[124..136])?;
        offset = offset.checked_add(
            (BLOCK as u64).checked_add(size.checked_next_multiple_of(BLOCK as u64)?)?,
        )?;
        if length.checked_sub(offset)? < 2 * BLOCK as u64 {
            return None;
        }
        tar.seek(SeekFrom::Start(offset)).ok()?;
    }
    None
}

fn octal(bytes: &[u8]) -> Option<u64> {
    let value = std::str::from_utf8(bytes).ok()?.trim_matches([' ', '\0']);
    u64::from_str_radix(value, 8).ok()
}
