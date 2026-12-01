use std::borrow::Cow;

use super::{
    command_finding, executable_name, node_text, shell_word, Rule, DUPLICATE_STAGE_INSTRUCTION,
};
use autoreview_schema::AgentFinding;
use tree_sitter::{Node, Point};

const APT_LISTS: &str = "/var/lib/apt/lists";
const DNF_CACHE: &str = "/var/cache/dnf";

pub(in crate::analyzers) const APT_LISTS_RETAINED: Rule = Rule {
    id: "dockerfile-apt-package-lists-retained",
    title: "Dockerfile layer can retain APT package lists",
    reference: "https://docs.docker.com/build/building/best-practices/#apt-get",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in crate::analyzers) const DNF_CACHE_RETAINED: Rule = Rule {
    id: "dockerfile-dnf-cache-retained",
    title: "Dockerfile layer can retain DNF cache data",
    reference: "https://dnf.readthedocs.io/en/latest/command_ref.html#clean-command",
    ..DUPLICATE_STAGE_INSTRUCTION
};

#[derive(Clone, Copy, Default)]
struct CacheState {
    apt: Option<Point>,
    dnf: Option<Point>,
}

#[derive(Clone, Copy)]
enum Action {
    Unchanged,
    Return(bool),
    AptUpdate,
    DnfProduce,
    DnfClean,
    RemoveCaches { apt: bool, dnf: bool },
}

impl CacheState {
    fn after_success(mut self, action: Action, position: Point) -> Self {
        match action {
            Action::AptUpdate => self.apt = Some(position),
            Action::DnfProduce => self.dnf = Some(position),
            Action::DnfClean => self.dnf = None,
            Action::RemoveCaches { apt, dnf } => {
                if apt {
                    self.apt = None;
                }
                if dnf {
                    self.dnf = None;
                }
            }
            _ => {}
        }
        self
    }
}

fn join(left: Option<CacheState>, right: Option<CacheState>) -> Option<CacheState> {
    match (left, right) {
        (Some(left), Some(right)) => Some(CacheState {
            apt: left.apt.max(right.apt),
            dnf: left.dnf.max(right.dnf),
        }),
        _ => left.or(right),
    }
}

struct Outcomes {
    success: Option<CacheState>,
    failure: Option<CacheState>,
}

pub(super) fn shell(
    path: &str,
    source: &str,
    instruction: Node<'_>,
    payload: Node<'_>,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    let script = node_text(payload, source);
    if !(script.contains("apt-get") || script.contains("dnf"))
        || root
            .children(&mut root.walk())
            .any(|node| node.kind() == "&")
    {
        return Vec::new();
    }
    let mut cursor = root.walk();
    let mut statements = root
        .named_children(&mut cursor)
        .filter(|node| node.kind() != "comment");
    let Some(statement) = statements.next() else {
        return Vec::new();
    };
    if statements.next().is_some() {
        return Vec::new();
    }
    let Some(success) = evaluate(
        statement,
        script,
        payload.start_position(),
        Some(CacheState::default()),
        64,
    )
    .and_then(|result| result.success) else {
        return Vec::new();
    };
    findings(path, source, instruction, success)
}

pub(super) fn exec(
    path: &str,
    source: &str,
    instruction: Node<'_>,
    position: Point,
    args: &[Cow<'_, str>],
) -> Vec<AgentFinding> {
    let Some((name, args)) = args.split_first() else {
        return Vec::new();
    };
    let Some(action) = action(executable_name(name), args) else {
        return Vec::new();
    };
    findings(
        path,
        source,
        instruction,
        CacheState::default().after_success(action, position),
    )
}

fn evaluate(
    node: Node<'_>,
    script: &str,
    base: Point,
    incoming: Option<CacheState>,
    depth: usize,
) -> Option<Outcomes> {
    let remaining = depth.checked_sub(1)?;
    let Some(incoming) = incoming else {
        return Some(Outcomes {
            success: None,
            failure: None,
        });
    };
    match node.kind() {
        "command" => {
            let (effect, mut position) = shell_action(node, script)?;
            if position.row == 0 {
                position.column += base.column;
            }
            position.row += base.row;
            Some(Outcomes {
                success: (!matches!(effect, Action::Return(false)))
                    .then(|| incoming.after_success(effect, position)),
                failure: (!matches!(effect, Action::Return(true))).then_some(incoming),
            })
        }
        "list" => {
            let mut cursor = node.walk();
            let mut children = node
                .children(&mut cursor)
                .filter(|child| child.kind() != "comment");
            let left = evaluate(children.next()?, script, base, Some(incoming), remaining)?;
            let operator = children.next()?.kind();
            let right = children.next()?;
            if children.next().is_some() {
                return None;
            }
            match operator {
                "&&" => {
                    let right = evaluate(right, script, base, left.success, remaining)?;
                    Some(Outcomes {
                        success: right.success,
                        failure: join(left.failure, right.failure),
                    })
                }
                "||" => {
                    let right = evaluate(right, script, base, left.failure, remaining)?;
                    Some(Outcomes {
                        success: join(left.success, right.success),
                        failure: right.failure,
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn shell_action(node: Node<'_>, script: &str) -> Option<(Action, Point)> {
    if node.child_by_field_name("redirect").is_some()
        || node.named_children(&mut node.walk()).any(|child| {
            matches!(
                child.kind(),
                "variable_assignment" | "command_substitution" | "subshell"
            )
        })
    {
        return None;
    }
    let name = node.child_by_field_name("name")?;
    let program = shell_word(name.named_child(0)?, script)?;
    let executable = executable_name(&program);
    let args = node
        .children_by_field_name("argument", &mut node.walk())
        .map(|word| {
            let raw = node_text(word, script);
            match (executable, word.kind(), raw) {
                ("rm", "word", "/var/lib/apt/lists/*") => Some(Cow::Borrowed(APT_LISTS)),
                ("rm", "word", "/var/cache/dnf/*") => Some(Cow::Borrowed(DNF_CACHE)),
                _ => shell_word(word, script),
            }
        })
        .collect::<Option<Vec<_>>>()?;
    Some((action(executable, &args)?, name.start_position()))
}

fn action(program: &str, args: &[Cow<'_, str>]) -> Option<Action> {
    let (verb, flags, operands) = match program {
        "true" | ":" if args.is_empty() => return Some(Action::Return(true)),
        "false" if args.is_empty() => return Some(Action::Return(false)),
        "echo" | "printf" => return Some(Action::Unchanged),
        "rm" if recursive_rm(args) => {
            return Some(Action::RemoveCaches {
                apt: args
                    .iter()
                    .any(|arg| arg.trim_end_matches('/') == APT_LISTS),
                dnf: args
                    .iter()
                    .any(|arg| arg.trim_end_matches('/') == DNF_CACHE),
            })
        }
        "rm" => return Some(Action::Unchanged),
        "apt-get" | "dnf" => package_operation(args)?,
        _ => return None,
    };
    if flags.iter().any(|flag| !known_flag(program, flag)) {
        return None;
    }
    match (program, verb) {
        ("apt-get", "update") if operands.is_empty() => Some(Action::AptUpdate),
        ("apt-get", "install" | "upgrade" | "clean" | "autoclean") => Some(Action::Unchanged),
        ("dnf", "makecache" | "update" | "upgrade" | "check-update") => Some(Action::DnfProduce),
        ("dnf", "install" | "reinstall") if !operands.is_empty() => Some(Action::DnfProduce),
        ("dnf", "clean") if operands.as_slice() == ["all"] => Some(Action::DnfClean),
        ("dnf", "clean") => Some(Action::Unchanged),
        _ => None,
    }
}

fn package_operation<'a>(
    args: &'a [Cow<'_, str>],
) -> Option<(&'a str, Vec<&'a str>, Vec<&'a str>)> {
    let mut words = args.iter().map(Cow::as_ref);
    let mut flags = Vec::new();
    let verb = loop {
        let word = words.next()?;
        if !word.starts_with('-') {
            break word;
        }
        flags.push(word);
    };
    let mut after_delimiter = false;
    let mut operands = Vec::new();
    for word in words {
        if !after_delimiter && word == "--" {
            after_delimiter = true;
        } else if !after_delimiter && word.starts_with('-') {
            flags.push(word);
        } else {
            operands.push(word);
        }
    }
    Some((verb, flags, operands))
}

fn known_flag(program: &str, flag: &str) -> bool {
    matches!(flag, "-y" | "-q" | "--quiet")
        || match program {
            "apt-get" => matches!(
                flag,
                "--yes"
                    | "--assume-yes"
                    | "-qq"
                    | "-qqy"
                    | "-yqq"
                    | "--no-install-recommends"
                    | "--install-recommends"
            ),
            "dnf" => matches!(
                flag,
                "--assumeyes"
                    | "--refresh"
                    | "--downloadonly"
                    | "--best"
                    | "--nobest"
                    | "--allowerasing"
            ),
            _ => false,
        }
}

fn recursive_rm(args: &[Cow<'_, str>]) -> bool {
    let mut recursive = false;
    for arg in args.iter().map(Cow::as_ref) {
        match arg {
            "--" => break,
            "--recursive" => recursive = true,
            "--force" | "--verbose" => {}
            _ if arg.starts_with('-') => {
                let flags = &arg[1..];
                if !flags
                    .bytes()
                    .all(|flag| matches!(flag, b'f' | b'r' | b'R' | b'v'))
                {
                    return false;
                }
                recursive |= flags.contains(['r', 'R']);
            }
            _ => {}
        }
    }
    recursive
}

fn ephemeral_mount(instruction: Node<'_>, source: &str, cache: &str) -> bool {
    instruction
        .named_children(&mut instruction.walk())
        .filter(|node| node.kind() == "mount_param")
        .any(|mount| {
            let mut kind = "";
            let mut target = "";
            for part in mount
                .named_children(&mut mount.walk())
                .filter(|node| node.kind() == "mount_param_param")
            {
                let Some((key, value)) = node_text(part, source).split_once('=') else {
                    continue;
                };
                match key.to_ascii_lowercase().as_str() {
                    "type" => kind = value,
                    "target" | "dst" | "destination" => target = value,
                    _ => {}
                }
            }
            let directory = target.trim_end_matches('/');
            (kind.eq_ignore_ascii_case("cache") || kind.eq_ignore_ascii_case("tmpfs"))
                && target.starts_with('/')
                && !target.contains(['$', '\'', '"', '\\', '`'])
                && !target.split('/').any(|part| matches!(part, "." | ".."))
                && (directory == cache
                    || cache
                        .strip_prefix(directory)
                        .is_some_and(|suffix| suffix.starts_with('/')))
        })
}

fn findings(
    path: &str,
    source: &str,
    instruction: Node<'_>,
    state: CacheState,
) -> Vec<AgentFinding> {
    [
        (state.apt, APT_LISTS, &APT_LISTS_RETAINED, "apt-get update", "Remove APT package lists after the final update in the same RUN, or put the lists directory on a build cache mount."),
        (state.dnf, DNF_CACHE, &DNF_CACHE_RETAINED, "dnf", "Run dnf clean all after the final cache-producing operation in the same RUN, or use a build cache mount for DNF."),
    ]
    .into_iter()
    .filter_map(|(origin, cache, rule, command, message)| {
        let origin = origin?;
        (!ephemeral_mount(instruction, source, cache))
            .then(|| command_finding(path, instruction, origin, rule, command, message.into()))
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_cache_tracks_successful_paths_and_literal_mount_boundaries() {
        let source = r#"FROM debian:12
RUN apt-get update && rm -rf /var/lib/apt/lists/*
RUN rm -rf /var/lib/apt/lists/* && apt-get update
RUN apt-get update && rm -rf /var/lib/apt/lists/* \
    && apt-get update
RUN apt-get update || rm -rf /var/lib/apt/lists/*
RUN apt-get update && false
RUN apt-get update && rm -rf /var/lib/apt/lists/* || true
RUN --mount=type=cache,destination=/var/lib/apt apt-get update
RUN --mount=type=cache,target=/var/lib/apt/lists/partial apt-get update
RUN --mount=type=cache,target=/var/lib/apt/lists-extra apt-get update
RUN --mount=type=tmpfs,target=/var/cache dnf install -y sample
RUN --mount=type=cache,target=/var/cache/dnf-extra dnf install -y sample
RUN dnf install -y sample && dnf clean all
RUN dnf clean all && dnf install -y sample
RUN dnf install -y sample || dnf clean all
RUN dnf install -y sample && rm -rf /var/cache/dnf
RUN dnf --version
RUN dnf --installroot=/tmp/root install -y sample
RUN echo 'apt-get update'
RUN ["apt-get", "update"]
RUN apt-get update | cat
"#;
        let dir = tempfile::tempdir().unwrap();
        let paths = ["Dockerfile".into(), "Containerfile.crlf".into()];
        std::fs::write(dir.path().join(&paths[0]), source).unwrap();
        std::fs::write(dir.path().join(&paths[1]), source.replace('\n', "\r\n")).unwrap();
        let review = super::super::super::run(dir.path(), &paths, false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let expected = [
            (3, APT_LISTS_RETAINED.id),
            (5, APT_LISTS_RETAINED.id),
            (6, APT_LISTS_RETAINED.id),
            (8, APT_LISTS_RETAINED.id),
            (10, APT_LISTS_RETAINED.id),
            (11, APT_LISTS_RETAINED.id),
            (13, DNF_CACHE_RETAINED.id),
            (15, DNF_CACHE_RETAINED.id),
            (16, DNF_CACHE_RETAINED.id),
            (21, APT_LISTS_RETAINED.id),
        ];
        for path in paths {
            let actual: Vec<_> = review
                .findings
                .iter()
                .filter(|finding| finding.location.path == path)
                .filter_map(|finding| {
                    let id = finding.source.rule_id.as_deref()?;
                    if id != APT_LISTS_RETAINED.id && id != DNF_CACHE_RETAINED.id {
                        return None;
                    }
                    let line = finding.location.range.start_line;
                    if line == 5 {
                        let related = finding.related_locations.as_ref().unwrap();
                        assert_eq!(related[0].range.start_line, 4);
                    }
                    Some((line, id))
                })
                .collect();
            assert_eq!(actual, expected, "{path}");
        }
    }
}
