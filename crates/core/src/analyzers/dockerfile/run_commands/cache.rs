use std::borrow::Cow;

use super::{
    binary_shell_list, command_finding, executable_name, node_text, shell_position, shell_word,
    single_shell_statement, Rule, DUPLICATE_STAGE_INSTRUCTION,
};
use autoreview_schema::AgentFinding;
use tree_sitter::{Node, Point};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cache {
    Apt,
    Dnf,
    Yum,
    Apk,
    Zypper,
    AptArchives,
    ZypperArchives,
}

impl Cache {
    const ALL: [Self; 7] = [
        Self::Apt,
        Self::Dnf,
        Self::Yum,
        Self::Apk,
        Self::Zypper,
        Self::AptArchives,
        Self::ZypperArchives,
    ];

    fn directory(self) -> &'static str {
        match self {
            Self::Apt => "/var/lib/apt/lists",
            Self::Dnf => "/var/cache/dnf",
            Self::Yum => "/var/cache/yum",
            Self::Apk => "/var/cache/apk",
            Self::Zypper => "/var/cache/zypp",
            Self::AptArchives => "/var/cache/apt/archives",
            Self::ZypperArchives => "/var/cache/zypp/packages",
        }
    }
}

pub(in crate::analyzers) const APT_LISTS_RETAINED: Rule = Rule {
    id: "dockerfile-apt-package-lists-retained",
    title: "Dockerfile layer can retain APT package lists",
    reference: "https://docs.docker.com/build/building/best-practices/#apt-get",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in crate::analyzers) const APT_ARCHIVES_RETAINED: Rule = Rule {
    id: "dockerfile-apt-package-archives-retained",
    title: "Dockerfile layer can retain APT package archives",
    enabled_by: "artifactChecks.dockerfileAptRetainedArchives",
    reference: "https://manpages.debian.org/stable/apt/apt-get.8.en.html",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in crate::analyzers) const DNF_CACHE_RETAINED: Rule = Rule {
    id: "dockerfile-dnf-cache-retained",
    title: "Dockerfile layer can retain DNF cache data",
    reference: "https://dnf.readthedocs.io/en/latest/command_ref.html#clean-command",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in crate::analyzers) const YUM_CACHE_RETAINED: Rule = Rule {
    id: "dockerfile-yum-cache-retained",
    title: "Dockerfile layer can retain YUM cache data",
    reference: "https://access.redhat.com/solutions/10154",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in crate::analyzers) const APK_CACHE_RETAINED: Rule = Rule {
    id: "dockerfile-apk-cache-retained",
    title: "Dockerfile layer can retain APK repository indexes",
    reference: "https://github.com/alpinelinux/docker-alpine/blob/master/docs/usage.adoc",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in crate::analyzers) const ZYPPER_CACHE_RETAINED: Rule = Rule {
    id: "dockerfile-zypper-metadata-cache-retained",
    title: "Dockerfile layer can retain Zypper repository metadata",
    reference: "https://manpages.opensuse.org/Tumbleweed/zypper/zypper.8.en.html#clean",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in crate::analyzers) const ZYPPER_ARCHIVES_RETAINED: Rule = Rule {
    id: "dockerfile-zypper-package-archives-retained",
    title: "Dockerfile layer retains downloaded Zypper package archives",
    ..ZYPPER_CACHE_RETAINED
};

#[derive(Clone, Copy, Default)]
struct CacheState([Option<Point>; Cache::ALL.len()]);

#[derive(Clone, Copy)]
enum Action {
    Unchanged,
    Return(bool),
    Produce(Cache),
    Clear([bool; Cache::ALL.len()]),
}

impl CacheState {
    fn after_success(mut self, action: Action, position: Point) -> Self {
        match action {
            Action::Produce(cache) => self.0[cache as usize] = Some(position),
            Action::Clear(caches) => {
                for (slot, clear) in self.0.iter_mut().zip(caches) {
                    if clear {
                        *slot = None;
                    }
                }
            }
            _ => {}
        }
        self
    }
}

fn join(left: Option<CacheState>, right: Option<CacheState>) -> Option<CacheState> {
    match (left, right) {
        (Some(left), Some(right)) => Some(CacheState(std::array::from_fn(|slot| {
            left.0[slot].max(right.0[slot])
        }))),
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
    apt_retains_archives: bool,
) -> Vec<AgentFinding> {
    let script = node_text(payload, source);
    if !["apt-get", "dnf", "yum", "apk", "zypper"]
        .iter()
        .any(|name| script.contains(name))
    {
        return Vec::new();
    }
    let Some(statement) = single_shell_statement(root) else {
        return Vec::new();
    };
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
    findings(path, source, instruction, success, apt_retains_archives)
}

pub(super) fn exec(
    path: &str,
    source: &str,
    instruction: Node<'_>,
    position: Point,
    args: &[Cow<'_, str>],
    apt_retains_archives: bool,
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
        apt_retains_archives,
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
            let (effect, position) = shell_action(node, script)?;
            let position = shell_position(base, position);
            Some(Outcomes {
                success: (!matches!(effect, Action::Return(false)))
                    .then(|| incoming.after_success(effect, position)),
                failure: (!matches!(effect, Action::Return(true))).then(|| {
                    // APK loads repository indexes before running the requested applet.
                    if matches!(effect, Action::Produce(Cache::Apk)) {
                        incoming.after_success(effect, position)
                    } else {
                        incoming
                    }
                }),
            })
        }
        "list" => {
            let (left, operator, right) = binary_shell_list(node)?;
            let left = evaluate(left, script, base, Some(incoming), remaining)?;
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
            if executable == "rm" && word.kind() == "word" {
                if let Some(directory) = raw.strip_suffix("/*") {
                    if Cache::ALL
                        .iter()
                        .any(|cache| directory == cache.directory())
                    {
                        return Some(Cow::Borrowed(directory));
                    }
                }
            }
            shell_word(word, script)
        })
        .collect::<Option<Vec<_>>>()?;
    Some((action(executable, &args)?, name.start_position()))
}

fn action(program: &str, args: &[Cow<'_, str>]) -> Option<Action> {
    if let Some(status) = super::empty_builtin_status(program, args.is_empty()) {
        return Some(Action::Return(status));
    }
    let (verb, flags, operands) = match program {
        "echo" | "printf" => return Some(Action::Unchanged),
        "rm" if recursive_rm(args) => {
            return Some(Action::Clear(Cache::ALL.map(|cache| {
                args.iter()
                    .any(|arg| arg.trim_end_matches('/') == cache.directory())
            })))
        }
        "rm" => return Some(Action::Unchanged),
        "apk" => return apk_action(args),
        "apt-get" | "dnf" | "yum" | "zypper" => package_operation(args)?,
        _ => return None,
    };
    let can_download_only = matches!(
        (program, verb),
        ("apt-get", "install" | "reinstall" | "upgrade") | ("zypper", "install" | "in")
    );
    let archive_only = |flag| can_download_only && matches!(flag, "-d" | "--download-only");
    if flags.iter().any(|flag| !known_flag(program, flag) && !archive_only(*flag)) {
        return None;
    }
    let rpm_cache = if program == "yum" {
        Cache::Yum
    } else {
        Cache::Dnf
    };
    match (program, verb) {
        ("apt-get", "update") if operands.is_empty() => Some(Action::Produce(Cache::Apt)),
        ("apt-get", "install" | "reinstall") if !operands.is_empty() => {
            Some(Action::Produce(Cache::AptArchives))
        }
        ("apt-get", "upgrade") if operands.is_empty() => {
            Some(Action::Produce(Cache::AptArchives))
        }
        ("apt-get", "clean") if operands.is_empty() => {
            Some(Action::Clear(Cache::ALL.map(|cache| cache == Cache::AptArchives)))
        }
        ("apt-get", "install" | "reinstall" | "upgrade" | "clean" | "autoclean" | "auto-clean") => {
            Some(Action::Unchanged)
        }
        ("dnf" | "yum", "makecache" | "update" | "upgrade" | "check-update") => {
            Some(Action::Produce(rpm_cache))
        }
        ("dnf" | "yum", "install" | "reinstall") if !operands.is_empty() => {
            Some(Action::Produce(rpm_cache))
        }
        ("dnf" | "yum", "clean") if operands.as_slice() == ["all"] => {
            Some(Action::Clear(Cache::ALL.map(|cache| cache == rpm_cache)))
        }
        ("dnf" | "yum", "clean") => Some(Action::Unchanged),
        ("zypper", "refresh" | "ref") => Some(Action::Produce(Cache::Zypper)),
        ("zypper", "install" | "in")
            if !operands.is_empty()
                && flags.iter().any(|flag| archive_only(*flag)) =>
        {
            Some(Action::Produce(Cache::ZypperArchives))
        }
        ("zypper", "clean" | "cc")
            if operands.is_empty() && flags.iter().any(|flag| matches!(*flag, "-a" | "--all")) =>
        {
            Some(Action::Clear(Cache::ALL.map(|cache| {
                matches!(cache, Cache::Zypper | Cache::ZypperArchives)
            })))
        }
        ("zypper", "clean" | "cc")
            if operands.is_empty()
                && !flags.iter().any(|flag| {
                    matches!(*flag, "-m" | "--metadata" | "-M" | "--raw-metadata")
                }) =>
        {
            Some(Action::Clear(Cache::ALL.map(|cache| cache == Cache::ZypperArchives)))
        }
        ("zypper", "clean" | "cc" | "install" | "in") => Some(Action::Unchanged),
        _ => None,
    }
}

fn apk_action(args: &[Cow<'_, str>]) -> Option<Action> {
    let mut args = args.iter().map(Cow::as_ref);
    let mut verb = None;
    let mut operands = 0;
    let mut options = true;
    let mut cache = true;
    while let Some(word) = args.next() {
        if !options || !word.starts_with('-') {
            if verb.is_some() {
                operands += 1;
            } else {
                verb = Some(word);
            }
            continue;
        }
        match word {
            "--" => options = false,
            "--help" | "-h" | "--version" | "-V" => return Some(Action::Unchanged),
            "--no-cache" => cache = false,
            "--cache" => cache = true,
            "--virtual" | "-t" => {
                if args.next()?.starts_with('-') {
                    return None;
                }
            }
            "--update-cache" | "--update" | "-U" | "-q" | "--quiet" | "-v" | "--verbose" => {}
            _ if word.starts_with("--cache=") => {
                cache = apk_cache_enabled(word.strip_prefix("--cache=")?)?;
            }
            _ if word.starts_with("--virtual=") && !word.ends_with('=') => {}
            _ => return None,
        }
    }
    match verb? {
        "add" | "fix" if operands > 0 => Some(if cache {
            Action::Produce(Cache::Apk)
        } else {
            Action::Unchanged
        }),
        "update" | "upgrade" => Some(if cache {
            Action::Produce(Cache::Apk)
        } else {
            Action::Unchanged
        }),
        "add" | "fix" | "info" | "list" | "policy" | "version" => Some(Action::Unchanged),
        _ => None,
    }
}

fn apk_cache_enabled(value: &str) -> Option<bool> {
    match value {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

pub(super) fn package_operation<'a>(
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

pub(super) fn known_flag(program: &str, flag: &str) -> bool {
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
            "dnf" | "yum" => matches!(
                flag,
                "--assumeyes"
                    | "--refresh"
                    | "--downloadonly"
                    | "--best"
                    | "--nobest"
                    | "--allowerasing"
            ),
            "zypper" => matches!(
                flag,
                "-n" | "--non-interactive"
                    | "--no-refresh"
                    | "--no-recommends"
                    | "-a"
                    | "--all"
                    | "-m"
                    | "--metadata"
                    | "-M"
                    | "--raw-metadata"
                    | "-f"
                    | "--force"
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

pub(super) fn ephemeral_mount(instruction: Node<'_>, source: &str, cache: &str) -> bool {
    instruction
        .named_children(&mut instruction.walk())
        .filter(|node| node.kind() == "mount_param")
        .any(|mount| {
            let mut kind = "bind";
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
            (kind.eq_ignore_ascii_case("cache")
                || kind.eq_ignore_ascii_case("tmpfs")
                || kind.eq_ignore_ascii_case("bind"))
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
    apt_retains_archives: bool,
) -> Vec<AgentFinding> {
    [
        (Cache::Apt, &APT_LISTS_RETAINED, "apt-get update", "Remove APT package lists after the final update in the same RUN, or put the lists directory on a build cache mount."),
        (Cache::Dnf, &DNF_CACHE_RETAINED, "dnf", "Run dnf clean all after the final cache-producing operation in the same RUN, or use a build cache mount for DNF."),
        (Cache::Yum, &YUM_CACHE_RETAINED, "yum", "Run yum clean all after the final cache-producing operation in the same RUN, or use a build cache mount for YUM."),
        (Cache::Apk, &APK_CACHE_RETAINED, "apk", "Disable the local APK cache, remove the index cache after the final operation in the same RUN, or use a build cache mount."),
        (Cache::Zypper, &ZYPPER_CACHE_RETAINED, "zypper refresh", "Use zypper clean --all after the last repository refresh in this RUN, or mount the metadata cache outside the layer."),
        (Cache::AptArchives, &APT_ARCHIVES_RETAINED, "apt-get", "Run apt-get clean after the final package installation in the same RUN, or put the archive directory on a build cache mount."),
        (Cache::ZypperArchives, &ZYPPER_ARCHIVES_RETAINED, "zypper install --download-only", "Clean the downloaded packages after the final download in this RUN, or use a build cache mount for Zypper packages."),
    ]
    .into_iter()
    .filter_map(|(cache, rule, command, message)| {
        if cache == Cache::AptArchives && !apt_retains_archives {
            return None;
        }
        let origin = state.0[cache as usize]?;
        let mounted = ephemeral_mount(instruction, source, cache.directory())
            || (cache == Cache::Zypper
                && ephemeral_mount(instruction, source, "/var/cache/zypp/raw")
                && ephemeral_mount(instruction, source, "/var/cache/zypp/solv"));
        (!mounted).then(|| command_finding(path, instruction, origin, rule, command, message.into()))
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

    #[test]
    fn yum_cache_reuses_cleanup_order_and_shell_status() {
        let source = r#"FROM centos:7
RUN yum install -y sample
RUN yum update && yum install -y sample && yum clean all
RUN yum clean all && yum install -y sample
RUN yum install -y sample || yum clean all
RUN --mount=type=cache,target=/var/cache/yum yum install -y sample
RUN --mount=type=cache,target=/var/cache/dnf yum install -y sample
RUN echo "yum install sample"
RUN ["yum", "install", "-y", "sample"]
RUN yum --version
"#;
        let dir = tempfile::tempdir().unwrap();
        let path = "Dockerfile".to_owned();
        std::fs::write(dir.path().join(&path), source).unwrap();
        let review = super::super::super::run(dir.path(), &[path], false).unwrap();
        assert!(review.coverage.is_empty());
        let lines: Vec<_> = review
            .findings
            .iter()
            .filter_map(|finding| {
                (finding.source.rule_id.as_deref() == Some(YUM_CACHE_RETAINED.id))
                    .then_some(finding.location.range.start_line)
            })
            .collect();
        assert_eq!(lines, [2, 4, 5, 7, 9]);
    }

    #[test]
    fn apk_indexes_follow_options_mounts_and_successful_cleanup() {
        let source = r#"FROM alpine:3.21
RUN apk add --virtual .build-deps gcc
RUN apk --cache=no add gcc
RUN apk add --no-cache gcc
RUN apk add --virtual .build-deps
RUN apk add --virtual
RUN apk update && apk --no-cache add gcc
RUN apk update && rm -rf /var/cache/apk/* && apk add --no-cache gcc
RUN apk update && rm -rf /var/cache/apk/* && apk update
RUN apk add gcc || rm -rf /var/cache/apk/*
RUN --mount=type=cache,target=/var/cache/apk apk add gcc
RUN --mount=target=/var/cache,source=cache,rw=true apk update
RUN --mount=type=cache,target=/var/cache/apk/child apk update
RUN apk info gcc
RUN apk add --cache-dir /custom gcc
RUN apk --cache add gcc
RUN apk add --cache=no --cache=yes gcc
RUN apk add --cache=yes --cache=no gcc
RUN ["apk","add","gcc"]
RUN ["apk","--no-cache","add","gcc"]
RUN apk add unknown-package || true
RUN apk add --no-cache unknown-package || true
"#;
        let dir = tempfile::tempdir().unwrap();
        let path = "Dockerfile".to_owned();
        std::fs::write(dir.path().join(&path), source).unwrap();
        let review = super::super::super::run(dir.path(), &[path], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let lines = review
            .findings
            .iter()
            .filter_map(|finding| {
                (finding.source.rule_id.as_deref() == Some(APK_CACHE_RETAINED.id))
                    .then_some(finding.location.range.start_line)
            })
            .collect::<Vec<_>>();
        assert_eq!(lines, [2, 7, 9, 10, 13, 16, 17, 19, 21]);
    }
}
