use std::borrow::Cow;

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::{Node, Point};

use super::super::pip_environment::{PipEnvironment, Setting, Variable};
use super::super::unquoted;
use super::{
    binary_shell_list, cache, command_finding, executable_name, node_text, shell_word,
    single_shell_statement, Rule, DUPLICATE_STAGE_INSTRUCTION,
};

pub(in crate::analyzers) const PIP_CACHE_RETAINED: Rule = Rule {
    id: "dockerfile-pip-cache-retained",
    category: "maintainability",
    title: "Dockerfile pip install can retain downloaded packages in the image",
    reference: "https://pip.pypa.io/en/stable/topics/caching/",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in crate::analyzers) const PIP_EXTRA_INDEX: Rule = Rule {
    id: "dockerfile-pip-extra-index-url",
    category: "security",
    title: "Dockerfile pip install searches an additional package index",
    reference: "https://pip.pypa.io/en/stable/cli/pip_install/#cmdoption-extra-index-url",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) fn launcher(program: &str) -> bool {
    matches!(
        program,
        "pip" | "pip2" | "pip3" | "python" | "python2" | "python3"
    )
}

pub(super) fn shell_argument<'s>(argument: Node<'_>, script: &'s str) -> Cow<'s, str> {
    shell_word(argument, script)
        .unwrap_or_else(|| Cow::Borrowed(unquoted(node_text(argument, script))))
}

pub(super) struct Purge {
    start: usize,
    directory: String,
    program: String,
}

pub(super) struct ShellInvocation<'tree, 'source> {
    pub(super) command: Node<'tree>,
    pub(super) script: &'source str,
    pub(super) purge: Option<&'source Purge>,
}

pub(super) fn terminal_purge(
    root: Node<'_>,
    script: &str,
    source: &str,
    environment: PipEnvironment<'_>,
) -> Option<Purge> {
    let (_, "&&", command) = binary_shell_list(single_shell_statement(root)?)? else {
        return None;
    };
    if command.kind() != "command" {
        return None;
    }
    let name = command.child_by_field_name("name")?.named_child(0)?;
    let name = shell_word(name, script)?;
    if !matches!(executable_name(&name), "pip" | "pip2" | "pip3") {
        return None;
    }
    let mut cursor = command.walk();
    let mut args = command.children_by_field_name("argument", &mut cursor);
    if shell_word(args.next()?, script)?.as_ref() != "cache"
        || shell_word(args.next()?, script)?.as_ref() != "purge"
        || args.next().is_some()
    {
        return None;
    }
    let configured = |variable| {
        local_environment(variable, Some((command, script)))
            .map(Setting::Literal)
            .or_else(|| environment.value(variable, source))
    };
    let directory = effective_cache_directory(Cache::Default, configured, environment.root_home)?;
    Some(Purge {
        start: command.start_byte(),
        directory,
        program: name.into_owned(),
    })
}

pub(super) fn inspect(
    path: &str,
    source: &str,
    instruction: Node<'_>,
    position: Point,
    args: &[Cow<'_, str>],
    environment: PipEnvironment<'_>,
    shell: Option<ShellInvocation<'_, '_>>,
) -> Vec<AgentFinding> {
    let Some(options) = install_options(args) else {
        return Vec::new();
    };
    let configured = |variable| {
        if options.isolated && !matches!(variable, Variable::Home | Variable::XdgCacheHome) {
            return None;
        }
        local_environment(
            variable,
            shell
                .as_ref()
                .map(|context| (context.command, context.script)),
        )
        .map(Setting::Literal)
        .or_else(|| environment.value(variable, source))
    };
    let indexes_available = !options.no_index
        && match configured(Variable::NoIndex) {
            None | Some(Setting::Literal("")) => true,
            Some(Setting::Literal(setting)) => boolean(setting) == Some(false),
            Some(Setting::Unknown) => false,
        };
    let extra_index = options.extra_index
        || configured(Variable::ExtraIndex)
            .and_then(Setting::literal)
            .is_some_and(|value| !value.trim().is_empty() && !value.contains(['$', '`', '\\']));
    let mut findings = Vec::new();
    if indexes_available && extra_index && options.requirement && !options.unknown_arguments {
        findings.push(command_finding(
            path,
            instruction,
            position,
            &PIP_EXTRA_INDEX,
            "pip install",
            "pip considers candidates from all configured indexes. Use a single trusted index for private requirements or verify all selected packages with hashes.".into(),
        ));
    }
    let fetches_remote = options.remote_source || (indexes_available && options.named_requirement);
    if !fetches_remote || !options.requirement || options.unknown_arguments {
        return findings;
    }
    let directory = effective_cache_directory(options.cache, configured, environment.root_home);
    if let Some(directory) = directory {
        let removed = shell
            .and_then(|context| {
                context
                    .purge
                    .filter(|purge| purge.start > context.command.end_byte())
            })
            .is_some_and(|purge| purge.directory == directory && purge.program == args[0]);
        if !removed && !cache::ephemeral_mount(instruction, source, &directory) {
            let mut finding = command_finding(
                path,
                instruction,
                position,
                &PIP_CACHE_RETAINED,
                "pip install",
                "Keep pip's cache in a build cache mount, or disable it for this RUN when the image should contain only the installed packages.".into(),
            );
            finding.severity = Severity::Low;
            findings.push(finding);
        }
    }
    findings
}

fn local_environment<'s>(
    variable: Variable,
    shell: Option<(Node<'_>, &'s str)>,
) -> Option<&'s str> {
    let (command, script) = shell?;
    command
        .named_children(&mut command.walk())
        .filter(|node| node.kind() == "variable_assignment")
        .filter_map(|assignment| {
            let name = assignment.child_by_field_name("name")?;
            (Variable::from_name(node_text(name, script)) == Some(variable)).then(|| {
                assignment
                    .child_by_field_name("value")
                    .map_or("", |node| unquoted(node_text(node, script)))
            })
        })
        .last()
}

fn boolean(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "on" | "true" | "y" | "t" => Some(true),
        "0" | "no" | "off" | "false" | "n" | "f" => Some(false),
        _ => None,
    }
}

fn absolute_directory(path: &str) -> Option<&str> {
    (path.starts_with('/')
        && !path.contains(['$', '`', '\\', '\'', '"'])
        && !path.split('/').any(|part| matches!(part, "." | "..")))
    .then_some(path)
}

fn effective_cache_directory<'s>(
    mode: Cache<'s>,
    configured: impl Fn(Variable) -> Option<Setting<'s>>,
    root_home: bool,
) -> Option<String> {
    match mode {
        Cache::Disabled => None,
        Cache::Directory(directory) => absolute_directory(directory).map(str::to_owned),
        Cache::Default => {
            if !matches!(
                configured(Variable::NoCache),
                None | Some(Setting::Literal(""))
            ) {
                return None;
            }
            if let Some(setting) = configured(Variable::CacheDirectory) {
                let path = setting.literal()?;
                if !path.is_empty() {
                    return absolute_directory(path).map(str::to_owned);
                }
            }
            if let Some(setting) = configured(Variable::XdgCacheHome) {
                let path = setting.literal()?;
                if !path.is_empty() {
                    return Some(format!(
                        "{}/pip",
                        absolute_directory(path)?.trim_end_matches('/')
                    ));
                }
            }
            let home = match configured(Variable::Home) {
                Some(Setting::Literal(path)) if !path.is_empty() => absolute_directory(path)?,
                Some(Setting::Unknown) => return None,
                _ if root_home => "/root",
                _ => return None,
            };
            Some(format!("{}/.cache/pip", home.trim_end_matches('/')))
        }
    }
}

#[derive(Default)]
enum Cache<'a> {
    #[default]
    Default,
    Disabled,
    Directory(&'a str),
}

#[derive(Default)]
struct Install<'a> {
    cache: Cache<'a>,
    extra_index: bool,
    no_index: bool,
    isolated: bool,
    requirement: bool,
    named_requirement: bool,
    remote_source: bool,
    unknown_arguments: bool,
}

fn install_options<'a>(args: &'a [Cow<'_, str>]) -> Option<Install<'a>> {
    let (program, args) = args.split_first()?;
    let args = match executable_name(program) {
        "pip" | "pip2" | "pip3" => args,
        "python" | "python2" | "python3" => match args {
            [module, pip, rest @ ..] if module == "-m" && pip == "pip" => rest,
            _ => return None,
        },
        _ => return None,
    };
    let mut args = args.iter().map(Cow::as_ref);
    let mut options = Install::default();
    loop {
        match args.next()? {
            "install" => break,
            "--isolated" => options.isolated = true,
            "--disable-pip-version-check" | "--quiet" | "--verbose" | "-q" | "-v" => {}
            _ => return None,
        }
    }
    let mut positional = false;
    while let Some(argument) = args.next() {
        if positional || !argument.starts_with('-') {
            options.requirement |= !argument.is_empty();
            let name = argument
                .split(['=', '<', '>', '!', '~', '['])
                .next()
                .unwrap_or("");
            options.named_requirement |= !name.is_empty()
                && name
                    .as_bytes()
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
                && name.as_bytes()[0].is_ascii_alphanumeric()
                && !name.ends_with('.');
            options.remote_source |= remote_source(argument);
            options.unknown_arguments |= argument.starts_with(['$', '`']);
            continue;
        }
        let (flag, attached) = argument
            .split_once('=')
            .map_or((argument, None), |(flag, value)| (flag, Some(value)));
        let mut value = || attached.or_else(|| args.next());
        match flag {
            "--" => positional = true,
            "--help" | "-h" => return None,
            "--isolated" => options.isolated = true,
            "--no-index" if attached.is_none() => options.no_index = true,
            "--no-cache-dir" if attached.is_none() => options.cache = Cache::Disabled,
            "--cache-dir" => options.cache = Cache::Directory(value()?),
            "--extra-index-url" => options.extra_index |= !value()?.trim().is_empty(),
            "-r" | "--requirement" => {
                let requirement = value()?;
                options.requirement |= !requirement.is_empty();
                options.remote_source |= remote_source(requirement);
            }
            "-f" | "--find-links" => options.remote_source |= remote_source(value()?),
            "-i" | "--index-url" | "-c" | "--constraint" | "--cert" | "--trusted-host"
            | "--target" | "-t" | "--root" | "--prefix" | "--platform" | "--python-version"
            | "--timeout" | "--retries" | "--only-binary" | "--no-binary" | "--report" => {
                value()?;
            }
            "-U"
            | "--upgrade"
            | "--user"
            | "--no-deps"
            | "--pre"
            | "-q"
            | "--quiet"
            | "-v"
            | "--verbose"
            | "--disable-pip-version-check"
            | "--force-reinstall"
            | "--require-hashes"
            | "--dry-run" => {}
            _ => options.unknown_arguments = true,
        }
    }
    Some(options)
}

fn remote_source(value: &str) -> bool {
    value.starts_with("https://") || value.starts_with("http://") || value.starts_with("git+")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_evidence_accounts_for_environment_mounts_and_cleanup_order() {
        let source = r#"FROM python:3.12 AS original
RUN pip install requests
ENV PIP_NO_CACHE_DIR=false
RUN python3 -m pip install requests
RUN PIP_NO_CACHE_DIR=0 pip install requests
FROM original AS child
RUN pip install requests
FROM --reset=env original AS reset
RUN pip install requests && pip cache purge
RUN pip cache purge && pip install requests
RUN pip install requests --cache-dir=/other && pip cache purge
RUN pip3 install requests && pip cache purge
RUN --mount=type=cache,target=/root/.cache pip install requests
RUN --mount=type=cache,target=/root/.cache/pip-extra pip install requests
RUN pip install .
RUN pip install . -r requirements.txt
RUN pip install --no-index . -r https://packages.example.invalid/requirements.txt
ENV XDG_CACHE_HOME=/shared
RUN --mount=type=cache,target=/shared pip install requests
RUN --mount=type=cache,target=/root/.cache pip install requests
RUN ["python3", "-m", "pip", "install", "--no-cache-dir", "requests"]
FROM private.example.invalid/python:3.12
RUN pip install requests
ENV HOME=/home/build
RUN pip install requests
FROM python:3.12 AS argument
ARG PIP_NO_CACHE_DIR
RUN pip install requests
FROM argument AS override
RUN pip install requests
ENV PIP_NO_CACHE_DIR=""
RUN pip install requests
ARG PIP_CACHE_DIR
RUN pip install requests
RUN PIP_CACHE_DIR=/safe pip install requests
"#;
        assert_eq!(
            findings(source, PIP_CACHE_RETAINED.id),
            [2, 10, 11, 12, 14, 17, 20, 25, 32, 35]
        );
    }

    #[test]
    fn additional_index_evidence_respects_no_index_and_never_displays_urls() {
        let source = r#"FROM python:3.12 AS base
ENV PIP_EXTRA_INDEX_URL=https://user:secret@packages.example.invalid/simple
RUN pip install requests --index-url https://packages2.example.invalid/simple
RUN pip install requests --no-index
RUN PIP_NO_INDEX=true pip install requests
RUN PIP_NO_INDEX=false pip install requests
RUN pip --isolated install requests
RUN pip list
RUN pip install --extra-index-url https://packages.example.invalid/simple
RUN --mount=type=secret,id=index pip3 install --extra-index-url "$(cat /run/secrets/index)" -r requirements.txt
FROM base AS child
RUN pip install requests
FROM --reset=env base AS clean
RUN pip install requests
RUN ["pip", "install", "requests", "--extra-index-url=https://packages.example.invalid/simple"]
ARG PIP_NO_INDEX
RUN pip install requests --extra-index-url https://packages.example.invalid/simple
RUN PIP_NO_INDEX=false pip install requests --extra-index-url https://packages.example.invalid/simple
"#;
        assert_eq!(findings(source, PIP_EXTRA_INDEX.id), [3, 6, 10, 12, 15, 18]);
    }

    fn findings(source: &str, rule: &str) -> Vec<u32> {
        let temp = tempfile::tempdir().unwrap();
        let path = "Dockerfile".to_owned();
        std::fs::write(temp.path().join(&path), source).unwrap();
        let review = super::super::super::run(temp.path(), &[path], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        review
            .findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(rule))
            .map(|finding| {
                assert_eq!(finding.location.snippet, "pip install");
                assert!(!finding.message.contains("packages.example.invalid"));
                assert!(!finding.message.contains("secret@"));
                finding.location.range.start_line
            })
            .collect()
    }
}
