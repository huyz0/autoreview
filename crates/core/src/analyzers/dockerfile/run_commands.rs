use std::borrow::Cow;

use autoreview_schema::{AgentFinding, Location, LocationRange, Severity, Side};
use tree_sitter::{Node, Parser, Point};

use super::{node_text, PipEnvironment, Rule, ShellMode, DUPLICATE_STAGE_INSTRUCTION};

mod cache;
mod pip;
mod pipefail;
mod shell_link;
pub(super) mod upgrade;
mod workdir;
pub(in super::super) use cache::{
    APK_CACHE_RETAINED, APT_ARCHIVES_RETAINED, APT_LISTS_RETAINED, DNF_CACHE_RETAINED,
    YUM_CACHE_RETAINED, ZYPPER_ARCHIVES_RETAINED, ZYPPER_CACHE_RETAINED,
};
pub(in super::super) use pip::{PIP_CACHE_RETAINED, PIP_EXTRA_INDEX};
pub(in super::super) use pipefail::RUN_PIPELINE_WITHOUT_PIPEFAIL;
pub(in super::super) use shell_link::RUN_RELINKS_DEFAULT_SHELL;
pub(in super::super) use upgrade::PACKAGE_UPGRADE;
pub(in super::super) use workdir::RUN_CD_USE_WORKDIR;

pub(in super::super) const APT_CONFIRMATION: Rule = Rule {
    id: "dockerfile-apt-install-confirmation",
    title: "Dockerfile apt-get install leaves confirmation implicit",
    reference: "https://manpages.debian.org/stable/apt/apt-get.8.en.html",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in super::super) const DNF_CONFIRMATION: Rule = Rule {
    id: "dockerfile-dnf-install-confirmation",
    title: "Dockerfile dnf install leaves confirmation implicit",
    reference: "https://dnf.readthedocs.io/en/stable/command_ref.html",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in super::super) const YUM_CONFIRMATION: Rule = Rule {
    id: "dockerfile-yum-install-confirmation",
    title: "Dockerfile yum install leaves confirmation implicit",
    reference: "https://man7.org/linux/man-pages/man8/yum.8.html",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in super::super) const ZYPPER_CONFIRMATION: Rule = Rule {
    id: "dockerfile-zypper-install-confirmation",
    title: "Dockerfile zypper install leaves confirmation implicit",
    reference: "https://documentation.suse.com/sles/15-SP7/html/SLES-all/cha-sw-cl.html",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in super::super) const APT_SCRIPT_CLI: Rule = Rule {
    id: "dockerfile-apt-script-cli",
    title: "Dockerfile uses the apt CLI in a build script",
    reference: "https://manpages.debian.org/stable/apt/apt.8.en.html",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in super::super) const APT_RECOMMENDATIONS: Rule = Rule {
    id: "dockerfile-apt-install-recommends-implicit",
    title: "Dockerfile apt-get install leaves recommended packages implicit",
    reference: "https://manpages.debian.org/stable/apt/apt-get.8.en.html",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(in super::super) const RUN_SUDO: Rule = Rule {
    id: "dockerfile-run-sudo",
    category: "maintainability",
    title: "Dockerfile RUN invokes sudo",
    reference: "https://docs.docker.com/build/building/best-practices/#user",
    ..DUPLICATE_STAGE_INSTRUCTION
};

#[derive(Clone, Copy)]
pub(super) struct Policies {
    pub(super) upgrade: upgrade::Mode,
    pub(super) apt_retains_archives: bool,
}

pub(super) fn inspect(
    path: &str,
    source: &str,
    instruction: Node<'_>,
    shell: ShellMode,
    pip_env: PipEnvironment<'_>,
    policies: Policies,
    parser: &mut Parser,
) -> Vec<AgentFinding> {
    let payload = instruction
        .named_children(&mut instruction.walk())
        .find(|child| matches!(child.kind(), "shell_command" | "json_string_array"));
    let Some(payload) = payload else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    match payload.kind() {
        "json_string_array" => {
            let mut cursor = payload.walk();
            let mut elements = payload
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "json_string")
                .peekable();
            let Some(program) = elements.peek() else {
                return findings;
            };
            let position = program.start_position();
            let args = elements
                .map(|child| {
                    serde_json::from_str::<String>(node_text(child, source)).map(Cow::Owned)
                })
                .collect::<Result<Vec<_>, _>>();
            if let Ok(args) = args {
                if shell.is_default_posix() {
                    findings.extend(sudo_finding(path, instruction, position, &args));
                    findings.extend(pip::inspect(
                        path,
                        source,
                        instruction,
                        position,
                        &args,
                        pip_env,
                        None,
                    ));
                }
                inspect_command(path, instruction, position, &args, policies.upgrade, &mut findings);
                findings.extend(cache::exec(
                    path, source, instruction, position, &args, policies.apt_retains_archives,
                ));
            }
        }
        "shell_command" => {
            let Some(settings) = shell.pipeline_settings() else {
                return findings;
            };
            if instruction
                .named_children(&mut instruction.walk())
                .any(|child| child.kind() == "heredoc_block")
            {
                return findings;
            }
            let script = node_text(payload, source);
            let may_have_pipeline = script.contains('|');
            if !shell.is_default_posix() && !may_have_pipeline {
                return findings;
            }
            let Some(tree) = parser
                .parse(script, None)
                .filter(|tree| !tree.root_node().has_error())
            else {
                return findings;
            };
            if may_have_pipeline {
                findings.extend(pipefail::inspect(
                    path,
                    instruction,
                    payload,
                    script,
                    tree.root_node(),
                    settings,
                ));
            }
            if !shell.is_default_posix() {
                return findings;
            }
            findings.extend(cache::shell(
                path,
                source,
                instruction,
                payload,
                tree.root_node(),
                policies.apt_retains_archives,
            ));
            findings.extend(workdir::inspect(
                path,
                instruction,
                payload,
                script,
                tree.root_node(),
            ));
            let pip_purge = pip::terminal_purge(tree.root_node(), script, source, pip_env);
            direct_shell_commands(tree.root_node(), script)
                .into_iter()
                .for_each(|command| {
                    let Some(name) = command.child_by_field_name("name") else {
                        return;
                    };
                    let Some(executable) = name
                        .named_child(0)
                        .and_then(|node| shell_word(node, script))
                    else {
                        return;
                    };
                    let program = executable_name(&executable);
                    if pip::launcher(program) {
                        let position =
                            shell_position(payload.start_position(), name.start_position());
                        let mut args = vec![executable];
                        args.extend(
                            command
                                .children_by_field_name("argument", &mut command.walk())
                                .map(|arg| pip::shell_argument(arg, script)),
                        );
                        findings.extend(pip::inspect(
                            path,
                            source,
                            instruction,
                            position,
                            &args,
                            pip_env,
                            Some(pip::ShellInvocation {
                                command,
                                script,
                                purge: pip_purge.as_ref(),
                            }),
                        ));
                        return;
                    }
                    if !matches!(program, "ln" | "sudo" | "apt")
                        && manager(program).is_none()
                        && !(program == "apk" && policies.upgrade != upgrade::Mode::Off)
                    {
                        return;
                    }
                    if program == "apt-get"
                        && command.named_children(&mut command.walk()).any(|child| {
                            child.kind() == "variable_assignment"
                                && child
                                    .child_by_field_name("name")
                                    .is_some_and(|name| node_text(name, script) == "APT_CONFIG")
                        })
                    {
                        return;
                    }
                    let mut args = vec![executable];
                    for arg in command.children_by_field_name("argument", &mut command.walk()) {
                        let Some(word) = shell_word(arg, script) else {
                            return;
                        };
                        args.push(word);
                    }
                    let position = shell_position(payload.start_position(), name.start_position());
                    match executable_name(&args[0]) {
                        "ln" => findings.extend(shell_link::inspect(
                            path,
                            instruction,
                            position,
                            &args[1..],
                        )),
                        "sudo" => findings.extend(sudo_finding(path, instruction, position, &args)),
                        _ => inspect_command(path, instruction, position, &args, policies.upgrade, &mut findings),
                    }
                });
        }
        _ => {}
    }
    findings
}

fn single_shell_statement(root: Node<'_>) -> Option<Node<'_>> {
    if root
        .children(&mut root.walk())
        .any(|node| node.kind() == "&")
    {
        return None;
    }
    let mut cursor = root.walk();
    let mut statements = root
        .named_children(&mut cursor)
        .filter(|node| node.kind() != "comment");
    let statement = statements.next()?;
    statements.next().is_none().then_some(statement)
}

fn binary_shell_list(node: Node<'_>) -> Option<(Node<'_>, &'static str, Node<'_>)> {
    let mut cursor = node.walk();
    let mut parts = node
        .children(&mut cursor)
        .filter(|node| node.kind() != "comment");
    let value = (parts.next()?, parts.next()?.kind(), parts.next()?);
    parts.next().is_none().then_some(value)
}

fn shell_position(base: Point, mut position: Point) -> Point {
    if position.row == 0 {
        position.column += base.column;
    }
    position.row += base.row;
    position
}

fn empty_builtin_status(program: &str, has_no_args: bool) -> Option<bool> {
    match (program, has_no_args) {
        ("true" | ":", true) => Some(true),
        ("false", true) => Some(false),
        _ => None,
    }
}

fn direct_shell_commands<'tree>(node: Node<'tree>, source: &str) -> Vec<Node<'tree>> {
    let mut remaining = vec![(node, true)];
    let mut commands = Vec::new();
    while let Some((node, direct)) = remaining.pop() {
        match node.kind() {
            "function_definition" => return Vec::new(),
            "command" => {
                if node
                    .child_by_field_name("name")
                    .and_then(|name| name.named_child(0))
                    .and_then(|word| shell_word(word, source))
                    .is_some_and(|name| {
                        matches!(name.as_ref(), "." | "source" | "alias" | "eval" | "hash")
                    })
                {
                    return Vec::new();
                }
                if direct {
                    commands.push(node);
                }
            }
            _ => {
                let mut cursor = node.walk();
                let first_child = remaining.len();
                let direct = direct && matches!(node.kind(), "program" | "list");
                remaining.extend(
                    node.named_children(&mut cursor)
                        .map(|child| (child, direct)),
                );
                remaining[first_child..].reverse();
            }
        }
    }
    commands
}

fn shell_word<'s>(node: Node<'_>, source: &'s str) -> Option<Cow<'s, str>> {
    let raw = node_text(node, source);
    match node.kind() {
        "word" if !raw.contains(['$', '\\', '`', '*', '?', '[', ']', '{', '}', '~']) => {
            Some(Cow::Borrowed(raw))
        }
        "raw_string" => Some(Cow::Borrowed(raw.strip_prefix('\'')?.strip_suffix('\'')?)),
        "string"
            if node
                .named_children(&mut node.walk())
                .all(|child| child.kind() == "string_content")
                && !raw.contains(['$', '\\', '`']) =>
        {
            Some(Cow::Borrowed(raw.strip_prefix('"')?.strip_suffix('"')?))
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Manager {
    Apt,
    Dnf,
    Yum,
    Zypper,
}

fn executable_name(command: &str) -> &str {
    command
        .strip_prefix("/usr/bin/")
        .or_else(|| command.strip_prefix("/bin/"))
        .unwrap_or(command)
}

fn sudo_finding(
    path: &str,
    instruction: Node<'_>,
    position: Point,
    args: &[Cow<'_, str>],
) -> Option<AgentFinding> {
    let (executable, args) = args.split_first()?;
    if executable_name(executable) != "sudo" || !sudo_runs_command(args) {
        return None;
    }
    let mut finding = command_finding(
        path,
        instruction,
        position,
        &RUN_SUDO,
        "sudo",
        "Use USER to select the account for this build step, then switch to the intended runtime user after setup. sudo can introduce TTY and signal-handling behavior into the build.".into(),
    );
    finding.severity = Severity::Low;
    Some(finding)
}

fn sudo_runs_command(args: &[Cow<'_, str>]) -> bool {
    let mut args = args.iter().map(Cow::as_ref);
    while let Some(arg) = args.next() {
        match arg {
            "--" => return args.next().is_some_and(|command| !command.is_empty()),
            "-u" | "--user" | "-g" | "--group" => {
                if args.next().is_none() {
                    return false;
                }
            }
            "-E" | "-H" | "-n" | "--preserve-env" | "--set-home" | "--non-interactive" => {}
            _ => return !arg.is_empty() && !arg.starts_with('-'),
        }
    }
    false
}

#[cfg(test)]
#[test]
fn sudo_advisory_requires_a_direct_literal_command_invocation() {
    let source = r#"FROM debian:12
RUN apt-get install -y sudo
USER app
RUN sudo apt-get install -y curl
RUN prepare && /usr/bin/sudo -n -u root -- apt-get update
RUN ["sudo", "--", "id"]
RUN sudo --version
RUN sudo -u root
RUN echo 'sudo apt-get install -y curl'
RUN tool sudo id
RUN sudo "$COMMAND"
SHELL ["powershell", "-Command"]
RUN sudo tool
"#;
    let temp = tempfile::tempdir().unwrap();
    let path = "Dockerfile".to_owned();
    std::fs::write(temp.path().join(&path), source).unwrap();
    let review = super::run(temp.path(), &[path], false).unwrap();
    assert!(review.coverage.is_empty(), "{:?}", review.coverage);
    let findings = review
        .findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RUN_SUDO.id))
        .map(|finding| {
            assert_eq!(finding.severity, Severity::Low);
            assert_eq!(finding.location.snippet, "sudo");
            finding.location.range.start_line
        })
        .collect::<Vec<_>>();
    assert_eq!(findings, [4, 5, 6]);
}

fn manager(command: &str) -> Option<(Manager, &'static Rule, &'static str)> {
    match command {
        "apt-get" => Some((Manager::Apt, &APT_CONFIRMATION, "-y")),
        "dnf" => Some((Manager::Dnf, &DNF_CONFIRMATION, "-y")),
        "yum" => Some((Manager::Yum, &YUM_CONFIRMATION, "-y")),
        "zypper" => Some((
            Manager::Zypper,
            &ZYPPER_CONFIRMATION,
            "--non-interactive before install",
        )),
        _ => None,
    }
}

fn inspect_command(
    path: &str,
    instruction: Node<'_>,
    position: Point,
    args: &[Cow<'_, str>],
    upgrade_mode: upgrade::Mode,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((program, args)) = args.split_first() else {
        return;
    };
    let command = executable_name(program);
    let mut report = |rule: &Rule, message| {
        findings.push(command_finding(
            path,
            instruction,
            position,
            rule,
            command,
            message,
        ));
    };
    if upgrade::violates(upgrade_mode, command, args) {
        report(
            &PACKAGE_UPGRADE,
            "Use the repository's approved base image or pinned dependencies for this build.".into(),
        );
    }
    if command == "apt" && apt_script_verb(args) {
        report(&APT_SCRIPT_CLI, "Use apt-get for package operations or apt-cache for package queries. Those commands provide the interfaces intended for scripts.".into());
    }
    if let Some((manager, rule, switch)) = manager(command) {
        if has_implicit_confirmation(manager, args) {
            report(rule, format!("Specify confirmation behavior for this package operation. Use {switch} if the build should proceed without prompting."));
        }
    }
    if command == "apt-get" && has_implicit_recommendations(args) {
        report(&APT_RECOMMENDATIONS, "Use --no-install-recommends when the image only needs required dependencies. Use --install-recommends if it also needs recommended packages.".into());
    }
}

fn apt_script_verb(args: &[Cow<'_, str>]) -> bool {
    let mut args = args.iter().map(Cow::as_ref);
    let mut quiet = 0;
    let verb = loop {
        match args.next() {
            Some("-o" | "--option" | "-c" | "--config-file") => {
                if args.next().is_none() {
                    return false;
                }
            }
            Some("--") => break args.next(),
            Some(option) if option.starts_with('-') => {
                if !(apt_yes_option(option)
                    || option.starts_with("--option=")
                    || option.starts_with("--config-file=")
                    || known_non_answer_option(Manager::Apt, option, &mut quiet))
                {
                    return false;
                }
            }
            word => break word,
        }
    };
    matches!(
        verb,
        Some(
            "install"
                | "reinstall"
                | "update"
                | "upgrade"
                | "full-upgrade"
                | "remove"
                | "purge"
                | "autoremove"
                | "satisfy"
                | "source"
                | "build-dep"
                | "download"
                | "show"
                | "search"
                | "depends"
                | "rdepends"
        )
    )
}

fn command_finding(
    path: &str,
    instruction: Node<'_>,
    position: Point,
    rule: &Rule,
    command: &str,
    message: String,
) -> AgentFinding {
    let line = position.row as u32 + 1;
    let run_line = instruction.start_position().row as u32 + 1;
    let mut finding = rule.finding(
        path,
        LocationRange {
            start_line: line,
            end_line: Some(line),
            start_col: Some(position.column as u32 + 1),
            ..Default::default()
        },
        command,
        message,
    );
    if run_line != line {
        finding.related_locations = Some(vec![Location {
            path: path.into(),
            range: LocationRange {
                start_line: run_line,
                end_line: Some(run_line),
                ..Default::default()
            },
            snippet: "RUN".into(),
            side: Side::New,
        }]);
    }
    finding
}

fn has_implicit_confirmation(manager: Manager, args: &[Cow<'_, str>]) -> bool {
    let mut apt_quiet = 0_u8;
    literal_install_has_package(manager, args, |option| {
        known_non_answer_option(manager, option, &mut apt_quiet)
    }) && apt_quiet < 2
}

fn has_implicit_recommendations(args: &[Cow<'_, str>]) -> bool {
    let mut quiet = 0;
    literal_install_has_package(Manager::Apt, args, |option| match option {
        "--install-recommends" | "--no-install-recommends" => false,
        _ => apt_yes_option(option) || known_non_answer_option(Manager::Apt, option, &mut quiet),
    })
}

fn apt_yes_option(option: &str) -> bool {
    matches!(option, "--yes" | "--assume-yes")
        || option.strip_prefix('-').is_some_and(|flags| {
            flags.contains('y') && flags.bytes().all(|flag| matches!(flag, b'q' | b'y'))
        })
}

fn literal_install_has_package(
    manager: Manager,
    args: &[Cow<'_, str>],
    mut known_option: impl FnMut(&str) -> bool,
) -> bool {
    let mut install = false;
    let mut package = false;
    let mut options = true;
    for arg in args.iter().map(Cow::as_ref) {
        if options && arg == "--" {
            options = false;
        } else if options && arg.starts_with('-') {
            if !known_option(arg) {
                return false;
            }
        } else if install {
            package |= !arg.is_empty();
        } else if arg == "install" || matches!(manager, Manager::Zypper) && arg == "in" {
            install = true;
        } else {
            return false;
        }
    }
    install && package
}

fn known_non_answer_option(manager: Manager, option: &str, apt_quiet: &mut u8) -> bool {
    match manager {
        Manager::Apt => match option {
            "--no-install-recommends"
            | "--install-recommends"
            | "--only-upgrade"
            | "--no-upgrade"
            | "--reinstall"
            | "--no-remove"
            | "--fix-broken"
            | "-f" => true,
            "-q" | "--quiet" | "-qq" | "-qqq" => {
                *apt_quiet =
                    apt_quiet.saturating_add(if option.starts_with("-qq") { 2 } else { 1 });
                true
            }
            _ => {
                let Some(level) = option
                    .strip_prefix("-q=")
                    .or_else(|| option.strip_prefix("--quiet="))
                    .and_then(|level| level.parse().ok())
                else {
                    return false;
                };
                *apt_quiet = level;
                true
            }
        },
        Manager::Dnf | Manager::Yum => matches!(
            option,
            "-q" | "--quiet"
                | "-v"
                | "--verbose"
                | "--downloadonly"
                | "--refresh"
                | "--best"
                | "--nobest"
                | "--allowerasing"
                | "--skip-broken"
        ),
        Manager::Zypper => matches!(
            option,
            "-q" | "--quiet"
                | "-v"
                | "--verbose"
                | "--no-refresh"
                | "--auto-agree-with-licenses"
                | "--no-recommends"
                | "--force"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_confirmation_uses_literal_commands_options_and_physical_lines() {
        let source = r#"FROM debian:12 AS build
RUN apt-get install sample
RUN apt-get update \
    && apt-get install --no-install-recommends sample
RUN apt-get install -qq sample
RUN apt-get install -q=2 sample
RUN apt-get install -d sample
RUN apt-get install --assume-no sample
RUN apt-get install -o APT::Get::Assume-Yes=true sample
RUN apt-get --quiet install -- sample
RUN apt-get install ${PACKAGES}
RUN echo 'apt-get install sample'
RUN dnfinstall sample
RUN "dnf" install --downloadonly sample
RUN dnf install -y sample
RUN test -f /tmp/example || yum install --refresh sample
RUN ["yum", "install", "sample"]
RUN ["printf", "%s", "yum install sample"]
RUN ["sh", "-c", "yum install sample"]
RUN zypper install sample
RUN zypper --non-interactive install sample
RUN zypper install -y sample
RUN if [ -f /tmp/example ]; then apt-get install sample; fi
RUN apt-get install sample | cat
SHELL ["powershell", "-command"]
RUN dnf install sample
RUN ["dnf", "install", "sample"]
FROM build
RUN yum install sample
FROM debian:12 AS local_tools
RUN dnf() { :; }; dnf install sample
RUN . /etc/profile && yum install sample
RUN DEBIAN_FRONTEND=noninteractive apt-get install sample
"#;
        let dir = tempfile::tempdir().unwrap();
        let paths = ["Dockerfile".into(), "Containerfile.crlf".into()];
        std::fs::write(dir.path().join(&paths[0]), source).unwrap();
        std::fs::write(dir.path().join(&paths[1]), source.replace('\n', "\r\n")).unwrap();
        let review = super::super::run(dir.path(), &paths, false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let expected = [
            (2, 5, APT_CONFIRMATION.id),
            (4, 8, APT_CONFIRMATION.id),
            (10, 5, APT_CONFIRMATION.id),
            (14, 5, DNF_CONFIRMATION.id),
            (16, 29, YUM_CONFIRMATION.id),
            (17, 6, YUM_CONFIRMATION.id),
            (20, 5, ZYPPER_CONFIRMATION.id),
            (27, 6, DNF_CONFIRMATION.id),
            (33, 36, APT_CONFIRMATION.id),
        ];
        for path in &paths {
            let actual: Vec<_> = review
                .findings
                .iter()
                .filter(|finding| finding.location.path == *path)
                .filter(|finding| {
                    finding
                        .source
                        .rule_id
                        .as_deref()
                        .is_some_and(|id| id.ends_with("-install-confirmation"))
                })
                .map(|finding| {
                    let range = &finding.location.range;
                    if range.start_line == 4 {
                        let locations = finding.related_locations.as_ref().unwrap();
                        assert_eq!(locations.len(), 1);
                        assert_eq!(locations[0].range.start_line, 3);
                    }
                    (
                        range.start_line,
                        range.start_col.unwrap(),
                        finding.source.rule_id.as_deref().unwrap(),
                    )
                })
                .collect();
            assert_eq!(actual, expected, "{path}");
        }
    }

    #[test]
    fn apt_advisories_use_script_commands_and_explicit_recommendation_choices() {
        let source = r#"FROM debian:12
RUN apt install sample
RUN /usr/bin/apt search sample
RUN ["apt", "update"]
RUN apt --help
RUN apt-cache search sample
RUN apt-get install -y sample
RUN apt-get update \
    && apt-get install -qqy sample
RUN apt-get install --no-install-recommends sample
RUN apt-get install --install-recommends sample
RUN apt-get install -o APT::Install-Recommends=false sample
RUN apt-get install --simulate sample
RUN apt-get install
RUN ["apt-get", "install", "sample"]
RUN ["apt-get", "install", "--install-recommends", "sample"]
RUN apt-get install "--no-install-recommends" sample
RUN apt-get install -- --no-install-recommends
RUN apt -y install sample
RUN apt -c update --help
RUN apt --option=APT::Color=false update
RUN APT_CONFIG=/etc/custom-apt.conf apt-get install sample
"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Dockerfile"), source).unwrap();
        let review = super::super::run(dir.path(), &["Dockerfile".into()], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let actual: Vec<_> = review
            .findings
            .iter()
            .filter_map(|finding| {
                let rule = finding.source.rule_id.as_deref()?;
                (rule == APT_SCRIPT_CLI.id || rule == APT_RECOMMENDATIONS.id)
                    .then_some((finding.location.range.start_line, rule))
            })
            .collect();
        assert_eq!(
            actual,
            [
                (2, APT_SCRIPT_CLI.id),
                (3, APT_SCRIPT_CLI.id),
                (4, APT_SCRIPT_CLI.id),
                (7, APT_RECOMMENDATIONS.id),
                (9, APT_RECOMMENDATIONS.id),
                (15, APT_RECOMMENDATIONS.id),
                (18, APT_RECOMMENDATIONS.id),
                (19, APT_SCRIPT_CLI.id),
                (21, APT_SCRIPT_CLI.id),
            ]
        );
    }
}
