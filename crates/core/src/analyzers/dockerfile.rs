use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use autoreview_langsupport::{language_for_path, parser_for};
use autoreview_schema::artifact_config::ArtifactChecksConfig;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location, LocationRange, Side};
use tree_sitter::{Node, Parser};

use super::artifact_policy::{read_snapshot_file, Rule};

pub(super) mod add;
pub(super) mod local_archives;
mod pip_environment;
pub(super) mod run_commands;
mod shell;

use pip_environment::PipEnvironment;
use shell::ShellMode;

const TOOL: &str = "autoreview-dockerfile";
const REFERENCE: &str =
    "https://docs.docker.com/build/building/best-practices/#pin-base-image-versions";

pub(super) const IMPLICIT_LATEST: Rule = Rule {
    id: "dockerfile-base-image-without-tag",
    category: "security",
    subcategory: "build.dependency-integrity",
    tool: TOOL,
    title: "Dockerfile base image uses the implicit latest tag",
    reference: REFERENCE,
    enabled_by: "Dockerfile or Containerfile",
};

pub(super) const EXPLICIT_LATEST: Rule = Rule {
    id: "dockerfile-base-image-latest-tag",
    title: "Dockerfile base image uses the latest tag",
    ..IMPLICIT_LATEST
};

pub(super) const DIGEST: Rule = Rule {
    id: "dockerfile-base-image-without-digest",
    title: "Dockerfile base image lacks the required digest",
    enabled_by: "artifactChecks.dockerfileImageDigests",
    ..IMPLICIT_LATEST
};

pub(super) const RUNTIME_ROOT: Rule = Rule {
    id: "dockerfile-runtime-root",
    category: "security",
    subcategory: "runtime.least-privilege",
    tool: TOOL,
    title: "Dockerfile final stage configures a root runtime user",
    reference: "https://docs.docker.com/reference/dockerfile/#user",
    enabled_by: "Dockerfile or Containerfile",
};

pub(super) const DUPLICATE_STAGE_INSTRUCTION: Rule = Rule {
    id: "dockerfile-duplicate-stage-instruction",
    category: "correctness",
    subcategory: "deployment.containers",
    tool: TOOL,
    title: "Dockerfile repeats a stage instruction",
    reference: "https://docs.docker.com/reference/build-checks/multiple-instructions-disallowed/",
    enabled_by: "Dockerfile or Containerfile",
};

pub(super) const INVALID_EXPOSE_PORT: Rule = Rule {
    id: "dockerfile-invalid-expose-port",
    title: "Dockerfile EXPOSE contains an invalid port or port range",
    reference: "https://github.com/moby/moby/blob/master/api/types/network/port.go",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) const DUPLICATE_EXPOSE_PORT: Rule = Rule {
    id: "dockerfile-duplicate-expose-port",
    category: "design",
    subcategory: "maintainability.configuration",
    title: "Dockerfile EXPOSE repeats a port and protocol",
    reference: "https://docs.docker.com/reference/dockerfile/#expose",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) const MAINTAINER_DEPRECATED: Rule = Rule {
    id: "dockerfile-maintainer-deprecated",
    title: "Dockerfile uses the deprecated MAINTAINER instruction",
    reference: "https://docs.docker.com/reference/build-checks/maintainer-deprecated/",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) const JSON_ARGS_RECOMMENDED: Rule = Rule {
    id: "dockerfile-json-args-recommended",
    title: "Dockerfile declares shell-form CMD or ENTRYPOINT",
    reference: "https://docs.docker.com/reference/build-checks/json-args-recommended/",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) const CONSTANT_FROM_PLATFORM: Rule = Rule {
    id: "dockerfile-constant-from-platform",
    title: "Dockerfile FROM selects a fixed build platform",
    reference:
        "https://docs.docker.com/reference/build-checks/from-platform-flag-const-disallowed/",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) const DUPLICATE_STAGE_NAME: Rule = Rule {
    id: "dockerfile-duplicate-stage-name",
    title: "Dockerfile reuses a build stage name",
    reference: "https://docs.docker.com/reference/build-checks/duplicate-stage-name/",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) const COPY_FROM_SELF: Rule = Rule {
    id: "dockerfile-copy-from-current-stage",
    title: "Dockerfile copies from its current stage",
    reference: "https://docs.docker.com/reference/dockerfile/#copy---from",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) const RELATIVE_WORKDIR: Rule = Rule {
    id: "dockerfile-relative-workdir-without-base",
    title: "Dockerfile WORKDIR depends on a base image setting",
    reference: "https://docs.docker.com/reference/build-checks/workdir-relative-path/",
    ..DUPLICATE_STAGE_INSTRUCTION
};

pub(super) const BUILD_SECRET: Rule = Rule {
    id: "dockerfile-secret-in-build-arg-or-env",
    category: "security",
    subcategory: "build.secret-handling",
    tool: TOOL,
    title: "Dockerfile uses a credential variable in ARG or ENV",
    reference: "https://docs.docker.com/reference/build-checks/secrets-used-in-arg-or-env/",
    enabled_by: "Dockerfile or Containerfile",
};

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run(root: &Path, paths: &[String], require_digest: bool) -> Result<Review> {
    run_with_config(root, paths, &ArtifactChecksConfig {
        dockerfile_image_digests: require_digest,
        ..Default::default()
    })
}

pub fn run_with_config(
    root: &Path,
    paths: &[String],
    config: &ArtifactChecksConfig,
) -> Result<Review> {
    let mut paths = paths
        .iter()
        .filter(|path| is_dockerfile(Path::new(path)))
        .peekable();
    if paths.peek().is_none() {
        return Ok(Review::default());
    }
    let root = root.canonicalize()?;
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_dockerfile_updated::language())
        .context("could not load the Dockerfile grammar")?;
    let mut shell_parser = Parser::new();
    shell_parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .context("could not load the Bash grammar for Dockerfile RUN")?;
    let mut review = Review::default();
    let upgrade_policies = run_commands::upgrade::compile(&config.dockerfile_package_upgrades, &mut review.coverage);
    let apt_archive_paths = super::artifact_policy::match_policy_paths(
        &config.dockerfile_apt_retained_archives,
        &run_commands::APT_ARCHIVES_RETAINED,
        &mut review.coverage,
    );
    let archive_policies = local_archives::Policies::compile(
        &root, &config.dockerfile_local_archive_adds, &mut review.coverage,
    );
    for path in paths {
        let Some(mut source) = read_snapshot_file(&root, Path::new(path)) else {
            continue;
        };
        // Docker continuation lines use LF in the grammar. Offsets stay local to this source,
        // and physical line and column locations are the same in a CRLF file.
        if source.contains("\r\n") {
            source = source.replace("\r\n", "\n");
        }
        // The grammar uses a newline to terminate instructions, including the last one.
        if !source.ends_with('\n') {
            source.push('\n');
        }
        let Some(tree) = parser
            .parse(&source, None)
            .filter(|tree| !tree.root_node().has_error())
        else {
            // A source module can share a Dockerfile-style basename, as in dockerfile.rs.
            if language_for_path(Path::new(path))
                .and_then(parser_for)
                .and_then(|mut parser| parser.parse(&source, None))
                .is_some_and(|tree| !tree.root_node().has_error())
            {
                continue;
            }
            review.coverage.push(AnalysisCoverageIssue {
                analyzer: TOOL.into(),
                reason: "parse_failed".into(),
                scope: "file".into(),
                path: Some(path.clone()),
                line: None,
                rule: None,
                detail: format!(
                    "Could not parse Dockerfile {path}. Dockerfile checks were skipped."
                ),
            });
            continue;
        };
        let upgrade_mode = upgrade_policies
            .iter()
            .filter(|(paths, _)| paths.is_match(path))
            .map(|(_, mode)| *mode)
            .max()
            .unwrap_or_default();
        review.findings.extend(inspect(
            path,
            &source,
            tree.root_node(),
            config.dockerfile_image_digests,
            run_commands::Policies {
                upgrade: upgrade_mode,
                apt_retains_archives: apt_archive_paths.is_match(path),
            },
            &mut shell_parser,
        ));
        if let Some(context) = archive_policies.for_dockerfile(&root, path) {
            review.findings.extend(local_archives::inspect(
                context, path, &source, tree.root_node(),
            ));
        }
    }
    Ok(review)
}

pub fn supports_rule(id: &str) -> bool {
    super::artifact_policy::rules().any(|rule| rule.tool == TOOL && rule.id == id)
}

pub fn supports_path(path: &str) -> bool {
    is_dockerfile(Path::new(path))
}

fn is_dockerfile(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    matches!(name.as_str(), "dockerfile" | "containerfile")
        || name.starts_with("dockerfile.")
        || name.starts_with("containerfile.")
        || name.ends_with(".dockerfile")
        || name.ends_with(".containerfile")
}

fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    require_digest: bool,
    policies: run_commands::Policies,
    shell_parser: &mut Parser,
) -> Vec<AgentFinding> {
    let mut aliases = HashMap::<String, (Node<'_>, Runtime<'_>)>::new();
    let mut active: Option<Stage<'_>> = None;
    let mut next_index = 0;
    let mut findings = Vec::new();
    let mut cursor = root.walk();
    for instruction in root.named_children(&mut cursor) {
        if instruction.kind() != "from_instruction" {
            if let Some(stage) = &mut active {
                findings.extend(stage.shell_form_command(path, instruction));
                if instruction.kind() == "run_instruction" {
                    findings.extend(run_commands::inspect(
                        path,
                        source,
                        instruction,
                        stage.runtime.effective_shell(),
                        stage.runtime.pip,
                        policies,
                        shell_parser,
                    ));
                }
                findings.extend(stage.observe(path, instruction, source));
            }
            match instruction.kind() {
                "add_instruction" => findings.extend(add::inspect(path, source, instruction)),
                "arg_instruction" | "env_instruction" => {
                    findings.extend(secret_findings(path, source, instruction));
                }
                "expose_instruction" => {
                    findings.extend(port_findings(path, source, instruction));
                }
                "maintainer_instruction" => findings.push(MAINTAINER_DEPRECATED.finding(
                    path,
                    source_range(instruction),
                    "MAINTAINER",
                    "Use the org.opencontainers.image.authors label to document who maintains the image.".into(),
                )),
                _ => {}
            }
            continue;
        }
        if let Some(stage) = active.take() {
            if let Some(name) = stage.instruction.child_by_field_name("as") {
                aliases
                    .entry(node_text(name, source).to_ascii_lowercase())
                    .or_insert((name, stage.runtime));
            }
        }
        let mut duplicate_name = false;
        if let Some(name) = instruction.child_by_field_name("as") {
            let current = node_text(name, source);
            if let Some(&(previous, _)) = aliases.get(&current.to_ascii_lowercase()) {
                duplicate_name = true;
                let mut finding = DUPLICATE_STAGE_NAME.finding(
                    path,
                    source_range(name),
                    current,
                    format!("The stage name {current} was already declared. Give each build stage a unique name and update its references."),
                );
                finding.related_locations = Some(vec![related(path, previous, source)]);
                findings.push(finding);
            }
        }
        findings.extend(constant_platform_finding(path, source, instruction));
        let mut runtime = Runtime::default();
        let mut inherited_onbuild_shell = None;
        let mut inherited_onbuild_pip = PipEnvironment::default();
        let mut parts = instruction.walk();
        if let Some(node) = instruction
            .named_children(&mut parts)
            .find(|child| child.kind() == "image_spec")
        {
            let image = node_text(node, source);
            match (image, aliases.get(&image.to_ascii_lowercase())) {
                ("scratch", _) => {
                    runtime.root = Some(node);
                    runtime.workdir = Workdir::KnownBase;
                    runtime.pip.root_home = true;
                }
                (_, Some((_, parent))) if !parent.onbuild => runtime = *parent,
                (_, Some((_, parent))) => {
                    runtime.workdir = Workdir::Unknown;
                    runtime.shell = parent.shell;
                    runtime.windows = parent.windows;
                    runtime.pip = parent.pip;
                    inherited_onbuild_shell = parent.onbuild_shell;
                    inherited_onbuild_pip = parent.onbuild_pip;
                }
                _ => {
                    runtime.pip.root_home = pip_environment::official_python_image(image);
                    findings.extend(image_finding(path, node, image, require_digest));
                }
            }
        }
        runtime.apply_resets(
            instruction,
            source,
            inherited_onbuild_shell,
            inherited_onbuild_pip,
        );
        runtime.windows |= literal_windows_platform(instruction, source);
        active = Some(Stage {
            instruction,
            runtime,
            explicit_commands: HashMap::new(),
            index: next_index,
            duplicate_name,
        });
        next_index += 1;
    }
    findings.extend(active.and_then(|stage| stage.root_finding(path, source)));
    findings
}

#[derive(Clone, Copy, Default)]
struct Runtime<'t> {
    root: Option<Node<'t>>,
    cmd: Option<Node<'t>>,
    entrypoint: Option<Node<'t>>,
    onbuild: bool,
    shell: ShellMode,
    onbuild_shell: Option<ShellMode>,
    windows: bool,
    pip: PipEnvironment<'t>,
    onbuild_pip: PipEnvironment<'t>,
    workdir: Workdir,
}

#[derive(Clone, Copy, Default)]
enum Workdir {
    #[default]
    Inherited,
    KnownBase,
    Unknown,
}

impl<'t> Runtime<'t> {
    fn effective_shell(&self) -> ShellMode {
        if self.windows && self.shell == ShellMode::Default {
            ShellMode::WindowsDefault
        } else {
            self.shell
        }
    }

    fn apply_resets(
        &mut self,
        instruction: Node<'_>,
        source: &str,
        mut onbuild_shell: Option<ShellMode>,
        mut onbuild_pip: PipEnvironment<'t>,
    ) {
        let mut cursor = instruction.walk();
        let resets = instruction
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "param")
            .filter_map(|param| node_text(param, source).strip_prefix("--reset="));
        for field in resets.flat_map(|value| value.split(',')) {
            match field {
                "all" => {
                    onbuild_shell = None;
                    onbuild_pip = PipEnvironment::default();
                    *self = Self {
                        windows: self.windows,
                        ..Self::default()
                    }
                }
                "user" => {
                    self.root = None;
                    self.pip.root_home = true;
                }
                "cmd" => self.cmd = None,
                "entrypoint" => self.entrypoint = None,
                "shell" => self.shell = ShellMode::Default,
                "env" => self.pip.clear_variables(),
                "onbuild" => {
                    onbuild_shell = None;
                    onbuild_pip = PipEnvironment::default();
                }
                _ => {}
            }
        }
        if let Some(shell) = onbuild_shell {
            self.shell = shell;
        }
        self.pip.overlay_variables(onbuild_pip);
    }
}

struct Stage<'t> {
    instruction: Node<'t>,
    runtime: Runtime<'t>,
    explicit_commands: HashMap<&'static str, Node<'t>>,
    index: usize,
    duplicate_name: bool,
}

impl<'t> Stage<'t> {
    fn shell_form_command(&self, path: &str, node: Node<'_>) -> Option<AgentFinding> {
        if self.runtime.shell.is_explicit() {
            return None;
        }
        let name = match node.kind() {
            "cmd_instruction" => "CMD",
            "entrypoint_instruction" => "ENTRYPOINT",
            _ => return None,
        };
        node.named_children(&mut node.walk())
            .any(|child| child.kind() == "shell_command")
            .then(|| {
                JSON_ARGS_RECOMMENDED.finding(
                    path,
                    source_range(node),
                    name,
                    format!("Use the JSON exec form of {name} so the program can receive container stop signals directly. Declare SHELL explicitly if shell behavior is intentional."),
                )
            })
    }

    fn observe(&mut self, path: &str, node: Node<'t>, source: &str) -> Option<AgentFinding> {
        let name = match node.kind() {
            "copy_instruction" => return self.copy_source(path, node, source),
            "workdir_instruction" => return self.workdir(path, node, source),
            "user_instruction" => {
                self.runtime.root = node.child_by_field_name("user").filter(|user| {
                    let name = node_text(*user, source);
                    name == "root" || (!name.is_empty() && name.bytes().all(|byte| byte == b'0'))
                });
                self.runtime.pip.root_home = self.runtime.root.is_some();
                return None;
            }
            "env_instruction" | "arg_instruction" => {
                self.runtime.pip.observe(node, source);
                return None;
            }
            "cmd_instruction" => {
                self.runtime.cmd = command(node, source);
                "CMD"
            }
            "entrypoint_instruction" => {
                self.runtime.entrypoint = command(node, source);
                if !self.explicit_commands.contains_key("CMD") {
                    self.runtime.cmd = None;
                }
                "ENTRYPOINT"
            }
            "healthcheck_instruction" => "HEALTHCHECK",
            "shell_instruction" => {
                if let Some(shell) = shell::override_from(node, source) {
                    self.runtime.shell = shell;
                }
                return None;
            }
            "onbuild_instruction" => {
                self.runtime.onbuild = true;
                if let Some(shell) = node
                    .named_children(&mut node.walk())
                    .find_map(|child| shell::override_from(child, source))
                {
                    self.runtime.onbuild_shell = Some(shell);
                }
                for trigger in node.named_children(&mut node.walk()) {
                    if matches!(trigger.kind(), "env_instruction" | "arg_instruction") {
                        self.runtime.onbuild_pip.observe(trigger, source);
                    }
                }
                return None;
            }
            _ => return None,
        };
        let previous = self.explicit_commands.insert(name, node)?;
        let mut finding = DUPLICATE_STAGE_INSTRUCTION.finding(
            path,
            source_range(node),
            name,
            format!("This {name} overrides an earlier {name} in the same build stage. Keep one effective {name} for this stage."),
        );
        finding.related_locations = Some(vec![Location {
            path: path.into(),
            range: source_range(previous),
            snippet: name.into(),
            side: Side::New,
        }]);
        Some(finding)
    }

    fn copy_source(&self, path: &str, node: Node<'_>, source: &str) -> Option<AgentFinding> {
        let (parameter, name) = node
            .named_children(&mut node.walk())
            .filter(|child| child.kind() == "param")
            .find_map(|parameter| {
                Some((
                    parameter,
                    unquoted(node_text(parameter, source).strip_prefix("--from=")?),
                ))
            })?;
        let current = self.instruction.child_by_field_name("as");
        let own_source = match name.parse::<usize>() {
            Ok(index) => index == self.index,
            Err(_) => {
                !self.duplicate_name
                    && current
                        .is_some_and(|alias| node_text(alias, source).eq_ignore_ascii_case(name))
            }
        };
        if !own_source {
            return None;
        }
        let mut finding = COPY_FROM_SELF.finding(
            path,
            source_range(parameter),
            node_text(parameter, source),
            "This COPY depends on the stage it is building. Copy from a different stage, an external image, or the build context.".into(),
        );
        finding.related_locations = Some(vec![related(path, self.instruction, source)]);
        Some(finding)
    }

    fn workdir(&mut self, path: &str, node: Node<'_>, source: &str) -> Option<AgentFinding> {
        let value = node
            .named_children(&mut node.walk())
            .find(|child| child.kind() == "path")?;
        let raw = unquoted(node_text(value, source));
        if absolute_workdir(raw) {
            self.runtime.workdir = Workdir::KnownBase;
            return None;
        }
        if raw.starts_with('$') {
            if matches!(self.runtime.workdir, Workdir::Inherited) {
                self.runtime.workdir = Workdir::Unknown;
            }
            return None;
        }
        if !matches!(self.runtime.workdir, Workdir::Inherited) {
            return None;
        }
        Some(RELATIVE_WORKDIR.finding(
            path,
            source_range(value),
            node_text(value, source),
            "This relative WORKDIR depends on the base image's working directory. Set an absolute WORKDIR before using relative paths.".into(),
        ))
    }

    fn root_finding(&self, path: &str, source: &str) -> Option<AgentFinding> {
        let user = self.runtime.root?;
        let command = self.runtime.entrypoint.or(self.runtime.cmd)?;
        let anchor = if user.start_byte() < self.instruction.start_byte() {
            self.instruction
        } else {
            user
        };
        let mut finding = RUNTIME_ROOT.finding(path, source_range(anchor), node_text(anchor, source),
            "The final build stage sets or inherits a root user for its configured command. Set a non-root USER before shipping the image.".into());
        finding.related_locations = Some(
            [user, command]
                .into_iter()
                .filter(|node| *node != anchor)
                .map(|node| Location {
                    path: path.into(),
                    range: source_range(node),
                    snippet: node_text(node, source)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .into(),
                    side: Side::New,
                })
                .collect(),
        );
        Some(finding)
    }
}

fn related(path: &str, node: Node<'_>, source: &str) -> Location {
    Location {
        path: path.into(),
        range: source_range(node),
        snippet: node_text(node, source)
            .lines()
            .next()
            .unwrap_or_default()
            .into(),
        side: Side::New,
    }
}

fn unquoted(text: &str) -> &str {
    let text = text.trim();
    text.chars()
        .next()
        .filter(|quote| matches!(quote, '\'' | '"'))
        .and_then(|quote| text.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(text)
}

fn literal_windows_platform(from: Node<'_>, source: &str) -> bool {
    from.named_children(&mut from.walk()).any(|child| {
        child.kind() == "param"
            && node_text(child, source)
                .strip_prefix("--platform=")
                .and_then(|value| platform_parts(unquoted(value)))
                .and_then(|(os, _)| os)
                .is_some_and(|os| os.eq_ignore_ascii_case("windows"))
    })
}

fn constant_platform_finding(path: &str, source: &str, from: Node<'_>) -> Option<AgentFinding> {
    let parameter = from
        .named_children(&mut from.walk())
        .find(|child| child.kind() == "param")?;
    let value = unquoted(node_text(parameter, source).strip_prefix("--platform=")?);
    let (os, arch) = platform_parts(value)?;
    let deliberate = from.child_by_field_name("as").is_some_and(|alias| {
        node_text(alias, source).split(['-', '_', '.']).any(|part| {
            os.is_some_and(|os| part.eq_ignore_ascii_case(os))
                || arch.is_some_and(|arch| part.eq_ignore_ascii_case(arch))
        })
    });
    (!deliberate).then(|| {
        CONSTANT_FROM_PLATFORM.finding(
            path,
            source_range(parameter),
            node_text(parameter, source),
            "Omit --platform to follow the requested build target. For an intentional platform-specific stage, name the stage for its operating system or architecture.".into(),
        )
    })
}

fn platform_parts(value: &str) -> Option<(Option<&str>, Option<&str>)> {
    let mut parts = value.split('/');
    let first = parts.next()?;
    let os = match first.split_once('(') {
        Some((name, version)) => {
            let version = version.strip_suffix(')')?;
            if !version.bytes().all(platform_specifier_byte) {
                return None;
            }
            name
        }
        None => first,
    };
    if os.is_empty() || !os.bytes().all(platform_name_byte) {
        return None;
    }
    let os = if os.eq_ignore_ascii_case("macos") {
        "darwin"
    } else {
        os
    };
    if let Some(arch) = parts.next() {
        let variant = parts.next();
        if !platform_component(arch)
            || variant.is_some_and(|v| !platform_component(v))
            || parts.next().is_some()
        {
            return None;
        }
        return Some((Some(os), Some(normalize_arch(arch))));
    }
    // The one-component form must name a recognized operating system or architecture.
    const SYSTEMS: &[&str] = &[
        "aix",
        "android",
        "darwin",
        "dragonfly",
        "freebsd",
        "hurd",
        "illumos",
        "ios",
        "js",
        "linux",
        "nacl",
        "netbsd",
        "openbsd",
        "plan9",
        "solaris",
        "windows",
        "zos",
    ];
    const ARCHITECTURES: &[&str] = &[
        "386",
        "amd64",
        "amd64p32",
        "arm",
        "armbe",
        "arm64",
        "arm64be",
        "loong64",
        "mips",
        "mips64",
        "mips64le",
        "mips64p32",
        "mips64p32le",
        "mipsle",
        "ppc",
        "ppc64",
        "ppc64le",
        "riscv",
        "riscv64",
        "s390",
        "s390x",
        "sparc",
        "sparc64",
        "wasm",
    ];
    let lower = os.to_ascii_lowercase();
    if SYSTEMS.contains(&lower.as_str()) {
        return Some((Some(os), None));
    }
    let arch = normalize_arch(first);
    ARCHITECTURES
        .contains(&arch.to_ascii_lowercase().as_str())
        .then_some((None, Some(arch)))
}

fn platform_component(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(platform_specifier_byte)
}

fn platform_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

fn platform_specifier_byte(byte: u8) -> bool {
    byte == b'.' || platform_name_byte(byte)
}

fn normalize_arch(value: &str) -> &str {
    match value.to_ascii_lowercase().as_str() {
        "i386" => "386",
        "x86_64" | "x86-64" => "amd64",
        "aarch64" => "arm64",
        "armhf" | "armel" => "arm",
        _ => value,
    }
}

fn absolute_workdir(path: &str) -> bool {
    path.starts_with('/')
        || matches!(path.as_bytes(), [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic())
}

fn command<'t>(node: Node<'t>, source: &str) -> Option<Node<'t>> {
    let mut cursor = node.walk();
    let mut children = node.named_children(&mut cursor);
    children
        .find(|child| match child.kind() {
            "shell_command" => true,
            "json_string_array" => !node_text(*child, source)
                .trim_matches(['[', ']'])
                .trim()
                .is_empty(),
            _ => false,
        })
        .map(|_| node)
}

fn node_text<'s>(node: Node<'_>, source: &'s str) -> &'s str {
    node.utf8_text(source.as_bytes()).unwrap_or_default()
}

fn source_range(node: Node<'_>) -> LocationRange {
    LocationRange {
        start_line: node.start_position().row as u32 + 1,
        end_line: Some(node.end_position().row as u32 + 1),
        ..Default::default()
    }
}

fn port_findings(path: &str, source: &str, instruction: Node<'_>) -> Vec<AgentFinding> {
    let mut cursor = instruction.walk();
    let mut first = HashMap::new();
    instruction
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "expose_port")
        .filter(|node| {
            // An expansion adjacent to a number can be part of the same argument.
            !node.prev_named_sibling().is_some_and(|prev| {
                prev.kind() == "expansion" && prev.end_byte() == node.start_byte()
            }) && !node.next_named_sibling().is_some_and(|next| {
                next.kind() == "expansion" && next.start_byte() == node.end_byte()
            })
        })
        .filter_map(|node| {
            let spec = node_text(node, source);
            let (port, protocol) = spec.split_once('/').unwrap_or((spec, "tcp"));
            let (start, end) = port.split_once('-').unwrap_or((port, port));
            match (start.parse::<u16>(), end.parse::<u16>()) {
                (Ok(start), Ok(end)) if start <= end => {
                    if !matches!(protocol, "tcp" | "udp") {
                        return None;
                    }
                    let previous = first.entry((start, end, protocol)).or_insert(node);
                    (*previous != node).then(|| {
                        let mut finding = DUPLICATE_EXPOSE_PORT.finding(
                            path, token_range(node), spec,
                            "This EXPOSE instruction already lists the same port range and protocol.".into(),
                        );
                        finding.related_locations = Some(vec![Location {
                            path: path.into(), range: token_range(*previous), snippet: "First EXPOSE declaration".into(), side: Side::New,
                        }]);
                        finding
                    })
                }
                _ => Some(INVALID_EXPOSE_PORT.finding(
                    path,
                    token_range(node),
                    spec,
                    format!("EXPOSE cannot use {spec}. Use ports from 0 to 65535 and put the smaller endpoint first in a range."),
                )),
            }
        })
        .collect()
}

fn secret_findings(path: &str, source: &str, instruction: Node<'_>) -> Vec<AgentFinding> {
    let mut cursor = instruction.walk();
    (instruction.kind() == "arg_instruction")
        .then_some(instruction)
        .into_iter()
        .chain(
            instruction
                .named_children(&mut cursor)
                .filter(|node| node.kind() == "env_pair"),
        )
        .filter_map(|node| node.child_by_field_name("name"))
        .filter_map(|node| {
            let name = node_text(node, source);
            credential_name(name).then(|| {
                BUILD_SECRET.finding(
                    path,
                    token_range(node),
                    name,
                    format!("{name} looks like a credential. Use a build secret mount for build-time credentials or inject runtime credentials when starting the container."),
                )
            })
        })
        .collect()
}

fn credential_name(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    matches!(
        name.as_str(),
        "AWS_ACCESS_KEY_ID" | "APIKEY" | "AUTHORIZATION" | "SECRET_KEY_BASE"
    ) || [
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "TOKEN",
        "SECRET",
        "SECRET_KEY",
        "API_KEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "SIGNING_KEY",
    ]
    .iter()
    .any(|suffix| {
        name == *suffix
            || name
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('_'))
    })
}

fn token_range(node: Node<'_>) -> LocationRange {
    LocationRange {
        start_col: Some(node.start_position().column as u32 + 1),
        end_col: Some(node.end_position().column as u32 + 1),
        ..source_range(node)
    }
}

fn image_finding(
    path: &str,
    node: Node<'_>,
    image: &str,
    require_digest: bool,
) -> Option<AgentFinding> {
    if image.is_empty() || image.contains('$') {
        return None;
    }
    let (reference, digest) = image
        .split_once('@')
        .map_or((image, None), |(name, hash)| (name, Some(hash)));
    let final_component = reference.rsplit('/').next()?;
    let tag = final_component.rsplit_once(':').map(|(_, tag)| tag);
    let (rule, message) = if require_digest {
        if digest.is_some_and(valid_digest) {
            return None;
        }
        (
            &DIGEST,
            format!("Pin {image} to a valid image digest to meet this repository's build policy."),
        )
    } else if digest.is_some() {
        return None;
    } else {
        match tag {
            None => (&IMPLICIT_LATEST, format!("{image} resolves to the mutable latest tag. Select a version or pin an image digest.")),
            Some("latest") => (&EXPLICIT_LATEST, format!("{image} uses a mutable latest tag. Select a version or pin an image digest.")),
            _ => return None,
        }
    };
    Some(rule.finding(path, source_range(node), image, message))
}

fn valid_digest(digest: &str) -> bool {
    let Some((algorithm, hex)) = digest.split_once(':') else {
        return false;
    };
    let length = match algorithm {
        "sha256" => 64,
        "sha384" => 96,
        "sha512" => 128,
        _ => return false,
    };
    hex.len() == length
        && hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_references_and_workdirs_follow_dockerfile_order() {
        let dir = tempfile::tempdir().unwrap();
        let source = r#"FROM alpine:3.21 AS Build
WORKDIR app
COPY --from=build /src /dest
COPY --from=0 /src /dest
WORKDIR /srv
WORKDIR src
FROM Build AS reuse
WORKDIR child
COPY --from=Build /src /dest
COPY --from=1 /src /dest
FROM alpine:3.21 AS BUILD
COPY --from=Build /src /dest
COPY --from=alpine:3.21 /src /dest
FROM scratch
WORKDIR assets
COPY --from=3 /src /dest
FROM alpine:3.21 AS dynamic
WORKDIR ${APP_HOME}
WORKDIR child
WORKDIR C:/srv
WORKDIR child
FROM alpine:3.21
WORKDIR data/${APP_SUFFIX}
"#;
        std::fs::write(dir.path().join("Dockerfile"), source).unwrap();
        let review = run(dir.path(), &["Dockerfile".into()], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let findings: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            findings,
            [
                (2, RELATIVE_WORKDIR.id),
                (3, COPY_FROM_SELF.id),
                (4, COPY_FROM_SELF.id),
                (10, COPY_FROM_SELF.id),
                (11, DUPLICATE_STAGE_NAME.id),
                (16, COPY_FROM_SELF.id),
                (23, RELATIVE_WORKDIR.id),
            ]
        );
        let anchor = |line| {
            review
                .findings
                .iter()
                .find(|finding| finding.location.range.start_line == line)
                .unwrap()
                .related_locations
                .as_ref()
                .unwrap()[0]
                .range
                .start_line
        };
        assert_eq!(anchor(3), 1);
        assert_eq!(anchor(10), 7);
        assert_eq!(anchor(11), 1);
    }

    #[test]
    fn external_image_policies_handle_stages_ports_digests_and_heredocs() {
        let dir = tempfile::tempdir().unwrap();
        let digest = "a".repeat(64);
        let source = format!(
            r#"# syntax=docker/dockerfile:1
ARG TAG=3.21
FROM alpine:latest AS build
RUN <<EOF
FROM pretend
EOF
FROM build as reuse
FROM scratch as empty
FROM registry.example:5000/team/base
FROM registry.example:5000/team/base:v2
FROM alpine@sha256:{digest}
FROM alpine:latest@sha256:{digest}
FROM alpine:3.21@sha256:short
FROM alpine:${{TAG}}
FROM --platform=$BUILDPLATFORM \
    busybox:latest"#
        );
        std::fs::write(dir.path().join("Dockerfile"), source).unwrap();
        std::fs::write(dir.path().join("example.txt"), "FROM unversioned").unwrap();
        let paths = [
            "Dockerfile".into(),
            "example.txt".into(),
            "deleted/Dockerfile".into(),
        ];
        let default = run(dir.path(), &paths, false).unwrap();
        assert!(default.coverage.is_empty(), "{:?}", default.coverage);
        let findings = |review: Review| {
            review
                .findings
                .into_iter()
                .map(|finding| {
                    (
                        finding.location.range.start_line,
                        finding.source.rule_id.unwrap(),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            findings(default),
            [
                (3, EXPLICIT_LATEST.id.into()),
                (9, IMPLICIT_LATEST.id.into()),
                (16, EXPLICIT_LATEST.id.into()),
            ]
        );
        let strict = run(dir.path(), &paths, true).unwrap();
        assert!(strict.coverage.is_empty(), "{:?}", strict.coverage);
        assert_eq!(
            findings(strict),
            [3, 9, 10, 13, 16].map(|line| (line, DIGEST.id.into()))
        );
    }

    #[test]
    fn root_runtime_follows_the_final_stage_and_command_inheritance() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("root.Dockerfile", "FROM alpine:3.21\nUSER 0:root\nENTRYPOINT [\"/app\"]\n", Some(2)),
            ("inherit.Dockerfile", "FROM alpine:3.21 AS build\nUSER root\nCMD [\"/app\"]\nFROM build\n", Some(4)),
            ("scratch.Dockerfile", "FROM scratch\nCMD [\"/app\"]\n", Some(1)),
            ("fixed.Dockerfile", "FROM scratch AS build\nUSER root\nCMD [\"/app\"]\nFROM build\nUSER 1000\n", None),
            ("external.Dockerfile", "FROM base:3.21\nCMD [\"/app\"]\n", None),
            ("reset.Dockerfile", "FROM scratch AS build\nCMD [\"/app\"]\nFROM --reset=cmd build\n", None),
            ("triggers.Dockerfile", "FROM scratch AS build\nUSER root\nONBUILD USER 1000\nFROM build\nCMD [\"/app\"]\n", None),
            ("build-stage.Dockerfile", "FROM scratch AS build\nUSER root\nCMD [\"/app\"]\nFROM base:3.21\nUSER 1000\nCMD [\"/app\"]\n", None),
        ];
        for (path, source, expected) in cases {
            std::fs::write(dir.path().join(path), source).unwrap();
            let review = run(dir.path(), &[path.into()], false).unwrap();
            assert!(review.coverage.is_empty(), "{path}: {:?}", review.coverage);
            let root = review
                .findings
                .iter()
                .find(|finding| finding.source.rule_id.as_deref() == Some(RUNTIME_ROOT.id));
            assert_eq!(
                root.map(|finding| finding.location.range.start_line),
                expected,
                "{path}"
            );
            if path == "inherit.Dockerfile" {
                let evidence: Vec<_> = root
                    .unwrap()
                    .related_locations
                    .as_ref()
                    .unwrap()
                    .iter()
                    .map(|location| location.range.start_line)
                    .collect();
                assert_eq!(evidence, [2, 3]);
            }
        }
    }

    #[test]
    fn unparseable_containerfile_reports_incomplete_coverage() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.Containerfile"), "FROM\n").unwrap();
        std::fs::write(dir.path().join("dockerfile.rs"), "fn dockerfile() {}\n").unwrap();
        let review = run(dir.path(), &["app.Containerfile".into(), "dockerfile.rs".into()], false)
            .unwrap();
        assert!(review.findings.is_empty());
        assert_eq!(review.coverage.len(), 1);
        assert_eq!(review.coverage[0].reason, "parse_failed");
        assert_eq!(
            review.coverage[0].path.as_deref(),
            Some("app.Containerfile")
        );
    }

    #[test]
    fn command_duplicates_are_local_to_the_stage_and_link_the_previous_instruction() {
        let source = r#"FROM alpine:3.21 AS build
HEALTHCHECK CMD ["/check"]
CMD ["/worker"]
ENTRYPOINT ["/first"]
Entrypoint ["/second"]
CMD ["/replacement"]
HEALTHCHECK NONE
FROM build
HEALTHCHECK CMD ["/check-runtime"]
ENTRYPOINT ["/run"]
CMD ["/serve"]
"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Dockerfile"), source).unwrap();
        let review = run(dir.path(), &["Dockerfile".into()], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let matches: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                assert_eq!(
                    finding.source.rule_id.as_deref(),
                    Some(DUPLICATE_STAGE_INSTRUCTION.id)
                );
                let previous = &finding.related_locations.as_ref().unwrap()[0];
                (
                    finding.location.range.start_line,
                    previous.range.start_line,
                    finding.location.snippet.as_str(),
                )
            })
            .collect();
        assert_eq!(
            matches,
            [(5, 4, "ENTRYPOINT"), (6, 3, "CMD"), (7, 2, "HEALTHCHECK")]
        );
    }

    #[test]
    fn literal_expose_ports_and_ranges_are_validated_individually() {
        let source = r#"FROM alpine:3.21
ARG PORT
EXPOSE 0 443/tcp 65535 8000-8010/udp ${PORT}
EXPOSE 65536/udp 65530-65536/tcp 9001-9000
EXPOSE 65536${PORT}
EXPOSE ${PORT}65536
EXPOSE 80 \
    99999/udp
"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Dockerfile"), source).unwrap();
        let review = run(dir.path(), &["Dockerfile".into()], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let matches: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                assert_eq!(
                    finding.source.rule_id.as_deref(),
                    Some(INVALID_EXPOSE_PORT.id)
                );
                let location = &finding.location;
                (
                    location.range.start_line,
                    location.range.start_col.unwrap(),
                    location.snippet.as_str(),
                )
            })
            .collect();
        assert_eq!(
            matches,
            [
                (4, 8, "65536/udp"),
                (4, 18, "65530-65536/tcp"),
                (4, 34, "9001-9000"),
                (8, 5, "99999/udp")
            ]
        );
    }

    #[test]
    fn build_secret_findings_show_variable_names_without_values() {
        let source = r#"ARG PRIVATE_TOKEN
ARG CERTIFICATE_PATH=/etc/ssl/cert.pem
FROM alpine:3.21
ARG API_KEY=demo-redacted-value
ENV PATH=/bin \
    db_password="demo-redacted-value" PUBLIC_KEY=public \
    AWS_ACCESS_KEY_ID=demo-redacted-value
ENV CLIENT_SECRET demo-redacted-value
ENV DB_PASSWORD_FILE=/run/secrets/db AUTH_URL=https://example.test TOKEN_TTL=60
RUN --mount=type=secret,id=api_key echo hello
"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Dockerfile"), source).unwrap();
        let review = run(dir.path(), &["Dockerfile".into()], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        assert!(!serde_json::to_string(&review.findings)
            .unwrap()
            .contains("demo-redacted-value"));
        let matches: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                assert_eq!(finding.source.rule_id.as_deref(), Some(BUILD_SECRET.id));
                (
                    finding.location.range.start_line,
                    finding.location.snippet.as_str(),
                )
            })
            .collect();
        assert_eq!(
            matches,
            [
                (1, "PRIVATE_TOKEN"),
                (4, "API_KEY"),
                (6, "db_password"),
                (7, "AWS_ACCESS_KEY_ID"),
                (8, "CLIENT_SECRET")
            ]
        );
    }

    #[test]
    fn build_advisories_follow_command_form_shell_inheritance_and_platform_syntax() {
        let source = r#"FROM alpine:3.21 AS builder
maintainer Example Team
CMD app
SHELL ["/bin/sh", "-c"]
ENTRYPOINT app
FROM builder AS inherited
CMD app
FROM --reset=shell inherited AS shell_reset
CMD app
FROM alpine:3.21 AS fresh
CMD ["/bin/sh", "-c", "exec app"]
ENTRYPOINT app
ONBUILD SHELL ["/bin/sh", "-c"]
FROM fresh AS child
CMD app
FROM --platform=linux/arm/v7 alpine:3.21 AS fixed
FROM --platform="linux/arm64" alpine:3.21 AS build_arm64
FROM --platform=linux/aarch64 alpine:3.21 AS build-alias-arm64
FROM --platform=linux/arm/v7 alpine:3.21 AS other_arm64
FROM --platform=windows(10.0.20348)/amd64 alpine:3.21 AS windows_example
FROM --platform=linux alpine:3.21 AS portable
FROM --platform=386 alpine:3.21 AS host_arch
FROM --platform=x86 alpine:3.21 AS upstream_example
FROM --platform=linux/ alpine:3.21 AS malformed
FROM --platform=$BUILDPLATFORM alpine:3.21 AS variable
FROM --platform=${TARGETOS}/${TARGETARCH} alpine:3.21 AS expanded
RUN printf '%s' MAINTAINER
LABEL org.opencontainers.image.authors="Example Team"
FROM --platform=linux/arm64/v8.0 alpine:3.21 AS dotted_variant
FROM --platform=macos/arm64 alpine:3.21 AS build_darwin
FROM alpine:3.21 AS empty_shell
SHELL []
CMD app
FROM alpine:3.21 AS empty_trigger
ONBUILD SHELL []
FROM empty_trigger
ENTRYPOINT app
"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Dockerfile"), source).unwrap();
        let review = run(dir.path(), &["Dockerfile".into()], false).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let actual: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                    finding.location.snippet.as_str(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                (2, MAINTAINER_DEPRECATED.id, "MAINTAINER"),
                (3, JSON_ARGS_RECOMMENDED.id, "CMD"),
                (9, JSON_ARGS_RECOMMENDED.id, "CMD"),
                (12, JSON_ARGS_RECOMMENDED.id, "ENTRYPOINT"),
                (16, CONSTANT_FROM_PLATFORM.id, "--platform=linux/arm/v7"),
                (19, CONSTANT_FROM_PLATFORM.id, "--platform=linux/arm/v7"),
                (21, CONSTANT_FROM_PLATFORM.id, "--platform=linux"),
                (22, CONSTANT_FROM_PLATFORM.id, "--platform=386"),
                (29, CONSTANT_FROM_PLATFORM.id, "--platform=linux/arm64/v8.0"),
                (33, JSON_ARGS_RECOMMENDED.id, "CMD"),
                (37, JSON_ARGS_RECOMMENDED.id, "ENTRYPOINT"),
            ]
        );
    }
    #[test]
    fn documents_a_port_once_per_protocol() {
        let repo = tempfile::tempdir().unwrap();
        let source = "FROM scratch\nEXPOSE 80 80/tcp 80/udp 100-102/udp 100-102/udp\n";
        std::fs::write(repo.path().join("Dockerfile"), source).unwrap();
        let review = run(repo.path(), &["Dockerfile".into()], false).unwrap();
        let duplicates: Vec<_> = review.findings.iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(DUPLICATE_EXPOSE_PORT.id))
            .map(|finding| finding.location.snippet.as_str())
            .collect();
        assert_eq!(duplicates, ["80/tcp", "100-102/udp"]);
    }
}
