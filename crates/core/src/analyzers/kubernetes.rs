use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::Result;
use autoreview_schema::{
    artifact_config::ArtifactChecksConfig, AgentFinding, AnalysisCoverageIssue, Location,
    LocationRange, Side,
};
use yaml_rust2::Yaml;

use super::{
    artifact_policy::{match_policy_paths, read_snapshot_file, Rule},
    container_paths::{is_docker_unix_socket, is_docker_unix_socket_parent},
    marked_yaml::{documents, Aliases, Resolved, Unresolved},
    sensitive_excerpts::SensitiveExcerpts,
};

mod policy;
mod static_cpu;
pub use policy::ARGO_EVENT_KEY_RULE_ID;
pub(super) use policy::RULES;
use policy::*;

const TOOL: &str = "autoreview-kubernetes";

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
    sensitive: SensitiveExcerpts,
}

impl Review {
    pub fn redact_excerpts(&self, findings: &mut [AgentFinding]) {
        self.sensitive.redact(findings);
    }
}

#[derive(Clone, Copy, Default)]
struct WorkloadPolicies<'scope> {
    non_root: bool,
    disallow_privilege_escalation: bool,
    read_only_root: bool,
    static_cpu: &'scope [&'scope static_cpu::Scope<'scope>],
}

pub fn run(root: &Path, paths: &[String]) -> Result<Review> {
    run_with_config(root, paths, &ArtifactChecksConfig::default())
}

pub fn run_with_config(
    root: &Path,
    paths: &[String],
    config: &ArtifactChecksConfig,
) -> Result<Review> {
    let mut files = paths
        .iter()
        .filter(|path| is_candidate(Path::new(path)))
        .peekable();
    let mut review = Review::default();
    if files.peek().is_none() {
        return Ok(review);
    }
    let root = root.canonicalize()?;
    let non_root = match_policy_paths(
        &config.kubernetes_run_as_non_root,
        &NON_ROOT,
        &mut review.coverage,
    );
    let disallow_privilege_escalation = match_policy_paths(
        &config.kubernetes_disallow_privilege_escalation,
        &REQUIRE_NO_ESCALATION,
        &mut review.coverage,
    );
    let read_only_root = match_policy_paths(
        &config.kubernetes_read_only_root_filesystem,
        &READ_ONLY_ROOT,
        &mut review.coverage,
    );
    let static_cpu_limits = static_cpu::compile(&config.kubernetes_static_cpu_manager, &mut review.coverage);
    for path in files {
        if let Some(source) = read_snapshot_file(&root, Path::new(path)) {
            let static_cpu = static_cpu_limits
                .iter()
                .filter(|scope| scope.paths.is_match(path))
                .collect::<Vec<_>>();
            let policies = WorkloadPolicies {
                non_root: non_root.is_match(path),
                disallow_privilege_escalation: disallow_privilege_escalation.is_match(path),
                read_only_root: read_only_root.is_match(path),
                static_cpu: &static_cpu,
            };
            inspect(path, &source, policies, &mut review);
        }
    }
    Ok(review)
}

pub fn supports_rule(id: &str) -> bool {
    super::artifact_policy::rules().any(|rule| rule.tool == TOOL && rule.id == id)
}

pub fn supports_path(path: &str) -> bool {
    is_candidate(Path::new(path))
}

fn is_candidate(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("yaml" | "yml" | "json")
    ) || path.file_name().is_some_and(|name| name == "kubeconfig")
        || path.ends_with(".kube/config")
}

fn inspect(path: &str, source: &str, policies: WorkloadPolicies<'_>, review: &mut Review) {
    if !source.contains("apiVersion") || !source.contains("kind") {
        return;
    }
    let argo_config =
        source.contains("WorkflowEventBinding") && source.contains("argoproj.io/v1alpha1");
    let kubernetes_config = resembles_manifest(source);
    let mut recognized_kubernetes = false;
    let mut recognized_argo = false;
    for parsed in documents(source) {
        let root = match parsed {
            Ok(root) => root,
            Err(line) => {
                if recognized_kubernetes || kubernetes_config {
                    review
                        .coverage
                        .push(issue(path, line, "parse_failed", false));
                }
                if recognized_argo || argo_config {
                    review
                        .coverage
                        .push(issue(path, line, "parse_failed", true));
                }
                break;
            }
        };
        let doc = Manifest {
            path,
            aliases: Aliases::new(&root),
            policies,
        };
        let mut budget = 4096;
        let document = Resolved::new(&root);
        let is_argo = [
            ("kind", "WorkflowEventBinding"),
            ("apiVersion", "argoproj.io/v1alpha1"),
        ]
        .iter()
        .all(|(key, value)| {
            doc.field(&document, &[*key])
                .ok()
                .flatten()
                .is_some_and(|field| field.node.text() == Some(*value))
        });
        match doc.inspect(document, &mut budget, 0, review) {
            Ok(value) if is_argo => recognized_argo |= value,
            Ok(value) => recognized_kubernetes |= value,
            Err(Unresolved) if is_argo => {
                recognized_argo = true;
                review
                    .coverage
                    .push(issue(path, root.line, "unresolved_configuration", true));
            }
            Err(Unresolved) => {
                if recognized_kubernetes || kubernetes_config {
                    recognized_kubernetes = true;
                    review
                        .coverage
                        .push(issue(path, root.line, "unresolved_configuration", false));
                } else if argo_config {
                    review
                        .coverage
                        .push(issue(path, root.line, "unresolved_configuration", true));
                }
            }
        }
    }
}

fn resembles_manifest(source: &str) -> bool {
    source.contains("apiVersion")
        && source.lines().any(|line| {
            let Some((key, value)) = line.trim_start().split_once(':') else {
                return false;
            };
            key.trim_matches('"') == "kind"
                && matches!(
                    value.trim().trim_matches(['"', '\'', ',']),
                    "Pod"
                        | "PodTemplate"
                        | "Deployment"
                        | "StatefulSet"
                        | "ReplicaSet"
                        | "DaemonSet"
                        | "ReplicationController"
                        | "Job"
                        | "CronJob"
                        | "List"
                        | "Config"
                        | "APIService"
                        | "ClusterRole"
                        | "Secret"
                )
        })
}

fn issue(path: &str, line: u32, reason: &str, argo: bool) -> AnalysisCoverageIssue {
    let context = if argo {
        "Argo event binding"
    } else {
        "Kubernetes configuration"
    };
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: "file".into(),
        path: Some(path.into()),
        line: Some(line),
        rule: argo.then(|| ARGO_EVENT_KEY_RULE_ID.into()),
        detail: format!("Could not fully inspect the {context} in {path}."),
    }
}

struct SocketVolume<'a> {
    path: Resolved<'a>,
    sub_path: Option<&'static str>,
}

struct Manifest<'a, 'scope> {
    path: &'a str,
    aliases: Aliases<'a>,
    policies: WorkloadPolicies<'scope>,
}

impl<'a> Manifest<'a, '_> {
    fn inspect(
        &self,
        root: Resolved<'a>,
        budget: &mut usize,
        depth: u8,
        review: &mut Review,
    ) -> Result<bool, Unresolved> {
        if !root.node.is_mapping() && root.node.text().is_some() {
            return Ok(false);
        }
        let root = self.aliases.resolve(root)?;
        if !root.node.is_mapping() {
            return Ok(false);
        }
        let (Ok(Some(version)), Ok(Some(kind))) = (
            self.field(&root, &["apiVersion"]),
            self.field(&root, &["kind"]),
        ) else {
            return Ok(false);
        };
        let kind_text = kind.node.text().unwrap_or_default();
        let version_text = version.node.text().unwrap_or_default();
        let mut root = root;
        root.evidence.extend([kind.node, version.node]);
        match (version_text, kind_text) {
            ("v1", "List") => {
                if depth >= 16 {
                    return Err(Unresolved);
                }
                for item in self.list(self.field(&root, &["items"])?)? {
                    *budget = budget.checked_sub(1).ok_or(Unresolved)?;
                    self.inspect(item, budget, depth + 1, review)?;
                }
            }
            ("v1", "Config") if self.field(&root, &["clusters"])?.is_some() => {
                self.kubeconfig(&root, &mut review.findings)?
            }
            ("v1", "Secret") => self.secret(&root, review)?,
            ("argoproj.io/v1alpha1", "WorkflowEventBinding") => {
                self.argo_parameters(&root, budget, &mut review.findings)?;
            }
            ("rbac.authorization.k8s.io/v1", "ClusterRole") => {
                self.cluster_role(&root, &mut review.findings)?
            }
            ("apiregistration.k8s.io/v1" | "apiregistration.k8s.io/v1beta1", "APIService") => {
                let service = self.field(&root, &["spec", "service", "name"])?;
                if let (Some(service), Some(mut flag)) = (
                    service,
                    self.true_field(&root, &["spec", "insecureSkipTLSVerify"])?,
                ) {
                    if service.node.text().is_some_and(|text| !text.is_empty()) {
                        flag.evidence.extend(service.evidence);
                        flag.evidence.push(service.node);
                        let name = self.name(&root, &["metadata", "name"], kind_text);
                        review.findings.push(self.finding(&API_SERVICE_TLS, flag, name,
                            "Install the serving CA for the backing service through caBundle and enable TLS verification."));
                    }
                }
            }
            _ => {
                let Some(fields) = pod_spec_path(version_text, kind_text) else {
                    return Ok(false);
                };
                if let Some(pod) = self.field(&root, fields)? {
                    let name = self.name(&root, &["metadata", "name"], kind_text);
                    self.static_cpu_manager(&root, &pod, kind_text, name, &mut review.findings);
                    self.pod(&pod, name, &mut review.findings)?;
                }
            }
        }
        Ok(true)
    }

    fn field(
        &self,
        root: &Resolved<'a>,
        fields: &[&str],
    ) -> Result<Option<Resolved<'a>>, Unresolved> {
        let mut value = root.clone();
        for field in fields {
            let Some(child) = self.aliases.field(value, field)? else {
                return Ok(None);
            };
            if child.node.is_null() {
                return Ok(None);
            }
            value = child;
        }
        Ok(Some(value))
    }

    fn argo_parameters(
        &self,
        root: &Resolved<'a>,
        budget: &mut usize,
        findings: &mut Vec<AgentFinding>,
    ) -> Result<(), Unresolved> {
        let parameters = self.field(root, &["spec", "submit", "arguments", "parameters"])?;
        let name = self.name(root, &["metadata", "name"], "WorkflowEventBinding");
        for parameter in self.list(parameters)? {
            *budget = budget.checked_sub(1).ok_or(Unresolved)?;
            if let Some(event) = self.field(&parameter, &["valueFrom", "event"])? {
                if event.node.string_text().is_some_and(joined_payload_key) {
                    findings.push(self.finding(
                        &ARGO_EVENT_KEY,
                        event,
                        name,
                        "Use bracket notation if the producer sends a hyphenated JSON key, for example payload['base-branch'].",
                    ));
                }
            }
        }
        Ok(())
    }

    fn true_field(
        &self,
        root: &Resolved<'a>,
        fields: &[&str],
    ) -> Result<Option<Resolved<'a>>, Unresolved> {
        Ok(self
            .field(root, fields)?
            .filter(|value| value.node.boolean() == Some(true)))
    }

    fn name(&self, root: &Resolved<'a>, fields: &[&str], fallback: &'a str) -> &'a str {
        self.field(root, fields)
            .ok()
            .flatten()
            .and_then(|value| value.node.text())
            .filter(|name| kube_name(name))
            .unwrap_or(fallback)
    }

    fn list(&self, value: Option<Resolved<'a>>) -> Result<Vec<Resolved<'a>>, Unresolved> {
        let Some(value) = value else {
            return Ok(Vec::new());
        };
        if !value.node.is_sequence() {
            return Err(Unresolved);
        }
        value
            .node
            .sequence()
            .iter()
            .map(|child| {
                let mut entry = value.child(child);
                entry.evidence.push(child);
                self.aliases.resolve(entry)
            })
            .collect()
    }

    fn pod(
        &self,
        pod: &Resolved<'a>,
        name: &'a str,
        findings: &mut Vec<AgentFinding>,
    ) -> Result<(), Unresolved> {
        for (key, rule) in [
            ("hostIPC", &HOST_IPC),
            ("hostNetwork", &HOST_NETWORK),
            ("hostPID", &HOST_PID),
        ] {
            if let Some(flag) = self.true_field(pod, &[key])? {
                findings.push(self.finding(
                    rule,
                    flag,
                    name,
                    "Remove the host namespace setting unless the workload requires that access.",
                ));
            }
        }

        self.pod_environment(pod, name, findings);
        let os = self.field(pod, &["os", "name"])?;
        let windows = os.as_ref().and_then(|value| value.node.text()) == Some("windows");
        if windows && !self.policies.non_root {
            return Ok(());
        }
        let (pod_seccomp, sockets) = if windows {
            (None, BTreeMap::new())
        } else {
            let profile = self.field(pod, &["securityContext", "seccompProfile"])?;
            (self.seccomp_type(profile)?, self.socket_volumes(pod)?)
        };
        for group in ["containers", "initContainers", "ephemeralContainers"] {
            for container in self.list(self.field(pod, &[group])?)? {
                let container_name = self.name(&container, &["name"], "container");
                let subject = format!("{name}/{container_name}");
                if self.policies.non_root {
                    self.non_root_finding(pod, &container, &subject, windows, findings)?;
                }
                if !windows {
                    self.container(
                        &container,
                        &subject,
                        pod_seccomp.as_ref(),
                        &sockets,
                        findings,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn pod_environment(&self, pod: &Resolved<'a>, subject: &str, findings: &mut Vec<AgentFinding>) {
        for group in ["containers", "initContainers", "ephemeralContainers"] {
            if let Ok(containers) = self.field(pod, &[group]).and_then(|group| self.list(group)) {
                for container in containers {
                    self.duplicate_environment(&container, subject, findings);
                }
            }
        }
    }

    fn duplicate_environment(
        &self,
        container: &Resolved<'a>,
        subject: &str,
        findings: &mut Vec<AgentFinding>,
    ) {
        let Ok(entries) = self.field(container, &["env"]).and_then(|env| self.list(env)) else {
            return;
        };
        let mut names = BTreeMap::new();
        for entry in entries {
            let Ok(Some(mut name)) = self.field(&entry, &["name"]) else {
                continue;
            };
            let Some(spelling) = name.node.string_text().filter(|name| !name.is_empty()) else {
                continue;
            };
            match names.entry(spelling) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(name.node);
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    name.evidence.push(*slot.get());
                    let container_name = self.name(container, &["name"], "container");
                    findings.push(self.finding(
                        &DUPLICATE_ENV,
                        name,
                        &format!("{subject}/{container_name}"),
                        "Keep one intended declaration for this environment variable and check which value the workload needs.",
                    ));
                }
            }
        }
    }

    fn effective_security_field(
        &self,
        pod: &Resolved<'a>,
        container: &Resolved<'a>,
        fields: &[&str],
    ) -> Result<Option<Resolved<'a>>, Unresolved> {
        match self.field(container, fields)? {
            Some(local) => Ok(Some(local)),
            None => self.field(pod, fields),
        }
    }

    fn non_root_finding(
        &self,
        pod: &Resolved<'a>,
        container: &Resolved<'a>,
        subject: &str,
        windows: bool,
        findings: &mut Vec<AgentFinding>,
    ) -> Result<(), Unresolved> {
        let flag =
            self.effective_security_field(pod, container, &["securityContext", "runAsNonRoot"])?;
        let guidance = "Set runAsNonRoot to true in the effective security context.";
        let (mut site, guidance) = match flag {
            None => (container.clone(), guidance),
            Some(flag) => match flag.node.boolean() {
                Some(false) => (flag, guidance),
                Some(true) => {
                    let Some((mut user, guidance)) =
                        self.incompatible_non_root_user(pod, container, windows)?
                    else {
                        return Ok(());
                    };
                    user.evidence.extend(flag.evidence);
                    user.evidence.push(flag.node);
                    (user, guidance)
                }
                None => return Ok(()),
            },
        };
        site.evidence.push(container.node);
        findings.push(self.finding(&NON_ROOT, site, subject, guidance));
        Ok(())
    }

    fn incompatible_non_root_user(
        &self,
        pod: &Resolved<'a>,
        container: &Resolved<'a>,
        windows: bool,
    ) -> Result<Option<(Resolved<'a>, &'static str)>, Unresolved> {
        if windows {
            let user = self.effective_security_field(
                pod,
                container,
                &["securityContext", "windowsOptions", "runAsUserName"],
            )?;
            Ok(user
                .filter(|user| {
                    user.node.string_text().is_some_and(|name| {
                        name.eq_ignore_ascii_case("ContainerAdministrator")
                    })
                })
                .map(|user| {
                    (user, "Set runAsUserName to a non-administrator account, such as ContainerUser. The kubelet will refuse to start this container with runAsNonRoot enabled.")
                }))
        } else {
            let user =
                self.effective_security_field(pod, container, &["securityContext", "runAsUser"])?;
            Ok(user
                .filter(|user| {
                    user.node.is_plain_scalar()
                        && user.node.text().is_some_and(|uid| Yaml::from_str(uid) == Yaml::Integer(0))
                })
                .map(|user| {
                    (user, "Set runAsUser to a nonzero UID or remove the root UID. The kubelet will refuse to start this container with runAsNonRoot enabled.")
                }))
        }
    }

    fn missing_escalation_prevention(&self, container: &Resolved<'a>) -> Result<bool, Unresolved> {
        if self
            .field(container, &["securityContext", "allowPrivilegeEscalation"])?
            .is_some()
            || self
                .field(container, &["securityContext", "privileged"])?
                .is_some_and(|flag| flag.node.boolean() != Some(false))
        {
            return Ok(false);
        }
        let added =
            self.list(self.field(container, &["securityContext", "capabilities", "add"])?)?;
        // The Kubernetes API documents CAP_SYS_ADMIN as allowing escalation.
        // Kubernetes manifests usually spell capability names without the CAP_ prefix.
        Ok(added.iter().all(|capability| {
            capability.node.string_text().is_some_and(|name| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    && !["SYS_ADMIN", "CAP_SYS_ADMIN", "ALL"]
                        .iter()
                        .any(|known| name.eq_ignore_ascii_case(known))
            })
        }))
    }

    fn seccomp_type(
        &self,
        profile: Option<Resolved<'a>>,
    ) -> Result<Option<Resolved<'a>>, Unresolved> {
        match profile {
            Some(profile) if profile.node.is_mapping() => self.field(&profile, &["type"]),
            _ => Ok(None),
        }
    }

    fn socket_volumes(
        &self,
        pod: &Resolved<'a>,
    ) -> Result<BTreeMap<&'a str, SocketVolume<'a>>, Unresolved> {
        let mut sockets = BTreeMap::new();
        let mut names = BTreeSet::new();
        for volume in self.list(self.field(pod, &["volumes"])?)? {
            let Some(name) = self.field(&volume, &["name"])? else {
                continue;
            };
            let Some(name_text) = name.node.text().filter(|text| kube_name(text)) else {
                continue;
            };
            if !names.insert(name_text) {
                return Err(Unresolved);
            }
            let Some(mut path) = self.field(&volume, &["hostPath", "path"])? else {
                continue;
            };
            let kind = self.field(&volume, &["hostPath", "type"])?;
            let kind_text = kind.as_ref().and_then(|value| value.node.text());
            let untyped = kind.is_none() || kind_text == Some("");
            let Some(path_text) = path.node.text() else {
                continue;
            };
            let sub_path = if (untyped || kind_text == Some("Socket"))
                && is_docker_unix_socket(path_text)
            {
                None
            } else if (untyped || matches!(kind_text, Some("Directory" | "DirectoryOrCreate")))
                && is_docker_unix_socket_parent(path_text)
            {
                Some("docker.sock")
            } else {
                continue;
            };
            path.evidence.extend(kind.map(|kind| kind.node));
            path.evidence.extend(name.evidence);
            path.evidence.push(name.node);
            sockets.insert(name_text, SocketVolume { path, sub_path });
        }
        Ok(sockets)
    }

    fn container(
        &self,
        container: &Resolved<'a>,
        name: &str,
        pod_seccomp: Option<&Resolved<'a>>,
        sockets: &BTreeMap<&str, SocketVolume<'a>>,
        findings: &mut Vec<AgentFinding>,
    ) -> Result<(), Unresolved> {
        if self.policies.read_only_root {
            let read_only =
                self.field(container, &["securityContext", "readOnlyRootFilesystem"])?;
            let site = match read_only {
                Some(setting) if setting.node.boolean() == Some(false) => Some(setting),
                None => Some(container.clone()),
                _ => None,
            };
            if let Some(mut site) = site {
                site.evidence.push(container.node);
                findings.push(self.finding(
                    &READ_ONLY_ROOT,
                    site,
                    name,
                    "Set readOnlyRootFilesystem to true and mount writable paths explicitly when needed.",
                ));
            }
        }
        for (key, rule, advice) in [
            ("privileged", &PRIVILEGED, "Remove privileged mode and grant the specific devices and capabilities this container requires."),
            ("allowPrivilegeEscalation", &ESCALATION, "Set allowPrivilegeEscalation to false if the container does not require setuid or setgid transitions."),
        ] {
            if let Some(flag) = self.true_field(container, &["securityContext", key])? {
                findings.push(self.finding(rule, flag, name, advice));
            }
        }
        if self.policies.disallow_privilege_escalation
            && self.missing_escalation_prevention(container)?
        {
            findings.push(self.finding(
                &REQUIRE_NO_ESCALATION,
                container.clone(),
                name,
                "Set allowPrivilegeEscalation to false in this container's security context.",
            ));
        }
        let profile = self.field(container, &["securityContext", "seccompProfile"])?;
        let effective = if profile.is_some() {
            self.seccomp_type(profile)?
        } else {
            pod_seccomp.cloned()
        };
        if let Some(mut profile) = effective.filter(|value| value.node.text() == Some("Unconfined"))
        {
            profile.evidence.extend(&container.evidence);
            findings.push(self.finding(
                &SECCOMP,
                profile,
                name,
                "Use RuntimeDefault or an appropriate Localhost seccomp profile.",
            ));
        }

        if !sockets.is_empty() {
            for mount in self.list(self.field(container, &["volumeMounts"])?)? {
                let Some(volume) = self.field(&mount, &["name"])? else {
                    continue;
                };
                let Some(source) = volume.node.text().and_then(|name| sockets.get(name)) else {
                    continue;
                };
                let Some(mut target) = self.field(&mount, &["mountPath"])? else {
                    continue;
                };
                if target.node.text().is_none_or(str::is_empty) {
                    continue;
                }
                let sub_path = self.field(&mount, &["subPath"])?;
                let valid_sub_path = match (source.sub_path, sub_path.as_ref()) {
                    (None, None) => true,
                    (None, Some(value)) => value.node.text() == Some(""),
                    (Some(expected), Some(value)) => value.node.string_text() == Some(expected),
                    (Some(_), None) => false,
                };
                if !valid_sub_path
                    || self
                        .field(&mount, &["subPathExpr"])?
                        .is_some_and(|v| v.node.text() != Some(""))
                {
                    continue;
                }

                target.evidence.extend(volume.evidence);
                target.evidence.push(volume.node);
                target.evidence.extend(&source.path.evidence);
                target.evidence.push(source.path.node);
                if let Some(path) = sub_path.filter(|_| source.sub_path.is_some()) {
                    target.evidence.extend(path.evidence);
                    target.evidence.push(path.node);
                }
                findings.push(self.finding(
                    &SOCKET,
                    target,
                    name,
                    "Remove the socket mount or restrict the workload's Docker API access.",
                ));
            }
        }
        Ok(())
    }

    fn cluster_role(
        &self,
        role: &Resolved<'a>,
        findings: &mut Vec<AgentFinding>,
    ) -> Result<(), Unresolved> {
        let name = self.name(role, &["metadata", "name"], "ClusterRole");
        for policy in self.list(self.field(role, &["rules"])?)? {
            let core = self
                .list(self.field(&policy, &["apiGroups"])?)?
                .into_iter()
                .find(|value| matches!(value.node.text(), Some("" | "*")));
            let Some(core) = core else { continue };
            if !self
                .list(self.field(&policy, &["resourceNames"])?)?
                .is_empty()
            {
                continue;
            }
            let verb = self
                .list(self.field(&policy, &["verbs"])?)?
                .into_iter()
                .find(wildcard);
            let resource = self
                .list(self.field(&policy, &["resources"])?)?
                .into_iter()
                .find(wildcard);
            if let (Some(mut verb), Some(resource)) = (verb, resource) {
                verb.evidence.extend(resource.evidence);
                verb.evidence.extend(core.evidence);
                findings.push(self.finding(
                    &WILDCARD_RBAC,
                    verb,
                    name,
                    "List the core API resources and verbs this ClusterRole needs.",
                ));
            }
        }
        Ok(())
    }

    fn kubeconfig(
        &self,
        root: &Resolved<'a>,
        findings: &mut Vec<AgentFinding>,
    ) -> Result<(), Unresolved> {
        for cluster in self.list(self.field(root, &["clusters"])?)? {
            if let Some(value) =
                self.true_field(&cluster, &["cluster", "insecure-skip-tls-verify"])?
            {
                let name = self.name(&cluster, &["name"], "kubeconfig cluster");
                findings.push(self.finding(
                    &KUBECONFIG_TLS,
                    value,
                    name,
                    "Use the trusted cluster CA and remove insecure-skip-tls-verify.",
                ));
            }
        }
        Ok(())
    }

    fn secret(&self, root: &Resolved<'a>, review: &mut Review) -> Result<(), Unresolved> {
        for field in ["data", "stringData"] {
            let Some(values) = self.field(root, &[field])? else {
                continue;
            };
            review.sensitive.add(
                self.path,
                LocationRange {
                    start_line: values.node.line,
                    end_line: Some(values.node.end_line),
                    ..Default::default()
                },
            );
            if !values.node.is_mapping() {
                return Err(Unresolved);
            }
            for (key, raw_value) in values.node.fields() {
                if let Ok(value) = self.aliases.resolve(values.child(raw_value)) {
                    if value.node.line < values.node.line
                        || value.node.end_line > values.node.end_line
                    {
                        review.sensitive.add(
                            self.path,
                            LocationRange {
                                start_line: value.node.line,
                                end_line: Some(value.node.end_line),
                                ..Default::default()
                            },
                        );
                    }
                }
                let Some(name) = key
                    .text()
                    .filter(|name| kube_name(name) && credential_key(name))
                else {
                    continue;
                };
                let Some(value) = self.field(&values, &[name])? else {
                    continue;
                };
                if value
                    .node
                    .text()
                    .is_some_and(|text| literal_secret(text, field == "data"))
                {
                    review.findings.push(self.finding(&SECRET, value, "Secret",
                        "Store the credential in a secret manager or commit an encrypted manifest. The finding omits the value."));
                }
            }
        }
        Ok(())
    }

    fn finding(
        &self,
        rule: &Rule,
        value: Resolved<'a>,
        subject: &str,
        guidance: &str,
    ) -> AgentFinding {
        let mut finding = rule.finding(
            self.path,
            line_range(value.node.line),
            &format!("{subject}: {}", rule.title),
            format!("{subject}. {guidance}"),
        );
        let mut lines = BTreeSet::from([value.node.line]);
        let related: Vec<_> = value
            .evidence
            .into_iter()
            .filter(|node| lines.insert(node.line))
            .map(|node| Location {
                path: self.path.into(),
                range: line_range(node.line),
                snippet: "Kubernetes declaration or reference".into(),
                side: Side::New,
            })
            .collect();
        finding.related_locations = (!related.is_empty()).then_some(related);
        finding
    }
}

fn joined_payload_key(value: &str) -> bool {
    fn identifier(value: &str) -> bool {
        let mut bytes = value.bytes();
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }

    let Some(path) = value.trim().strip_prefix("payload.") else {
        return false;
    };
    let key = match path.rsplit_once('.') {
        Some((prefix, key)) if prefix.split('.').all(identifier) => key,
        Some(_) => return false,
        None => path,
    };
    let Some((first, suffix)) = key.split_once('-') else {
        return false;
    };
    identifier(first)
        && suffix.split('-').all(|word| {
            identifier(word)
                && !matches!(
                    word,
                    "namespace"
                        | "discriminator"
                        | "metadata"
                        | "payload"
                        | "true"
                        | "false"
                        | "nil"
                        | "not"
                        | "and"
                        | "or"
                        | "in"
                        | "matches"
                        | "contains"
                        | "startsWith"
                        | "endsWith"
                        | "let"
                        | "if"
                        | "else"
                )
        })
}

fn pod_spec_path(version: &str, kind: &str) -> Option<&'static [&'static str]> {
    match (version, kind) {
        ("v1", "Pod") => Some(&["spec"]),
        ("v1", "PodTemplate") => Some(&["template", "spec"]),
        ("v1", "ReplicationController")
        | (
            "apps/v1" | "apps/v1beta1" | "apps/v1beta2",
            "Deployment" | "DaemonSet" | "ReplicaSet" | "StatefulSet",
        )
        | ("extensions/v1beta1", "Deployment" | "DaemonSet" | "ReplicaSet")
        | ("batch/v1", "Job") => Some(&["spec", "template", "spec"]),
        ("batch/v1" | "batch/v1beta1", "CronJob") => {
            Some(&["spec", "jobTemplate", "spec", "template", "spec"])
        }
        _ => None,
    }
}

fn line_range(line: u32) -> LocationRange {
    LocationRange {
        start_line: line,
        end_line: Some(line),
        ..Default::default()
    }
}

fn wildcard(value: &Resolved<'_>) -> bool {
    value.node.text() == Some("*")
}

fn kube_name(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn credential_key(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        ".dockerconfigjson"
            | ".dockercfg"
            | ".htpasswd"
            | "tls.key"
            | "ssh-privatekey"
            | "username"
            | "user_name"
    ) || name.split(['.', '_', '-']).any(|part| {
        matches!(
            part,
            "password"
                | "passwd"
                | "passphrase"
                | "token"
                | "secret"
                | "credential"
                | "credentials"
                | "apikey"
                | "accesskey"
                | "privatekey"
        )
    }) || [
        "api_key",
        "api-key",
        "access_key",
        "access-key",
        "private_key",
        "private-key",
    ]
    .iter()
    .any(|part| name.contains(part))
}

fn literal_secret(value: &str, encoded: bool) -> bool {
    let value = value.trim();
    if value.is_empty()
        || value.starts_with("ENC[")
        || value.starts_with(concat!("$", "{"))
        || value.starts_with("{{")
        || value.starts_with('<')
        || matches!(
            value.to_ascii_lowercase().as_str(),
            "changeme" | "redacted" | "placeholder" | "replace-me"
        )
    {
        return false;
    }
    if !encoded {
        return true;
    }
    let value: String = value
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n'))
        .collect();
    let content = value.trim_end_matches('=');
    value.len().is_multiple_of(4)
        && !content.is_empty()
        && value.len() - content.len() <= 2
        && content
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/".contains(&byte))
}

#[cfg(test)]
mod tests;
