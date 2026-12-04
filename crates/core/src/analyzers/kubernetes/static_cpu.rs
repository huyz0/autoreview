use std::collections::BTreeSet;

use autoreview_schema::{
    artifact_config::KubernetesStaticCpuScope, AgentFinding, AnalysisCoverageIssue, Severity,
};
use globset::GlobSet;

use super::{
    kube_name, match_policy_paths, Manifest, Resolved, STATIC_CPU_MANAGER_FRACTIONAL_REQUEST,
};

pub(super) struct Scope<'a> {
    pub(super) paths: GlobSet,
    config: &'a KubernetesStaticCpuScope,
}

pub(super) fn compile<'a>(
    scopes: &'a [KubernetesStaticCpuScope],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<Scope<'a>> {
    scopes
        .iter()
        .map(|config| Scope {
            paths: match_policy_paths(
                &config.paths,
                &STATIC_CPU_MANAGER_FRACTIONAL_REQUEST,
                coverage,
            ),
            config,
        })
        .collect()
}

struct CpuRequest<'a> {
    millis: u64,
    request: Resolved<'a>,
}

impl<'a> Manifest<'a, '_> {
    pub(super) fn static_cpu_manager(
        &self,
        workload: &Resolved<'a>,
        pod: &Resolved<'a>,
        kind: &str,
        name: &str,
        findings: &mut Vec<AgentFinding>,
    ) {
        if self.policies.static_cpu.is_empty() {
            return;
        }
        let Some(namespace) = self
            .field(workload, &["metadata", "namespace"])
            .ok()
            .flatten()
            .and_then(|value| value.node.string_text())
            .filter(|name| kube_name(name))
        else {
            return;
        };
        let selected: BTreeSet<_> = self
            .policies
            .static_cpu
            .iter()
            .filter(|scope| {
                scope.config.namespaces.iter().any(|item| item == namespace)
                    && scope.config.kinds.iter().any(|item| item == kind)
            })
            .flat_map(|scope| scope.config.containers.iter().map(String::as_str))
            .collect();
        if selected.is_empty() || !kube_name(name) {
            return;
        }
        let Some(requests) = self.guaranteed_container_requests(pod) else {
            return;
        };
        for (container, cpu) in requests {
            if selected.contains(container) && !cpu.millis.is_multiple_of(1000) {
                let mut finding = self.finding(
                    &STATIC_CPU_MANAGER_FRACTIONAL_REQUEST,
                    cpu.request,
                    &format!("{name}/{container}"),
                    "Review the CPU sizing and placement requirement. The static policy grants exclusive CPUs only to containers with whole-core requests in Guaranteed Pods.",
                );
                finding.severity = Severity::Info;
                findings.push(finding);
            }
        }
    }

    fn guaranteed_container_requests(
        &self,
        pod: &Resolved<'a>,
    ) -> Option<Vec<(&'a str, CpuRequest<'a>)>> {
        let os = self.field(pod, &["os", "name"]).ok()??;
        let selector = self
            .field(pod, &["nodeSelector", "kubernetes.io/os"])
            .ok()?;
        if os.node.string_text() != Some("linux")
            || selector.is_some_and(|value| value.node.string_text() != Some("linux"))
            || self.field(pod, &["resources"]).ok()?.is_some()
        {
            return None;
        }
        let mut names = BTreeSet::new();
        let mut regular = Vec::new();
        for (group, is_regular) in [("containers", true), ("initContainers", false)] {
            for container in self.list(self.field(pod, &[group]).ok()?).ok()? {
                let name = self
                    .field(&container, &["name"])
                    .ok()??
                    .node
                    .string_text()?;
                if !kube_name(name) || !names.insert(name) {
                    return None;
                }
                let cpu = self.guaranteed_resources(&container)?;
                if is_regular {
                    regular.push((name, cpu));
                }
            }
        }
        Some(regular)
    }

    fn guaranteed_resources(&self, container: &Resolved<'a>) -> Option<CpuRequest<'a>> {
        let mut request = self
            .field(container, &["resources", "requests", "cpu"])
            .ok()??;
        let limit = self
            .field(container, &["resources", "limits", "cpu"])
            .ok()??;
        let millis = literal_quantity(&request, Quantity::Cpu)?;
        if literal_quantity(&limit, Quantity::Cpu)? != millis {
            return None;
        }
        let memory_request = self
            .field(container, &["resources", "requests", "memory"])
            .ok()??;
        let memory_limit = self
            .field(container, &["resources", "limits", "memory"])
            .ok()??;
        if literal_quantity(&memory_request, Quantity::Memory)?
            != literal_quantity(&memory_limit, Quantity::Memory)?
        {
            return None;
        }
        request.evidence.extend(limit.evidence);
        request.evidence.push(limit.node);
        Some(CpuRequest { millis, request })
    }
}

#[derive(Clone, Copy)]
enum Quantity {
    Cpu,
    Memory,
}

fn literal_quantity(value: &Resolved<'_>, quantity: Quantity) -> Option<u64> {
    if value.node.is_tagged() {
        return None;
    }
    let text = value.node.text()?;
    let text = text.strip_prefix('+').unwrap_or(text);
    let suffix_start = text
        .find(|byte: char| !byte.is_ascii_digit() && byte != '.')
        .unwrap_or(text.len());
    let (decimal, suffix) = text.split_at(suffix_start);
    let (whole, fraction) = decimal.split_once('.').unwrap_or((decimal, ""));
    let mantissa = format!("{whole}{fraction}").parse::<u128>().ok()?;
    let (exponent, multiplier) = quantity_scale(quantity, suffix)?;
    let shift = exponent.checked_sub(i32::try_from(fraction.len()).ok()?)?;
    let scaled = mantissa.checked_mul(multiplier)?;
    // Use exact integers to reject values below the supported precision and
    // avoid treating near-equal resource settings as equal through rounding.
    let scale = 10u128.checked_pow(shift.unsigned_abs())?;
    let effective = if shift >= 0 {
        scaled.checked_mul(scale)?
    } else if scaled.is_multiple_of(scale) {
        scaled / scale
    } else {
        return None;
    };
    let effective = i64::try_from(effective).ok()?;
    (effective > 0).then_some(effective as u64)
}

fn quantity_scale(quantity: Quantity, suffix: &str) -> Option<(i32, u128)> {
    let decimal_exponent = match suffix {
        "" => 0,
        "m" => -3,
        "k" if matches!(quantity, Quantity::Memory) => 3,
        "M" if matches!(quantity, Quantity::Memory) => 6,
        "G" if matches!(quantity, Quantity::Memory) => 9,
        "T" if matches!(quantity, Quantity::Memory) => 12,
        "P" if matches!(quantity, Quantity::Memory) => 15,
        "E" if matches!(quantity, Quantity::Memory) => 18,
        "Ki" if matches!(quantity, Quantity::Memory) => return Some((0, 1 << 10)),
        "Mi" if matches!(quantity, Quantity::Memory) => return Some((0, 1 << 20)),
        "Gi" if matches!(quantity, Quantity::Memory) => return Some((0, 1 << 30)),
        "Ti" if matches!(quantity, Quantity::Memory) => return Some((0, 1 << 40)),
        "Pi" if matches!(quantity, Quantity::Memory) => return Some((0, 1 << 50)),
        "Ei" if matches!(quantity, Quantity::Memory) => return Some((0, 1 << 60)),
        _ => suffix.strip_prefix(['e', 'E'])?.parse::<i32>().ok()?,
    };
    let target = match quantity {
        Quantity::Cpu => 3,
        Quantity::Memory => 0,
    };
    Some((decimal_exponent.checked_add(target)?, 1))
}
