use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use autoreview_schema::artifact_config::GoReviewContext;
use autoreview_schema::{
    AgentFinding, AnalysisCoverageIssue, Location, LocationRange, Severity, Side,
};
use serde::{Deserialize, Serialize};

use super::artifact_policy::{read_snapshot_file, snapshot_file_path, Rule};

pub const TOOL: &str = "autoreview-go-project";
const CONFIG: &str = "artifactChecks.goReview or automatic Go build-context selection";

pub(super) const RULES: &[&Rule] = &[
    &rule(
        "go-review-time-instant-structural-comparison",
        "time.instant-equality",
        "Structural comparison in a function that compares time instants",
        "https://pkg.go.dev/time#Time.Equal",
    ),
    &rule(
        "go-review-time-calendar-day-duration",
        "time.calendar-arithmetic",
        "Fixed elapsed duration used to advance by calendar days",
        "https://pkg.go.dev/time#Time.AddDate",
    ),
    &rule(
        "go-review-http-decode-before-status-check",
        "reliability.http-response-lifecycle",
        "JSON decode can hide the rejected HTTP status",
        "https://pkg.go.dev/net/http#Client.Do",
    ),
    &rule(
        "go-review-concurrent-file-overwrite",
        "io.concurrent-writes",
        "Whole-file writes to the same path can run in either order",
        "https://pkg.go.dev/os#WriteFile",
    ),
    &rule(
        "go-review-grpc-client-connection-not-closed",
        "reliability.resource-lifecycle",
        "Locally owned gRPC client connection leaves its function open",
        "https://pkg.go.dev/google.golang.org/grpc#ClientConn.Close",
    ),
    &rule(
        "go-review-redis-pipeline-error-discarded",
        "reliability.result-handling",
        "Redis pipeline failure can be reported as success",
        "https://pkg.go.dev/github.com/redis/go-redis/v9#Pipeline.Exec",
    ),
    &rule(
        "go-review-redis-pipeline-result-read-before-exec",
        "reliability.result-handling",
        "Redis pipeline command result is read before execution",
        "https://pkg.go.dev/github.com/redis/go-redis/v9#Pipeline.Exec",
    ),
    &rule(
        "go-review-aws-s3-paginator-error-discarded",
        "reliability.result-handling",
        "AWS S3 pagination loop drops the next-page error",
        "https://pkg.go.dev/github.com/aws/aws-sdk-go-v2/service/s3#ListObjectsV2Paginator.NextPage",
    ),
    &rule(
        "go-review-stale-error-guard",
        "reliability.result-handling",
        "Guard checks a previously cleared error",
        "https://go.dev/blog/error-handling-and-go",
    ),
    &rule(
        "go-review-zero-error-returned-after-failure",
        "reliability.result-handling",
        "Error variable returned on the failure path is nil",
        "https://go.dev/blog/error-handling-and-go",
    ),
    &rule(
        "go-review-path-error-compared-to-sentinel",
        "reliability.result-handling",
        "Wrapped filesystem error is compared directly to a sentinel",
        "https://pkg.go.dev/errors#Is",
    ),
    &rule(
        "go-review-fixed-width-decode-after-short-read",
        "reliability.io-count",
        "A single read can leave a fixed-width decode buffer incomplete",
        "https://pkg.go.dev/io#ReadFull",
    ),
    &rule(
        "go-review-process-pipe-read-after-wait",
        "reliability.resource-lifecycle",
        "Read uses a command pipe closed by Wait",
        "https://pkg.go.dev/os/exec#Cmd.StdoutPipe",
    ),
    &rule(
        "go-review-process-wait-before-pipe-drain",
        "reliability.resource-lifecycle",
        "Wait can close a command pipe before a worker drains it",
        "https://pkg.go.dev/os/exec#Cmd.StdoutPipe",
    ),
    &rule(
        "go-review-http-response-write-after-handler-return",
        "reliability.http-response-lifecycle",
        "A response writer can outlive its HTTP handler",
        "https://pkg.go.dev/net/http#ResponseWriter",
    ),
    &rule(
        "go-review-deferred-cleanup-overwrites-error",
        "reliability.result-handling",
        "Deferred cleanup can overwrite a returned failure",
        "https://go.dev/ref/spec#Defer_statements",
    ),
    &rule(
        "go-review-deferred-finalization-error-discarded",
        "reliability.result-handling",
        "Deferred output finalization error is discarded",
        "https://pkg.go.dev/compress/gzip#Writer.Close",
    ),
    &rule(
        "go-review-owned-file-not-closed",
        "reliability.resource-lifecycle",
        "Owned file leaves its function without cleanup",
        "https://pkg.go.dev/os#File.Close",
    ),
    &rule(
        "go-review-file-name-before-open-check",
        "reliability.result-handling",
        "File.Name uses a possibly nil open result",
        "https://pkg.go.dev/os#Open",
    ),
    &rule(
        "go-review-signal-notification-not-stopped",
        "reliability.resource-lifecycle",
        "Signal registration outlives its local channel owner",
        "https://pkg.go.dev/os/signal#Stop",
    ),
    &rule(
        "go-review-signal-context-stop-discarded",
        "reliability.resource-lifecycle",
        "Stop function from signal.NotifyContext is discarded",
        "https://pkg.go.dev/os/signal#NotifyContext",
    ),
    &rule(
        "go-review-local-waitgroup-negative-count",
        "concurrency.task-lifecycle",
        "Local WaitGroup counter becomes negative",
        "https://pkg.go.dev/sync#WaitGroup.Add",
    ),
    &rule(
        "go-review-local-waitgroup-blocked",
        "concurrency.task-lifecycle",
        "Local WaitGroup has no worker to decrement its counter",
        "https://pkg.go.dev/sync#WaitGroup.Wait",
    ),
    &rule(
        "go-review-waitgroup-go-extra-done",
        "concurrency.task-lifecycle",
        "WaitGroup.Go callback decrements the same group",
        "https://pkg.go.dev/sync#WaitGroup.Go",
    ),
    &rule(
        "go-review-local-channel-range-without-close",
        "concurrency.channel-lifecycle",
        "Channel range waits on a private channel with no closer",
        "https://go.dev/ref/spec#For_range",
    ),
    &rule(
        "go-review-file-used-after-close",
        "reliability.resource-lifecycle",
        "I/O uses an already closed file",
        "https://pkg.go.dev/os#File.Close",
    ),
    &rule(
        "go-review-errgroup-context-after-wait",
        "reliability.cancellation",
        "Operation uses the canceled context of a completed errgroup",
        "https://pkg.go.dev/golang.org/x/sync/errgroup#WithContext",
    ),
    &rule(
        "go-review-errgroup-limit-changed-with-active-worker",
        "concurrency.task-lifecycle",
        "Errgroup limit changes while a worker is active",
        "https://pkg.go.dev/golang.org/x/sync/errgroup#Group.SetLimit",
    ),
    &Rule {
        category: "performance",
        ..rule(
            "go-review-split-only-to-count",
            "performance.unnecessary-allocation",
            "Split materializes parts used only for their count",
            "https://pkg.go.dev/strings#Count",
        )
    },
    &rule(
        "go-review-copy-into-zero-length-slice",
        "correctness.slice-length",
        "Copy destination has capacity and length zero",
        "https://go.dev/ref/spec#Appending_and_copying_slices",
    ),
    &rule(
        "go-review-goroutine-send-without-receiver",
        "concurrency.channel-lifecycle",
        "Goroutine sends on a channel without a receiver",
        "https://go.dev/blog/pipelines#stopping-short",
    ),
    &rule(
        "go-review-local-mutex-locked-twice",
        "concurrency.lock-lifecycle",
        "Local mutex is locked twice",
        "https://pkg.go.dev/sync#Mutex.Lock",
    ),
    &rule(
        "go-review-local-mutex-unlocked-without-lock",
        "concurrency.lock-lifecycle",
        "Local mutex is unlocked without a matching lock",
        "https://pkg.go.dev/sync#Mutex.Unlock",
    ),
    &rule(
        "go-review-mutex-channel-deadlock",
        "concurrency.lock-lifecycle",
        "Channel receive waits for a worker blocked on the receiver's mutex",
        "https://pkg.go.dev/sync#Mutex.Lock",
    ),
    &rule(
        "go-review-send-on-closed-channel",
        "concurrency.channel-lifecycle",
        "Send uses a closed channel",
        "https://go.dev/ref/spec#Send_statements",
    ),
    &rule(
        "go-review-channel-closed-twice",
        "concurrency.channel-lifecycle",
        "Channel is closed twice",
        "https://go.dev/ref/spec#Close",
    ),
    &rule(
        "go-review-closed-channel-receive-spin",
        "concurrency.channel-lifecycle",
        "Receive loop spins on a closed channel",
        "https://go.dev/ref/spec#Receive_operator",
    ),
    &rule(
        "go-review-nil-channel-operation",
        "concurrency.channel-lifecycle",
        "Channel operation uses a nil channel",
        "https://go.dev/ref/spec#Channel_types",
    ),
    &rule(
        "go-review-interface-assertion-always-fails",
        "correctness.interface-values",
        "Known interface value cannot satisfy the type assertion",
        "https://go.dev/ref/spec#Type_assertions",
    ),
    &rule(
        "go-review-interface-comparison-panics",
        "correctness.interface-values",
        "Comparison uses non-comparable interface values",
        "https://go.dev/ref/spec#Comparison_operators",
    ),
    &rule(
        "go-project-package-load",
        "build.go-packages",
        "Go package cannot load its inputs",
        "https://pkg.go.dev/cmd/go#hdr-List_packages_or_modules",
    ),
    &rule(
        "go-project-compile",
        "build.go-packages",
        "Affected Go package fails to type-check",
        "https://pkg.go.dev/cmd/go#hdr-Report_likely_mistakes_in_packages",
    ),
    &rule(
        "go-project-required-package-missing",
        "build.go-packages",
        "Required Go package disappeared from a build context",
        "https://pkg.go.dev/cmd/go#hdr-Build_constraints",
    ),
    &rule(
        "go-review-scanner-error-unobserved",
        "reliability.result-handling",
        "Scanner error is unobserved",
        "https://pkg.go.dev/bufio#Scanner.Err",
    ),
    &rule(
        "go-review-retry-context-canceled",
        "reliability.retries",
        "Retry reuses a canceled context",
        "https://pkg.go.dev/context#WithCancel",
    ),
    &rule(
        "go-review-http-late-header",
        "protocol.response-lifecycle",
        "HTTP header is set after commitment",
        "https://pkg.go.dev/net/http#ResponseWriter",
    ),
    &rule(
        "go-review-http-duplicate-status",
        "protocol.response-lifecycle",
        "HTTP status is written after commitment",
        "https://pkg.go.dev/net/http#ResponseWriter",
    ),
    &rule(
        "go-review-buffered-writer-unflushed",
        "reliability.resource-lifecycle",
        "Buffered writer may leave data unwritten",
        "https://pkg.go.dev/bufio#Writer.Flush",
    ),
    &rule(
        "go-review-csv-writer-error-unobserved",
        "reliability.result-handling",
        "CSV writer error is unobserved",
        "https://pkg.go.dev/encoding/csv#Writer.Error",
    ),
    &rule(
        "go-review-sql-row-unscanned",
        "reliability.result-handling",
        "SQL row is discarded without scanning",
        "https://pkg.go.dev/database/sql#Row.Scan",
    ),
    &rule(
        "go-review-deferred-rollback-before-begin-check",
        "persistence.transaction-boundaries",
        "Rollback is deferred before checking the transaction error",
        "https://go.dev/doc/database/execute-transactions",
    ),
    &rule(
        "go-review-sql-commit-error-unobserved",
        "persistence.transaction-boundaries",
        "Transaction commit error is unobserved",
        "https://pkg.go.dev/database/sql#Tx.Commit",
    ),
    &rule(
        "go-review-sql-transaction-unfinished",
        "persistence.transaction-boundaries",
        "Transaction leaves its owner before completion",
        "https://go.dev/doc/database/execute-transactions",
    ),
    &rule(
        "go-review-sql-transaction-used-after-completion",
        "persistence.transaction-boundaries",
        "Transaction is used after completion",
        "https://pkg.go.dev/database/sql#ErrTxDone",
    ),
    &rule(
        "go-review-sql-commit-on-operation-failure",
        "persistence.transaction-boundaries",
        "Transaction attempts to commit on a failed operation's return path",
        "https://go.dev/doc/database/execute-transactions",
    ),
    &rule(
        "go-review-process-run-with-pipe",
        "reliability.resource-lifecycle",
        "Command uses Run with a pipe",
        "https://pkg.go.dev/os/exec#Cmd.StdoutPipe",
    ),
    &rule(
        "go-review-process-not-waited",
        "reliability.resource-lifecycle",
        "Started command is not waited for",
        "https://pkg.go.dev/os/exec#Cmd.Start",
    ),
    &rule(
        "go-review-context-nil-done-receive",
        "reliability.cancellation",
        "Receive waits on a nil Done channel",
        "https://pkg.go.dev/context#WithoutCancel",
    ),
];

const fn rule(
    id: &'static str,
    subcategory: &'static str,
    title: &'static str,
    reference: &'static str,
) -> Rule {
    Rule {
        id,
        category: "correctness",
        subcategory,
        tool: TOOL,
        title,
        reference,
        enabled_by: CONFIG,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Request<'a> {
    version: u32,
    base: &'a Path,
    head: &'a Path,
    go_binary: &'a Path,
    changes: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<&'a GoReviewContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery: Option<&'a Discovery>,
}

#[derive(Serialize)]
pub struct Discovery {
    pub base: Vec<String>,
    pub head: Vec<String>,
}

impl Discovery {
    pub fn applies_to(&self, changes: &[String]) -> bool {
        self.base.iter().chain(&self.head).any(|manifest| {
            if manifest.rsplit('/').next() == Some("go.work") {
                return changes.iter().any(|path| {
                    path == manifest || path.strip_suffix(".sum") == Some(manifest.as_str())
                });
            }
            let Some((directory, _)) = manifest.rsplit_once('/') else {
                return !changes.is_empty();
            };
            changes.iter().any(|path| {
                path.strip_prefix(directory)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
        })
    }
}

#[derive(Deserialize)]
struct Response {
    version: u32,
    findings: Vec<GoDiagnostic>,
    coverage: Vec<Coverage>,
}

#[derive(Deserialize)]
struct GoDiagnostic {
    context: Option<String>,
    rule: String,
    message: String,
    location: GoLocation,
    #[serde(default)]
    related: Vec<GoLocation>,
    #[serde(default)]
    causes: Vec<String>,
}

#[derive(Deserialize)]
struct GoLocation {
    path: String,
    line: u32,
    column: Option<u32>,
    message: Option<String>,
    side: Option<Side>,
}

impl GoLocation {
    fn location(self, base: &Path, head: &Path) -> Option<Location> {
        let side = self.side.unwrap_or(Side::New);
        let root = if side == Side::New { head } else { base };
        let file = read_snapshot_file(root, Path::new(&self.path))?;
        let source = file.lines().nth(self.line.checked_sub(1)? as usize)?;
        Some(Location {
            path: self.path,
            range: LocationRange {
                start_line: self.line,
                start_col: self.column,
                ..Default::default()
            },
            snippet: self.message.unwrap_or_else(|| source.trim().into()),
            side,
        })
    }
}

#[derive(Deserialize)]
struct Coverage {
    context: Option<String>,
    side: String,
    reason: String,
    detail: String,
}

#[derive(Default)]
pub struct Comparison {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

type FindingEntries = BTreeMap<
    (Option<String>, String, u32, Option<u32>, String),
    (AgentFinding, Vec<String>),
>;

pub fn compare(
    base: &Path,
    head: &Path,
    changes: &[String],
    contexts: &[GoReviewContext],
    discovery: Option<&Discovery>,
) -> Comparison {
    let mut result = Comparison::default();
    if (contexts.is_empty() && discovery.is_none()) || changes.is_empty() {
        return result;
    }
    let (Some(tool), Some(go_binary)) = (
        absolute_env("AUTOREVIEW_GO_REVIEW_TOOL"),
        absolute_env("AUTOREVIEW_GO_BINARY"),
    ) else {
        result.coverage.push(coverage(
            "tool_unavailable",
            "Go review requires absolute AUTOREVIEW_GO_REVIEW_TOOL and AUTOREVIEW_GO_BINARY paths."
                .into(),
        ));
        return result;
    };
    let mut entries = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for context in contexts.iter().map(Some).chain(discovery.map(|_| None)) {
        let context_name = context.map_or("automatic selection", |context| context.name.as_str());
        if !seen.insert(context_name) {
            result.coverage.push(coverage(
                "invalid_context",
                format!(
                    "Go build context '{}' appears more than once.",
                    context_name
                ),
            ));
            continue;
        }
        let request = Request {
            version: 1,
            base,
            head,
            go_binary: &go_binary,
            changes,
            context,
            discovery: if context.is_none() { discovery } else { None },
        };
        let Some(response) = run(&tool, &request) else {
            result.coverage.push(coverage(
                "tool_failed",
                format!(
                    "Go review tool did not return complete evidence for '{}'.",
                    context_name
                ),
            ));
            continue;
        };
        collect_response(response, &request, context_name, &mut result, &mut entries);
    }
    for (mut finding, names) in entries.into_values() {
        finding
            .meta
            .get_or_insert_with(Default::default)
            .insert("goBuildContexts".into(), serde_json::json!(names));
        result.findings.push(finding);
    }
    result
}

fn collect_response(
    response: Response,
    request: &Request<'_>,
    context_name: &str,
    result: &mut Comparison,
    entries: &mut FindingEntries,
) {
    result
        .coverage
        .extend(response.coverage.into_iter().map(|issue| {
            coverage(
                &issue.reason,
                format!(
                    "Go build context '{}' ({}): {}",
                    issue.context.as_deref().unwrap_or(context_name),
                    issue.side,
                    issue.detail
                ),
            )
        }));
    let changes = request.changes.iter().map(String::as_str).collect();
    for mut diagnostic in response.findings {
        let name = diagnostic.context.take().unwrap_or_else(|| context_name.to_owned());
        let Some(finding) = convert(diagnostic, request.base, request.head, &changes) else {
            result.coverage.push(coverage(
                "tool_output_invalid",
                format!(
                    "Go review returned an unverified diagnostic location or cause for '{}'.",
                    name
                ),
            ));
            continue;
        };
        let key = (
            finding.source.rule_id.clone(),
            finding.location.path.clone(),
            finding.location.range.start_line,
            finding.location.range.start_col,
            finding.message.clone(),
        );
        match entries.entry(key) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert((finding, vec![name]));
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let (entry, names) = slot.get_mut();
                if !names.contains(&name) {
                    names.push(name);
                }
                let related = entry.related_locations.get_or_insert_with(Vec::new);
                for evidence in finding.related_locations.into_iter().flatten() {
                    if !related.iter().any(|existing| {
                        existing.path == evidence.path
                            && existing.range.start_line == evidence.range.start_line
                            && existing.side == evidence.side
                    }) {
                        related.push(evidence);
                    }
                }
            }
        }
    }
}

fn absolute_env(name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os(name)?);
    path.is_absolute().then_some(path)
}

fn run(tool: &Path, request: &Request<'_>) -> Option<Response> {
    let input = serde_json::to_vec(request).ok()?;
    let output = super::process::run_bounded(
        Command::new(tool).arg("project"),
        input,
        Duration::from_secs(300),
        1024 * 1024,
    )?;
    let response: Response = serde_json::from_slice(&output).ok()?;
    (response.version == request.version).then_some(response)
}

fn diagnostic_finding(rule_id: &str, at: &Location, message: String) -> Option<AgentFinding> {
    if let Some(mut finding) = super::framework_checks::go_transaction_write_finding(rule_id, at) {
        finding.source.tool = TOOL.into();
        finding.confidence = 1.0;
        finding.message = message;
        return Some(finding);
    }
    let selected = RULES.iter().find(|rule| rule.id == rule_id);
    let dynamic;
    let selected = if let Some(selected) = selected {
        *selected
    } else {
        let analyzer = rule_id.strip_prefix("go-vet-")?;
        if analyzer.is_empty()
            || !analyzer
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return None;
        }
        dynamic = Rule {
            id: "go-vet",
            category: "correctness",
            subcategory: "build.go-vet",
            tool: TOOL,
            title: "Go vet found a problem in an affected package",
            reference: "https://pkg.go.dev/cmd/vet",
            enabled_by: CONFIG,
        };
        &dynamic
    };
    Some(selected.finding(&at.path, at.range, &at.snippet, message))
}

fn convert(
    diagnostic: GoDiagnostic,
    base: &Path,
    head: &Path,
    changes: &BTreeSet<&str>,
) -> Option<AgentFinding> {
    let at = diagnostic.location.location(base, head)?;
    let mut finding = diagnostic_finding(&diagnostic.rule, &at, diagnostic.message)?;
    if matches!(
        diagnostic.rule.as_str(),
        "go-project-package-load" | "go-project-compile"
    ) {
        finding.severity = Severity::High;
    }
    finding.source.rule_id = Some(diagnostic.rule);
    finding.location.side = at.side;
    let mut related: Vec<_> = diagnostic
        .related
        .into_iter()
        .filter_map(|location| location.location(base, head))
        .collect();
    let mut has_cause = false;
    for path in diagnostic.causes {
        if !changes.contains(path.as_str()) {
            continue;
        }
        has_cause = true;
        if path == at.path || related.iter().any(|location| location.path == path) {
            continue;
        }
        let side = if snapshot_file_path(head, Path::new(&path)).is_some() {
            Side::New
        } else {
            Side::Old
        };
        let root = if matches!(side, Side::New) {
            head
        } else {
            base
        };
        if snapshot_file_path(root, Path::new(&path)).is_some() {
            related.push(Location {
                path,
                range: LocationRange {
                    start_line: 1,
                    ..Default::default()
                },
                snippet: "This changed input affects the selected Go package.".into(),
                side,
            });
        }
    }
    if !has_cause {
        return None;
    }
    finding.related_locations = (!related.is_empty()).then_some(related);
    Some(finding)
}

fn coverage(reason: &str, detail: String) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: "analyzer".into(),
        path: None,
        line: None,
        rule: None,
        detail,
    }
}
