use std::path::Path;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use autoreview_test_support::init_repo_with_diff;
use serde_json::Value;

const CONFIG: &str = "artifactChecks:\n  goReview:\n    - name: linux-amd64\n      goos: linux\n      goarch: amd64\n";
const MODULE: &str = "module example.test/go-review\n\ngo 1.22\n";

fn diff_report(repo: &Path, tool: Option<&str>, go: Option<&str>) -> Value {
    diff_report_with_args(repo, tool, go, &[])
}

fn diff_report_with_args(
    repo: &Path,
    tool: Option<&str>,
    go: Option<&str>,
    args: &[&str],
) -> Value {
    let report = repo.join("report.json");
    let mut command = Command::cargo_bin("autoreview").unwrap();
    command
        .current_dir(repo)
        .env_remove("AUTOREVIEW_GO_REVIEW_TOOL")
        .env_remove("AUTOREVIEW_GO_BINARY");
    if let Some(tool) = tool {
        command.env("AUTOREVIEW_GO_REVIEW_TOOL", tool);
    }
    if let Some(go) = go {
        command.env("AUTOREVIEW_GO_BINARY", go);
    }
    command
        .args([
            "diff",
            "--base",
            "main~1",
            "--head",
            "main",
            "--static-only",
            "--changed-lines",
            "--report-json",
        ])
        .arg(&report)
        .args(args)
        .assert()
        .success();
    serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap()
}

fn trusted_tools() -> Option<(String, String)> {
    let tool = std::env::var("AUTOREVIEW_TEST_GO_REVIEW_TOOL");
    let go = std::env::var("AUTOREVIEW_TEST_GO_BINARY");
    if let (Ok(tool), Ok(go)) = (tool, go) {
        Some((tool, go))
    } else {
        eprintln!("skipping: configured Go review tool and Go toolchain are required");
        None
    }
}

#[test]
fn go_review_automatically_reports_split_count_as_performance() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let repo = init_repo_with_diff(
        &[("go.mod", MODULE), ("app.go", "package app\n")],
        &[("app.go", "package app\nimport text \"strings\"\nfunc Count(s string) int { return len(text.Split(s, \",\")) }\nfunc Runes(s string) int { return len(text.Split(s, \"\")) }\n")],
        "Count split parts",
    );
    let report = diff_report_with_args(
        repo.path(),
        Some(&tool),
        Some(&go),
        &["--aspects", "performance"],
    );
    let matches: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["source"]["ruleId"] == "go-review-split-only-to-count")
        .collect();
    assert_eq!(matches.len(), 1, "{report}");
    assert_eq!(matches[0]["category"], "performance");
    assert_eq!(matches[0]["location"]["range"]["startLine"], 3);
    assert_eq!(
        matches[0]["meta"]["goBuildContexts"][0],
        "auto:linux-amd64:."
    );
}

#[test]
fn go_review_automatically_follows_workspace_and_standalone_module_consumers() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let app =
        format!("{MODULE}\nrequire example.test/dep v0.0.0\nreplace example.test/dep => ../dep\n");
    let caller =
        "package app\nimport \"example.test/dep\"\nfunc Code() int { return dep.Code() }\n";
    let repo = init_repo_with_diff(
        &[
            ("go.work", "go 1.22\nuse (\n ./app\n ./dep\n)\n"),
            ("app/go.mod", MODULE),
            ("app/caller.go", caller),
            ("dep/go.mod", "module example.test/dep\n\ngo 1.22\n"),
            ("dep/code.go", "package dep\nfunc Code() int { return 1 }\n"),
            (
                "separate/go.mod",
                &app.replace("example.test/go-review", "example.test/standalone"),
            ),
            ("separate/caller.go", caller),
        ],
        &[(
            "dep/code.go",
            "package dep\nfunc Code() string { return \"new\" }\n",
        )],
        "Change a dependency used from within and outside the workspace",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    for (file, module) in [("app/caller.go", "app"), ("separate/caller.go", "separate")] {
        let finding = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| {
                finding["source"]["ruleId"] == "go-project-compile"
                    && finding["location"]["path"] == file
            })
            .unwrap_or_else(|| panic!("{report}"));
        assert_eq!(
            finding["meta"]["goBuildContexts"][0],
            format!("auto:linux-amd64:{module}")
        );
        assert_eq!(finding["relatedLocations"][0]["path"], "dep/code.go");
    }
}

#[test]
fn go_review_automatically_compares_a_workspace_membership_change() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let module =
        format!("{MODULE}\nrequire example.test/dep v0.0.0\nreplace example.test/dep => ../one\n");
    let repo = init_repo_with_diff(
        &[
            ("go.work", "go 1.22\nuse ./two\n"),
            ("app/go.mod", &module),
            (
                "app/caller.go",
                "package app\nimport \"example.test/dep\"\nfunc Code() int { return dep.Code() }\n",
            ),
            ("one/go.mod", "module example.test/dep\n\ngo 1.22\n"),
            ("one/api.go", "package dep\nfunc Code() int { return 1 }\n"),
            ("two/go.mod", "module example.test/dep\n\ngo 1.22\n"),
            (
                "two/api.go",
                "package dep\nfunc Code() string { return \"new\" }\n",
            ),
        ],
        &[(
            "go.work",
            "go 1.22\nuse ./app\nreplace example.test/dep => ./two\n",
        )],
        "Add the standalone application to the workspace",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| {
            finding["source"]["ruleId"] == "go-project-compile"
                && finding["location"]["path"] == "app/caller.go"
        })
        .unwrap_or_else(|| panic!("{report}"));
    assert_eq!(finding["relatedLocations"][0]["path"], "go.work");
    assert!(
        report["analysisCoverage"]
            .as_array()
            .unwrap()
            .iter()
            .all(|issue| {
                issue["analyzer"] != "autoreview-go-project"
                    || !issue["detail"].as_str().unwrap().contains("(base)")
            }),
        "{report}"
    );
}

#[test]
fn go_review_reports_workspace_ambiguity_until_a_context_is_configured() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let repo = init_repo_with_diff(
        &[
            ("go.work", "go 1.22\nuse ./app\n"),
            ("app/go.work", "go 1.22\nuse .\n"),
            ("app/go.mod", MODULE),
            ("app/app.go", "package app\n"),
        ],
        &[("app/app.go", "package app\nimport \"strings\"\nfunc Count(s string) int { return len(strings.Split(s, \",\")) }\n")],
        "Change an application claimed by two workspaces",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    assert!(
        report["analysisCoverage"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| {
                issue["analyzer"] == "autoreview-go-project"
                    && issue["reason"] == "workspace_unresolved"
            }),
        "{report}"
    );
    assert!(
        !report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| { finding["source"]["tool"] == "autoreview-go-project" }),
        "{report}"
    );

    std::fs::create_dir_all(repo.path().join(".autoreview")).unwrap();
    std::fs::write(repo.path().join(".autoreview/config.yaml"),
        "artifactChecks:\n  goReview:\n    - name: explicit\n      module: app\n      workspace: go.work\n      goos: linux\n      goarch: amd64\n",
    ).unwrap();
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["source"]["ruleId"] == "go-review-split-only-to-count")
        .unwrap_or_else(|| panic!("{report}"));
    assert_eq!(finding["meta"]["goBuildContexts"][0], "explicit");
    assert!(
        report["analysisCoverage"]
            .as_array()
            .into_iter()
            .flatten()
            .all(|issue| { issue["analyzer"] != "autoreview-go-project" }),
        "{report}"
    );
}

#[test]
fn go_review_automatically_checks_an_embedded_input() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let repo = init_repo_with_diff(
        &[
            ("service/go.mod", MODULE),
            ("service/asset.txt", "old\n"),
            (
                "service/main.go",
                "package app\nimport _ \"embed\"\n//go:embed asset.txt\nvar Asset string\n",
            ),
        ],
        &[("service/asset.txt", "new\n")],
        "Change an embedded asset",
    );
    let git = |args: &[&str]| {
        let status = StdCommand::new("git")
            .current_dir(repo.path())
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    };
    git(&["rm", "service/asset.txt"]);
    git(&["commit", "--amend", "--no-edit"]);
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| {
            finding["source"]["ruleId"] == "go-project-package-load"
                && finding["location"]["path"] == "service/main.go"
        })
        .unwrap_or_else(|| panic!("{report}"));
    assert_eq!(finding["relatedLocations"][0]["path"], "service/asset.txt");
    assert_eq!(
        finding["meta"]["goBuildContexts"][0],
        "auto:linux-amd64:service"
    );
}

#[test]
fn go_review_ignores_changes_outside_tracked_go_projects() {
    let repo = init_repo_with_diff(
        &[
            ("go.work", "go 1.22\nuse ./go/app\n"),
            ("go/app/go.mod", MODULE),
            ("go/app/app.go", "package app\n"),
            ("docs/readme.md", "before\n"),
        ],
        &[("docs/readme.md", "after\n")],
        "Change documentation outside the Go module",
    );
    let report = diff_report(repo.path(), None, None);
    assert!(
        report["analysisCoverage"]
            .as_array()
            .into_iter()
            .flatten()
            .all(|issue| { issue["analyzer"] != "autoreview-go-project" }),
        "{report}"
    );
}

#[test]
fn go_review_ci_reports_commit_bound_benchmark_result() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let repo = autoreview_test_support::init_repo(&[
        ("go.mod", MODULE),
        (".autoreview/spec.md", "# Storage\n## Acceptance Criteria\n- [AC-1] Store stays within the declared allocation budget\n"),
        (".autoreview/plan.md", "# Plan\n## Tasks\n- Run the storage benchmark [AC-1]\n"),
        (".autoreview/spec-evidence.yaml", "bindings:\n  - criterion: AC-1\n    check: {kind: ci, id: go-benchmark}\n"),
        ("store_test.go", "package app\nimport \"testing\"\nvar retained []byte\nfunc BenchmarkStore(b *testing.B) { for i := 0; i < b.N; i++ { retained = make([]byte, 64) } }\n"),
    ]);
    let head = StdCommand::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(head.status.success());
    let commit = std::str::from_utf8(&head.stdout).unwrap().trim();
    let evidence_dir = tempfile::tempdir().unwrap();
    let evidence_path = evidence_dir.path().join("go-ci.json");
    for (benchmark, budget, status, verdict) in [
        ("BenchmarkStore", "0", "failed", "not-satisfied"),
        ("BenchmarkStore", "1", "passed", "satisfied"),
        ("BenchmarkMissing", "1", "not-run", "unverified"),
    ] {
        let output = StdCommand::new(&tool)
            .current_dir(repo.path())
            .args([
                "ci",
                "-commit",
                commit,
                "-go",
                &go,
                "-checks",
                "benchmark",
                "-benchmark",
                benchmark,
                "-max-allocs",
                budget,
            ])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(i32::from(status != "passed")),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let evidence: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(evidence["commit"], commit);
        assert_eq!(evidence["checks"][0]["id"], "go-benchmark");
        assert_eq!(evidence["checks"][0]["status"], status);
        std::fs::write(&evidence_path, &output.stdout).unwrap();
        let review = Command::cargo_bin("autoreview")
            .unwrap()
            .current_dir(repo.path())
            .args(["spec", "review", "--json", "--head", commit, "--ci-results"])
            .arg(&evidence_path)
            .output()
            .unwrap();
        assert_eq!(
            review.status.success(),
            status == "passed",
            "{}\n{}",
            String::from_utf8_lossy(&review.stdout),
            String::from_utf8_lossy(&review.stderr)
        );
        let report: Value = serde_json::from_slice(&review.stdout).unwrap();
        assert_eq!(report["evidence"]["criteria"][0]["verdict"], verdict);
    }
}

#[test]
fn go_review_reports_file_and_worker_lifecycle_evidence() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let config = CONFIG;
    let module =
        "module example.test/go-review\n\ngo 1.26.0\n\nrequire golang.org/x/sync v0.24.0\n";
    let sums = include_str!("../../../tools/go-review-checks/testdata/errgroup/go.sum");
    let after = r#"package app
import ("context"; "database/sql"; "os"; "os/signal"; "sync"; "golang.org/x/sync/errgroup")
func query(parent context.Context, db *sql.DB) error {
  group, child := errgroup.WithContext(parent)
  if err := group.Wait(); err != nil { return err }
  _, err := db.ExecContext(child, "select 1")
  return err
}
func read(file *os.File, buffer []byte) error {
  if err := file.Close(); err != nil { return err }
  _, err := file.Read(buffer)
  return err
}
func drain() {
  channel := make(chan int, 1)
  channel <- 1
  for range channel {}
}
func wait() {
  var group sync.WaitGroup
  group.Add(1)
  group.Wait()
}
func signals() {
  events := make(chan os.Signal, 1)
  signal.Notify(events, os.Interrupt)
}
func extraDone() {
  var group sync.WaitGroup
  group.Go(func() {
    defer group.Done()
  })
  group.Wait()
}
func failedTryRead() {
  var group sync.RWMutex
  group.Lock()
  if !group.TryRLock() {
    group.RUnlock()
  }
  group.Unlock()
}
func copyIntoEmptySlice() []byte {
  destination := make([]byte, 0, 3)
  copy(destination, "abc")
  return destination
}
func capturedWorker() {
  results := make(chan int)
  go func() { results <- 1 }()
}
func changeActiveLimit() error {
  var group errgroup.Group
  group.SetLimit(1)
  gate := make(chan struct{})
  group.Go(func() error { <-gate; return nil })
  group.SetLimit(2)
  close(gate)
  return group.Wait()
}
"#;
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", config),
            ("go.mod", module),
            ("go.sum", sums),
            ("app.go", "package app\n"),
        ],
        &[("app.go", after)],
        "Introduce lifecycle problems",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let findings = report["findings"].as_array().unwrap();
    for (rule, line, related) in [
        ("go-review-errgroup-context-after-wait", 6, 5),
        ("go-review-file-used-after-close", 11, 10),
        ("go-review-local-channel-range-without-close", 17, 15),
        ("go-review-local-waitgroup-blocked", 22, 21),
        ("go-review-signal-notification-not-stopped", 26, 25),
        ("go-review-waitgroup-go-extra-done", 31, 30),
        ("go-review-local-mutex-unlocked-without-lock", 39, 37),
        ("go-review-copy-into-zero-length-slice", 45, 44),
        ("go-review-goroutine-send-without-receiver", 50, 49),
        (
            "go-review-errgroup-limit-changed-with-active-worker",
            57,
            56,
        ),
    ] {
        let finding = findings
            .iter()
            .find(|finding| finding["source"]["ruleId"] == rule)
            .unwrap_or_else(|| panic!("Missing {rule}: {report}"));
        assert_eq!(finding["location"]["range"]["startLine"], line);
        assert_eq!(
            finding["relatedLocations"][0]["range"]["startLine"],
            related
        );
    }
}

#[test]
fn go_review_reports_an_unchanged_consumer_for_a_module_only_diff() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let before =
        format!("{MODULE}\nrequire example.test/dep v0.0.0\nreplace example.test/dep => ./one\n");
    let after = before.replace("./one", "./two");
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            ("go.mod", &before),
            ("one/go.mod", "module example.test/dep\n\ngo 1.22\n"),
            ("two/go.mod", "module example.test/dep\n\ngo 1.22\n"),
            ("one/api.go", "package dep\nfunc Code() int { return 1 }\n"),
            (
                "two/api.go",
                "package dep\nfunc Code() string { return \"new\" }\n",
            ),
            (
                "app/caller.go",
                "package app\nimport \"example.test/dep\"\nfunc Code() int { return dep.Code() }\n",
            ),
        ],
        &[("go.mod", &after)],
        "Change local module version",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| {
            item["source"]["ruleId"] == "go-project-compile"
                && item["location"]["path"] == "app/caller.go"
        })
        .unwrap_or_else(|| panic!("{report}"));
    assert_eq!(finding["meta"]["goBuildContexts"][0], "linux-amd64");
    assert_eq!(finding["relatedLocations"][0]["path"], "go.mod");
    assert_eq!(finding["relatedLocations"][0]["range"]["startLine"], 6);
    assert!(report["analysisCoverage"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| {
            issue["analyzer"] == "autoreview-go-project" && issue["reason"] == "vet_incomplete"
        }));
}

#[test]
fn go_review_reports_custom_and_standard_vet_checks() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let clean = "package app\n";
    let problems = r#"package app
import ("bufio"; "fmt"; "io"; "net/http"; "sync")
func Run(in io.Reader, w http.ResponseWriter) {
    scanner := bufio.NewScanner(in)
    for scanner.Scan() { _ = scanner.Text() }
}
func Header(w http.ResponseWriter) {
    w.WriteHeader(http.StatusOK)
    w.Header().Set("X-Mode", "summary")
}
func Format() { fmt.Printf("%d", "bad") }
func Channel() {
    queue := make(chan int)
    close(queue)
    queue <- 1
}
func Mutex() {
    var m sync.Mutex
    m.Lock()
    m.Lock()
}
func emit(queue chan<- int) { queue <- 1 }
func Worker() {
    queue := make(chan int)
    go emit(queue)
}
"#;
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            ("go.mod", MODULE),
            ("app.go", clean),
        ],
        &[("app.go", problems)],
        "Introduce typed Go defects",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let findings = report["findings"].as_array().unwrap();
    for (rule, line, related) in [
        ("go-review-scanner-error-unobserved", 5, Some(4)),
        ("go-review-http-late-header", 9, Some(8)),
        ("go-vet-printf", 11, None),
        ("go-review-send-on-closed-channel", 15, Some(14)),
        ("go-review-local-mutex-locked-twice", 20, Some(19)),
        ("go-review-goroutine-send-without-receiver", 25, Some(24)),
    ] {
        let finding = findings
            .iter()
            .find(|item| item["source"]["ruleId"] == rule)
            .unwrap_or_else(|| panic!("missing {rule}: {report}"));
        assert_eq!(finding["location"]["range"]["startLine"], line);
        if let Some(related) = related {
            assert_eq!(
                finding["relatedLocations"][0]["range"]["startLine"],
                related
            );
        }
    }
}

#[test]
fn go_review_automatically_marks_missing_tools_as_incomplete() {
    let repo = init_repo_with_diff(
        &[("go.mod", MODULE), ("app.go", "package app\n")],
        &[("app.go", "package app\nfunc Main() {}\n")],
        "Add Go source",
    );
    let report = diff_report(repo.path(), None, None);
    assert!(report["analysisCoverage"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| {
            issue["analyzer"] == "autoreview-go-project" && issue["reason"] == "tool_unavailable"
        }));
}

#[test]
fn go_review_linter_profile_passes_through_configured_lint_findings() {
    let available = StdCommand::new("golangci-lint")
        .arg("version")
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("version 2.15.0")
        });
    if !available {
        eprintln!("skipping: the pinned golangci-lint v2.15.0 is required");
        return;
    }
    let profile = include_str!("../../../packaging/examples/go-review.golangci.yml");
    let source = r#"package app
import ("errors"; "os")
func Cleanup(path string) { _ = os.Remove(path) }
func WrongReturn(start, work func() error) error {
    earlier := start()
    if earlier != nil { return earlier }
    if current := work(); current != nil { return earlier }
    return nil
}
func ReversedChain(err error) bool { return errors.Is(os.ErrNotExist, err) }
"#;
    let repo = init_repo_with_diff(
        &[
            ("go.mod", MODULE),
            (".golangci.yml", profile),
            ("app.go", "package app\n"),
        ],
        &[("app.go", source)],
        "Add file operation and error-chain mistakes",
    );
    let report = diff_report(repo.path(), None, None);
    for (rule, line) in [("errcheck", 3), ("nilnesserr", 7), ("staticcheck", 10)] {
        assert!(
            report["findings"].as_array().unwrap().iter().any(|item| {
                item["source"]["tool"] == "golangci-lint"
                    && item["source"]["ruleId"] == rule
                    && item["location"]["range"]["startLine"] == line
                    && (rule != "staticcheck"
                        || item["message"]
                            .as_str()
                            .is_some_and(|message| message.contains("SA1032")))
            }),
            "Missing {rule} on line {line}: {report}"
        );
    }
}

#[test]
fn go_review_reports_a_deleted_required_package_on_the_old_side() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let config = format!("{CONFIG}      requiredPackages: [example.test/go-review/worker]\n");
    let repo = autoreview_test_support::init_repo(&[
        (".autoreview/config.yaml", &config),
        ("go.mod", MODULE),
        ("worker/worker.go", "package worker\nfunc Run() {}\n"),
    ]);
    let status = StdCommand::new("git")
        .current_dir(repo.path())
        .args(["rm", "worker/worker.go"])
        .status()
        .unwrap();
    assert!(status.success());
    let status = StdCommand::new("git")
        .current_dir(repo.path())
        .args(["commit", "-m", "Delete required worker"])
        .status()
        .unwrap();
    assert!(status.success());
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let item = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["source"]["ruleId"] == "go-project-required-package-missing")
        .unwrap_or_else(|| panic!("{report}"));
    assert_eq!(item["location"]["path"], "worker/worker.go");
    assert_eq!(item["location"]["side"], "old");
}

#[test]
fn go_review_reports_cleanup_errors_and_channel_spin() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let source = r#"package app
import "os"
func Leak(path string, skip bool) error {
    file, err := os.Open(path)
    if err != nil { return err }
    if skip { return nil }
    return file.Close()
}
func EarlyName(path string) (string, error) {
    file, err := os.Open(path)
    name := file.Name()
    if err != nil { return "", err }
    return name, file.Close()
}
func DiscardClose(path string) error {
    file, err := os.Create(path)
    if err != nil { return err }
    defer file.Close()
    if _, err := file.WriteString("hello"); err != nil { return err }
    return nil
}
func OverwriteError(file *os.File, work func() error) (err error) {
    defer func() { err = file.Close() }()
    if failure := work(); failure != nil { return failure }
    return nil
}
func ReadOnly(path string) (string, error) {
    file, err := os.Open(path)
    if err != nil { return "", err }
    defer file.Close()
    return file.Name(), nil
}
func Spin() {
    stream := make(chan int)
    close(stream)
    for { <-stream }
}
func Drain() {
    stream := make(chan int)
    close(stream)
    for range stream {}
}
"#;
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            ("go.mod", MODULE),
            ("app.go", "package app\n"),
        ],
        &[("app.go", source)],
        "Add file cleanup paths and channel loops",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let findings = report["findings"].as_array().unwrap();
    let expected = [
        ("go-review-owned-file-not-closed", 4, 6),
        ("go-review-file-name-before-open-check", 11, 10),
        ("go-review-deferred-finalization-error-discarded", 18, 20),
        ("go-review-deferred-cleanup-overwrites-error", 23, 24),
        ("go-review-closed-channel-receive-spin", 36, 35),
    ];
    for (id, primary_line, related_line) in expected {
        let matching: Vec<_> = findings
            .iter()
            .filter(|item| item["source"]["ruleId"] == id)
            .collect();
        assert_eq!(matching.len(), 1, "{id}: {report}");
        assert_eq!(matching[0]["location"]["range"]["startLine"], primary_line);
        assert!(
            matching[0]["relatedLocations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|related| related["range"]["startLine"] == related_line),
            "{id}: {report}"
        );
    }
    assert!(!findings.iter().any(|item| {
        item["source"]["ruleId"] == "go-resource-not-closed"
            && item["location"]["range"]["startLine"] == 4
    }));
}

#[test]
fn go_review_reports_lost_errors_and_incomplete_reads() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let source = r#"package app
import ("encoding/binary"; "errors"; "io"; "os")
func Stale(start, work func() error) error {
    earlier := start()
    if earlier != nil { return earlier }
    workErr := work()
    if earlier != nil { return workErr }
    return nil
}
func Zero(work func() error) error {
    var zero error
    if err := work(); err != nil {
        return zero
    }
    return nil
}
func DirectComparison(path string) bool {
    _, err := os.Stat(path)
    return err == os.ErrNotExist
}
func Unwrap(path string) bool {
    _, err := os.Stat(path)
    return errors.Is(err, os.ErrNotExist)
}
func Current(work func() error) error {
    if current := work(); current != nil { return current }
    return nil
}
func ShortRead(input io.Reader) (uint32, error) {
    var header [4]byte
    if _, err := input.Read(header[:]); err != nil { return 0, err }
    return binary.BigEndian.Uint32(header[:]), nil
}
func FullRead(input io.Reader) (uint32, error) {
    var header [4]byte
    if _, err := io.ReadFull(input, header[:]); err != nil { return 0, err }
    return binary.BigEndian.Uint32(header[:]), nil
}
"#;
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            ("go.mod", MODULE),
            ("app.go", "package app\n"),
        ],
        &[("app.go", source)],
        "Add stale error checks and a filesystem comparison",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let findings = report["findings"].as_array().unwrap();
    for (rule, line, evidence) in [
        ("go-review-stale-error-guard", 7, vec![6, 5]),
        ("go-review-zero-error-returned-after-failure", 13, vec![12]),
        ("go-review-path-error-compared-to-sentinel", 19, vec![18]),
        (
            "go-review-fixed-width-decode-after-short-read",
            32,
            vec![31],
        ),
    ] {
        let matching: Vec<_> = findings
            .iter()
            .filter(|item| item["source"]["ruleId"] == rule)
            .collect();
        assert_eq!(matching.len(), 1, "{rule}: {report}");
        let finding = matching[0];
        assert_eq!(finding["location"]["range"]["startLine"], line);
        let related = finding["relatedLocations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|location| location["range"]["startLine"].as_u64().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(related, evidence, "{rule}: {report}");
    }
}

#[test]
fn go_review_reports_http_and_subprocess_lifetimes() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let source = r#"package app
import ("io"; "net/http"; "os/exec")
type Handler struct{}
func (Handler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
    go func() {
        _, _ = w.Write([]byte("pending"))
    }()
}
func Pipe(cmd *exec.Cmd) ([]byte, error) {
    output, err := cmd.StdoutPipe()
    if err != nil { return nil, err }
    if err := cmd.Start(); err != nil { return nil, err }
    if err := cmd.Wait(); err != nil { return nil, err }
    return io.ReadAll(output)
}
type Joined struct{}
func (Joined) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
    done := make(chan struct{})
    go func() { _, _ = w.Write([]byte("joined")); close(done) }()
    <-done
}
func ReadBeforeWait(cmd *exec.Cmd) ([]byte, error) {
    output, err := cmd.StdoutPipe()
    if err != nil { return nil, err }
    if err := cmd.Start(); err != nil { return nil, err }
    data, err := io.ReadAll(output)
    if err != nil { return nil, err }
    return data, cmd.Wait()
}
func UnjoinedPipeReader(cmd *exec.Cmd) error {
    output, err := cmd.StdoutPipe()
    if err != nil { return err }
    if err := cmd.Start(); err != nil { return err }
    go io.ReadAll(output)
    return cmd.Wait()
}
"#;
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            ("go.mod", MODULE),
            ("app.go", "package app\n"),
        ],
        &[("app.go", source)],
        "Add response worker and subprocess pipe usage",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let findings = report["findings"].as_array().unwrap();
    for (rule, line, evidence) in [
        (
            "go-review-http-response-write-after-handler-return",
            5,
            [6, 8],
        ),
        ("go-review-process-pipe-read-after-wait", 14, [13, 10]),
        ("go-review-process-wait-before-pipe-drain", 35, [34, 31]),
    ] {
        let matching: Vec<_> = findings
            .iter()
            .filter(|item| item["source"]["ruleId"] == rule)
            .collect();
        assert_eq!(matching.len(), 1, "{rule}: {report}");
        let finding = matching[0];
        assert_eq!(finding["location"]["range"]["startLine"], line);
        let related = finding["relatedLocations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|location| location["range"]["startLine"].as_u64().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(related, evidence, "{rule}: {report}");
    }
}

#[test]
fn go_review_reports_sql_transaction_boundaries() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let source = r#"package app
import "database/sql"
func Factory(open func() *sql.DB) error {
    db := open()
    tx, err := db.Begin()
    if err != nil { return err }
    defer tx.Rollback()
    if _, err := db.Exec("INSERT INTO tasks (id) VALUES (1)"); err != nil { return err }
    return tx.Commit()
}
func Conventional(db *sql.DB) error {
    tx, err := db.Begin()
    if err != nil { return err }
    defer tx.Rollback()
    _, err = db.Exec("UPDATE tasks SET done = true WHERE id = 1")
    if err != nil { return err }
    return tx.Commit()
}
func Failed(db *sql.DB) error {
    tx, err := db.Begin()
    if err != nil { return err }
    defer tx.Commit()
    if _, err := tx.Exec("UPDATE tasks SET done = true WHERE id = 1"); err != nil { return err }
    return nil
}
func Ended(db *sql.DB) error {
    tx, err := db.Begin()
    if err != nil { return err }
    alias := tx
    if err := alias.Commit(); err != nil { return err }
    _, err = tx.Exec("SELECT 1")
    return err
}
"#;
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            ("go.mod", MODULE),
            ("app.go", "package app\n"),
        ],
        &[("app.go", source)],
        "Add transaction boundary mistakes",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    let findings = report["findings"].as_array().unwrap();
    for (id, expected) in [
        (
            "go-sql-db-write-during-transaction",
            &[(8, 5), (15, 12)][..],
        ),
        ("go-review-sql-commit-on-operation-failure", &[(22, 23)]),
        (
            "go-review-sql-transaction-used-after-completion",
            &[(31, 30)],
        ),
    ] {
        let findings: Vec<_> = findings
            .iter()
            .filter(|item| item["source"]["ruleId"] == id)
            .collect();
        assert_eq!(findings.len(), expected.len(), "{id}: {report}");
        for &(line, evidence) in expected {
            assert!(
                findings.iter().any(|item| {
                    item["source"]["tool"] == "autoreview-go-project"
                        && item["location"]["range"]["startLine"] == line
                        && item["relatedLocations"][0]["range"]["startLine"] == evidence
                }),
                "{id}: {report}"
            );
        }
    }
    let selected = diff_report_with_args(
        repo.path(),
        Some(&tool),
        Some(&go),
        &["--subcategories", "persistence.data-integrity"],
    );
    assert_eq!(
        selected["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| {
                item["source"]["ruleId"] == "go-sql-db-write-during-transaction"
                    && item["source"]["tool"] == "autoreview-go-project"
            })
            .count(),
        2,
        "{selected}"
    );
}

#[test]
fn go_review_reports_declared_time_contracts_on_unchanged_operations() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let after = include_str!(
        "../../../tools/go-review-checks/testdata/src/timecontracts/time_contracts.go"
    );
    let before = after
        .replace("//autoreview:compare-time-instants\n", "")
        .replace("//autoreview:calendar-days\n", "");
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            ("go.mod", MODULE),
            ("times.go", &before),
        ],
        &[("times.go", after)],
        "Declare intent for existing time operations",
    );
    let report = diff_report_with_args(
        repo.path(),
        Some(&tool),
        Some(&go),
        &[
            "--subcategories",
            "time.instant-equality,time.calendar-arithmetic",
        ],
    );
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 4, "{report}");
    for (rule, operation, declaration) in [
        ("go-review-time-instant-structural-comparison", 9, 7),
        ("go-review-time-instant-structural-comparison", 14, 12),
        ("go-review-time-calendar-day-duration", 37, 34),
        ("go-review-time-calendar-day-duration", 42, 40),
    ] {
        assert!(
            findings.iter().any(|item| {
                item["source"]["ruleId"] == rule
                    && item["source"]["tool"] == "autoreview-go-project"
                    && item["location"]["path"] == "times.go"
                    && item["location"]["range"]["startLine"] == operation
                    && item["relatedLocations"][0]["range"]["startLine"] == declaration
            }),
            "{report}"
        );
    }
}

#[test]
fn go_review_reports_http_decode_before_status_check() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            ("go.mod", MODULE),
            ("doc.go", "package response\n"),
        ],
        &[(
            "status.go",
            include_str!("../../../tools/go-review-checks/testdata/src/response/status.go"),
        )],
        "Decode response payloads before checking HTTP status",
    );
    let report = diff_report_with_args(
        repo.path(),
        Some(&tool),
        Some(&go),
        &["--subcategories", "reliability.http-response-lifecycle"],
    );
    let findings: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["source"]["ruleId"] == "go-review-http-decode-before-status-check")
        .collect();
    assert_eq!(findings.len(), 2, "{report}");
    for (decode, status) in [(19, 22), (35, 38)] {
        assert!(
            findings.iter().any(|item| {
                item["source"]["tool"] == "autoreview-go-project"
                    && item["location"]["path"] == "status.go"
                    && item["location"]["range"]["startLine"] == decode
                    && item["relatedLocations"][0]["range"]["startLine"] == status
            }),
            "{report}"
        );
    }
}

#[test]
fn go_review_reports_concurrent_whole_file_writes() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            ("go.mod", MODULE),
            ("doc.go", "package resources\n"),
        ],
        &[(
            "concurrent_file_writes.go",
            include_str!(
                "../../../tools/go-review-checks/testdata/src/resources/concurrent_file_writes.go"
            ),
        )],
        "Write different contents to the same file from two goroutines",
    );
    let report = diff_report_with_args(
        repo.path(),
        Some(&tool),
        Some(&go),
        &["--subcategories", "io.concurrent-writes"],
    );
    let findings: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["source"]["ruleId"] == "go-review-concurrent-file-overwrite")
        .collect();
    assert_eq!(findings.len(), 3, "{report}");
    for (write, launch) in [(12, 11), (17, 16), (22, 21)] {
        assert!(
            findings.iter().any(|item| {
                item["source"]["tool"] == "autoreview-go-project"
                    && item["location"]["path"] == "concurrent_file_writes.go"
                    && item["location"]["range"]["startLine"] == write
                    && item["relatedLocations"][0]["range"]["startLine"] == launch
            }),
            "{report}"
        );
    }
}

#[test]
fn go_review_reports_mutex_channel_wait_cycles() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            ("go.mod", MODULE),
            ("doc.go", "package mutex\n"),
        ],
        &[(
            "channel.go",
            include_str!("../../../tools/go-review-checks/testdata/src/mutex/channel.go"),
        )],
        "Wait on a worker while holding its mutex",
    );
    let report = diff_report_with_args(
        repo.path(),
        Some(&tool),
        Some(&go),
        &["--subcategories", "concurrency.lock-lifecycle"],
    );
    let findings: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["source"]["ruleId"] == "go-review-mutex-channel-deadlock")
        .collect();
    assert_eq!(findings.len(), 2, "{report}");
    for (wait, held, worker) in [(16, 14, 6), (30, 23, 26)] {
        assert!(
            findings.iter().any(|item| {
                item["source"]["tool"] == "autoreview-go-project"
                    && item["location"]["path"] == "channel.go"
                    && item["location"]["range"]["startLine"] == wait
                    && item["relatedLocations"][0]["range"]["startLine"] == held
                    && item["relatedLocations"][1]["range"]["startLine"] == worker
            }),
            "{report}"
        );
    }
}

#[test]
fn go_review_reports_pinned_library_contracts() {
    let Some((tool, go)) = trusted_tools() else {
        return;
    };
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", CONFIG),
            (
                "go.mod",
                include_str!("../../../tools/go-review-checks/testdata/librarycontracts/go.mod"),
            ),
            (
                "go.sum",
                include_str!("../../../tools/go-review-checks/testdata/librarycontracts/go.sum"),
            ),
            ("doc.go", "package librarycontracts\n"),
        ],
        &[
            (
                "grpc.go",
                include_str!("../../../tools/go-review-checks/testdata/librarycontracts/grpc.go"),
            ),
            (
                "redis.go",
                include_str!("../../../tools/go-review-checks/testdata/librarycontracts/redis.go"),
            ),
            (
                "paginator.go",
                include_str!(
                    "../../../tools/go-review-checks/testdata/librarycontracts/paginator.go"
                ),
            ),
        ],
        "Add gRPC, Redis, and S3 contract cases",
    );
    let report = diff_report(repo.path(), Some(&tool), Some(&go));
    assert!(
        !report["analysisCoverage"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|issue| issue["analyzer"] == "autoreview-go-project"),
        "{report}"
    );
    let findings = report["findings"].as_array().unwrap();
    for (rule, file, locations) in [
        (
            "go-review-grpc-client-connection-not-closed",
            "grpc.go",
            &[(6, 11), (47, 52)][..],
        ),
        (
            "go-review-redis-pipeline-error-discarded",
            "redis.go",
            &[(12, 13), (17, 21)],
        ),
        (
            "go-review-redis-pipeline-result-read-before-exec",
            "redis.go",
            &[(43, 42)],
        ),
        (
            "go-review-aws-s3-paginator-error-discarded",
            "paginator.go",
            &[(12, 11)],
        ),
    ] {
        let matching: Vec<_> = findings
            .iter()
            .filter(|item| item["source"]["ruleId"] == rule)
            .collect();
        assert_eq!(matching.len(), locations.len(), "{rule}: {report}");
        for &(line, related) in locations {
            assert!(
                matching.iter().any(|item| {
                    item["source"]["tool"] == "autoreview-go-project"
                        && item["location"]["path"] == file
                        && item["location"]["range"]["startLine"] == line
                        && item["relatedLocations"][0]["range"]["startLine"] == related
                }),
                "{rule}: {report}"
            );
        }
    }
}
