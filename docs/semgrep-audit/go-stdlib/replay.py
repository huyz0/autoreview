"""Replay Go portability, integer conversion, mode and lifecycle fixtures."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from textwrap import dedent


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
BASELINE = "b47ffb59cb2cabb774b7087d77142f60d4f82ef3"
CLI_HASH = "ebe4553873af0dbeea5f3a2c34e06364e099ace724366e18dd5613fd3595eaf3"
NARROW = "go-atoi-narrowing-out-of-range"
JOIN = "go-filesystem-path-join-windows-semantics"
SPECS = {
    "integer-overflow-int16": ("go/lang/correctness/overflow/overflow", NARROW),
    "integer-overflow-int32": ("go/lang/correctness/overflow/overflow", NARROW),
    "use-filepath-join": ("go/lang/correctness/use-filepath-join", JOIN),
    "incorrect-default-permission": ("go/lang/correctness/permissions/file_permission", None),
    "channel-guarded-with-mutex": ("go/lang/best-practice/channel-guarded-with-mutex", None),
    "hidden-goroutine": ("go/lang/best-practice/hidden-goroutine", None),
}
IDS = sorted({native_id for _, native_id in SPECS.values() if native_id})


@dataclass(frozen=True)
class Probe:
    name: str
    spec: str
    candidate: str
    source: str

    @property
    def path(self):
        return f"controls/{self.name}/sample{('_linux' if self.name == 'path_linux' else '')}.go"

    @property
    def line(self):
        candidates = [number for number, line in enumerate(self.source.splitlines(), 1) if line.endswith("// anchor")]
        assert len(candidates) == 1, self.name
        return candidates[0]


def case(name, spec, candidate, source):
    return Probe(name, spec, candidate, dedent(source).strip("\n") + "\n")


I16 = "integer-overflow-int16"
I32 = "integer-overflow-int32"
PATH = "use-filepath-join"
MODE = "incorrect-default-permission"
LOCK = "channel-guarded-with-mutex"
GO = "hidden-goroutine"
PROBES = (
    case("int16_alias_import", I16, "hit", '''
        package example
        import decimal "strconv"
        func parse() int16 {
            value, err := decimal.Atoi("-32769")
            if err != nil { panic(err) }
            return int16(value) // anchor
        }
    '''),
    case("int16_const_input", I16, "hit", '''
        package example
        import "strconv"
        const limit = "3276" + "8"
        func parse() int16 {
            value, err := strconv.Atoi(limit)
            if err != nil { return 0 }
            return int16(value) // anchor
        }
    '''),
    case("int16_numeric_alias", I16, "hit", '''
        package example
        import "strconv"
        func parse() int16 {
            value, err := strconv.Atoi("32768")
            if err != nil { return 0 }
            parsed := value
            return int16(parsed) // anchor
        }
    '''),
    case("int16_decoded_literal", I16, "hit", r'''
        package example
        import "strconv"
        func parse() int16 {
            value, err := strconv.Atoi("\x332768")
            if err != nil { return 0 }
            return int16(value) // anchor
        }
    '''),
    case("int16_lower_boundary", I16, "quiet", '''
        package example
        import "strconv"
        func parse() int16 {
            value, err := strconv.Atoi("-32768")
            if err != nil { return 0 }
            return int16(value) // anchor
        }
    '''),
    case("int16_range_guard", I16, "quiet", '''
        package example
        import "strconv"
        func parse() int16 {
            value, err := strconv.Atoi("32768")
            if err != nil || value > 32767 || value < -32768 { return 0 }
            return int16(value) // anchor
        }
    '''),
    case("int16_unknown_input", I16, "quiet", '''
        package example
        import "strconv"
        func parse(input string) int16 {
            value, err := strconv.Atoi(input)
            if err != nil { return 0 }
            return int16(value) // anchor
        }
    '''),
    case("int16_width_limited_parse", I16, "quiet", '''
        package example
        import "strconv"
        func parse(input string) int16 {
            value, err := strconv.ParseInt(input, 10, 16)
            if err != nil { return 0 }
            return int16(value) // anchor
        }
    '''),
    case("int32_positive", I32, "hit_when_int_at_least_64_bits", '''
        package example
        import "strconv"
        func parse() int32 {
            value, err := strconv.Atoi("2147483648")
            if err != nil { return 0 }
            return int32(value) // anchor
        }
    '''),
    case("int32_386_only", I32, "quiet", '''
        //go:build 386

        package example
        import "strconv"
        func parse() int32 {
            value, err := strconv.Atoi("2147483648")
            if err != nil { return 0 }
            return int32(value) // anchor
        }
    '''),
    case("int32_below_lower", I32, "hit_when_int_at_least_64_bits", '''
        package example
        import "strconv"
        func parse() int32 {
            value, err := strconv.Atoi("-2147483649")
            if err != nil { return 0 }
            return int32(value) // anchor
        }
    '''),
    case("int32_overwrites_value", I32, "quiet", '''
        package example
        import "strconv"
        func parse() int32 {
            value, err := strconv.Atoi("2147483648")
            if err != nil { return 0 }
            value = 3
            return int32(value) // anchor
        }
    '''),
    case("int32_upper_boundary", I32, "quiet", '''
        package example
        import "strconv"
        func parse() int32 {
            value, err := strconv.Atoi("2147483647")
            if err != nil { return 0 }
            return int32(value) // anchor
        }
    '''),
    case("path_unc_direct", PATH, "hit", '''
        package example
        import ( files "os"; logical "path" )
        func read() error {
            _, err := files.ReadFile(logical.Join("//fixture.test/shared", "notes.txt")) // anchor
            return err
        }
    '''),
    case("path_drive_direct", PATH, "hit", r'''
        package example
        import ("os"; "path")
        func read() error {
            _, err := os.ReadFile(path.Join(`C:\project\cache`, "..", "notes.txt")) // anchor
            return err
        }
    '''),
    case("path_unc_local_alias", PATH, "hit", '''
        package example
        import ("os"; "path")
        func read() error {
            name := path.Join("//fixture.test/shared", "notes.txt") // anchor
            _, err := os.ReadFile(name)
            return err
        }
    '''),
    case("path_unc_const_base", PATH, "hit", '''
        package example
        import ("os"; "path")
        const base = "//fixture.test/shared"
        func read() error {
            _, err := os.ReadFile(path.Join(base, "notes.txt")) // anchor
            return err
        }
    '''),
    case("path_linux", PATH, "quiet", '''
        package example
        import ("os"; "path")
        func read() error {
            _, err := os.ReadFile(path.Join("//fixture.test/shared", "notes.txt")) // anchor
            return err
        }
    '''),
    case("path_runtime_windows_only", PATH, "hit", '''
        package example
        import ("os"; "path"; "runtime")
        func read() error {
            if runtime.GOOS == "windows" {
                _, err := os.ReadFile(path.Join("//fixture.test/shared", "notes.txt")) // anchor
                return err
            }
            return nil
        }
    '''),
    case("path_runtime_nonwindows", PATH, "quiet", '''
        package example
        import ("os"; "path"; "runtime")
        func read() error {
            if runtime.GOOS != "windows" {
                _, err := os.ReadFile(path.Join("//fixture.test/shared", "notes.txt")) // anchor
                return err
            }
            return nil
        }
    '''),
    case("path_unknown_base", PATH, "quiet", '''
        package example
        import ("os"; "path")
        func read(base string) error {
            _, err := os.ReadFile(path.Join(base, "notes.txt")) // anchor
            return err
        }
    '''),
    case("path_is_url", PATH, "quiet", '''
        package example
        import ("net/url"; "path")
        func next(base *url.URL) string {
            return path.Join(base.Path, "notes.txt") // anchor
        }
    '''),
    case("path_filesystem_join", PATH, "quiet", '''
        package example
        import ("os"; "path/filepath")
        func read() error {
            _, err := os.ReadFile(filepath.Join("//fixture.test/shared", "notes.txt")) // anchor
            return err
        }
    '''),
    case("mode_private_policy_file", MODE, "policy_hit", '''
        package example
        import filesystem "os"
        const mode = 0o600 | 0o040
        func write(privatePath string, data []byte) error {
            return filesystem.WriteFile(privatePath, data, mode) // anchor
        }
    '''),
    case("mode_private_policy_chmod", MODE, "policy_hit", '''
        package example
        import "os"
        func restrict(privatePath string) error {
            return os.Chmod(privatePath, 0o644) // anchor
        }
    '''),
    case("mode_directory_owner_traverse", MODE, "quiet", '''
        package example
        import "os"
        func initDirectory(privatePath string) error {
            return os.MkdirAll(privatePath, 0o700) // anchor
        }
    '''),
    case("mode_directory_policy_group_read", MODE, "policy_hit", '''
        package example
        import "os"
        func initDirectory(privatePath string) error {
            return os.MkdirAll(privatePath, 0o750) // anchor
        }
    '''),
    case("mode_create_with_group_write", MODE, "policy_hit", '''
        package example
        import "os"
        func create(privatePath string) (*os.File, error) {
            return os.OpenFile(privatePath, os.O_CREATE|os.O_WRONLY, 0o620) // anchor
        }
    '''),
    case("mode_no_creation", MODE, "quiet", '''
        package example
        import "os"
        func openExisting(path string) (*os.File, error) {
            return os.OpenFile(path, os.O_RDONLY, 0o644) // anchor
        }
    '''),
    case("mode_unknown_permissions", MODE, "quiet", '''
        package example
        import "os"
        func write(path string, data []byte, permissions os.FileMode) error {
            return os.WriteFile(path, data, permissions) // anchor
        }
    '''),
    case("mode_public_artifact_by_design", MODE, "quiet_without_private_policy", '''
        package example
        import "os"
        func writeReadme(path string, data []byte) error {
            return os.WriteFile(path, data, 0o644) // anchor
        }
    '''),
    case("lock_unbuffered_self_deadlock", LOCK, "hit", '''
        package example
        import "sync"
        func stage() {
            var mutex sync.Mutex
            status := make(chan string)
            mutex.Lock()
            go func() {
                mutex.Lock()
                defer mutex.Unlock()
                status <- "ready"
            }()
            _ = <-status // anchor
            mutex.Unlock()
        }
    '''),
    case("lock_other_goroutine_no_mutex", LOCK, "quiet", '''
        package example
        import "sync"
        func stage() {
            var mutex sync.Mutex
            status := make(chan string)
            go func() { status <- "ready" }()
            mutex.Lock()
            _ = <-status // anchor
            mutex.Unlock()
        }
    '''),
    case("lock_poll_nonblocking", LOCK, "quiet", '''
        package example
        import "sync"
        func stage(status <-chan string, mutex *sync.Mutex) bool {
            mutex.Lock()
            defer mutex.Unlock()
            select { // anchor
            case <-status: return true
            default: return false
            }
        }
    '''),
    case("lock_buffered_send", LOCK, "quiet", '''
        package example
        import "sync"
        func stage() <-chan string {
            var mutex sync.Mutex
            status := make(chan string, 1)
            mutex.Lock()
            status <- "ready" // anchor
            mutex.Unlock()
            return status
        }
    '''),
    case("lock_unknown_channel_owner", LOCK, "quiet", '''
        package example
        import "sync"
        func stage(status <-chan string, mutex sync.Locker) string {
            mutex.Lock()
            state := <-status // anchor
            mutex.Unlock()
            return state
        }
    '''),
    case("go_implicit_detachment", GO, "policy_hit", '''
        package example
        import "fmt"
        func ReportStatus() { // anchor
            go func() { fmt.Println("ready") }()
        }
    '''),
    case("go_named_start", GO, "quiet", '''
        package example
        import "fmt"
        func StartStatusReporter() { // anchor
            go func() { fmt.Println("ready") }()
        }
    '''),
    case("go_completion_handle", GO, "quiet", '''
        package example
        func ReportStatus() <-chan struct{} { // anchor
            done := make(chan struct{})
            go func() { close(done) }()
            return done
        }
    '''),
    case("go_owned_waitgroup", GO, "quiet", '''
        package example
        import "sync"
        func ReportStatus(group *sync.WaitGroup) { // anchor
            group.Add(1)
            go func() { defer group.Done() }()
        }
    '''),
    case("go_unresolved_capture_contract", GO, "quiet_without_explicit_policy", '''
        package example
        func Deliver(report func()) { // anchor
            go func() { report() }()
        }
    '''),
)


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args], check=True, capture_output=True,
    ).stdout


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def inventory(repo, upstream, controls_only):
    pinned = {}
    for rule, (stem, native_id) in SPECS.items():
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rf"^\s*- id: {re.escape(rule)}\s*$", definition.decode(), re.MULTILINE)
        fixtures = (".go", ".fixed.go") if rule == MODE else (".go",)
        pinned[rule] = {"upstream_path": f"{stem}.yaml", "native_id": native_id, "fixtures": [],
                        "definition_sha256": hashlib.sha256(definition).hexdigest()}
        for suffix in fixtures:
            source = git(upstream, "show", f"{PIN}:{stem}{suffix}")
            path = f"pinned/{Path(stem).name}/{Path(stem).name}{suffix}"
            target = repo / path
            if not controls_only:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source)
            markers = {"ruleid": [], "ok": []}
            for i, row in enumerate(source.decode().splitlines(), 1):
                marker = re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{re.escape(rule)}\s*", row)
                if marker:
                    markers[marker.group(1)].append(i + 1)
            assert markers["ruleid"], (rule, path)
            pinned[rule]["fixtures"].append({"path": path, "markers": markers,
                                            "sha256": hashlib.sha256(source).hexdigest()})
    for probe in PROBES:
        target = repo / probe.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(probe.source)
    subprocess.run(["gofmt", "-e", *(probe.path for probe in PROBES)], cwd=repo, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return pinned


def observe(cli, repo, output, base, head):
    report = output / "report.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head, "--static-only",
         "--report-json", report], cwd=repo, capture_output=True,
        env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    hits = []
    diagnostics = []
    for finding in data["findings"]:
        native = finding["source"].get("ruleId") or ""
        loc = finding["location"]
        hits.append([native, loc["path"], loc["range"]["startLine"]])
        diagnostics.append([*hits[-1], finding["message"]])
    return sorted(hits), coverage, sorted(diagnostics)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare-baseline", type=Path)
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--detector-commit", default=BASELINE)
    parser.add_argument("--controls-only", action="store_true", help="exclude invalid pinned packages from Go type checking")
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    if args.detector_commit == BASELINE:
        assert digest == CLI_HASH, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-go-stdlib-fixtures-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        if args.controls_only:
            (repo / "go.mod").write_text("module fixture.test/go-correctness\n\ngo 1.22\n")
            fallback = repo / "controls/int32_386_only/base.go"
            fallback.parent.mkdir(parents=True)
            fallback.write_text("package example\n")
        base = commit(repo, "Empty fixture base")
        pinned = inventory(repo, args.upstream, args.controls_only)
        head = commit(repo, "Pinned Go correctness and contextual controls")
        all_hits, coverage, diagnostics = observe(args.cli, repo, output, base, head)
    hits = [hit for hit in all_hits if hit[0] in IDS]
    if args.compare_baseline:
        baseline = json.loads(args.compare_baseline.read_bytes())
        if args.candidate:
            want = {tuple(hit) for hit in baseline["exact_native_hits"]}
            for probe in PROBES:
                native = SPECS[probe.spec][1]
                if native and probe.candidate in {"hit", "hit_when_int_at_least_64_bits"}:
                    want.add((native, probe.path, probe.line))
                if probe.name == "int32_386_only":
                    want.discard((native, probe.path, probe.line))
            actual = {tuple(hit) for hit in hits}
            assert actual == want and len(actual) == len(hits), (want - actual, actual - want)
        else:
            assert baseline["exact_native_hits"] == hits
            assert baseline["all_findings"] == all_hits
            assert baseline["coverage"] == coverage
    probes = [{"path": probe.path, "line": probe.line, "upstream_id": probe.spec,
               "candidate_disposition": probe.candidate,
               "exact_native_hit": [SPECS[probe.spec][1], probe.path, probe.line] in hits}
              for probe in PROBES]
    print(json.dumps({"semgrep_pin": PIN, "detector_commit": args.detector_commit, "cli_sha256": digest,
                      "controls_only": args.controls_only,
                      "exact_rule_ids": IDS, "fixture_head": head, "pinned": pinned, "coverage": coverage,
                      "probes": probes, "exact_native_hits": hits, "all_findings": all_hits,
                      "finding_messages": diagnostics}, indent=2))


if __name__ == "__main__":
    main()
