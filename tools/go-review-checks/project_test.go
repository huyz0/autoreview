package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const sampleModule = "module example.test/app\n\ngo 1.22\n"

func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func testGoBinary(t *testing.T) string {
	t.Helper()
	binary, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	return binary
}

func request(t *testing.T, base, head string, changed ...string) projectRequest {
	return projectRequest{
		Version: 1, Base: base, Head: head, Changes: changed,
		GoBinary: testGoBinary(t),
		Context:  reviewContext{Name: "host", Module: ".", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, ModuleMode: "readonly"},
	}
}

func TestManifestOnlyCompileRegression(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":        sampleModule + "require example.test/dep v0.0.0\nreplace example.test/dep => ./older\n",
		"older/go.mod":  "module example.test/dep\n\ngo 1.22\n",
		"older/dep.go":  "package dep\nfunc Value() int { return 1 }\n",
		"newer/go.mod":  "module example.test/dep\n\ngo 1.22\n",
		"newer/dep.go":  "package dep\nfunc Value() string { return \"hello\" }\n",
		"use/reader.go": "package use\nimport \"example.test/dep\"\nfunc Code() int { return dep.Value() }\n",
		"quiet/lib.go":  "package quiet\nfunc Other() bool { return false }\n",
	}
	base := fixture(t, files)
	files["go.mod"] = strings.Replace(files["go.mod"], "./older", "./newer", 1)
	head := fixture(t, files)
	var result projectResult
	result.compare(request(t, base, head, "go.mod"))
	assertFinding(t, result, "go-project-compile", "use/reader.go", "go.mod")
	if slices.ContainsFunc(result.Findings, func(f projectFinding) bool { return f.Location.Path == "quiet/lib.go" }) {
		t.Fatalf("unrelated package acquired a finding: %+v", result)
	}
}

func TestWorkspaceReplacementAndStandaloneModule(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.work":      "go 1.22\n\nuse ./app\n",
		"app/go.mod":   sampleModule + "require example.test/dep v0.0.0\nreplace example.test/dep => ../older\n",
		"older/go.mod": "module example.test/dep\n\ngo 1.22\n",
		"older/dep.go": "package dep\nfunc Value() int { return 1 }\n",
		"newer/go.mod": "module example.test/dep\n\ngo 1.22\n",
		"newer/dep.go": "package dep\nfunc Value() string { return \"hello\" }\n",
		"app/use.go":   "package use\nimport \"example.test/dep\"\nfunc Code() int { return dep.Value() }\n",
	}
	base := fixture(t, files)
	files["go.work"] += "replace example.test/dep => ./newer\n"
	head := fixture(t, files)
	r := request(t, base, head, "go.work")
	r.Context.Module = "app"
	var standalone, work projectResult
	standalone.compare(r)
	if len(standalone.Findings)+len(standalone.Coverage) != 0 {
		t.Fatalf("standalone build should stay clean: %+v", standalone)
	}
	r.Context.Workspace = "go.work"
	work.compare(r)
	assertFinding(t, work, "go-project-compile", "app/use.go", "go.work")
}

func TestEmbeddedInputDeletion(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":   sampleModule,
		"text.txt": "sample",
		"embed.go": "package app\nimport _ \"embed\"\n//go:embed text.txt\nvar Text string\n",
	}
	base := fixture(t, files)
	delete(files, "text.txt")
	head := fixture(t, files)
	var result projectResult
	result.compare(request(t, base, head, "text.txt"))
	assertFinding(t, result, "go-project-package-load", "embed.go", "text.txt")
}

func TestBuildTagChangesOnlySelectedContext(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":    sampleModule,
		"choice.go": "package app\nfunc Value() int { return 1 }\n",
		"main.go":   "package app\nfunc Current() int { return Value() }\n",
	}
	base := fixture(t, files)
	files["choice.go"] = "//go:build special\n\n" + files["choice.go"]
	head := fixture(t, files)
	r := request(t, base, head, "choice.go")
	var ordinary, special projectResult
	ordinary.compare(r)
	assertFinding(t, ordinary, "go-project-compile", "main.go", "choice.go")
	r.Context.Tags = []string{"special"}
	special.compare(r)
	if len(special.Findings)+len(special.Coverage) != 0 {
		t.Fatalf("enabled build-tag context should stay clean: %+v", special)
	}
}

func TestLoopClosureUsesModuleVersion(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod": sampleModule,
		"body_test.go": `package app
import "testing"
func TestParallel(t *testing.T) {
	for _, entry := range []int{1, 2} {
		t.Run("entry", func(t *testing.T) {
			t.Parallel()
			t.Log(entry)
		})
	}
}

`,
	}
	base := fixture(t, files)
	files["go.mod"] = strings.Replace(sampleModule, "1.22", "1.21", 1)
	head := fixture(t, files)
	var result projectResult
	r := request(t, base, head, "go.mod")
	result.compare(r)
	assertFinding(t, result, "go-vet-loopclosure", "body_test.go", "go.mod")
}

func TestRequiredPackageDisappears(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":        sampleModule,
		"worker/job.go": "package worker\nfunc Run() {}\n",
	}
	base := fixture(t, files)
	delete(files, "worker/job.go")
	head := fixture(t, files)
	r := request(t, base, head, "worker/job.go")
	r.Context.RequiredPackages = []string{"example.test/app/worker"}
	var result projectResult
	result.compare(r)
	assertFinding(t, result, "go-project-required-package-missing", "worker/job.go", "worker/job.go")
	if result.Findings[0].Location.Side != "old" {
		t.Fatalf("deleted source belongs to the old snapshot: %+v", result)
	}
}

func TestMissingDependencyRecordsIncompleteCoverage(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":  sampleModule,
		"main.go": "package app\nfunc Value() int { return 1 }\n",
	}
	base := fixture(t, files)
	files["go.mod"] += "require example.invalid/unavailable v1.2.3\n"
	files["main.go"] = "package app\nimport _ \"example.invalid/unavailable\"\nfunc Value() int { return 1 }\n"
	head := fixture(t, files)
	var result projectResult
	result.compare(request(t, base, head, "go.mod", "main.go"))
	if !slices.ContainsFunc(result.Coverage, func(issue projectCoverage) bool {
		return issue.Side == "head" && issue.Reason == "package_load_incomplete"
	}) {
		t.Fatalf("missing dependency needs an explicit coverage gap: %+v", result)
	}
}

func assertFinding(t *testing.T, result projectResult, rule, path, cause string) {
	t.Helper()
	if !slices.ContainsFunc(result.Findings, func(f projectFinding) bool {
		return f.Rule == rule && f.Location.Path == path && slices.Contains(f.Causes, cause)
	}) {
		t.Fatalf("missing %s at %s linked to %s: %+v", rule, path, cause, result)
	}
}
