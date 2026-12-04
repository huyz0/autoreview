package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

var ciCommands = map[string][]string{
	"build":   {"build", "-mod=readonly", "./..."},
	"vet":     {"vet", "-mod=readonly", "./..."},
	"test":    {"test", "-mod=readonly", "-count=1", "./..."},
	"race":    {"test", "-mod=readonly", "-count=1", "-race", "./..."},
	"shuffle": {"test", "-mod=readonly", "-count=1", "-shuffle=on", "./..."},
	"tidy":    {"mod", "tidy", "-diff"},
	"verify":  {"mod", "verify"},
}

type ciDocument struct {
	Commit string   `json:"commit"`
	Checks []ciItem `json:"checks"`
}

type ciItem struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	RunURL string `json:"runUrl,omitempty"`
}

func runCI(arguments []string) int {
	flags := flag.NewFlagSet("go-review-checks ci", flag.ContinueOnError)
	commit := flags.String("commit", "", "expected full Git commit ID in a clean checkout")
	goBinary := flags.String("go", "", "absolute path to the selected Go binary")
	module := flags.String("module", ".", "module directory relative to the Git repository root")
	checks := flags.String("checks", "build,vet,test", "comma-separated IDs: build, vet, test, race, shuffle, tidy, verify, benchmark")
	name := flags.String("name", "", "optional check ID prefix for this named build context")
	runURL := flags.String("run-url", "", "optional CI run URL to attach to each check")
	timeout := flags.Duration("timeout", 5*time.Minute, "maximum time for each selected command")
	var budget benchmarkBudget
	flags.StringVar(&budget.name, "benchmark", "", "exact Go benchmark name, including subbenchmark components")
	flags.StringVar(&budget.pkg, "benchmark-package", ".", "benchmark package directory relative to the Go module")
	flags.Int64Var(&budget.maxAllocs, "max-allocs", -1, "maximum measured allocs/op")
	flags.Int64Var(&budget.maxBytes, "max-bytes", -1, "maximum measured B/op")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return 2
	}
	ids := strings.Split(*checks, ",")
	if !filepath.IsAbs(*goBinary) || !filepath.IsLocal(*module) || *commit == "" || *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "Go CI evidence requires a commit, an absolute Go binary, a repository-relative module, and a positive timeout.")
		return 2
	}
	var selected []string
	seen := make(map[string]bool)
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if (ciCommands[id] == nil && id != "benchmark") || seen[id] {
			fmt.Fprintf(os.Stderr, "Unknown or duplicate Go CI check: %s\n", id)
			return 2
		}
		seen[id] = true
		selected = append(selected, id)
	}
	if slices.Contains(selected, "benchmark") && !budget.valid() {
		fmt.Fprintln(os.Stderr, "The benchmark check requires a named benchmark, a module-relative package, and at least one nonnegative allocation budget.")
		return 2
	}
	root, err := gitOutput(".", "rev-parse", "--show-toplevel")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if err := verifiedCheckout(root, *commit); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	manifest, err := checkedPath(root, filepath.Join(*module, "go.mod"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot find the requested module's go.mod inside the checkout.")
		return 2
	}
	document := ciDocument{Commit: *commit}
	exit := 0
	for _, id := range selected {
		var status string
		if id == "benchmark" {
			status = runBenchmark(*goBinary, filepath.Dir(manifest), budget, *timeout)
		} else {
			status = runCICheck(*goBinary, filepath.Dir(manifest), id, *timeout)
		}
		checkID := "go-" + id
		if *name != "" {
			checkID = *name + "/" + checkID
		}
		document.Checks = append(document.Checks, ciItem{ID: checkID, Status: status, RunURL: *runURL})
		if status != "passed" {
			exit = 1
		}
	}
	if err := verifiedCheckout(root, *commit); err != nil {
		fmt.Fprintln(os.Stderr, err)
		for index := range document.Checks {
			document.Checks[index].Status = "not-run"
		}
		exit = 1
	}
	if err := json.NewEncoder(os.Stdout).Encode(document); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return exit
}

func standaloneGoEnvironment() []string {
	return append(os.Environ(), "GOENV=off", "GOFLAGS=", "GOTOOLCHAIN=local", "GOWORK=off")
}

func runCICheck(goBinary, dir, id string, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	environment := standaloneGoEnvironment()
	args := ciCommands[id]
	if id == "build" {
		list := exec.CommandContext(ctx, goBinary, "list", "-mod=readonly", "-f", "{{.Name}}", "./...")
		list.Dir, list.Env, list.Stderr = dir, environment, os.Stderr
		list.WaitDelay = 2 * time.Second
		packages, err := list.Output()
		if err != nil {
			return ciCommandStatus(ctx, err)
		}
		if names := strings.Fields(string(packages)); len(names) == 1 && names[0] == "main" {
			output, err := os.MkdirTemp("", "autoreview-go-build-")
			if err != nil {
				return ciCommandStatus(ctx, err)
			}
			defer func() {
				if err := os.RemoveAll(output); err != nil {
					fmt.Fprintf(os.Stderr, "Could not remove the temporary Go build output: %v\n", err)
				}
			}()
			args = slices.Concat(args[:2], []string{"-o", filepath.Join(output, "program")}, args[2:])
		}
	}
	command := exec.CommandContext(ctx, goBinary, args...)
	command.Dir, command.Stdout, command.Stderr = dir, os.Stderr, os.Stderr
	command.Env = environment
	command.WaitDelay = 2 * time.Second
	return ciCommandStatus(ctx, command.Run())
}

func ciCommandStatus(ctx context.Context, err error) string {
	if err == nil {
		return "passed"
	}
	if ctx.Err() != nil {
		return "cancelled"
	}
	var failed *exec.ExitError
	if errors.As(err, &failed) {
		return "failed"
	}
	fmt.Fprintln(os.Stderr, err)
	return "not-run"
}

func verifiedCheckout(root, expected string) error {
	commit, err := gitOutput(root, "rev-parse", "HEAD")
	if err != nil || commit != expected {
		return errors.New("checkout does not match the expected Git commit")
	}
	status, err := gitOutput(root, "status", "--short", "--untracked-files=normal")
	if err != nil || status != "" {
		return errors.New("a clean checkout is required before and after execution")
	}
	return nil
}

func gitOutput(dir string, arguments ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "git", arguments...)
	command.Dir = dir
	bytes, err := command.Output()
	return strings.TrimRight(string(bytes), "\r\n"), err
}
