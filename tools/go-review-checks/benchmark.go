package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const benchmarkSamples = 3

type benchmarkBudget struct {
	name      string
	pkg       string
	maxAllocs int64
	maxBytes  int64
}

func (budget benchmarkBudget) valid() bool {
	return strings.HasPrefix(budget.name, "Benchmark") && filepath.IsLocal(budget.pkg) &&
		budget.maxAllocs >= -1 && budget.maxBytes >= -1 &&
		(budget.maxAllocs >= 0 || budget.maxBytes >= 0)
}

func runBenchmark(goBinary, module string, budget benchmarkBudget, timeout time.Duration) string {
	pkg, err := checkedPath(module, budget.pkg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot resolve the benchmark package inside the selected Go module.")
		return "not-run"
	}
	segments := strings.Split(budget.name, "/")
	for index, segment := range segments {
		segments[index] = "^" + regexp.QuoteMeta(segment) + "$"
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	command := exec.CommandContext(ctx, goBinary, "test", "-mod=readonly", "-run=^$", "-bench="+strings.Join(segments, "/"),
		"-benchmem", "-count="+strconv.Itoa(benchmarkSamples), "-benchtime=100x", "-cpu=1", ".")
	var output limitedOutput
	command.Dir, command.Env = pkg, standaloneGoEnvironment()
	command.Stdout, command.Stderr = &output, os.Stderr
	command.WaitDelay = 2 * time.Second
	err = command.Run()
	fmt.Fprint(os.Stderr, output.String())
	if err != nil {
		return ciCommandStatus(ctx, err)
	}
	status, detail := benchmarkStatus(output.String(), budget)
	if detail != "" {
		fmt.Fprintln(os.Stderr, detail)
	}
	return status
}

func benchmarkStatus(output string, budget benchmarkBudget) (string, string) {
	samples := 0
	var exceeded string
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != budget.name {
			continue
		}
		allocs, bytes := benchMetric(fields[2:], "allocs/op"), benchMetric(fields[2:], "B/op")
		if (budget.maxAllocs >= 0 && allocs < 0) || (budget.maxBytes >= 0 && bytes < 0) {
			return "not-run", fmt.Sprintf("Benchmark %s did not report a requested allocation metric.", budget.name)
		}
		samples++
		if exceeded == "" {
			switch {
			case budget.maxAllocs >= 0 && allocs > budget.maxAllocs:
				exceeded = fmt.Sprintf("Benchmark %s sample %d measured %d allocs/op (budget %d).", budget.name, samples, allocs, budget.maxAllocs)
			case budget.maxBytes >= 0 && bytes > budget.maxBytes:
				exceeded = fmt.Sprintf("Benchmark %s sample %d measured %d B/op (budget %d).", budget.name, samples, bytes, budget.maxBytes)
			}
		}
	}
	if samples != benchmarkSamples {
		return "not-run", fmt.Sprintf("Benchmark %s produced %d samples (expected %d).", budget.name, samples, benchmarkSamples)
	}
	if exceeded != "" {
		return "failed", exceeded
	}
	return "passed", ""
}

func benchMetric(fields []string, unit string) int64 {
	for index := 1; index < len(fields); index += 2 {
		if fields[index] == unit {
			value, err := strconv.ParseInt(fields[index-1], 10, 64)
			if err == nil && value >= 0 {
				return value
			}
		}
	}
	return -1
}
