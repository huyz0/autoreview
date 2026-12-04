package main

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestBenchmarkStatus(t *testing.T) {
	budget := benchmarkBudget{name: "BenchmarkWork/sub", maxAllocs: 1, maxBytes: 16}
	sample := "BenchmarkWork/sub   100  10.0 ns/op  16 B/op  1 allocs/op\n"
	good := strings.Repeat(sample, benchmarkSamples)
	for _, item := range []struct{ name, output, want string }{
		{"within budget", good, "passed"},
		{"excess allocations", strings.Replace(good, "1 allocs", "2 allocs", 1), "failed"},
		{"excess bytes", strings.Replace(good, "16 B/op", "32 B/op", 1), "failed"},
		{"missing metric", strings.Replace(good, "16 B/op", "custom", 1), "not-run"},
		{"insufficient samples", sample, "not-run"},
		{"similar name", strings.ReplaceAll(good, "/sub", "/subdir"), "not-run"},
	} {
		t.Run(item.name, func(t *testing.T) {
			if got, detail := benchmarkStatus(item.output, budget); got != item.want {
				t.Fatalf("got %s, want %s (%s)", got, item.want, detail)
			}
		})
	}
}

func TestRunBenchmark(t *testing.T) {
	module := fixture(t, map[string]string{
		"go.mod": "module example.test/performance\n\ngo 1.26\n",
		"store/store_test.go": `package store
import "testing"
var retained []byte
func BenchmarkStore(b *testing.B) {
	b.Run("allocate", func(b *testing.B) {
		for b.Loop() { retained = make([]byte, 64) }
	})
}
`,
	})
	goBinary := filepath.Join(runtime.GOROOT(), "bin", "go")
	budget := benchmarkBudget{name: "BenchmarkStore/allocate", pkg: "store", maxAllocs: 1, maxBytes: 64}
	if got := runBenchmark(goBinary, module, budget, 30*time.Second); got != "passed" {
		t.Fatalf("expected benchmark to meet budget, got %s", got)
	}
	budget.maxAllocs = 0
	if got := runBenchmark(goBinary, module, budget, 30*time.Second); got != "failed" {
		t.Fatalf("expected allocation regression, got %s", got)
	}
	budget.name = "BenchmarkMissing"
	if got := runBenchmark(goBinary, module, budget, 30*time.Second); got != "not-run" {
		t.Fatalf("expected missing measurement, got %s", got)
	}
}
