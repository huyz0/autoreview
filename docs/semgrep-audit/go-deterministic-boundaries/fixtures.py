"""Go branch, comparison and path boundary controls for offline static replay."""

from textwrap import dedent


BRANCHES = "controls/branches/conditions.go"
EQUALITY = "controls/equality/comparisons.go"
PATHS = "controls/paths/paths.go"
PATH_ALIAS = "controls/paths/paths_alias.go"
LINUX = "controls/paths/paths_linux.go"
BASE = {"go.mod": "module example.invalid/deterministic\n\ngo 1.22\n"}


def source(text):
    return dedent(text).strip() + "\n"


AUTHORED = {
    BRANCHES: source('''
        package branches

        func existingRepeat(ready bool) int {
            if ready {
                return 1
            } else if ready { // control: repeat-without-initializer
                return 2
            }
            return 0
        }

        func firstInitializer(next func() int) int {
            if value := next(); value > 0 {
                return 1
            } else if value > 0 { // control: repeat-sees-same-outer-initializer-binding
                return 2
            }
            return 0
        }

        func alternativeInitializer(next func() int) int {
            if value := next(); value > 0 {
                return 1
            } else if value := next(); value > 0 { // control: alternative-initializer-rebinds
                return 2
            }
            return 0
        }

        func callsCanDiffer(next func() bool) int {
            if next() {
                return 1
            } else if next() { // control: two-condition-calls
                return 2
            }
            return 0
        }

        func sameOne(observe func() bool, emit func(string)) {
            if observe() {
                emit("complete")
            } else {
                emit("complete") // control: identical-single-statements-preserve-condition-evaluation
            }
        }

        func sameSequence(ready bool, emit func(string)) {
            if ready {
                emit("prepare")
                emit("complete")
            } else {
                emit("prepare") // control: identical-straight-line-sequence
                emit("complete")
            }
        }

        func differentOrder(ready bool, emit func(string)) {
            if ready {
                emit("prepare")
                emit("complete")
            } else {
                emit("complete") // control: different-observable-order
                emit("prepare")
            }
        }

        func literalCondition(emit func(string)) {
            if (true) { // control: predeclared-constant-condition
                emit("fixture")
            }
        }

        func shadowedCondition(false bool, emit func(string)) {
            if false { // control: boolean-identifier-bound-to-parameter
                emit("fixture")
            }
        }
        '''),
    EQUALITY: source('''
        package equality

        import "math"

        func stableEqual(number int) bool {
            return number == number // control: stable-reflexive-equality
        }

        func stableUnequal(number int) bool {
            return number != number // control: stable-irreflexive-inequality
        }

        func deliberateNaN(value float64) bool {
            return value != value // control: nonreflexive-floating-value
        }

        func libraryNaN(value float64) bool {
            return math.IsNaN(value) // control: explicit-nan-api
        }

        func repeatedCall(observe func() int) bool {
            return observe() == observe() // control: evaluations-can-return-different-values
        }

        func repeatedReceive(numbers <-chan int) bool {
            return <-numbers == <-numbers // control: independent-channel-receives
        }

        func interfaceValue(value any) bool {
            return value == value // control: dynamic-comparability-and-nan-context
        }

        func sentinel() bool {
            return 1 == 1 // control: pinned-exclusion-for-literal-sentinel
        }
        '''),
    PATHS: source('''
        package paths

        import (
            "net/url"
            "os"
            "path"
            "path/filepath"
            "runtime"
        )

        func nestedWindows() ([]byte, error) {
            if runtime.GOOS == "windows" {
                return os.ReadFile(path.Join("//files.example.invalid/reports", "summary.txt")) // control: existing-nested-windows-unc
            }
            return nil, nil
        }

        func afterWindowsGuard() ([]byte, error) {
            if runtime.GOOS != "windows" {
                return nil, nil
            }
            return os.ReadFile(path.Join("//files.example.invalid/reports", "summary.txt")) // control: dominating-windows-early-return
        }

        func afterNonWindowsGuard() ([]byte, error) {
            if runtime.GOOS == "windows" {
                return nil, nil
            }
            return os.ReadFile(path.Join("//files.example.invalid/reports", "summary.txt")) // control: dominating-posix-early-return
        }

        func nonterminatingGuard(observe func()) ([]byte, error) {
            if runtime.GOOS != "windows" {
                observe()
            }
            return os.ReadFile(path.Join("//files.example.invalid/reports", "summary.txt")) // control: guard-does-not-restrict-reachability
        }

        func filepathJoin() ([]byte, error) {
            return os.ReadFile(filepath.Join("//files.example.invalid/reports", "summary.txt")) // control: stock-filesystem-join
        }

        func protocolPath(u *url.URL) string {
            return path.Join(u.Path, "summary.txt") // control: url-path-is-not-filesystem
        }

        func bypassWithGoto(skip bool) ([]byte, error) {
            if skip {
                goto read
            }
            if runtime.GOOS != "windows" {
                return nil, nil
            }
        read:
            return os.ReadFile(path.Join("//files.example.invalid/reports", "summary.txt")) // control: goto-can-bypass-early-return
        }

        func conditionalGuard(enabled bool) ([]byte, error) {
            if enabled {
                if runtime.GOOS != "windows" {
                    return nil, nil
                }
            }
            return os.ReadFile(path.Join("//files.example.invalid/reports", "summary.txt")) // control: unrelated-branch-may-skip-guard
        }
        '''),
    PATH_ALIAS: source('''
        package paths

        import (
            "os"
            "path"
            host "runtime"
        )

        func afterWindowsElseGuard(observe func()) ([]byte, error) {
            if host.GOOS == "windows" {
                observe()
            } else {
                return nil, nil
            }
            return os.ReadFile(path.Join("//files.example.invalid/reports", "summary.txt")) // control: aliased-runtime-dominating-else-return
        }
        '''),
    LINUX: source('''
        package paths

        import (
            "os"
            "path"
        )

        func linuxRead() ([]byte, error) {
            return os.ReadFile(path.Join("//files.example.invalid/reports", "summary.txt")) // control: linux-filename-constraint
        }
        '''),
}
