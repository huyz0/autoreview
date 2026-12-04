"""Static fixture sources for Go permissions, conditions, loop values, and errors."""


CONTROLS = {
    "comparison/check.go": '''package comparison
import "math"
func SameText(value string) bool {
    return value == value // same_text
}
func DifferentText(value string) bool {
    return value != value // not_equal
}
func SafeCheck(value string) bool {
    return value == "ready" // different_values
}
func IsNaNBySelf(value float64) bool {
    return value != value // deliberate_nan
}
func AnotherNaNCheck(value float64) bool {
    return !(value == value) // deliberate_negated_nan
}
func IsNaNExplicitly(value float64) bool {
    return math.IsNaN(value) // explicit_nan
}
func Twice(next func() int) bool {
    return next() == next() // effectful_self_comparison
}
func Assert(got string, assert func(bool)) {
    assert(got == got) // upstream_assert_exception
}
''',
    "condition/check.go": '''package condition
func Repeat(flag bool) string {
    if flag {
        return "first"
    } else if flag { // repeats_simple
        return "second"
    }
    return "other"
}
func RepeatAlias(flag bool) string {
    same := flag
    if flag {
        return "first"
    } else if same { // repeats_alias
        return "second"
    }
    return "other"
}
func Different(first, second bool) string {
    if first {
        return "first"
    } else if second { // distinct_condition
        return "second"
    }
    return "other"
}
func Retry(next func() bool) string {
    if next() {
        return "first"
    } else if next() { // may_advance
        return "second"
    }
    return "other"
}
func Early(flag bool, next func() bool) string {
    if flag {
        return "first"
    } else if flag := next(); flag { // shadowed_condition
        return "second"
    }
    return "other"
}
func SameBranch(check func() bool) string {
    if check() {
        return "same"
    } else {
        return "same" // same_effectful_condition
    }
}
func SameSequence(flag bool, record func(string)) string {
    if flag {
        record("same")
        return "same"
    } else {
        record("same") // repeated_sequence
        return "same"
    }
}
func DistinctOutput(flag bool) string {
    if flag {
        return "first"
    } else {
        return "second" // different_statement
    }
}
''',
    "loops/check.go": '''package loops
func Addresses(items []string) []*string {
    var out []*string
    for _, item := range items { // short_decl_range
        out = append(out, &item) // short_decl_address
    }
    return out
}
func CopiedAddresses(items []string) []*string {
    var out []*string
    for _, item := range items {
        item := item
        out = append(out, &item) // fresh_copy
    }
    return out
}
func Callbacks(items []string) []func() *string {
    var out []func() *string
    for _, item := range items { // short_decl_callback_range
        out = append(out, func() *string { return &item }) // short_decl_callback
    }
    return out
}
func ReusedCallbacks(items []string) []func() *string {
    var out []func() *string
    var item string
    for _, item = range items { // assigned_callback_range
        out = append(out, func() *string { return &item }) // assigned_callback
    }
    return out
}
func Inline(items []string) int {
    total := 0
    for _, item := range items {
        total += func() int { return len(item) }() // immediate_call
    }
    return total
}
''',
    "mode/check.go": '''package mode
import (
    "os"
    "io/ioutil"
    project "fixture.test/go-mode/localmode"
)
func OpenNew() (*os.File, error) {
    return os.OpenFile("private/report.json", os.O_WRONLY|os.O_CREATE, 0o640) // creates_private
}
func OpenExisting() (*os.File, error) {
    return os.OpenFile("private/report.json", os.O_RDONLY, 0o640) // does_not_create
}
func FileBroad(data []byte) error {
    return os.WriteFile("private/report.json", data, 0o640) // private_file
}
func FilePrivate(data []byte) error {
    return os.WriteFile("private/report.json", data, 0o600) // owner_only_file
}
func DirectoryBroad() error {
    return os.MkdirAll("private", 0o750) // private_directory_broad
}
func DirectoryTraversable() error {
    return os.MkdirAll("private", 0o700) // private_directory_owner_traverse
}
func DirectoryNotTraversable() error {
    return os.MkdirAll("private", 0o600) // private_directory_no_traverse
}
func Legacy(data []byte) error {
    return ioutil.WriteFile("private/report.json", data, 0o640) // private_legacy
}
func ChangeMode() error {
    return os.Chmod("private/report.json", 0o640) // private_chmod
}
func PublicArtifact(data []byte) error {
    return os.WriteFile("public/report.json", data, 0o644) // public_destination
}
func UnknownMode(data []byte, mode os.FileMode) error {
    return os.WriteFile("private/report.json", data, mode) // unknown_mode
}
func NonStandard(data []byte) error {
    return project.WriteFile("private/report.json", data, 0o640) // local_lookalike
}
func Shadowed(os project.Writer, data []byte) error {
    return os.WriteFile("private/report.json", data, 0o640) // shadowed_receiver
}
''',
    "mode/constants.go": '''package mode
import files "os"
const privatePermissions files.FileMode = 0o600
const groupRead files.FileMode = 0o040
const broadPermissions = privatePermissions | groupRead
const createFlags = files.O_WRONLY | files.O_CREATE
const readFlags = files.O_RDONLY
func ConstMode(data []byte) error {
    return files.WriteFile("private/report.json", data, broadPermissions) // constant_mode
}
func ConstCreate() (*files.File, error) {
    return files.OpenFile("private/report.json", createFlags, broadPermissions) // constant_create_flags
}
func ConstRead() (*files.File, error) {
    return files.OpenFile("private/report.json", readFlags, broadPermissions) // constant_read_flags
}
func ConstOwnerOnly(data []byte) error {
    return files.WriteFile("private/report.json", data, privatePermissions) // constant_private_mode
}
''',
    "outside_scope/check.go": '''package outside_scope
import "os"
func PublicConvention(data []byte) error {
    return os.WriteFile("private/report.json", data, 0o640) // unselected_source
}
''',
    "mode/platform_windows.go": '''package mode
import "os"
func WindowsMode(data []byte) error {
    return os.WriteFile("private/report.json", data, 0o640) // windows_only
}
''',
    "errors/check.go": '''package errs
import (
    "fmt"
    "os"
    "strconv"
    project "fixture.test/go-mode/localmode"
)
func StdWriteDiscard(path string, data []byte) {
    os.WriteFile(path, data, 0o600) // unobserved_stock_write
}
func StdWriteChecked(path string, data []byte) error {
    if err := os.WriteFile(path, data, 0o600); err != nil { // observed_stock_write
        return fmt.Errorf("write report: %w", err)
    }
    return nil
}
func StdParseDiscard(raw string) int {
    n, _ := strconv.Atoi(raw) // unobserved_stock_parse
    return n
}
func ProjectWriteDiscard(path string, data []byte) {
    project.WriteFile(path, data, 0o600) // unobserved_local_write
}
func ProjectWritePropagate(path string, data []byte) error {
    return project.WriteFile(path, data, 0o600) // observed_local_write
}
func ProjectParseDiscard(raw string) int {
    n, _ := project.Convert(raw) // unobserved_local_parse
    return n
}
func NonErrorStatus(raw string) int {
    n, _ := project.Status(raw) // status_not_error
    return n
}
''',
}

SUPPORT = '''package localmode
import "os"
func WriteFile(path string, data []byte, mode os.FileMode) error {
    return os.WriteFile(path, data, mode)
}
func Convert(input string) (int, error) { return len(input), nil }
func Status(input string) (int, bool) { return len(input), len(input) > 0 }
type Writer interface { WriteFile(string, []byte, os.FileMode) error }
'''

LOCAL_POLICY = '''id: fixture-go-private-report-mode
language: Go
category: correctness
severity: warning
message: The fixture repository requires owner-only access for this report.
rule:
  any:
    - pattern: os.WriteFile("private/report.json", $DATA, 0o640)
    - pattern: ioutil.WriteFile("private/report.json", $DATA, 0o640)
    - pattern: os.Chmod("private/report.json", 0o640)
    - pattern: os.OpenFile("private/report.json", os.O_WRONLY|os.O_CREATE, 0o640)
    - pattern: os.MkdirAll("private", 0o750)
'''
