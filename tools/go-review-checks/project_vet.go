package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const goOutputLimit = 24 * 1024 * 1024

type limitedOutput struct{ bytes.Buffer }

func (out *limitedOutput) Write(data []byte) (int, error) {
	if len(data) > goOutputLimit-out.Len() {
		return 0, errors.New("Go command output exceeded the review limit")
	}
	return out.Buffer.Write(data)
}

func runGo(r projectRequest, s *snapshot, command string, flags, targets []string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	args := append([]string{command, "-mod=" + r.Context.ModuleMode, "-p=4"}, flags...)
	if len(r.Context.Tags) != 0 {
		args = append(args, "-tags="+strings.Join(r.Context.Tags, ","))
	}
	cmd := exec.CommandContext(ctx, r.GoBinary, append(args, targets...)...)
	cmd.Dir = s.dir
	cmd.WaitDelay = 2 * time.Second
	work := "off"
	if s.workspace != "" {
		work = s.workspace
	}
	cgo := "0"
	if r.Context.Cgo {
		cgo = "1"
	}
	cmd.Env = append(cmd.Environ(),
		"GOENV=off", "GOFLAGS=", "GO111MODULE=on", "GOTOOLCHAIN=local", "GOWORK="+work,
		"GOPROXY=off", "GOSUMDB=off", "GOVCS=*:off", "GOTELEMETRY=off",
		"GOOS="+r.Context.GOOS, "GOARCH="+r.Context.GOARCH, "CGO_ENABLED="+cgo)
	var stdout, stderr limitedOutput
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

func commandFailure(err error, stderr []byte) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "Go command timed out."
	}
	switch message := string(stderr); {
	case strings.Contains(message, "module lookup disabled by GOPROXY=off"):
		return "A required dependency is missing from the offline Go module cache."
	case strings.Contains(message, "requires go >="):
		return "The selected Go toolchain is too old for a required module or workspace."
	case strings.Contains(message, "inconsistent vendoring"):
		return "The selected vendor directory disagrees with module requirements."
	case strings.Contains(message, "resource temporarily unavailable"):
		return "The Go tool could not start another build process."
	default:
		return err.Error()
	}
}

func (out *projectResult) diagnostics(r projectRequest, s *snapshot, selection packageCauses, side string) []projectFinding {
	var targets []string
	var findings []projectFinding
	for _, name := range slices.Sorted(maps.Keys(selection)) {
		pkg := s.packages[name]
		if !pkg.selected {
			continue
		}
		for _, issue := range pkg.errors {
			out.limited(side, "package_load_incomplete", "Go could not load all inputs for "+name+".")
			if loc, ok := s.position(name, issue.Pos); ok {
				findings = append(findings, projectFinding{
					Rule: "go-project-package-load", Message: issue.Err, Location: loc, Causes: sortedCauses(selection[name]),
				})
			}
		}
		targets = append(targets, name)
	}
	if len(targets) == 0 {
		return findings
	}
	findings = append(findings, out.vet(r, s, selection, side, targets, "")...)
	if r.Context.TypedChecks {
		binary, err := os.Executable()
		if err != nil {
			out.limited(side, "vettool_unavailable", "The typed Go review tool path could not be resolved.")
		} else {
			findings = append(findings, out.vet(r, s, selection, side, targets, binary)...)
		}
	}
	return uniqueFindings(findings)
}

func sortedCauses(causes map[string]bool) []string {
	return slices.Sorted(maps.Keys(causes))
}

func uniqueFindings(findings []projectFinding) []projectFinding {
	type key struct {
		rule, path, message string
		line, column        int
	}
	seen := make(map[key]int)
	var result []projectFinding
	for _, finding := range findings {
		loc := finding.Location
		id := key{finding.Rule, loc.Path, finding.Message, loc.Line, loc.Column}
		if index, exists := seen[id]; exists {
			causes := slices.Concat(result[index].Causes, finding.Causes)
			slices.Sort(causes)
			result[index].Causes = slices.Compact(causes)
		} else {
			seen[id] = len(result)
			result = append(result, finding)
		}
	}
	return result
}

type vetDiagnostic struct {
	Posn     string
	Message  string
	Category string
	Related  []vetDiagnostic
}

type vetTree map[string]map[string]json.RawMessage

var positionPattern = regexp.MustCompile(`^(.+\.go):([1-9][0-9]*)(?::([1-9][0-9]*))?$`)
var compilerPattern = regexp.MustCompile(`^(.+\.go:[1-9][0-9]*(?::[1-9][0-9]*)?): (.+)$`)

func (s *snapshot) position(pkg, pos string) (projectLocation, bool) {
	parts := positionPattern.FindStringSubmatch(pos)
	if parts == nil {
		return projectLocation{}, false
	}
	line, lineErr := strconv.Atoi(parts[2])
	column, columnErr := strconv.Atoi(parts[3])
	if lineErr != nil || (parts[3] != "" && columnErr != nil) {
		return projectLocation{}, false
	}
	name := parts[1]
	candidates := []string{name}
	if !filepath.IsAbs(name) {
		candidates = []string{filepath.Join(s.dir, name)}
		if pkgDir := s.packages[pkg].directory; pkgDir != "" && strings.HasPrefix(name, "./") && !strings.Contains(name[2:], "/") {
			candidates = append([]string{filepath.Join(s.root, pkgDir, name)}, candidates...)
		}
	}
	for _, candidate := range candidates {
		if relative, ok := relativePath(s.root, candidate); ok {
			if file, err := checkedPath(s.root, relative); err == nil {
				if stat, err := os.Stat(file); err == nil && stat.Mode().IsRegular() {
					return projectLocation{Path: relative, Line: line, Column: column}, true
				}
			}
		}
	}
	return projectLocation{}, false
}

func (out *projectResult) vet(r projectRequest, s *snapshot, selection packageCauses, side string, targets []string, vettool string) []projectFinding {
	flags := []string{"-json"}
	if vettool != "" {
		flags = append(flags, "-vettool="+vettool)
	}
	stdout, stderr, err := runGo(r, s, "vet", flags, targets)
	if err != nil {
		out.limited(side, "vet_incomplete", "Go vet could not analyze every selected package: "+commandFailure(err, stderr))
	}
	var findings []projectFinding
	for _, stream := range [][]byte{stdout, stderr} {
		var current string
		for data := bytes.TrimSpace(stream); len(data) != 0; data = bytes.TrimSpace(data) {
			if data[0] == '{' {
				decoder := json.NewDecoder(bytes.NewReader(data))
				var tree vetTree
				if err := decoder.Decode(&tree); err != nil {
					out.limited(side, "vet_output_invalid", "Go vet returned an invalid JSON diagnostic.")
					break
				}
				findings = append(findings, out.vetFindings(s, selection, side, tree)...)
				data = data[decoder.InputOffset():]
				continue
			}
			var line []byte
			line, data, _ = bytes.Cut(data, []byte{'\n'})
			text := strings.TrimSpace(string(line))
			if pkg, ok := strings.CutPrefix(text, "# "); ok {
				current = pkg
				continue
			}
			text = strings.TrimPrefix(text, "vet: ")
			if parts := compilerPattern.FindStringSubmatch(text); parts != nil {
				if loc, ok := s.position(current, parts[1]); ok {
					if causes := selection[s.owner(current, loc.Path)]; causes != nil {
						findings = append(findings, projectFinding{
							Rule: "go-project-compile", Message: parts[2], Location: loc, Causes: sortedCauses(causes),
						})
					}
				}
			}
		}
	}
	return findings
}

func (s *snapshot) owner(pkg, path string) string {
	if preferred := s.packages[pkg]; slices.Contains(preferred.fileSet, path) {
		return pkg
	}
	for _, candidate := range slices.Sorted(maps.Keys(s.packages)) {
		value := s.packages[candidate]
		if value.selected && slices.Contains(value.fileSet, path) {
			return candidate
		}
	}
	return ""
}

func (out *projectResult) vetFindings(s *snapshot, selection packageCauses, side string, tree vetTree) []projectFinding {
	var findings []projectFinding
	for _, name := range slices.Sorted(maps.Keys(tree)) {
		for _, tool := range slices.Sorted(maps.Keys(tree[name])) {
			var diagnostics []vetDiagnostic
			if err := json.Unmarshal(tree[name][tool], &diagnostics); err != nil {
				out.limited(side, "vet_incomplete", fmt.Sprintf("Go vet analyzer %s could not analyze %s.", tool, name))
				continue
			}
			for _, item := range diagnostics {
				loc, ok := s.position(name, item.Posn)
				if !ok {
					continue
				}
				causes := selection[s.owner(name, loc.Path)]
				if len(causes) == 0 {
					continue
				}
				finding := projectFinding{Rule: vetRule(tool, item.Category), Message: item.Message, Location: loc, Causes: sortedCauses(causes)}
				for _, related := range item.Related {
					if evidence, ok := s.position(name, related.Posn); ok {
						evidence.Message = related.Message
						finding.Related = append(finding.Related, evidence)
					}
				}
				findings = append(findings, finding)
			}
		}
	}
	return findings
}

func vetRule(tool, category string) string {
	switch tool {
	case "autoreview_scanner_error":
		return "go-review-scanner-error-unobserved"
	case "autoreview_retry_context":
		return "go-review-retry-context-canceled"
	case "autoreview_committed_response":
		if category == "go-review-http-duplicate-status" || category == responseWriteAfterReturn || category == decodeBeforeHTTPStatus {
			return category
		}
		return "go-review-http-late-header"
	case "autoreview_resource_contracts":
		switch category {
		case unflushedWriter, uncheckedCSV, unscannedRow, earlyRollback, unhandledCommit,
			unfinishedTransaction, completedTransaction, writeOutsideTransaction, commitOnTxFailure,
			commandPipeRun, commandPipeReadAfterWait, commandWaitRacesDrain, unwaitedProcess, nilDoneReceive, droppedFinalization, overwrittenFailure,
			concurrentFileOverwrite:
			return category
		}
	case "autoreview_interface_values":
		if category == failedAssertion || category == noncomparableComparison {
			return category
		}
	case "autoreview_channel_lifecycle":
		switch category {
		case sendAfterChannelClose, closeClosedChannel, blockingNilChannel, strandedWorkerSend, unclosableRange, closedChannelSpin:
			return category
		}
	case "autoreview_local_mutex":
		if category == doubleLock || category == unlockUnlocked || category == mutexChannelDeadlock {
			return category
		}
	case "autoreview_split_count":
		if category == splitCount {
			return category
		}
	case "autoreview_time_contracts":
		if category == structuralTimeComparison || category == elapsedCalendarDay {
			return category
		}
	case "autoreview_slice_copy":
		if category == zeroLengthCopy {
			return category
		}
	case "autoreview_error_returns":
		if category == staleErrorGuard || category == zeroErrorReturn || category == pathErrorSentinel || category == fixedWidthShortRead {
			return category
		}
	case "autoreview_library_contracts":
		if category == grpcConnectionNotClosed || category == redisPipelineErrorLost || category == redisResultBeforeExec || category == s3PaginatorErrorLost {
			return category
		}
	case "autoreview_group_context":
		if category == expiredGroupContext || category == activeGroupLimit {
			return category
		}
	case "autoreview_file_lifecycle":
		if category == closedFileUse || category == fileNotClosed || category == fileNameBeforeCheck {
			return category
		}
	case "autoreview_local_waitgroup":
		if category == waitGroupUnderflow || category == waitGroupBlocked || category == extraWaitGroupDone {
			return category
		}
	case "autoreview_signal_lifecycle":
		if category == missingSignalStop || category == droppedSignalStop {
			return category
		}
	}
	return "go-vet-" + tool
}
