package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type reviewContext struct {
	Name             string   `json:"name"`
	Module           string   `json:"module"`
	Workspace        string   `json:"workspace,omitempty"`
	GOOS             string   `json:"goos"`
	GOARCH           string   `json:"goarch"`
	Cgo              bool     `json:"cgo"`
	Tags             []string `json:"tags"`
	ModuleMode       string   `json:"moduleMode"`
	Inputs           []string `json:"inputs"`
	RequiredPackages []string `json:"requiredPackages"`
	TypedChecks      bool     `json:"typedChecks"`
}

type projectRequest struct {
	Version   int               `json:"version"`
	Base      string            `json:"base"`
	Head      string            `json:"head"`
	GoBinary  string            `json:"goBinary"`
	Changes   []string          `json:"changes"`
	Context   reviewContext     `json:"context"`
	Discovery *projectDiscovery `json:"discovery,omitempty"`
}

type projectResult struct {
	Version  int               `json:"version"`
	Findings []projectFinding  `json:"findings"`
	Coverage []projectCoverage `json:"coverage"`
}

type projectFinding struct {
	Context  string            `json:"context,omitempty"`
	Rule     string            `json:"rule"`
	Message  string            `json:"message"`
	Location projectLocation   `json:"location"`
	Related  []projectLocation `json:"related,omitempty"`
	Causes   []string          `json:"causes,omitempty"`
}

type projectLocation struct {
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Column  int    `json:"column,omitempty"`
	Message string `json:"message,omitempty"`
	Side    string `json:"side,omitempty"`
}

type projectCoverage struct {
	Context string `json:"context,omitempty"`
	Side    string `json:"side"`
	Reason  string `json:"reason"`
	Detail  string `json:"detail"`
}

func runProject() {
	result := projectResult{Version: 1, Findings: []projectFinding{}, Coverage: []projectCoverage{}}
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 1024*1024))
	decoder.DisallowUnknownFields()
	var request projectRequest
	if err := decoder.Decode(&request); err != nil {
		result.limited("head", "invalid_request", "Go review request could not be decoded.")
	} else if err := request.validate(); err != nil {
		result.limited("head", "invalid_context", err.Error())
	} else if request.Discovery != nil {
		result.compareDiscovered(request)
	} else {
		result.compare(request)
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func (r projectRequest) validate() error {
	if r.Version != 1 || !filepath.IsAbs(r.Base) || !filepath.IsAbs(r.Head) || !filepath.IsAbs(r.GoBinary) {
		return errors.New("Go review requires a supported request version and absolute snapshot and tool paths.")
	}
	c := r.Context
	for _, path := range slices.Concat(r.Changes, c.Inputs) {
		if !filepath.IsLocal(path) {
			return errors.New("Go review accepts repository-relative input paths.")
		}
	}
	if r.Discovery != nil {
		for _, manifest := range slices.Concat(r.Discovery.Base, r.Discovery.Head) {
			file := filepath.Base(manifest)
			if !filepath.IsLocal(manifest) || (file != "go.mod" && file != "go.work") {
				return errors.New("Go context discovery accepts repository-relative module and workspace manifests.")
			}
		}
		return nil
	}
	if c.Name == "" || c.GOOS == "" || c.GOARCH == "" || !filepath.IsLocal(c.Module) ||
		(c.Workspace != "" && !filepath.IsLocal(c.Workspace)) {
		return errors.New("Go review requires a named platform, a repository-relative module and an optional repository-relative workspace.")
	}
	if c.ModuleMode != "readonly" && c.ModuleMode != "vendor" {
		return errors.New("Go review module mode must be readonly or vendor.")
	}
	for _, tag := range c.Tags {
		if tag == "" || strings.ContainsAny(tag, " ,\t\r\n") {
			return errors.New("Supply each Go build tag as a separate nonempty string.")
		}
	}
	return nil
}

func (out *projectResult) limited(side, reason, detail string) {
	issue := projectCoverage{Side: side, Reason: reason, Detail: detail}
	if !slices.Contains(out.Coverage, issue) {
		out.Coverage = append(out.Coverage, issue)
	}
}

func (out *projectResult) compare(r projectRequest) {
	out.compareWorkspaces(r, r.Context.Workspace, r.Context.Workspace)
}

func (out *projectResult) compareWorkspaces(r projectRequest, baseWorkspace, headWorkspace string) {
	if len(r.Changes) == 0 {
		return
	}
	r.Context.Workspace = baseWorkspace
	base := out.loadSnapshot(r, "base", r.Base)
	r.Context.Workspace = headWorkspace
	head := out.loadSnapshot(r, "head", r.Head)
	if base == nil || head == nil {
		return
	}
	if base.dir == "" && head.dir == "" {
		out.limited("head", "module_unavailable", "The configured go.mod is absent from both revisions.")
		return
	}
	if (baseWorkspace != "" || headWorkspace != "") && base.workspace == "" && head.workspace == "" {
		out.limited("head", "workspace_unavailable", "The configured go.work is absent from both revisions.")
		return
	}
	selection := affectedPackages(r, base, head)
	out.requiredPackages(r, base, head, selection)
	if len(selection) == 0 {
		return
	}
	old := out.diagnostics(r, base, selection, "base")
	new := out.diagnostics(r, head, selection, "head")
	known := make(map[findingIdentity]int)
	for _, finding := range old {
		known[identity(r.Base, finding)]++
	}
	for _, finding := range new {
		key := identity(r.Head, finding)
		if known[key] > 0 {
			known[key]--
			continue
		}
		out.Findings = append(out.Findings, finding)
	}
}

func (out *projectResult) requiredPackages(r projectRequest, base, head *snapshot, selection packageCauses) {
	for _, name := range r.Context.RequiredPackages {
		if head.packages[name].selected {
			continue
		}
		previous := base.packages[name]
		causes := sortedCauses(selection[name])
		if !previous.selected || len(causes) == 0 {
			out.limited("head", "required_package_unavailable", "The required package is unavailable in this build context: "+name+".")
			continue
		}
		location := projectLocation{Path: causes[0], Line: 1}
		if _, err := checkedPath(head.root, location.Path); err != nil {
			location.Side = "old"
		}
		out.Findings = append(out.Findings, projectFinding{
			Rule: "go-project-required-package-missing", Message: "This build context no longer selects the required Go package " + name + ".",
			Location: location, Causes: causes,
		})
	}
}

type findingIdentity struct {
	rule, path, message, code string
}

func identity(root string, finding projectFinding) findingIdentity {
	var sourceLine string
	file, err := os.ReadFile(filepath.Join(root, finding.Location.Path))
	if err == nil && finding.Location.Line > 0 {
		for index, line := range strings.Split(string(file), "\n") {
			if index+1 == finding.Location.Line {
				sourceLine = strings.TrimSpace(line)
				break
			}
		}
	}
	return findingIdentity{finding.Rule, finding.Location.Path, finding.Message, sourceLine}
}
