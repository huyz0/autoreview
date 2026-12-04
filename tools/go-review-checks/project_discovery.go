package main

import (
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/mod/modfile"
)

type projectDiscovery struct {
	Base []string `json:"base"`
	Head []string `json:"head"`
}

type discoveredModules struct {
	modules    map[string]bool
	members    map[string][]string
	workspaces map[string][]string
	importers  map[string][]string
	invalid    map[string]bool
}

func discoverModules(root string, manifests []string) discoveredModules {
	result := discoveredModules{
		modules: make(map[string]bool), members: make(map[string][]string),
		workspaces: make(map[string][]string), importers: make(map[string][]string), invalid: make(map[string]bool),
	}
	for _, file := range manifests {
		if path.Base(file) == "go.mod" {
			result.modules[path.Dir(file)] = true
		}
	}
	for _, file := range manifests {
		manifest, err := checkedPath(root, file)
		if err != nil {
			if path.Base(file) == "go.work" {
				result.invalid[file] = true
			}
			continue
		}
		data, err := os.ReadFile(manifest)
		if path.Base(file) == "go.work" {
			work, parseErr := modfile.ParseWork(file, data, nil)
			if err != nil || parseErr != nil {
				result.invalid[file] = true
				continue
			}
			result.recordWorkspace(root, file, work)
		} else if err == nil {
			// The Go loader reports a malformed module if it is selected.
			if module, err := modfile.Parse(file, data, nil); err == nil {
				result.recordReplacements(root, []string{path.Dir(file)}, localReplacements(filepath.Dir(manifest), module.Replace))
			}
		}
	}
	return result
}

func (d discoveredModules) recordWorkspace(root, file string, work *modfile.WorkFile) {
	directory := filepath.Join(root, filepath.FromSlash(path.Dir(file)))
	for _, entry := range work.Use {
		if module, ok := relativePath(root, moduleManifest(directory, entry.Path)); ok && d.modules[path.Dir(module)] {
			member := path.Dir(module)
			if !slices.Contains(d.members[file], member) {
				d.members[file] = append(d.members[file], member)
				d.workspaces[member] = append(d.workspaces[member], file)
			}
		} else {
			d.invalid[file] = true
		}
	}
	if len(d.members[file]) == 0 {
		d.invalid[file] = true
	}
	d.recordReplacements(root, d.members[file], localReplacements(directory, work.Replace))
}

func (d discoveredModules) recordReplacements(root string, consumers, manifests []string) {
	for _, manifest := range manifests {
		if relative, ok := relativePath(root, manifest); ok {
			module := path.Dir(relative)
			d.importers[module] = append(d.importers[module], consumers...)
		}
	}
}

func (d discoveredModules) affected(changes []string) []string {
	var modules []string
	for _, change := range changes {
		if workspace := strings.TrimSuffix(change, ".sum"); path.Base(workspace) == "go.work" {
			modules = append(modules, d.members[workspace]...)
		}
		for directory := path.Dir(change); ; directory = path.Dir(directory) {
			if d.modules[directory] {
				modules = append(modules, directory)
				break
			}
			if directory == "." {
				break
			}
		}
	}
	return modules
}

func (d discoveredModules) related(module string) []string {
	modules := slices.Clone(d.importers[module])
	for _, workspace := range d.workspaces[module] {
		modules = append(modules, d.members[workspace]...)
	}
	return modules
}

func (d discoveredModules) workspace(module string, changes []string) (string, string) {
	if !d.modules[module] {
		return "", ""
	}
	candidates := slices.Sorted(slices.Values(d.workspaces[module]))
	for _, work := range slices.Sorted(maps.Keys(d.invalid)) {
		if slices.Contains(candidates, work) || (len(d.members[work]) == 0 && insidePackage(path.Dir(work), module)) ||
			slices.Contains(changes, work) && insidePackage(path.Dir(work), module) {
			return "", "Cannot resolve Go workspace " + work + "."
		}
	}
	if len(candidates) > 1 {
		return "", "Multiple Go workspaces select this module: " + strings.Join(candidates, ", ") + "."
	}
	if len(candidates) == 1 {
		return candidates[0], ""
	}
	return "", ""
}

func (out *projectResult) compareDiscovered(r projectRequest) {
	base := discoverModules(r.Base, r.Discovery.Base)
	head := discoverModules(r.Head, r.Discovery.Head)
	pending := append(base.affected(r.Changes), head.affected(r.Changes)...)
	selected := make(map[string]bool)
	for index := 0; index < len(pending); index++ {
		module := pending[index]
		if !selected[module] {
			selected[module] = true
			pending = append(pending, base.related(module)...)
			pending = append(pending, head.related(module)...)
		}
	}
	for _, side := range []struct {
		name  string
		state discoveredModules
	}{{"base", base}, {"head", head}} {
		for _, work := range slices.Sorted(maps.Keys(side.state.invalid)) {
			if len(side.state.members[work]) == 0 && (slices.Contains(r.Changes, work) || slices.Contains(r.Changes, work+".sum")) {
				out.limited(side.name, "workspace_unavailable", "Cannot resolve Go workspace "+work+".")
			}
		}
	}
	for _, module := range slices.Sorted(maps.Keys(selected)) {
		name := fmt.Sprintf("auto:linux-amd64:%s", module)
		r.Context = reviewContext{Name: name, Module: module, GOOS: "linux", GOARCH: "amd64", ModuleMode: "readonly", TypedChecks: true}
		baseWork, baseIssue := base.workspace(module, r.Changes)
		headWork, headIssue := head.workspace(module, r.Changes)
		var review projectResult
		if baseIssue != "" {
			review.limited("base", "workspace_unresolved", baseIssue)
		}
		if headIssue != "" {
			review.limited("head", "workspace_unresolved", headIssue)
		}
		if baseIssue == "" && headIssue == "" {
			review.compareWorkspaces(r, baseWork, headWork)
		}
		for _, finding := range review.Findings {
			finding.Context = name
			out.Findings = append(out.Findings, finding)
		}
		for _, issue := range review.Coverage {
			issue.Context = name
			out.Coverage = append(out.Coverage, issue)
		}
	}
}
