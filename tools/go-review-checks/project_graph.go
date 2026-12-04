package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/mod/modfile"
)

type packageError struct {
	Pos string
	Err string
}

type moduleInfo struct {
	Path, Version, Dir, GoVersion string
	Replace                       *moduleInfo
}

type listedPackage struct {
	Dir, ImportPath, Name, ForTest                   string
	DepOnly                                          bool
	GoFiles, CgoFiles, TestGoFiles, XTestGoFiles     []string
	EmbedFiles, TestEmbedFiles, XTestEmbedFiles      []string
	CFiles, CXXFiles, MFiles, HFiles, FFiles, SFiles []string
	SwigFiles, SwigCXXFiles, SysoFiles               []string
	Imports, TestImports, XTestImports               []string
	ImportMap                                        map[string]string
	Error                                            *packageError
	DepsErrors                                       []packageError
	Module                                           *moduleInfo
}

type packageFacts struct {
	fileSet, imports, modules []string
	directory, name, forTest  string
	selected                  bool
	errors                    []packageError
}

type snapshot struct {
	root, dir, workspace string
	packages             map[string]packageFacts
}

func (out *projectResult) loadSnapshot(r projectRequest, side, root string) *snapshot {
	state := &snapshot{root: root, packages: make(map[string]packageFacts)}
	module := filepath.Join(r.Context.Module, "go.mod")
	manifest, err := checkedPath(root, module)
	if errors.Is(err, os.ErrNotExist) {
		return state
	}
	if err != nil {
		out.limited(side, "module_unavailable", "Cannot read the configured go.mod inside this snapshot.")
		return nil
	}
	state.dir = filepath.Dir(manifest)
	if err := state.checkLocalModules(manifest, r.Context.Workspace); err != nil {
		out.limited(side, "module_unavailable", err.Error())
		return nil
	}
	const fields = "Dir,ImportPath,Name,ForTest,DepOnly,GoFiles,CgoFiles,TestGoFiles,XTestGoFiles,EmbedFiles,TestEmbedFiles,XTestEmbedFiles,CFiles,CXXFiles,MFiles,HFiles,FFiles,SFiles,SwigFiles,SwigCXXFiles,SysoFiles,Imports,TestImports,XTestImports,ImportMap,Error,DepsErrors,Module"
	stdout, stderr, err := runGo(r, state, "list", []string{"-e", "-deps", "-test", "-json=" + fields}, []string{"./..."})
	if err != nil {
		out.limited(side, "package_list_failed", "Could not list packages in this build context: "+commandFailure(err, stderr))
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(stdout))
	for {
		var pkg listedPackage
		err := decoder.Decode(&pkg)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || pkg.ImportPath == "" {
			out.limited(side, "package_list_failed", "Go returned an invalid package list.")
			return nil
		}
		state.packages[pkg.ImportPath] = pkg.facts(root)
	}
	return state
}

func (pkg listedPackage) facts(root string) packageFacts {
	// The synthetic test main is named <import>.test. Vet selects it through
	// the real package and must not receive it as a separate import target.
	files := slices.Concat(pkg.GoFiles, pkg.CgoFiles, pkg.TestGoFiles, pkg.XTestGoFiles, pkg.EmbedFiles,
		pkg.TestEmbedFiles, pkg.XTestEmbedFiles, pkg.CFiles, pkg.CXXFiles, pkg.MFiles, pkg.HFiles,
		pkg.FFiles, pkg.SFiles, pkg.SwigFiles, pkg.SwigCXXFiles, pkg.SysoFiles)
	var selectedFiles []string
	for _, path := range files {
		if !filepath.IsAbs(path) {
			path = filepath.Join(pkg.Dir, path)
		}
		if relative, ok := relativePath(root, path); ok {
			selectedFiles = append(selectedFiles, relative)
		}
	}
	directory, _ := relativePath(root, pkg.Dir)
	imports := slices.Concat(pkg.Imports, pkg.TestImports, pkg.XTestImports)
	for index, path := range imports {
		if resolved, ok := pkg.ImportMap[path]; ok {
			imports[index] = resolved
		}
	}
	var moduleDigests []string
	for module := pkg.Module; module != nil; module = module.Replace {
		local, _ := relativePath(root, module.Dir)
		moduleDigests = append(moduleDigests, strings.Join([]string{module.Path, module.Version, module.GoVersion, local}, "\x00"))
	}
	packageErrors := slices.Clone(pkg.DepsErrors)
	if pkg.Error != nil {
		packageErrors = append(packageErrors, *pkg.Error)
	}
	slices.Sort(selectedFiles)
	slices.Sort(imports)
	syntheticTestMain := pkg.Name == "main" && strings.HasSuffix(pkg.ImportPath, ".test") && len(selectedFiles) == 0
	return packageFacts{
		fileSet: slices.Compact(selectedFiles), imports: slices.Compact(imports), modules: moduleDigests,
		directory: directory, name: pkg.Name, forTest: pkg.ForTest, errors: packageErrors,
		selected: !pkg.DepOnly && pkg.ForTest == "" && directory != "" && !syntheticTestMain,
	}
}

func checkedPath(root, relative string) (string, error) {
	path, err := filepath.EvalSymlinks(filepath.Join(root, relative))
	if err != nil {
		return "", err
	}
	if _, ok := relativePath(root, path); !ok {
		return "", errors.New("input resolves outside the checked-out repository")
	}
	return path, nil
}

func relativePath(root, path string) (string, bool) {
	if root == "" || !filepath.IsAbs(path) {
		return "", false
	}
	path, err := filepath.Rel(root, path)
	return filepath.ToSlash(path), err == nil && filepath.IsLocal(path)
}

func (s *snapshot) checkLocalModules(manifest, workspace string) error {
	queue := []string{manifest}
	if workspace != "" {
		workPath, err := checkedPath(s.root, workspace)
		if err == nil {
			data, err := os.ReadFile(workPath)
			if err != nil {
				return errors.New("cannot read the configured Go workspace")
			}
			work, err := modfile.ParseWork(workspace, data, nil)
			if err != nil {
				return errors.New("cannot parse the configured Go workspace")
			}
			s.workspace = workPath
			folder := filepath.Dir(workPath)
			for _, used := range work.Use {
				queue = append(queue, moduleManifest(folder, used.Path))
			}
			queue = append(queue, localReplacements(folder, work.Replace)...)
		} else if !errors.Is(err, os.ErrNotExist) {
			return errors.New("the configured Go workspace is unavailable inside this snapshot")
		}
	}
	validated := make(map[string]bool)
	for len(queue) != 0 {
		path := queue[0]
		queue = queue[1:]
		relative, ok := relativePath(s.root, path)
		if !ok {
			return errors.New("a Go workspace member or local module replacement resolves outside this snapshot")
		}
		resolved, err := checkedPath(s.root, relative)
		if err != nil {
			return fmt.Errorf("module %s is unavailable inside this snapshot", relative)
		}
		if validated[resolved] {
			continue
		}
		validated[resolved] = true
		data, err := os.ReadFile(resolved)
		if err != nil {
			return fmt.Errorf("cannot read Go module %s", relative)
		}
		module, err := modfile.Parse(relative, data, nil)
		if err != nil {
			return fmt.Errorf("cannot parse Go module %s", relative)
		}
		queue = append(queue, localReplacements(filepath.Dir(resolved), module.Replace)...)
	}
	return nil
}

func localReplacements(dir string, replacements []*modfile.Replace) []string {
	var paths []string
	for _, replacement := range replacements {
		if replacement.New.Version != "" {
			continue
		}
		paths = append(paths, moduleManifest(dir, replacement.New.Path))
	}
	return paths
}

func moduleManifest(dir, path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	return filepath.Join(path, "go.mod")
}

type packageCauses map[string]map[string]bool

func affectedPackages(r projectRequest, base, head *snapshot) packageCauses {
	seeds := make(packageCauses)
	workspaceInputs := make(map[string]bool)
	for _, state := range []*snapshot{base, head} {
		if path, ok := relativePath(state.root, state.workspace); ok {
			workspaceInputs[path] = true
			workspaceInputs[path+".sum"] = true
		}
	}
	for _, pkg := range slices.Concat(slices.Collect(maps.Keys(base.packages)), slices.Collect(maps.Keys(head.packages))) {
		old, new := base.packages[pkg], head.packages[pkg]
		for _, path := range r.Changes {
			if slices.Contains(old.fileSet, path) || slices.Contains(new.fileSet, path) ||
				slices.Contains(r.Context.Inputs, path) || changedModuleFacts(r.Context, path, workspaceInputs[path], old, new) {
				seeds.add(pkg, path)
			}
		}
	}
	parents := make(map[string][]string)
	for _, state := range []*snapshot{base, head} {
		for path, pkg := range state.packages {
			for _, dependency := range pkg.imports {
				parents[dependency] = append(parents[dependency], path)
			}
			if pkg.forTest != "" {
				parents[path] = append(parents[path], pkg.forTest)
			}
		}
	}
	selection := make(packageCauses)
	for seed, causes := range seeds {
		for cause := range causes {
			queue := []string{seed}
			for len(queue) != 0 {
				path := queue[0]
				queue = queue[1:]
				if selection.add(path, cause) {
					queue = append(queue, parents[path]...)
				}
			}
		}
	}
	return selection
}

func (selection packageCauses) add(pkg, path string) bool {
	if selection[pkg] == nil {
		selection[pkg] = make(map[string]bool)
	}
	previous := selection[pkg][path]
	selection[pkg][path] = true
	return !previous
}

func changedModuleFacts(c reviewContext, path string, workspaceInput bool, old, new packageFacts) bool {
	file := filepath.Base(path)
	if file != "go.mod" && file != "go.sum" && file != "go.work" && file != "go.work.sum" && !strings.HasSuffix(path, "vendor/modules.txt") {
		return false
	}
	config := filepath.ToSlash(filepath.Join(c.Module, "go.mod"))
	directory := filepath.ToSlash(filepath.Dir(path))
	buildChanged := !slices.Equal(old.modules, new.modules) || !slices.Equal(old.imports, new.imports) ||
		!slices.Equal(old.fileSet, new.fileSet) || !reflect.DeepEqual(old.errors, new.errors)
	return buildChanged && (path == config || workspaceInput ||
		insidePackage(directory, old.directory) || insidePackage(directory, new.directory))
}

func insidePackage(parent, child string) bool {
	return child != "" && (parent == "." || parent == child || strings.HasPrefix(child, parent+"/"))
}
