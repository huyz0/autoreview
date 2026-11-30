package example

import (
	"os"
	"path/filepath"
)

func skipSubdirectories(root string) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, _ error) error {
		if info.IsDir() && path != root {
			return filepath.SkipDir
		}
		return nil
	})
}
