package resources

import (
	"io/ioutil"
	files "os"
	"sync"
)

func overwriteSamePath(path string) {
	alias := path
	go files.WriteFile(path, []byte("first"), 0600)
	go files.WriteFile(alias, []byte("second"), 0600) // want `writes can truncate and replace the same file`
}

func overwriteFromCaller() error {
	go files.WriteFile("output", []byte("first"), 0600)
	return ioutil.WriteFile("out"+"put", nil, 0600) // want `writes can truncate and replace the same file`
}

func overwriteFromWorker(path string) error {
	go func(out string) { _ = files.WriteFile(out, []byte("first"), 0600) }(path)
	return files.WriteFile(path, []byte("second"), 0600) // want `writes can truncate and replace the same file`
}

func differentPaths() {
	go files.WriteFile("first", []byte("a"), 0600)
	go files.WriteFile("second", []byte("b"), 0600)
}

func samePayload(path string) {
	go files.WriteFile(path, []byte("same"), 0600)
	go files.WriteFile(path, []byte("same"), 0600)
}

func emptyPath() {
	go files.WriteFile("", []byte("first"), 0600)
	go files.WriteFile("", []byte("second"), 0600)
}

func explicitOrder(path string) error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = files.WriteFile(path, []byte("first"), 0600)
	}()
	<-done
	return files.WriteFile(path, []byte("second"), 0600)
}

func writesInDifferentBranches(path string, first bool) {
	if first {
		go files.WriteFile(path, []byte("first"), 0600)
	} else {
		go files.WriteFile(path, []byte("second"), 0600)
	}
}

func serializedByMutex(path string) {
	var mu sync.Mutex
	go func() {
		mu.Lock()
		defer mu.Unlock()
		_ = files.WriteFile(path, []byte("first"), 0600)
	}()
	mu.Lock()
	defer mu.Unlock()
	_ = files.WriteFile(path, []byte("second"), 0600)
}

func writesAtDistinctOffsets(file *files.File) {
	go file.WriteAt([]byte("first"), 0)
	go file.WriteAt([]byte("second"), 5)
}

func firstPayloadIsMutable(path string) {
	data := []byte("first")
	data[0] = 'F'
	go files.WriteFile(path, data, 0600)
	go files.WriteFile(path, []byte("second"), 0600)
}
