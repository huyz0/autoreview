package modifiedsentinel

import . "os"

func changedDotImport(path string) bool {
	_, err := Stat(path)
	ErrClosed = err
	return err == ErrClosed
}
