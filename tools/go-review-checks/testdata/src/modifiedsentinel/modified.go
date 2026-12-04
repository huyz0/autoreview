package modifiedsentinel

import "os"

func rewritten(path string) bool {
	_, err := os.Stat(path)
	os.ErrNotExist = err
	return err == os.ErrNotExist
}

func passesAddressOfSentinel(path string, change func(*error)) bool {
	_, err := os.Stat(path)
	change(&os.ErrPermission)
	return err == os.ErrPermission
}
