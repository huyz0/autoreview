package main

import "testing"

func TestNothing(t *testing.T) {
	unused := func() { t.Fatal("callback never runs") }
	_ = unused
	dir := t.TempDir()
	x := doSomething(dir)
	_ = x
}
