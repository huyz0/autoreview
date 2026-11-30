package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGood(tb *testing.T) {
	if got := doSomething(); got != 5 {
		tb.Errorf("got %d", got)
	}
}

func TestFailNow(t *testing.T) {
	if doSomething() != 5 {
		t.FailNow()
	}
}

func TestImmediate(t *testing.T) {
	func() {
		if doSomething() != 5 {
			t.Fatal("unexpected result")
		}
	}()
}

func TestSubtest(tb *testing.T) {
	tb.Run("child", func(t *testing.T) {
		if doSomething() != 5 {
			t.Fail()
		}
	})
}

func TestSkipped(tb *testing.T) {
	tb.Skip("requires a provisioned service")
}

func TestCleanup(tb *testing.T) {
	tb.Cleanup(func() {
		if doSomething() != 5 {
			tb.Fatal("unexpected result after cleanup")
		}
	})
}

func TestRequire(tb *testing.T) {
	require.Equal(tb, 5, doSomething())
}
