package main

import (
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"
)

func TestScanner(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), scannerAnalyzer, "scanner")
}

func TestRetry(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), retryAnalyzer, "retry")
}

func TestResponse(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), responseAnalyzer, "response")
}

func TestResourceContracts(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), resourceAnalyzer, "resources")
}

func TestInterfaceValues(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), interfaceAnalyzer, "interfacevalues")
}

func TestChannelLifecycle(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), channelAnalyzer, "channels")
}

func TestLocalMutex(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), mutexAnalyzer, "mutex")
}

func TestSplitCount(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), splitCountAnalyzer, "splitcount")
}

func TestTimeContracts(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), timeContractAnalyzer, "timecontracts")
}

func TestSliceCopy(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), sliceCopyAnalyzer, "slicecopy")
}

func TestErrorReturns(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), errorReturnAnalyzer, "errorreturns", "modifiedsentinel")
}

func TestGroupContext(t *testing.T) {
	analysistest.Run(t, filepath.Join(analysistest.TestData(), "errgroup"), groupContextAnalyzer, ".")
}

func TestLibraryContracts(t *testing.T) {
	analysistest.Run(t, filepath.Join(analysistest.TestData(), "librarycontracts"), libraryContractAnalyzer, ".")
}

func TestFileLifecycle(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), fileAnalyzer, "filelifecycle")
}

func TestWaitGroup(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), waitGroupAnalyzer, "waitgroup")
}

func TestSignalLifecycle(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), signalAnalyzer, "signallifecycle")
}
