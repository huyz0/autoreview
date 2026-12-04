package checks

import "os"

func predictable() (*os.File, error) {
	// audit: native go-predictable-shared-temp-file
	return os.Create("/tmp/review-go-fixed")
}

func allocatedOwned() (*os.File, error) {
	return os.CreateTemp("", "review-*")
}
