package foo

import "os"

func f(x int) int {
	if x > 0 {
		return x
	}
	return 0
}

// os.Exit is not a terminating statement, so Go requires this return.
func mustRun(err error) error {
	if err != nil {
		os.Exit(1)
		return err
	}
	return nil
}
