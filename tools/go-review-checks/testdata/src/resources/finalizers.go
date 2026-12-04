package resources

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
)

func deferredGzip(output io.Writer) error {
	writer := gzip.NewWriter(output)
	defer writer.Close() // want `The deferred Close error is discarded`
	if _, err := writer.Write([]byte("data")); err != nil {
		return err
	}
	return nil
}

func deferredFlushing(output *bytes.Buffer) error {
	writer := bufio.NewWriter(output)
	defer writer.Flush() // want `The deferred Flush error is discarded`
	if _, err := writer.WriteString("data"); err != nil {
		return err
	}
	return nil
}

func writableOutput(name string) error {
	file, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close() // want `The deferred Close error is discarded`
	if _, err := file.WriteString("data"); err != nil {
		return err
	}
	return nil
}

func readingOnly(name string) error {
	file, err := os.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	return nil
}

func closedExplicitly(output io.Writer) error {
	writer := gzip.NewWriter(output)
	defer writer.Close()
	return writer.Close()
}

func joinFinalization(output io.Writer) (err error) {
	writer := gzip.NewWriter(output)
	defer func() { err = errors.Join(err, writer.Close()) }()
	return nil
}

func exitsBeforeSuccess(output io.Writer) error {
	writer := gzip.NewWriter(output)
	defer writer.Close()
	panic("stop")
	return nil
}

func overwritesFailure(file *os.File, write func() error) (err error) {
	defer func() { err = file.Close() }() // want `can replace an earlier failure`
	if failure := write(); failure != nil {
		return failure
	}
	return nil
}

func overwritesSecondSlot(output io.Writer) (written int, err error) {
	writer := gzip.NewWriter(output)
	defer func() { err = writer.Close() }() // want `can replace an earlier failure`
	return 0, errors.New("write failed")
}

func combinesFailure(file *os.File, write func() error) (err error) {
	defer func() { err = errors.Join(err, file.Close()) }()
	if failure := write(); failure != nil {
		return failure
	}
	return nil
}

func keepsFailure(file *os.File, write func() error) (err error) {
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}()
	if failure := write(); failure != nil {
		return failure
	}
	return nil
}
