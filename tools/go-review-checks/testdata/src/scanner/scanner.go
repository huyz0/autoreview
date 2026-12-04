package scanner

import (
	reader "bufio"
	"io"
)

func discarded(r io.Reader) ([]string, error) {
	s := reader.NewScanner(r)
	var result []string
	for s.Scan() { // want "Check this scanner's Err after the loop"
		result = append(result, s.Text())
	}
	return result, nil
}

func scansBoth(r io.Reader) error {
	s := reader.NewScanner(r)
	t := reader.NewScanner(r)
	_ = t.Err()
	for s.Scan() { // want "Check this scanner's Err after the loop"
		_ = s.Text()
	}
	return nil
}

func observed(r io.Reader) error {
	s := reader.NewScanner(r)
	for s.Scan() {
		_ = s.Bytes()
	}
	return s.Err()
}

func bounded(r io.Reader) error {
	s := reader.NewScanner(r)
	for s.Scan() {
		if s.Text() == "ready" {
			break
		}
	}
	return nil
}

type other struct{}

func (other) Scan() bool { return false }

func fake() error {
	s := other{}
	for s.Scan() {
	}
	return nil
}
