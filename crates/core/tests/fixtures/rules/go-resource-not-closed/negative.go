package main
import "os"

func f() {
	f, err := os.Open("a.txt")
	if err != nil {
		return
	}
	defer f.Close()
}

func closure() error {
	f, err := os.Open("a.txt")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return decode(f)
}

func handOff(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return f, nil
}
