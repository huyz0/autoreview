package filelifecycle

import "os"

func earlyReturn(name string, skip bool) error {
	file, err := os.Open(name) // want `return after opening the file without closing it`
	if err != nil {
		return err
	}
	if skip {
		return nil
	}
	defer file.Close()
	return nil
}

func implicitReturn(name string) {
	file, err := os.Open(name) // want `return after opening the file without closing it`
	if err != nil {
		return
	}
	_ = file.Name()
}

func nameBeforeCheck(name string) (string, error) {
	file, err := os.Open(name)
	path := file.Name() // want `Check the open error before calling File.Name`
	if err != nil {
		return "", err
	}
	return path, file.Close()
}

func transferred(name string) (*os.File, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return file, nil
}

func closedOnEveryExit(name string, skip bool) error {
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	if skip {
		return file.Close()
	}
	defer file.Close()
	return nil
}

func closedBeforeGuard(name string) error {
	file, err := os.Open(name)
	defer file.Close()
	if err != nil {
		return err
	}
	return nil
}

func impossibleLeak(name string, skip bool) error {
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	if skip {
		return file.Close()
	}
	if skip {
		return nil
	}
	return file.Close()
}

func correlatedCleanup(name string, skip bool) error {
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	if skip {
		defer file.Close()
	}
	if skip {
		return nil
	}
	return file.Close()
}

func escaped(name string, closeElsewhere func(*os.File)) error {
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	closeElsewhere(file)
	return nil
}
