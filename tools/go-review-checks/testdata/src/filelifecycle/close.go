package filelifecycle

import "os"

func confirmedClose(file *os.File, buf []byte) error {
	alias := file
	if err := file.Close(); err != nil {
		return err
	}
	_, err := alias.Read(buf) // want `uses the same file after it was successfully closed`
	return err
}

func successBranch(file *os.File) {
	if err := file.Close(); nil == err {
		_, _ = file.Stat() // want `uses the same file after it was successfully closed`
	}
}

func differentFile(file, other *os.File, buf []byte) error {
	if err := file.Close(); err != nil {
		return err
	}
	_, err := other.Read(buf)
	return err
}

func conditionalClose(file *os.File, buf []byte, closeFile bool) error {
	if closeFile {
		if err := file.Close(); err != nil {
			return err
		}
	}
	_, err := file.Read(buf)
	return err
}

func replacement(file, fresh *os.File, buf []byte) error {
	if err := file.Close(); err != nil {
		return err
	}
	*file = *fresh
	_, err := file.Read(buf)
	return err
}
