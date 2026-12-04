package errorreturns

import (
	"errors"
	fileSystem "io/fs"
	osAlias "os"
)

func wrongGuard(first func() error, next func() (int, error)) (int, error) {
	startErr := first()
	if startErr != nil {
		return 0, startErr
	}
	value, workErr := next()
	if startErr != nil { // want `condition checks an earlier error that is already known to be nil`
		return 0, workErr
	}
	return value, nil
}

func wrongGuardWithEquality(first, next func() error) error {
	startErr := first()
	if startErr != nil {
		return startErr
	}
	workErr := next()
	if nil == startErr { // want `condition checks an earlier error that is already known to be nil`
		return nil
	}
	return workErr
}

func stillPropagatesFreshError(first, next func() error) error {
	startErr := first()
	if startErr != nil {
		return startErr
	}
	workErr := next()
	if startErr != nil {
		return workErr
	}
	return workErr
}

func typedZeroReturned(work func() (int, error)) (int, error) {
	var result error
	alias := result
	value, err := work()
	if err != nil {
		return 0, alias // want `error variable is nil on the failure branch`
	}
	return value, nil
}

func laterErrorIsReturned(work func() (int, error)) (int, error) {
	var result error
	value, err := work()
	if err != nil {
		result = err
		return 0, result
	}
	return value, nil
}

func expectedFailure(work func() error) error {
	var result error
	err := work()
	if errors.Is(err, fileSystem.ErrNotExist) {
		if err != nil {
			return result
		}
	}
	return err
}

func intentionalLiteral(work func() error) error {
	if err := work(); err != nil {
		return nil
	}
	return nil
}

func comparesFileError(path string) bool {
	_, err := osAlias.Stat(path)
	checked := err
	return fileSystem.ErrNotExist == checked // want `wraps failures in a PathError`
}

func comparesOtherFileError(path string) bool {
	_, err := osAlias.Lstat(path)
	return err != osAlias.ErrPermission // want `wraps failures in a PathError`
}

func checksChain(path string) bool {
	_, err := osAlias.Stat(path)
	return errors.Is(err, fileSystem.ErrNotExist)
}

func mayReturnUnwrappedError(errorSource func() error) bool {
	return errorSource() == fileSystem.ErrNotExist
}
