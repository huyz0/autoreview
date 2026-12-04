package errorreturns

import (
	"encoding/binary"
	"io"
	"os"
)

func decodeReader(input io.Reader) (uint32, error) {
	var header [4]byte
	if _, err := input.Read(header[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(header[:]), nil // want `single Read can succeed without filling`
}

func decodeFile(input *os.File) (uint16, error) {
	var header [2]byte
	bytes := header[:]
	if _, err := input.Read(bytes); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(bytes), nil // want `single Read can succeed without filling`
}

func fullRead(input io.Reader) (uint32, error) {
	var header [4]byte
	if _, err := io.ReadFull(input, header[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(header[:]), nil
}

func checksReadCount(input io.Reader) (uint32, error) {
	var header [4]byte
	count, err := input.Read(header[:])
	if err != nil {
		return 0, err
	}
	if count != len(header) {
		return 0, io.ErrUnexpectedEOF
	}
	return binary.BigEndian.Uint32(header[:]), nil
}

func paddedBeforeRead(input io.Reader) (uint32, error) {
	header := [4]byte{0xff, 0xff, 0xff, 0xff}
	if _, err := input.Read(header[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(header[:]), nil
}
