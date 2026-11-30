package example

func cloneBytes(src []byte) []byte {
	var dst []byte = make([]byte, len(src))
	copy(dst, src)
	return dst
}
