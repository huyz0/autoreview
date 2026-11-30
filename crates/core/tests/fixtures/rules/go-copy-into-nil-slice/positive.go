package example

func cloneBytes(src []byte) []byte {
	var dst []byte
	copy(dst, src)
	return dst
}
