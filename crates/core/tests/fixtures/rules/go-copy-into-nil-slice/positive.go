package example

func copyValues(src []int) []int {
	var dst []int
	copy(dst, src)
	return dst
}
