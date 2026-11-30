package example

func copyValues(src []int) []int {
	var dst []int
	dst = make([]int, len(src))
	copy(dst, src)
	return dst
}
