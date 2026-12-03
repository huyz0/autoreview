package example

import "strconv"

func readUnchecked(input string) int {
	n, _ := strconv.Atoi(input)
	return n
}
