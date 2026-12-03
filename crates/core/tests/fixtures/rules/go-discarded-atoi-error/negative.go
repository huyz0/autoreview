package example

import "strconv"

func readChecked(input string) (int, error) {
	n, err := strconv.Atoi(input)
	return n, err
}
