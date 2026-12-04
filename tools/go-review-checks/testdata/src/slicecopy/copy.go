package slicecopy

func copyIntoCapacity() []byte {
	destination := make([]byte, 0, 3)
	same := destination
	copy(same, "abc") // want `copy writes zero elements`
	return destination
}

func copyIntoZeroView() []int {
	var backing [4]int
	destination := backing[1:1]
	copy(destination, []int{5, 6}) // want `copy writes zero elements`
	return destination
}

func copyIntoThreeIndexView(data []byte) {
	view := data[1:1:3]
	copy(view, "ab") // want `copy writes zero elements`
}

func countProbe() int {
	destination := make([]byte, 0, 3)
	return copy(destination, "abc")
}

func fixedByReslice() []byte {
	destination := make([]byte, 0, 3)
	destination = destination[:3]
	copy(destination, "abc")
	return destination
}

func unknownLength(input []byte) []byte {
	destination := make([]byte, 0, 3)
	copy(destination, input)
	return destination
}

func knownEmptyInput() {
	copy(make([]byte, 0, 3), "")
}

func emptyCapacity() {
	copy(make([]byte, 0), "abc")
}

func shadowed(copy func([]byte, string)) {
	copy(make([]byte, 0, 3), "abc")
}
