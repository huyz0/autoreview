package splitcount

import (
	"bytes"
	text "strings"
)

const delimiter = ","

func countStrings(input string) int {
	return len(text.Split(input, delimiter)) // want `Use strings.Count`
}

func countBytes(input []byte) int {
	return len(bytes.Split(input, []byte(delimiter))) // want `Use bytes.Count`
}

func variableDelimiter(input, separator string) int {
	return len(text.Split(input, separator))
}

func runeParts(input string) int {
	return len(text.Split(input, ""))
}

func shadowedLength(input string, len func([]string) int) int {
	return len(text.Split(input, delimiter))
}

func shadowedSplit(input string, text struct{ Split func(string, string) []string }) int {
	return len(text.Split(input, delimiter))
}

func useParts(input string) []string {
	return text.Split(input, delimiter)
}
