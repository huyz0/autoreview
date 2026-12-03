package example
import "strconv"
func read(input string) (int, error) {
    n, err := strconv.Atoi(input)
    return n, err
}
