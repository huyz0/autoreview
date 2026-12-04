package interfacevalues

func wrongAssertion() string {
	value := any(42)
	return value.(string) // want "concrete type that cannot satisfy this assertion"
}

func expectedFailure() bool {
	value := any(42)
	_, ok := value.(string)
	return ok
}

func validAssertion() int {
	return any(42).(int)
}

func compareSlices() bool {
	return any([]int{1}) == any([]int{1}) // want "Comparing them panics"
}

func differentComparableDynamicTypes() bool {
	return any([]int{1}) == any([]string{"one"})
}

func compareNil() bool {
	return any([]int{}) != nil
}
