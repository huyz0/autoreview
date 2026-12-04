package channels

func sendsThroughCapture(take bool) {
	results := make(chan int)
	go func() { // want `unbuffered channel with no receiver`
		results <- 1
		if take {
			return
		}
	}()
}

func sendsThroughSendOnlyConversion() {
	results := make(chan int)
	go func(out chan<- int) { // want `unbuffered channel with no receiver`
		out <- 1
	}(results)
}

func getsReceived() int {
	results := make(chan int)
	go func() { results <- 1 }()
	return <-results
}

func capturedBuffer() {
	results := make(chan int, 1)
	go func() { results <- 1 }()
}

func hasCancellation(done <-chan struct{}) {
	results := make(chan int)
	go func() {
		select {
		case results <- 1:
		case <-done:
		}
	}()
}

func mayChangeDestination(other chan int) {
	results := make(chan int)
	go func() { results <- 1 }()
	results = other
}
