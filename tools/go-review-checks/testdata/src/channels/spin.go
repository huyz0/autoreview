package channels

func spinAfterClose() {
	stream := make(chan int, 1)
	stream <- 42
	var sendOnly chan<- int = stream
	close(sendOnly)
	var receiveOnly <-chan int = stream
	for {
		<-receiveOnly // want `receive loop spins after the channel closes`
	}
}

func stopAfterClose() {
	stream := make(chan int)
	close(stream)
	for {
		if _, ok := <-stream; !ok {
			return
		}
	}
}

func rangeUntilClose() {
	stream := make(chan struct{})
	close(stream)
	for range stream {
	}
}

func waitForExternallyOwnedStream(stream <-chan int) {
	for {
		<-stream
	}
}
