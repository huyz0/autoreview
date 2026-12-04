package channels

func closedAlias() {
	owner := make(chan int, 1)
	alias := owner
	close(owner)
	alias <- 1 // want "same channel has already been closed"
}

func repeatedClose() {
	owner := make(chan int)
	close(owner)
	close(owner) // want "channel that has already been closed"
}

func afterBranch(fail bool) {
	owner := make(chan int, 1)
	close(owner)
	if fail {
		owner <- 1 // want "same channel has already been closed"
	}
}

func conditionalClose(closing bool) {
	owner := make(chan int, 1)
	if closing {
		close(owner)
	} else {
		owner <- 1
	}
}

func distinct() {
	a, b := make(chan int), make(chan int, 1)
	close(a)
	b <- 1
}

func deferredClose() {
	owner := make(chan int, 1)
	defer close(owner)
	owner <- 1
}

func disabledSelect(other <-chan int) {
	var disabled chan int
	select {
	case <-disabled:
	case <-other:
	}
}

func blocked() {
	var disabled chan int
	<-disabled // want "receives from a nil channel"
}

func sendResult(result chan<- int) {
	result <- 1
}

func strandedWorker() {
	result := make(chan int)
	go sendResult(result) // want "unbuffered channel with no receiver"
}

func bufferedWorker() {
	result := make(chan int, 1)
	go sendResult(result)
}

func receivedResult() int {
	result := make(chan int)
	go sendResult(result)
	return <-result
}

func transferredResult() <-chan int {
	result := make(chan int)
	go sendResult(result)
	return result
}

func emptyRange() {
	queue := make(chan int)
	for range queue { // want `local channel has no remaining sender or closer`
		break
	}
}

func drainsOnly() int {
	queue := make(chan int, 1)
	queue <- 1
	total := 0
	for item := range queue { // want `local channel has no remaining sender or closer`
		total += item
	}
	return total
}

func drainsWithEmptyBody() {
	queue := make(chan int, 1)
	queue <- 1
	for range queue { // want `local channel has no remaining sender or closer`
	}
}

func exitsEarly() {
	queue := make(chan int, 1)
	queue <- 1
	for range queue {
		break
	}
}

func closedRange() {
	queue := make(chan int, 1)
	queue <- 1
	close(queue)
	for range queue {
	}
}

func externalRange(queue <-chan int) {
	for range queue {
	}
}
