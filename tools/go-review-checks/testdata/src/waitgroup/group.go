package waitgroup

import "sync"

func unmatched() {
	var group sync.WaitGroup
	group.Done() // want `counter negative`
}

func extraDecrement() {
	var group sync.WaitGroup
	group.Add(1)
	alias := &group
	alias.Add(-2) // want `counter negative`
}

func waitsForever() {
	var group sync.WaitGroup
	group.Add(1)
	group.Wait() // want `with a positive counter`
	group.Done()
}

func balanced() {
	var group sync.WaitGroup
	group.Add(2)
	group.Done()
	group.Add(-1)
	group.Wait()
}

func supervised() {
	var group sync.WaitGroup
	group.Add(1)
	go group.Done()
	group.Wait()
}

func dynamic(delta int) {
	var group sync.WaitGroup
	group.Add(delta)
	group.Done()
}
