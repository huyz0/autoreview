package waitgroup

import "sync"

func extraDone() {
	var group sync.WaitGroup
	group.Go(func() {
		defer group.Done() // want `callback's extra Done can make its counter negative`
	})
	group.Wait()
}

func immediateDone() {
	var group sync.WaitGroup
	group.Go(func() {
		group.Done() // want `callback's extra Done can make its counter negative`
	})
	group.Wait()
}

func automaticDone(task func()) {
	var group sync.WaitGroup
	group.Go(func() { task() })
	group.Wait()
}

func completionBelongsToAnotherGroup(other *sync.WaitGroup) {
	var group sync.WaitGroup
	group.Go(func() { defer other.Done() })
	group.Wait()
}

func additionalCounterSlot() {
	var group sync.WaitGroup
	group.Add(1)
	group.Go(func() { group.Done() })
	group.Wait()
}
