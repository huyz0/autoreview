package groupcontext

import (
	"context"

	"golang.org/x/sync/errgroup"
)

func activeGroup() error {
	var group errgroup.Group
	group.SetLimit(1)
	gate := make(chan struct{})
	group.Go(func() error { <-gate; return nil })
	group.SetLimit(2) // want `limit changes while a worker is still active`
	close(gate)
	return group.Wait()
}

func activeGroupWithContext(parent context.Context) error {
	group, _ := errgroup.WithContext(parent)
	gate := make(chan struct{}, 1)
	group.Go(func() error { <-gate; return nil })
	group.SetLimit(2) // want `limit changes while a worker is still active`
	close(gate)
	return group.Wait()
}

func setBeforeLaunch() error {
	var group errgroup.Group
	group.SetLimit(2)
	gate := make(chan struct{})
	group.Go(func() error { <-gate; return nil })
	close(gate)
	return group.Wait()
}

func setAfterWait() error {
	var group errgroup.Group
	gate := make(chan struct{})
	group.Go(func() error { <-gate; return nil })
	close(gate)
	if err := group.Wait(); err != nil {
		return err
	}
	group.SetLimit(2)
	return nil
}

func setOtherGroup(other *errgroup.Group) error {
	var group errgroup.Group
	gate := make(chan struct{})
	group.Go(func() error { <-gate; return nil })
	other.SetLimit(2)
	close(gate)
	return group.Wait()
}

func setAfterAnUnreachableLaunch() {
	var group errgroup.Group
	group.SetLimit(0)
	gate := make(chan struct{})
	group.Go(func() error { <-gate; return nil })
	group.SetLimit(2)
}

func findsLimitAfterOpeningGate(release func(chan struct{}) int) error {
	var group errgroup.Group
	gate := make(chan struct{})
	group.Go(func() error { <-gate; return nil })
	group.SetLimit(release(gate))
	return group.Wait()
}
