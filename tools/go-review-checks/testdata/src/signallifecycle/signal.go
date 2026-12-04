package signallifecycle

import (
	"context"
	"os"

	"os/signal"
)

func wait(parent context.Context) {
	events := make(chan os.Signal, 1)
	signal.Notify(events, os.Interrupt) // want `private signal channel still registered`
	select {
	case <-events:
	case <-parent.Done():
	}
}

func stopped(parent context.Context) {
	events := make(chan os.Signal, 1)
	signal.Notify(events, os.Interrupt)
	defer signal.Stop(events)
	select {
	case <-events:
	case <-parent.Done():
	}
}

func reset() {
	events := make(chan os.Signal, 1)
	signal.Notify(events, os.Interrupt)
	defer signal.Reset(os.Interrupt)
}

func retained() chan os.Signal {
	events := make(chan os.Signal, 1)
	signal.Notify(events, os.Interrupt)
	return events
}

func dropped(parent context.Context) context.Context {
	child, _ := signal.NotifyContext(parent, os.Interrupt) // want `Keep and call the stop function`
	return child
}

func transferred(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt)
}
