package resources

import (
	"io"
	"os/exec"
	"sync"
)

func readAfterWait(cmd *exec.Cmd) ([]byte, error) {
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if err := cmd.Wait(); err != nil {
		return nil, err
	}
	return io.ReadAll(pipe) // want `Wait has already closed this command's output pipe`
}

func readFromStderrAfterWait(cmd *exec.Cmd, buf []byte) (int, error) {
	pipe, err := cmd.StderrPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	same := cmd
	if err := same.Wait(); err != nil {
		return 0, err
	}
	return pipe.Read(buf) // want `Wait has already closed this command's output pipe`
}

func readBeforeWait(cmd *exec.Cmd) (int64, error) {
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	count, err := io.Copy(io.Discard, pipe)
	if err != nil {
		return 0, err
	}
	return count, cmd.Wait()
}

func waitsOnDifferentCommand(cmd, other *exec.Cmd) ([]byte, error) {
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := other.Wait(); err != nil {
		return nil, err
	}
	return io.ReadAll(pipe)
}

func branchWithoutWait(cmd *exec.Cmd, skip bool) ([]byte, error) {
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if !skip {
		if err := cmd.Wait(); err != nil {
			return nil, err
		}
	}
	return io.ReadAll(pipe)
}

func waitsBeforeJoiningPipeWorker(cmd *exec.Cmd) error {
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	var readers sync.WaitGroup
	readers.Add(1)
	go func() {
		defer readers.Done()
		_, _ = io.ReadAll(pipe)
	}()
	err = cmd.Wait() // want `Wait can close the output pipe before the started reader finishes`
	readers.Wait()
	return err
}

func joinsPipeWorkerBeforeWait(cmd *exec.Cmd) error {
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	drained := make(chan struct{})
	go func() {
		_, _ = io.ReadAll(pipe)
		close(drained)
	}()
	<-drained
	return cmd.Wait()
}

func capturedCommand(cmd *exec.Cmd) error {
	defer func() {
		if cmd.ProcessState != nil {
			_ = cmd.ProcessState.String()
		}
	}()
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go io.ReadAll(pipe)
	return cmd.Wait() // want `Wait can close the output pipe before the started reader finishes`
}

func reassignedCommand(cmd, other *exec.Cmd) error {
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { cmd = other }()
	go io.ReadAll(pipe)
	return cmd.Wait()
}
