package librarycontracts

import (
	"context"

	"github.com/redis/go-redis/v9"
)

func discardsPipelineError(ctx context.Context, client *redis.Client) error {
	pipe := client.TxPipeline()
	pipe.Set(ctx, "task", "ready", 0)
	_, _ = pipe.Exec(ctx) // want `Redis pipeline execution error is discarded before returning success`
	return nil
}

func discardsCallbackError(ctx context.Context, client *redis.Client) error {
	client.Pipelined(ctx, func(pipe redis.Pipeliner) error { // want `Redis pipeline execution error is discarded before returning success`
		pipe.Set(ctx, "task", "ready", 0)
		return nil
	})
	return nil
}

func returnsPipelineError(ctx context.Context, pipe redis.Pipeliner) error {
	_, err := pipe.Exec(ctx)
	return err
}

func checksTheOnlyCommand(ctx context.Context, client *redis.Client) error {
	pipe := client.Pipeline()
	set := pipe.Set(ctx, "task", "ready", 0)
	_, _ = pipe.Exec(ctx)
	return set.Err()
}

func bestEffortPipeline(ctx context.Context, pipe redis.Pipeliner) {
	_, _ = pipe.Exec(ctx)
}

func readsResultTooEarly(ctx context.Context, client *redis.Client) (string, error) {
	pipe := client.Pipeline()
	result := pipe.Get(ctx, "task")
	value, err := result.Result() // want `result is read before the Redis pipeline executes the command`
	if err != nil {
		return "", err
	}
	_, err = pipe.Exec(ctx)
	return value, err
}

func readsAfterExec(ctx context.Context, client *redis.Client) (string, error) {
	pipe := client.Pipeline()
	result := pipe.Get(ctx, "task")
	if _, err := pipe.Exec(ctx); err != nil {
		return "", err
	}
	return result.Result()
}

func readsAfterDirectExecution(ctx context.Context, client *redis.Client) (string, error) {
	pipe := client.Pipeline()
	result := pipe.Get(ctx, "task")
	if err := client.Process(ctx, result); err != nil {
		return "", err
	}
	return result.Result()
}
