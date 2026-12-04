# Go receive blocked by its producer's mutex

The pinned channel-guarded-with-mutex positive at line 29 starts an independent sender before acquiring the mutex. Its receiving goroutine does not establish a cycle with that sender. The earlier archived Go concurrency replay and 3bae0a21 fixture commit leave that positive and its line 16 clean control quiet. This supplement defines a smaller source-only proof, with a local wait that cannot complete in any schedule reaching the receive.

## Candidate contract

1. Bind a local zero-value sync.Mutex to the stock sync import and a distinct local channel to the stock make builtin. Require the channel to be open and empty at the receive. A positive buffer capacity does not establish an available queued value.
2. Prove that the caller's Lock has completed before launching the only goroutine that can send on or close the channel. The launched function must reach another Lock on the exact same mutex before its send or close. It can release the lock before sending, but it must acquire it first.
3. Find a direct blocking receive in the caller before it can release the mutex. A deferred release runs after a return operand is evaluated. Keep ordinary receives separate from a select with a default or other possible communication.
4. Reject escapes, reassignment, address aliases beyond the analyzed proof, extra producers or closers, unknown calls with ownership, and any other possible release of the mutex. Go permits one goroutine to unlock a mutex locked by another, so lexical acquisition alone is insufficient. Reject customized interface lockers until the concrete lock contract is established.

Under these conditions the channel cannot deliver a value or a closed-channel result until the producer advances past its Lock. The producer cannot do so until the caller releases the mutex. Normal completion of the receive is impossible on the proven path. Other goroutines may still be active. The contract makes no whole-process deadlock or scheduling fairness claim. [Go receive operator](https://go.dev/ref/spec#Receive_operator) · [Go return and defer order](https://go.dev/ref/spec#Defer_statements) · [Go sync.Mutex](https://pkg.go.dev/sync#Mutex)

## Exact fixture expectations

The smallest proposed native implementation reports go-channel-receive-blocked-by-held-mutex at these four locations in mutex/contract.go. These are proposed candidate results. The existing analyzer produces no hit for that ID.

| Line | Function | Proof |
| --- | --- | --- |
| 18 | DirectUnbuffered | Empty unbuffered channel, only send behind the lock, deferred release after the return operand. |
| 30 | DirectEmptyBuffer | Empty channel with capacity one, receive before explicit Unlock. |
| 45 | CloseOnlyPeer | Sole closer needs the lock before it can make the receive ready. |
| 58 | BarrierBeforeSend | The producer must first acquire and release the same lock. The send itself need not hold it. |

The clean cases are the prefilled receive at 72, buffer-room send at 85, separately locked producer at 98, release before receive at 111, select default at 125, preclosed cancellation channel at 145, independently closable channel at 195, first prefetched receive at 249 and two compatible read locks with no waiting writer at 263. Exclude caller-supplied cancellation at 163, producer launch before the caller acquires the lock at 180, escaped channel at 209 and interface locker at 221. Those four are unresolved because scheduling, cancellation, another participant or concrete lock behavior can change the result. [Go send statements](https://go.dev/ref/spec#Send_statements) · [Go select readiness](https://go.dev/ref/spec#Select_statements) · [Go sync.RWMutex](https://pkg.go.dev/sync#RWMutex)

Optional proof extensions are stable local pointer identity at line 235, a second receive after consuming all buffered values at 250, and a held read lock with a producer requiring an incompatible write lock at 276. The earlier locks/locks.go case at 23 adds a package-local method and an exact receiver alias. The narrow replay keeps these four anchors separate so adding method dispatch, queue updates, or read/write lock modeling does not silently change the first contract.

## Verified replay

The test-built AutoReview archive at 5499f7c79e4be074144b8e606739da0668d94b33 produced no mapped findings for the 20 marked anchors. The exact double replay took 6.897 seconds and matched the full receipt bytes. It recorded no coverage skips, zero adopted children, and 39 PID 1 zombies before and after. Two unrelated Staticcheck findings at lines 55 and 190 concern the deliberate lock barriers. The first attempted replay lacked the production Go probe environment and did record an unrelated Go error-type verification skip. The verified replay configured the archived Go binary and probe explicitly.

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
export AUTOREVIEW_GO_BINARY="$AUTOREVIEW_TEST_GO_BINARY"
export AUTOREVIEW_GO_ERROR_PROBE="$AUTOREVIEW_TEST_GO_PROBE"
python3 /workspace/audit-runtime/supervise.py --timeout 150 -- \
  python3 docs/semgrep-audit/go-concurrency-lifecycle/replay_mutex_contract.py \
    /workspace/audit-runtime/verified-clis/nacl-node-azure-5499f7c7 \
    --compare docs/semgrep-audit/go-concurrency-lifecycle/mutex-baseline.json
~~~

Pass an integrated test-built binary, `--candidate-commit` with its exact source SHA, and `--upstream` with the Semgrep checkout. The replay expects four findings in authored controls and none in the unchanged pin. It records two unrelated result-use coverage skips for `fmt.Println` at lines 17 and 32 in the raw pin. Add `--include-extensions` only after proving all four additional anchors. The runner checks Go syntax and performs static review without running fixture bodies.
