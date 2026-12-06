package execution_test

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/execution"
)

func TestExecutionConcurrentWaiterHelper(t *testing.T) {
	if os.Getenv("KERNVEIL_EXEC_M081_HELPER") != "1" {
		return
	}
	time.Sleep(120 * time.Millisecond)
	os.Exit(7)
}

func TestManagedProcess_ConcurrentWaitersAndRepeatedShutdownPreserveExitError(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	proc, err := execution.Start(context.Background(), execution.Spec{
		Command:       exe,
		Args:          []string{"-test.run=^TestExecutionConcurrentWaiterHelper$"},
		AllowedEnv:    []string{"KERNVEIL_EXEC_M081_HELPER", "PATH", "SYSTEMROOT", "TEMP", "TMP"},
		HostEnviron:   append(os.Environ(), "KERNVEIL_EXEC_M081_HELPER=1", "TEMP="+tmp, "TMP="+tmp),
		ShutdownGrace: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Register 4 concurrent waiters BEFORE child exits.
	const nWaiters = 4
	errs := make([]error, nWaiters)
	var wg sync.WaitGroup
	wg.Add(nWaiters)
	for i := 0; i < nWaiters; i++ {
		ch := proc.WaitDone()
		go func(idx int, c <-chan error) {
			defer wg.Done()
			errs[idx] = <-c
		}(i, ch)
	}
	wg.Wait()

	for i, werr := range errs {
		if werr == nil {
			t.Fatalf("CONCURRENCY BUG (D-081-06): waiter %d received nil error for non-zero exit child!", i)
		}
	}

	err1 := proc.Shutdown()
	err2 := proc.Shutdown()
	if err1 == nil || err2 == nil || err1.Error() != err2.Error() {
		t.Fatalf("CONCURRENCY BUG (D-081-06): repeated Shutdown() lost terminal error: err1=%v err2=%v", err1, err2)
	}
}

func TestManagedProcess_ConcurrentShutdownRaceSafe(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	proc, err := execution.Start(context.Background(), execution.Spec{
		Command:       exe,
		Args:          []string{"-test.run=^TestExecutionConcurrentWaiterHelper$"},
		AllowedEnv:    []string{"KERNVEIL_EXEC_M081_HELPER", "PATH", "SYSTEMROOT", "TEMP", "TMP"},
		HostEnviron:   append(os.Environ(), "KERNVEIL_EXEC_M081_HELPER=1", "TEMP="+tmp, "TMP="+tmp),
		ShutdownGrace: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	const n = 4
	results := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx] = proc.Shutdown()
		}(i)
	}
	close(start)
	wg.Wait()
	for i, r := range results {
		if r == nil || r.Error() != results[0].Error() {
			t.Fatalf("concurrent Shutdown()[%d] mismatch: %v vs %v", i, r, results[0])
		}
	}
}
