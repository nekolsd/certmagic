package certmagic

import (
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestJobManagerContinuesQueuedJobsAfterPanic(t *testing.T) {
	manager := &jobManager{maxConcurrentJobs: 1}
	logger := zap.NewNop()
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	manager.Submit(logger, "first", func() error {
		close(started)
		<-release
		panic("test worker failure")
	})
	<-started
	manager.Submit(logger, "queued", func() error {
		close(done)
		return nil
	})
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		manager.mu.Lock()
		defer manager.mu.Unlock()
		t.Fatalf("queued job stranded after worker exit: workers=%d queued=%d", manager.activeWorkers, len(manager.queue))
	}
}
