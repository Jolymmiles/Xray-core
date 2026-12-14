package task

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestPeriodicCloseWaitsForCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		task := &Periodic{
			Interval: time.Hour,
			Execute: func() error {
				close(started)
				<-release
				return nil
			},
		}
		if err := task.Start(); err != nil {
			t.Fatal(err)
		}
		// The first callback runs an interval after Start.
		time.Sleep(time.Hour)
		<-started

		closeDone := make(chan error, 1)
		go func() { closeDone <- task.Close() }()
		synctest.Wait()
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatal(err)
			}
			t.Fatal("periodic close returned while callback was in flight")
		default:
		}
		close(release)
		if err := <-closeDone; err != nil {
			t.Fatal(err)
		}
	})
}
