// Queued URL input coordination and pending intake accounting.
package broker

import "context"

type urlIntake struct {
	request  Request
	job      Job
	objectID string
}

// startNextURLLocked starts the next queued URL input when its acquisition slot is free.
func (b *Broker) startNextURLLocked() {
	if b.closed || b.recoveryBlocked || len(b.active) != 0 || len(b.urlQueue) == 0 {
		return
	}
	if b.pressureGateLocked() != nil {
		return
	}
	next := b.urlQueue[0]
	b.urlQueue[0] = urlIntake{}
	b.urlQueue = b.urlQueue[1:]
	next.job.Phase = "ACQUIRING"
	next.job.IntakeStatus = "ACQUIRING"
	if _, err := b.db.Exec("UPDATE jobs SET data=? WHERE id=?", encode(next.job), next.job.JobID); err != nil {
		b.recoveryBlocked = true
		return
	}
	ctx, stopCause := context.WithCancelCause(context.Background())
	// Translate a stop request to the regular cancellation cause.
	run := &ingestRun{cancel: func() { stopCause(context.Canceled) }, stopCause: stopCause, done: make(chan struct{})}
	b.active[next.job.JobID] = run
	// Acquire the queued URL without blocking the broker lock.
	go func() { b.acquireInput(ctx, next.request, nil, next.job, next.objectID, run) }()
}

// Only live parallel uploads can exceed the ordinary reservation.
func (b *Broker) reservedInputBytes(count int64) int64 {
	reserved := count * MaxInputBytes
	for _, run := range b.active {
		reserved += run.extra
	}
	return reserved
}

// pendingInputs totals the bytes reserved for pending input acquisition.
func (b *Broker) pendingInputs(q queryer) (int64, error) {
	var count int64
	if q.QueryRowContext(context.Background(), "SELECT count(*) FROM reservations").Scan(&count) != nil {
		return 0, storageError()
	}
	pending := b.reservedInputBytes(count)
	for id, run := range b.active {
		var owned int
		if q.QueryRowContext(context.Background(), "SELECT count(*) FROM reservations WHERE job_id=?", id).Scan(&owned) != nil {
			return 0, storageError()
		}
		if owned != 0 {
			pending -= run.written.Load()
		}
	}
	return pending, nil
}
