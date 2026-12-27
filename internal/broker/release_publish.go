// Release preparation and guarded publication of originals.
package broker

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// prepareReleaseLocked checks the destination binding and prepares one release under the broker lock.
func (b *Broker) prepareReleaseLocked(ctx context.Context, j Job, destination, keyHash, fingerprint string, authorization releaseBinding) (releaseRecord, error) {
	var r releaseRecord
	if err := b.pressureGateLocked(); err != nil {
		return r, err
	}
	if !Stage0Passed || b.recoveryBlocked {
		return r, failure("INCOMPLETE_REQUIRED_CHECKS", 409)
	}
	var pending int
	if b.db.QueryRowContext(ctx, "SELECT count(*) FROM releases WHERE finalized_at=0").Scan(&pending) != nil {
		return r, storageError()
	}
	if pending >= 20 {
		return r, failure("RESOURCE_BUSY", 429)
	}
	d, err := b.readReleaseDestination(ctx, destination)
	if err != nil {
		return r, err
	}
	if d.Disabled {
		return r, failure("DESTINATION_DISABLED", 409)
	}
	if d.Identity == nil {
		if err = b.initializeReleaseDestination(ctx, &d); err != nil {
			return r, err
		}
	}
	root, staging, err := openReleaseDirectories(d)
	if err != nil {
		return r, err
	}
	defer root.Close()
	defer staging.Close()
	if err = b.releaseCapacityLocked(root, MaxInputBytes); err != nil {
		return r, err
	}
	if j.InputReceipt == nil || b.verifyObject(filepath.Join(b.config.DataDir, "objects", j.InputReceipt.ObjectID), j.InputReceipt.SHA256, j.InputReceipt.ByteSize) != nil {
		return r, failure("INPUT_HASH_MISMATCH", 409)
	}
	id := newID("release")
	r = releaseRecord{Receipt: ReleaseReceipt{SchemaVersion: "4", ReleaseID: id, JobID: j.JobID, DestinationID: destination, OutputName: id + "." + authorization.Format, State: "PREPARED", PublicationStatus: "NOT_ATTEMPTED", FinalValidation: "pending", OutputState: "NOT_PUBLISHED", CurrentOutputState: "UNAVAILABLE", OutputSyncConfirmation: "unconfirmed", ReasonCodes: []string{}, CreatedAt: nowText()}, ObjectID: j.InputReceipt.ObjectID, SHA256: j.InputReceipt.SHA256, ByteSize: j.InputReceipt.ByteSize, Destination: d, TempName: releaseTempName(id, 1), Authorization: authorization, Generation: 1}
	// A release reuses the stored original, so it charges no new original bytes; the destination staging is charged above.
	return r, b.inTx(ctx, func(tx *sql.Tx) error {
		if err := b.admission(tx, 0); err != nil {
			return err
		}
		return execAll(ctx, tx,
			statement{"INSERT INTO releases(id,key_hash,fingerprint,job_id,state,data) VALUES(?,?,?,?,?,?)", []any{id, keyHash, fingerprint, j.JobID, r.Receipt.State, encode(r)}},
			statement{"INSERT INTO resource_pins(owner_id,object_id) VALUES(?,?)", []any{id, r.ObjectID}},
			statement{"INSERT INTO release_reservations(release_id,device,reserved) VALUES(?,?,?)", []any{id, d.Identity.Device, MaxInputBytes}},
			statement{"INSERT INTO release_authorizations(release_id,sequence,attempt_id,data) VALUES(?,1,?,?)", []any{id, authorization.AttemptID, encode(authorization)}})
	})
}

// initializeReleaseDestination opens or creates the required destination staging directory.
func (b *Broker) initializeReleaseDestination(ctx context.Context, d *releaseDestinationRecord) error {
	// The admission check shares the transaction of the destination update and runs before any directory is created.
	return b.inTx(ctx, func(tx *sql.Tx) error {
		if err := b.admission(tx, 0); err != nil {
			return err
		}
		root, err := openReleaseDirectory(d.Path)
		if err != nil {
			parent, parentErr := openReleaseDirectory(filepath.Dir(d.Path))
			if parentErr != nil {
				return err
			}
			createErr := unix.Mkdirat(int(parent.Fd()), filepath.Base(d.Path), 0700)
			if createErr == nil {
				createErr = parent.Sync()
			}
			parent.Close()
			if createErr != nil {
				return failure("DESTINATION_UNAVAILABLE", 409)
			}
			root, err = openReleaseDirectory(d.Path)
			if err != nil {
				return err
			}
		}
		defer root.Close()
		identity, err := releaseDirectoryIdentity(root)
		if err != nil {
			return err
		}
		if unix.Mkdirat(int(root.Fd()), releaseStagingName, 0700) != nil || root.Sync() != nil {
			return failure("RECOVERY_REQUIRED", 409)
		}
		stage, stageIdentity, err := openReleaseStaging(root)
		if err != nil {
			return failure("RECOVERY_REQUIRED", 409)
		}
		defer stage.Close()
		if identity.Device != stageIdentity.Device || stage.Sync() != nil {
			return failure("RECOVERY_REQUIRED", 409)
		}
		d.Identity, d.Staging = &identity, &stageIdentity
		return execAll(ctx, tx, statement{"UPDATE release_destinations SET data=? WHERE id=?", []any{encode(d), d.ID}})
	})
}

// releaseCapacityLocked checks the resource budget before creating a release.
func (b *Broker) releaseCapacityLocked(root *os.File, additional int64) error {
	if err := b.pressureGateLocked(); err != nil {
		return err
	}
	identity, err := releaseDirectoryIdentity(root)
	if err != nil {
		return err
	}
	remaining, err := b.pendingReleaseOn(b.db, identity.Device)
	if err != nil {
		return err
	}
	var store unix.Stat_t
	if unix.Stat(b.config.DataDir, &store) != nil {
		return storageError()
	}
	if releaseStatIdentity(store).Device == identity.Device {
		inputs, err := b.pendingInputs(b.db)
		if err != nil {
			return err
		}
		runtime, err := b.pendingRuntime(b.db)
		if err != nil {
			return err
		}
		remaining = inputs + runtime
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(int(root.Fd()), &fs) != nil {
		return failure("RESOURCE_MONITOR_FAILED", 503)
	}
	if uint64(fs.Bavail)*uint64(fs.Bsize) < uint64(remaining+additional+SafetyMargin+managementPoolReserve) {
		return failure("DISK_PRESSURE", 507)
	}
	return nil
}

// pendingReleaseStorage totals the disk reservation held by pending releases.
func (b *Broker) pendingReleaseStorage(q queryer) (int64, error) {
	var st unix.Stat_t
	if unix.Stat(b.config.DataDir, &st) != nil {
		return 0, storageError()
	}
	return b.pendingReleaseOn(q, releaseStatIdentity(st).Device)
}

// pendingReleaseOn is the unwritten release reservation on device. The active copy keeps its progress in RAM, so only the
// part beyond what its own reservation row records is credited, never more than that row's remainder.
func (b *Broker) pendingReleaseOn(q queryer, device string) (int64, error) {
	ctx := context.Background()
	var pending int64
	if q.QueryRowContext(ctx, "SELECT coalesce(sum(max(reserved-written,0)),0) FROM release_reservations WHERE device=?", device).Scan(&pending) != nil {
		return 0, storageError()
	}
	run := b.releaseActive
	if run == nil {
		return pending, nil
	}
	var reserved, written int64
	err := q.QueryRowContext(ctx, "SELECT reserved,written FROM release_reservations WHERE release_id=? AND device=?", run.id, device).Scan(&reserved, &written)
	if errors.Is(err, sql.ErrNoRows) {
		return pending, nil
	}
	if err != nil {
		return 0, storageError()
	}
	return pending - min(max(run.written.Load()-written, 0), max(reserved-written, 0)), nil
}

// startReleaseLocked starts writing the output for a prepared release.
func (b *Broker) startReleaseLocked(r releaseRecord) {
	if b.releaseActive != nil || b.closed || b.recoveryBlocked || !Stage0Passed || r.terminal() || r.Receipt.AbortRequested || b.pressureGateLocked() != nil {
		return
	}
	ctx, stopCause := context.WithCancelCause(context.Background())
	// Convert a stop request into the standard release cancellation cause.
	run := &releaseRun{id: r.Receipt.ReleaseID, cancel: func() { stopCause(context.Canceled) }, stopCause: stopCause, done: make(chan struct{})}
	b.releaseActive = run
	go b.writeReleaseOutput(ctx, run, r)
}

// resumeReleaseLocked continues an existing release using its stored authorization and destination binding.
func (b *Broker) resumeReleaseLocked(ctx context.Context, r *releaseRecord) error {
	if err := b.pressureGateLocked(); err != nil {
		return err
	}
	if !Stage0Passed || r.Receipt.AbortRequested || r.NoPublicationAt == "" || b.releaseActive != nil || b.closed {
		return failure("REVALIDATION_REQUIRED", 409)
	}
	j, err := readJob(ctx, b.db, r.Receipt.JobID)
	if err != nil {
		return err
	}
	if j.InputReceipt == nil || j.InputReceipt.ObjectID != r.ObjectID || j.InputReceipt.SHA256 != r.SHA256 || j.InputReceipt.ByteSize != r.ByteSize {
		return failure("INPUT_HASH_MISMATCH", 409)
	}
	binding, err := b.currentReleaseAuthorization(ctx, j, b.databaseBudget)
	if err != nil {
		return err
	}
	if binding.Format != r.Authorization.Format {
		return failure("REVALIDATION_REQUIRED", 409)
	}
	d, err := b.readReleaseDestination(ctx, r.Receipt.DestinationID)
	if err != nil || d.Disabled {
		return failure("DESTINATION_DISABLED", 409)
	}
	root, staging, err := openReleaseDirectories(r.Destination)
	if err != nil {
		return err
	}
	defer root.Close()
	defer staging.Close()
	state, temp, err := releaseFileState(staging, r.TempName, r.TempIdentity, r.SHA256, r.ByteSize)
	if temp != nil {
		defer temp.Close()
	}
	if err != nil {
		return err
	}
	if state == "MATCH" && (syncFile(temp) != nil || staging.Sync() != nil) {
		return failure("OUTPUT_IO_ERROR", 503)
	}
	if err = b.commitResumeLocked(ctx, r, binding, staging, state); err != nil {
		return err
	}
	if state == "MATCH" {
		if err = b.publishReleaseLocked(ctx, r, root, staging); err != nil {
			return err
		}
		return b.reconcileReleaseLocked(ctx, r)
	}
	b.startReleaseLocked(*r)
	return nil
}

// commitResumeLocked admits the new authorization before any temp cleanup or record change and updates *r only after commit.
func (b *Broker) commitResumeLocked(ctx context.Context, r *releaseRecord, binding releaseBinding, staging *os.File, state string) error {
	next := *r
	// Replace the authorization, and restart the copy unless the staged file is already complete.
	err := b.inTx(ctx, func(tx *sql.Tx) error {
		if err := b.admission(tx, 0); err != nil {
			return err
		}
		next.Receipt.State = "READY"
		if state != "MATCH" {
			if err := cleanupReleaseTemp(staging, next); err != nil {
				return err
			}
			next.Generation++
			next.TempName = releaseTempName(next.Receipt.ReleaseID, next.Generation)
			next.TempIdentity = nil
			next.Receipt.State = "PREPARED"
			if err := execAll(ctx, tx, statement{"UPDATE release_reservations SET written=0 WHERE release_id=?", []any{next.Receipt.ReleaseID}}); err != nil {
				return err
			}
		}
		next.Authorization = binding
		next.Receipt.ReasonCodes = []string{}
		if err := writeRelease(ctx, tx, next); err != nil {
			return err
		}
		return execAll(ctx, tx, statement{"INSERT INTO release_authorizations(release_id,sequence,attempt_id,data) SELECT ?,coalesce(max(sequence),0)+1,?,? FROM release_authorizations WHERE release_id=?", []any{next.Receipt.ReleaseID, binding.AttemptID, encode(binding), next.Receipt.ReleaseID}})
	})
	if err == nil {
		*r = next
	}
	return err
}

// sameReleaseBinding compares the saved and current assumptions that authorize one release.
func sameReleaseBinding(a, b releaseBinding) bool {
	a.AuthorizedAt, b.AuthorizedAt = "", ""
	return a == b
}

// nextReleaseLocked selects the next release step from its persisted state.
func (b *Broker) nextReleaseLocked() {
	if b.closed || b.recoveryBlocked || !Stage0Passed || b.releaseActive != nil {
		return
	}
	ids, err := b.releaseIDs(context.Background())
	if err != nil {
		b.recoveryBlocked = true
		return
	}
	for _, id := range ids {
		r, err := readRelease(context.Background(), b.db, id)
		if err != nil {
			b.recoveryBlocked = true
			return
		}
		if r.Receipt.State == "PREPARED" && !r.Receipt.AbortRequested {
			b.startReleaseLocked(r)
			return
		}
	}
}

// writeReleaseOutput runs one release copy, settles the resulting state and starts the next release.
func (b *Broker) writeReleaseOutput(ctx context.Context, run *releaseRun, r releaseRecord) {
	cause := b.copyRelease(ctx, run, r)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.releaseActive = nil
	current, err := readRelease(context.Background(), b.db, run.id)
	if err == nil && !current.terminal() {
		if cause != nil && !current.Receipt.AbortRequested && errorCodeForRelease(cause) != "REVALIDATION_REQUIRED" {
			err = b.holdRelease(context.Background(), &current, errorCodeForRelease(cause))
		} else {
			err = b.reconcileReleaseLocked(context.Background(), &current)
		}
	}
	// An unrecorded release outcome blocks new work, including restarting this release, until recovery.
	if err != nil {
		b.recoveryBlocked = true
	}
	run.cancel()
	close(run.done)
	b.nextReleaseLocked()
}

// copyRelease copies and verifies the original in the release staging area, then publishes it.
func (b *Broker) copyRelease(ctx context.Context, run *releaseRun, r releaseRecord) error {
	root, staging, err := openReleaseDirectories(r.Destination)
	if err != nil {
		return err
	}
	defer root.Close()
	defer staging.Close()
	input, err := openPrivate(filepath.Join(b.config.DataDir, "objects", r.ObjectID), os.O_RDONLY, 0)
	if err != nil {
		return failure("INPUT_MISSING", 409)
	}
	defer input.Close()
	output, err := b.createReleaseOutput(ctx, run, root, staging)
	if output == nil {
		return err
	}
	defer output.Close()
	monitorDone := make(chan struct{})
	monitorStop := make(chan struct{})
	// Watch release copy pressure and interrupt the copy when required.
	go func() {
		defer close(monitorDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-monitorStop:
				return
			case <-ctx.Done():
				output.Close()
				return
			case <-ticker.C:
				b.mu.Lock()
				if err := b.releaseCapacityLocked(root, 0); err != nil {
					run.stopCause(err)
				}
				b.mu.Unlock()
			}
		}
	}()
	h := sha256.New()
	buf := make([]byte, 128<<10)
	var written int64
	for {
		n, readErr := input.Read(buf)
		if written += int64(n); written > r.ByteSize || readErr != nil && readErr != io.EOF {
			err = failure("INPUT_HASH_MISMATCH", 409)
			break
		}
		if _, writeErr := output.Write(buf[:n]); writeErr != nil {
			err = failure("OUTPUT_IO_ERROR", 503)
			break
		}
		h.Write(buf[:n])
		// Progress stays in RAM during the copy, so the capacity checks see it without a database write per read.
		run.written.Store(written)
		if readErr == io.EOF {
			break
		}
	}
	// Join the copy monitor first so that it cannot close the output during synchronization.
	close(monitorStop)
	<-monitorDone
	if ctx.Err() != nil {
		return releaseContextError(ctx)
	}
	if err != nil {
		return err
	}
	if written != r.ByteSize || hex.EncodeToString(h.Sum(nil)) != r.SHA256 {
		return failure("INPUT_HASH_MISMATCH", 409)
	}
	if syncFile(output) != nil || output.Close() != nil || staging.Sync() != nil {
		return failure("OUTPUT_IO_ERROR", 503)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	current, err := readRelease(context.Background(), b.db, run.id)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return releaseContextError(ctx)
	}
	if current.Receipt.AbortRequested || b.closed {
		return nil
	}
	if err = b.releaseCapacityLocked(root, 0); err != nil {
		return err
	}
	// The verified, synchronized copy is recorded once before READY while this run still owns the live credit.
	if _, err = b.db.Exec("UPDATE release_reservations SET written=? WHERE release_id=?", written, run.id); err != nil {
		return storageError()
	}
	current.Receipt.State = "READY"
	if err = b.saveRelease(context.Background(), current); err != nil {
		return err
	}
	return b.publishReleaseLocked(context.Background(), &current, root, staging)
}

// createReleaseOutput rechecks the authorization and records the new staging file before any byte is written; it returns no file when the release must not start.
func (b *Broker) createReleaseOutput(ctx context.Context, run *releaseRun, root, staging *os.File) (*os.File, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r, err := readRelease(context.Background(), b.db, run.id)
	if ctx.Err() != nil {
		return nil, releaseContextError(ctx)
	}
	if err != nil || r.Receipt.AbortRequested || b.closed {
		return nil, err
	}
	j, err := readJob(context.Background(), b.db, r.Receipt.JobID)
	var binding releaseBinding
	if err == nil {
		binding, err = b.currentReleaseAuthorization(context.Background(), j, nil)
	}
	if err != nil || !sameReleaseBinding(binding, r.Authorization) {
		r.Receipt.State = "REVALIDATION_REQUIRED"
		r.Receipt.ReasonCodes = []string{"REVALIDATION_REQUIRED"}
		return nil, b.saveRelease(context.Background(), r)
	}
	if err = b.releaseCapacityLocked(root, 0); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(staging.Fd()), r.TempName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, failure("RECOVERY_REQUIRED", 409)
	}
	output := os.NewFile(uintptr(fd), "release-output")
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || staging.Sync() != nil {
		output.Close()
		return nil, failure("RECOVERY_REQUIRED", 409)
	}
	identity := releaseStatIdentity(st)
	r.TempIdentity = &identity
	if err = b.saveRelease(context.Background(), r); err != nil {
		output.Close()
		return nil, err
	}
	return output, nil
}

// errorCodeForRelease maps an operation failure to its release reason code.
func errorCodeForRelease(err error) string {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Code
	}
	return "RECOVERY_REQUIRED"
}

// releaseContextError maps interruption of a release to its recorded error.
func releaseContextError(ctx context.Context) error {
	cause := context.Cause(ctx)
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		return failure("INTERRUPTED", 409)
	}
	return cause
}

// publishReleaseLocked publishes the staged original and settles the persistent release state.
func (b *Broker) publishReleaseLocked(ctx context.Context, r *releaseRecord, root, staging *os.File) error {
	if err := b.pressureGateLocked(); err != nil {
		return err
	}
	if !Stage0Passed || b.closed || b.recoveryBlocked || r.Receipt.AbortRequested {
		return failure("REVALIDATION_REQUIRED", 409)
	}
	j, err := readJob(ctx, b.db, r.Receipt.JobID)
	if err != nil {
		return err
	}
	binding, err := b.currentReleaseAuthorization(ctx, j, nil)
	if err != nil || !sameReleaseBinding(binding, r.Authorization) {
		return failure("REVALIDATION_REQUIRED", 409)
	}
	d, err := b.readReleaseDestination(ctx, r.Receipt.DestinationID)
	if err != nil || d.Disabled || d.Identity == nil || *d.Identity != *r.Destination.Identity {
		return failure("DESTINATION_DISABLED", 409)
	}
	checkRoot, checkStage, err := openReleaseDirectories(r.Destination)
	if err != nil {
		return err
	}
	checkRoot.Close()
	checkStage.Close()
	state, temp, err := releaseFileState(staging, r.TempName, r.TempIdentity, r.SHA256, r.ByteSize)
	if temp != nil {
		temp.Close()
	}
	if err != nil || state != "MATCH" {
		return failure("RECOVERY_REQUIRED", 409)
	}
	attempts, err := b.publicationAttempts(ctx, *r)
	if err != nil {
		return err
	}
	for _, attempt := range attempts {
		if attempt.State != "NO_PUBLICATION_PROVEN" {
			return failure("PUBLICATION_UNKNOWN", 409)
		}
	}
	if err = b.releaseCapacityLocked(root, 0); err != nil {
		return err
	}
	boot, err := releaseBootID()
	if err != nil {
		return err
	}
	attempt := releasePublicationAttempt{ReleaseID: r.Receipt.ReleaseID, Sequence: len(attempts) + 1, Generation: r.Generation, Temp: *r.TempIdentity, Destination: *r.Destination.Identity, OutputName: r.Receipt.OutputName, Boot: boot, State: "INTENT", RecordedAt: nowText()}
	r.Receipt.PublicationStatus = "UNKNOWN"
	r.NoPublicationAt = ""
	// Record the publication intent with the release state before the rename.
	if err = b.inTx(ctx, func(tx *sql.Tx) error {
		if err := execAll(ctx, tx, statement{"INSERT INTO release_publication_attempts(release_id,sequence,state,data) VALUES(?,?,?,?)", []any{attempt.ReleaseID, attempt.Sequence, attempt.State, encode(attempt)}}); err != nil {
			return err
		}
		return writeRelease(ctx, tx, *r)
	}); err != nil {
		return err
	}
	// 同じmuで取消・再検査・定義切替を直列化し、INTENT同期に費やした間の失効も確認する。
	binding, err = b.currentReleaseAuthorization(ctx, j, nil)
	if err != nil || !sameReleaseBinding(binding, r.Authorization) {
		return b.abortPublicationIntent(ctx, r, &attempt, "authorization_expired_before_syscall", failure("REVALIDATION_REQUIRED", 409))
	}
	if err = b.releaseCapacityLocked(root, 0); err != nil {
		return b.abortPublicationIntent(ctx, r, &attempt, "capacity_failure_before_syscall", err)
	}
	if err = releaseRename(int(staging.Fd()), r.TempName, int(root.Fd()), r.Receipt.OutputName); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return b.abortPublicationIntent(ctx, r, &attempt, "exclusive_rename_destination_exists", failure("OUTPUT_ALREADY_EXISTS", 409))
		}
		return failure("RECOVERY_REQUIRED", 409)
	}
	if err = b.resolvePublication(ctx, &attempt, "PUBLISHED", "exclusive_rename_returned_success"); err != nil {
		return err
	}
	r.Receipt.PublicationStatus = "PUBLISHED"
	r.Receipt.PublicationConfirmed = true
	return b.saveRelease(ctx, *r)
}

// abortPublicationIntent records a non-published publication attempt and returns the caller's refusal error.
func (b *Broker) abortPublicationIntent(ctx context.Context, r *releaseRecord, attempt *releasePublicationAttempt, evidence string, refusal error) error {
	if err := b.resolvePublication(ctx, attempt, "NO_PUBLICATION_PROVEN", evidence); err != nil {
		return err
	}
	r.Receipt.PublicationStatus = "NOT_PUBLISHED"
	r.NoPublicationAt = nowText()
	if err := b.saveRelease(ctx, *r); err != nil {
		return err
	}
	return refusal
}
