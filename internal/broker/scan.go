// Scan queue, VM configuration and report receipt handling.
package broker

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"filegate.local/filegate/internal/hostvm"
	"filegate.local/filegate/internal/inspect"
	updatecontrol "filegate.local/filegate/internal/update"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const rawReservation int64 = 4 << 30
const controlReservation int64 = 64 << 20

type scanRun struct {
	job          Job
	directory    string
	scanPossible bool
	stopped      chan struct{}
	accepted     chan struct{}
	stopOnce     sync.Once
	stopReason   string
	stopFailure  string
	definition   *updatecontrol.ScanDefinition
	progress     *ScanProgress
}

// stop requests that the scan finish as interrupted.
func (r *scanRun) stop() { r.stopFor("INTERRUPTED") }

// stopFor records the first stop reason and signals the scan.
func (r *scanRun) stopFor(reason string) {
	// Close the stop channel only for the first caller.
	r.stopOnce.Do(func() { r.stopReason = reason; close(r.stopped) })
}

// metadataFor derives format metadata from the intake request.
func metadataFor(r Request) inspect.Metadata {
	var m inspect.Metadata
	if r.SourceKind == "local" {
		m.DisplayName = filepath.Base(r.Source)
	}
	if r.DisplayName != nil {
		m.DisplayName = *r.DisplayName
	}
	if r.DeclaredMediaType != nil {
		m.DeclaredMediaType = *r.DeclaredMediaType
	}
	if r.ExpectedType != nil {
		m.ExpectedType = *r.ExpectedType
	}
	return m
}

// digestFile hashes the file for scan configuration or evidence checks.
func digestFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// configureVM validates and binds the configured VM runner before use.
func (b *Broker) configureVM() error {
	if b.config.VM == nil {
		return nil
	}
	vm := *b.config.VM
	canonical, err := filepath.EvalSymlinks(b.config.DataDir)
	if err != nil || canonical != b.config.DataDir {
		return failure("INVALID_VM_CONFIGURATION", 400)
	}
	for _, path := range []string{vm.RunnerPath, vm.Workspace, vm.Proof} {
		if path == "" || !filepath.IsAbs(path) {
			return failure("INVALID_VM_CONFIGURATION", 400)
		}
	}
	resolved, err := filepath.EvalSymlinks(vm.RunnerPath)
	if err != nil || resolved != vm.RunnerPath || vm.RunnerPath != filepath.Join(vm.Workspace, ".build/filegate-vm") {
		return failure("INVALID_VM_CONFIGURATION", 400)
	}
	for _, path := range []string{vm.RunnerPath, vm.Proof} {
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || path == vm.RunnerPath && info.Mode().Perm()&0111 == 0 {
			return failure("INVALID_VM_CONFIGURATION", 400)
		}
	}
	var data, work unix.Stat_t
	if unix.Stat(b.config.DataDir, &data) != nil || unix.Stat(vm.Workspace, &work) != nil || data.Dev != work.Dev || work.Mode&unix.S_IFMT != unix.S_IFDIR {
		return failure("INVALID_VM_CONFIGURATION", 400)
	}
	var proofErr, runtimeErr error
	b.runnerSHA, err = digestFile(vm.RunnerPath)
	b.proofSHA, proofErr = digestFile(vm.Proof)
	b.vmRuntime, runtimeErr = hostvm.New(vm.Workspace)
	if err != nil || proofErr != nil || runtimeErr != nil {
		return failure("INVALID_VM_CONFIGURATION", 400)
	}
	b.config.VM = &vm
	return nil
}

// runnerUnchanged checks that the runner and its launch proof still match the digests bound at startup.
func (b *Broker) runnerUnchanged() bool {
	runner, runnerErr := digestFile(b.config.VM.RunnerPath)
	proof, proofErr := digestFile(b.config.VM.Proof)
	return runnerErr == nil && proofErr == nil && runner == b.runnerSHA && proof == b.proofSHA
}

// wakeScan signals the scan loop that its queue or control state may have changed.
func (b *Broker) wakeScan() {
	select {
	case b.scanWake <- struct{}{}:
	default:
	}
}

// scanLoop starts runnable jobs from the scan queue.
func (b *Broker) scanLoop() {
	defer close(b.scanDone)
	for {
		select {
		case <-b.scanStop:
			return
		case <-b.scanWake:
		}
		for {
			b.mu.Lock()
			b.slotWaitID = ""
			if b.closed || b.recoveryBlocked || b.config.VM == nil || b.pressureGateLocked() != nil {
				b.mu.Unlock()
				break
			}
			var id string
			err := b.db.QueryRow("SELECT job_id FROM scan_queue ORDER BY rowid LIMIT 1").Scan(&id)
			if err != nil {
				b.mu.Unlock()
				break
			}
			// While an update owns the slot, park new arrivals with its existing waiters.
			var slot *os.File
			if b.updates == nil || b.updates.active == nil {
				// Reserve the VM before charging disk space or starting the scan deadline.
				slot, err = b.vmRuntime.LockSlot()
				if err == unix.EWOULDBLOCK {
					b.slotWaitID = id
					b.mu.Unlock()
					select {
					case <-b.scanStop:
						return
					case <-time.After(250 * time.Millisecond):
					}
					continue
				}
				if err != nil {
					b.recoveryBlocked = true
					b.mu.Unlock()
					break
				}
			}
			ready, updateErr := b.prepareUpdateScanLocked(id)
			if updateErr != nil || !ready {
				if slot != nil {
					slot.Close()
				}
				if updateErr != nil && b.finishQueued(id, errorReason(updateErr)) != nil {
					b.recoveryBlocked = true
				}
				b.mu.Unlock()
				continue
			}
			if slot == nil {
				b.mu.Unlock()
				break
			}
			run, err := b.prepareScan(id)
			if err != nil {
				slot.Close()
				if !b.recoveryBlocked && b.finishQueued(id, errorReason(err)) != nil {
					b.recoveryBlocked = true
				}
				b.mu.Unlock()
				continue
			}
			b.scanActive = run
			b.mu.Unlock()
			b.executeScan(run, slot)
			slot.Close()
			b.mu.Lock()
			b.scanActive = nil
			b.mu.Unlock()
		}
	}
}

// errorReason extracts the stable reason code for a broker failure.
func errorReason(err error) string {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Code
	}
	return "SCANNER_ERROR"
}

// prepareScan prepares an active scan attempt and reserves its resources.
func (b *Broker) prepareScan(id string) (*scanRun, error) {
	if err := b.pressureGateLocked(); err != nil {
		return nil, err
	}
	ctx := context.Background()
	j, err := readJob(ctx, b.db, id)
	if err != nil {
		return nil, err
	}
	if j.Terminal() || j.InputReceipt == nil || !j.InputReceipt.ContentAvailable {
		return nil, failure("INPUT_MISSING", 409)
	}
	if err = b.verifyObject(filepath.Join(b.config.DataDir, "objects", j.InputReceipt.ObjectID), j.InputReceipt.SHA256, j.InputReceipt.ByteSize); err != nil {
		return nil, failure("INPUT_HASH_MISMATCH", 409)
	}
	pending, err := b.pendingRuntime(b.db)
	if err != nil {
		return nil, err
	}
	inputs, err := b.pendingInputs(b.db)
	if err != nil {
		return nil, err
	}
	if err = checkFree(b.config.DataDir, pending+inputs+rawReservation+reportLimit+controlReservation); err != nil {
		return nil, err
	}
	if !b.runnerUnchanged() {
		return nil, failure("VM_START_FAILED", 503)
	}
	definition, err := b.scanDefinition()
	if err != nil {
		return nil, err
	}
	var releaseSnapshot *scanReleaseSnapshot
	if definition != nil {
		releaseSnapshot, err = b.captureScanRelease(j, definition)
		if err != nil {
			return nil, err
		}
	}
	directory := filepath.Join(b.config.DataDir, "runtime", j.AttemptID)
	j.Phase = "PREPARING"
	j.RuntimeCleanupComplete = false
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, storageError()
	}
	defer tx.Rollback()
	// The new attempt reuses the stored original, so it charges no new original bytes; its raw, report and control space is checked above.
	if err = b.scanStartAdmission(tx); err != nil {
		return nil, err
	}
	statements := []statement{
		{"INSERT INTO runtime_runs(attempt_id,job_id,state,directory,raw_reserved,report_reserved,control_reserved) VALUES(?,?,'RESERVED',?,?,?,?)", []any{j.AttemptID, j.JobID, directory, rawReservation, reportLimit, controlReservation}},
		{"INSERT INTO resource_pins(owner_id,object_id) VALUES(?,?)", []any{j.AttemptID, j.InputReceipt.ObjectID}}}
	if definition != nil {
		statements = append(statements, statement{"INSERT INTO scan_definition_snapshots(attempt_id,update_id,active,data) VALUES(?,?,1,?)", []any{j.AttemptID, definition.UpdateID, encode(definition)}})
		if storeScanRelease(tx, *releaseSnapshot, true) != nil {
			return nil, storageError()
		}
	}
	if execAll(ctx, tx, statements...) != nil || writeJobAndAttempt(ctx, tx, j) != nil {
		return nil, storageError()
	}
	if tx.Commit() != nil {
		b.recoveryBlocked = true
		return nil, storageError()
	}
	if os.Mkdir(directory, 0700) != nil || syncDirectory(filepath.Dir(directory)) != nil {
		b.recoveryBlocked = true
		return nil, storageError()
	}
	return &scanRun{job: j, directory: directory, stopped: make(chan struct{}), accepted: make(chan struct{}, 1), definition: definition}, nil
}

// finishQueued settles a queued scan that cannot start.
func (b *Broker) finishQueued(id, reason string) error {
	ctx := context.Background()
	// Fail or cancel the job and remove it from the queue.
	return b.inTx(ctx, func(tx *sql.Tx) error {
		j, err := readJob(ctx, tx, id)
		if err != nil {
			return err
		}
		j.Phase = "FAILED"
		if reason == "CANCELLED" {
			j.Phase = "CANCELLED"
		}
		if len(j.ConfirmedRejections) == 0 {
			j.Verdict = "HOLD"
		}
		j.ExecutionErrors = append(j.ExecutionErrors, reason)
		j.ReasonCodes = append(j.ReasonCodes, reason)
		j.FinishedAt = nowText()
		j.RuntimeCleanupComplete = true
		j.Coverage.AVResult = "inconclusive"
		if err = writeJobAndAttempt(ctx, tx, j); err != nil {
			return err
		}
		return execAll(ctx, tx, statement{"DELETE FROM scan_queue WHERE job_id=?", []any{id}})
	})
}

// acceptReport validates and stores a report for the active scan attempt.
func (b *Broker) acceptReport(run *scanRun) (scanReport, string, error) {
	report, digest, err := decodeReport(filepath.Join(run.directory, "output", "report.json"), run.job, run.definitionBinding())
	if err != nil {
		return report, digest, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ctx := context.Background()
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return report, digest, storageError()
	}
	defer tx.Rollback()
	j, err := readJob(ctx, tx, run.job.JobID)
	if err != nil || j.AttemptID != run.job.AttemptID || j.Terminal() {
		return report, digest, failure("REPORT_VALIDATION_FAILED", 409)
	}
	j.ScanDetails, err = scanDetailsForReport(ctx, tx, run, report)
	if err != nil {
		return report, digest, err
	}
	j.Coverage.RequiredAVInputCount = report.Result.RequiredAVInputCount
	j.Coverage.ProfileID = report.AV.ProfileID
	j.Coverage.AVProcessStatus = report.AV.ProcessStatus
	// A failed adapter can return a report without ever launching the engine.
	if report.AV.ExitCode == nil {
		j.Coverage.AVProcessStatus = "not_started"
		if report.AV.ProcessStatus == "timed_out" {
			j.ExecutionErrors = append(j.ExecutionErrors, "SCAN_TIMEOUT")
		}
	}
	j.Coverage.AVResult = report.AV.AVResult
	// The engine saw only the submitted bytes. A failed extraction leaves the overall result open.
	if j.Coverage.AVResult == "clean" && len(report.Result.Reasons) > 0 {
		if scope := j.ScanDetails.Scope; scope != nil && (scope.UnreadEntries > 0 || scope.LargeMembers > 0) {
			j.Coverage.AVResult = "inconclusive"
		}
		switch report.Result.Reasons[0] {
		case "LIMIT_EXCEEDED", "SCAN_TIMEOUT", "WORKSPACE_IO_ERROR", "INVALID_JSON", "ARCHIVE_CORRUPT", "ARCHIVE_PROFILE_UNSUPPORTED", "ENCRYPTED_ARCHIVE",
			"ENCRYPTED_PDF", "PDF_STRUCTURE_UNVERIFIED", "PDF_ACTIVE_CONTENT", "PDF_ATTACHMENTS":
			j.Coverage.AVResult = "inconclusive"
		}
	}
	j.Coverage.AVNormalResultCount = report.avValidation.NormalResultCount
	rejections := slices.Concat(report.Result.ConfirmedRejections, report.avValidation.ConfirmedRejections)
	if len(rejections) != 0 {
		for _, e := range rejections {
			rejection := RejectionEvidence{EvidenceID: newID("evidence"), ObjectID: e.ObjectID, ReasonCode: e.ReasonCode}
			if _, err = tx.Exec("INSERT INTO rejection_evidence(evidence_id,attempt_id,job_id,object_id,input_sha256,report_sha256,reason_code,validated_at) VALUES(?,?,?,?,?,?,?,?)", rejection.EvidenceID, j.AttemptID, j.JobID, e.ObjectID, j.InputReceipt.SHA256, digest, e.ReasonCode, nowText()); err != nil {
				return report, digest, storageError()
			}
			j.ConfirmedRejections = append(j.ConfirmedRejections, rejection)
		}
		j.Verdict = "BLOCK"
		j.ReasonCodes = append([]string(nil), report.Result.Reasons...)
		if len(report.avValidation.ConfirmedRejections) != 0 {
			j.ReasonCodes = append(j.ReasonCodes, "MALWARE_DETECTED")
		}
	} else {
		j.ReasonCodes = append([]string{"INCOMPLETE_REQUIRED_CHECKS"}, report.Result.Reasons...)
	}
	// Recovery may finish this attempt without a live report.
	for _, code := range report.AV.ReasonCodes {
		if !slices.Contains(j.ReasonCodes, code) {
			j.ReasonCodes = append(j.ReasonCodes, code)
		}
	}
	if writeJobAndAttempt(ctx, tx, j) != nil ||
		execAll(ctx, tx, statement{"UPDATE runtime_runs SET report_sha256=? WHERE attempt_id=?", []any{digest, j.AttemptID}}) != nil || tx.Commit() != nil {
		return report, digest, storageError()
	}
	return report, digest, nil
}

// scanPhase updates the active scan's persisted phase.
func (b *Broker) scanPhase(run *scanRun, phase string, allocated int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	ctx := context.Background()
	// Record the phase in the job and its runtime row.
	return b.inTx(ctx, func(tx *sql.Tx) error {
		j, err := readJob(ctx, tx, run.job.JobID)
		if err != nil {
			return err
		}
		if j.AttemptID != run.job.AttemptID || j.Terminal() {
			return failure("REPORT_VALIDATION_FAILED", 409)
		}
		j.Phase = phase
		if err = writeJobAndAttempt(ctx, tx, j); err != nil {
			return err
		}
		return execAll(ctx, tx, statement{"UPDATE runtime_runs SET state=?,raw_written=? WHERE attempt_id=?", []any{phase, allocated, j.AttemptID}})
	})
}

// writePrivate writes a JSON value to a new private file.
func writePrivate(path string, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := openPrivate(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	if err = errors.Join(err, syncFile(f), f.Close()); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}
