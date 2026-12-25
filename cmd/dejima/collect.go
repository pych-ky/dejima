// Collection uses the installed CLI and the isolated verification service.
package main

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"filegate.local/filegate/internal/broker"
	"golang.org/x/sys/unix"
)

// collect serializes collectors without blocking new recordings during service calls.
func (t trial) collect(binary, data string, deliver bool) error {
	dir, err := os.Open(t.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	probeErr := t.dailyCheck(time.Now())
	pending, err := t.entries(true, 0)
	if err != nil {
		return err
	}
	remaining := 20
	for _, e := range pending {
		path := filepath.Join(t.dir, "pending", e.ID)
		prev := e
		if e.Job == "" && time.Since(time.Unix(e.Created, 0)) >= 24*time.Hour {
			e.finish("FAILED", strings.TrimSpace("INTAKE_TIMEOUT "+e.Detail))
		} else {
			if e.Job == "" {
				if remaining == 0 {
					continue
				}
				remaining--
			}
			e.poll(binary, data, path, true)
			if e.Job == "" && (e.Detail == "RESOURCE_BUSY" || e.Detail == "SERVICE_UNAVAILABLE") {
				remaining = 0
			}
		}
		if e != prev {
			if err = t.save(e, deliver); err != nil {
				return err
			}
		}
		if e.Finished != 0 || e.Job != "" {
			if err = os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	// Recover copies left by interruption between writing the file and committing the row.
	now := time.Now()
	files, err := os.ReadDir(filepath.Join(t.dir, "pending"))
	if err != nil {
		return err
	}
	for _, f := range files {
		if !keyPattern.MatchString(f.Name()) {
			continue
		}
		info, err := f.Info()
		if err != nil || now.Sub(info.ModTime()) < 24*time.Hour {
			continue
		}
		var active int
		if err = t.db.QueryRow("SELECT count(*) FROM downloads WHERE id=? AND job='' AND finished=0", f.Name()).Scan(&active); err != nil {
			return err
		}
		if active == 0 {
			if err = os.Remove(filepath.Join(t.dir, "pending", f.Name())); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	if _, err = t.db.Exec("DELETE FROM downloads WHERE finished>0 AND finished<?", now.AddDate(0, 0, -180).Unix()); err != nil {
		return err
	}
	if deliver {
		err = t.deliver(binary, data)
	}
	return errors.Join(probeErr, err, t.report())
}

// Commit the verdict and its inspection evidence together.
func (t trial) save(e entry, deliver bool) error {
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE downloads SET job=?,state=?,detail=?,finished=? WHERE id=? AND finished=0", e.Job, e.State, e.Detail, e.Finished, e.ID); err != nil {
		return err
	}
	if e.Finished != 0 {
		if e.Job == "" && (e.Detail == "COPY_MISSING" || e.Detail == "LIMIT_EXCEEDED" || e.Detail == "INVALID_REQUEST") {
			e.Inspection.Process = "not_started"
		}
		if err = writeObservation(tx, e); err != nil {
			return err
		}
		// Queue only newly completed downloads, never past verdicts or daily probes.
		if deliver && !e.Probe && e.State == "PASS" && e.Inspection.canRequestRelease() {
			if _, err = tx.Exec("INSERT INTO deliveries(id,status) VALUES(?, 'PENDING')", e.ID); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// Record the inspection or the reason it never started in the same transaction as the verdict.
func writeObservation(tx *sql.Tx, e entry) error {
	data, err := json.Marshal(e.Inspection)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO observations(id,data) VALUES(?,?)", e.ID, data)
	return err
}

const probeSuite = 2

var probeTypes = []string{"txt", "other", "zip", "tiff"}

// dailyCheck exercises the same local copy, submission and verdict path even on idle days.
func (t trial) dailyCheck(now time.Time) error {
	for _, ext := range probeTypes {
		if err := t.dailyProbe(now, ext); err != nil {
			return err
		}
	}
	return nil
}

// Queue each probe type once per local day and suite version.
func (t trial) dailyProbe(now time.Time, ext string) error {
	var done bool
	err := t.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM probes JOIN downloads USING(id)
 WHERE created>=? AND ext=? AND suite=?)`, midnight(now).Unix(), ext, probeSuite).Scan(&done)
	if err != nil || done {
		return err
	}
	f, err := os.CreateTemp(t.dir, "check-")
	if err != nil {
		return err
	}
	defer f.Close()
	if err = os.Remove(f.Name()); err != nil {
		return err
	}
	body := "dejima daily check " + now.Format(time.DateOnly) + "\n"
	switch ext {
	case "other":
		_, err = f.WriteString("\x00\x81\xee\x00" + body)
	case "tiff":
		// The missing five-byte description triggers both a media alert and a warning on stderr.
		_, err = f.Write([]byte{'I', 'I', 42, 0, 8, 0, 0, 0, 1, 0, 14, 1, 2, 0, 5, 0, 0, 0, 26, 0, 0, 0, 0, 0, 0, 0})
	case "zip":
		writer := zip.NewWriter(f)
		item, createErr := writer.Create("check.txt")
		if createErr != nil {
			return createErr
		}
		_, err = item.Write([]byte(body))
		err = errors.Join(err, writer.Close())
	default:
		_, err = f.WriteString(body)
	}
	if err != nil {
		return err
	}
	return t.record(ext, f, true)
}

// finish freezes a historical observation, never a release authorization.
func (e *entry) finish(state, detail string) {
	e.State, e.Detail, e.Finished = state, detail, time.Now().Unix()
}

// poll reuses the same submission key if the previous reply was lost.
func (e *entry) poll(binary, data, path string, parallel bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 140*time.Second)
	defer cancel()
	args := []string{"--data-dir", data}
	if e.Job == "" {
		args = append(args, "submit", "upload", "--metadata-fd", "3")
	} else {
		args = append(args, "inspect", e.Job)
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	if e.Job == "" {
		f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			if os.IsNotExist(err) {
				e.finish("FAILED", "COPY_MISSING")
			} else {
				e.Detail = "COPY_UNAVAILABLE"
			}
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			e.Detail = "COPY_UNAVAILABLE"
			return
		}
		cmd.Stdin = f
		meta, _ := json.Marshal(map[string]any{"source": "download." + e.Ext, "idempotency_key": "trial_" + e.ID, "expected_sha256": e.Hash, "parallel_scan": parallel})
		r, w, err := os.Pipe()
		if err != nil {
			e.Detail = "PIPE_UNAVAILABLE"
			return
		}
		defer r.Close()
		_, err = w.Write(meta)
		w.Close()
		if err != nil {
			e.Detail = "PIPE_UNAVAILABLE"
			return
		}
		cmd.ExtraFiles = []*os.File{r}
	}
	out, err := cmd.Output()
	if err != nil {
		code, receipt := commandError[broker.Receipt](out)
		// A pre-upgrade submission may have lost its reply. Let the broker match the original metadata.
		if e.Job == "" && parallel && code == "IDEMPOTENCY_CONFLICT" && receipt != nil && !receipt.Job.ParallelScan {
			e.poll(binary, data, path, false)
			return
		}
		e.pollError(code, receipt)
		return
	}
	var job broker.Job
	if e.Job == "" {
		var receipt broker.Receipt
		if json.Unmarshal(out, &receipt) != nil || receipt.JobID == "" || receipt.JobID != receipt.Job.JobID {
			e.Detail = "INVALID_RECEIPT"
			return
		}
		job = receipt.Job
	} else if json.Unmarshal(out, &job) != nil || job.JobID != e.Job {
		e.Detail = "INVALID_RESPONSE"
		return
	}
	if job.InputReceipt == nil {
		e.Detail = "AWAITING_RECEIPT"
		return
	}
	if job.InputReceipt.SHA256 != e.Hash || job.InputReceipt.ByteSize != e.Size {
		e.finish("FAILED", "INPUT_MISMATCH")
		return
	}
	// A replayed intake receipt omits current release eligibility. Inspect the verified job before saving a PASS.
	if e.Job == "" && job.Verdict == "PASS" {
		e.Job = job.JobID
		e.poll(binary, data, path, parallel)
		return
	}
	e.Job = job.JobID
	if !job.Terminal() {
		e.State, e.Detail = job.Phase, job.WaitReason
		return
	}
	if !job.RuntimeCleanupComplete && job.Verdict != "BLOCK" {
		e.State, e.Detail = "RECOVERY_REQUIRED", strings.Join(job.ReasonCodes, ", ")
		return
	}
	e.finishJob(job)
}

// CLI errors may be plain codes or API errors carrying an intake or release receipt.
func commandError[T any](out []byte) (string, *T) {
	var response struct{ Error json.RawMessage }
	var failure struct {
		Code    string
		Receipt *T
	}
	if json.Unmarshal(out, &response) != nil {
		return "", nil
	}
	if json.Unmarshal(response.Error, &failure) == nil {
		return failure.Code, failure.Receipt
	}
	var code string
	_ = json.Unmarshal(response.Error, &code)
	return code, nil
}

// pollError distinguishes failed intakes from temporary admission errors.
func (e *entry) pollError(code string, r *broker.Receipt) {
	// A conflict returns the other request's receipt.
	if e.Job == "" && code != "IDEMPOTENCY_CONFLICT" && r != nil &&
		r.JobID != "" && r.JobID == r.Job.JobID && (r.Job.Phase == "FAILED" || r.Job.Phase == "CANCELLED") {
		e.Job = r.JobID
		e.finishJob(r.Job)
		return
	}
	switch code {
	case "NOT_FOUND", "IDEMPOTENCY_CONFLICT", "INTAKE_TERMINAL_WITHOUT_INPUT", "KEY_EXPIRED", "INVALID_REQUEST", "LIMIT_EXCEEDED", "INPUT_HASH_MISMATCH":
		e.finish("FAILED", code)
	case "":
		e.Detail = "SERVICE_UNAVAILABLE"
	default:
		e.Detail = code
	}
}

// finishJob preserves a confirmed rejection even if shutdown failed or was cancelled.
func (e *entry) finishJob(job broker.Job) {
	e.Inspection = observation{Process: job.Coverage.AVProcessStatus, Result: job.Coverage.AVResult, Eligible: job.Verdict == "PASS" && job.Release.Eligible,
		AttemptID: job.AttemptID, StopFailure: job.StopFailure, Retry: job.Retry}
	if job.Verdict == "PASS" && !job.Release.Eligible {
		e.Inspection.ReleaseReason = strings.Join(job.Release.ReasonCodes, ", ")
	}
	if d := job.ScanDetails; d != nil {
		e.Inspection.EngineResult, e.Inspection.Versions, e.Inspection.Diagnostics = d.EngineResult, d.Versions, d.Diagnostics
		if d.Scope != nil {
			e.Inspection.Scope = *d.Scope
		}
	}
	reason := strings.Join(job.ReasonCodes, ", ")
	switch {
	case job.Verdict == "BLOCK":
		e.finish("BLOCK", reason)
	case job.Phase == "FAILED" || job.Phase == "CANCELLED":
		e.finish(job.Phase, reason)
	case job.Verdict == "PASS" || job.Verdict == "HOLD":
		e.finish(job.Verdict, reason)
	default:
		e.finish("FAILED", "NO_VERDICT")
	}
	if at, err := time.Parse(time.RFC3339Nano, job.FinishedAt); err == nil && at.Unix() >= e.Created {
		e.Finished = at.Unix()
	}
}
