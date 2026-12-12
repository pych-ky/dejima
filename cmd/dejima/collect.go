// Collection uses the installed CLI and the isolated verification service.
package main

import (
	"context"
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
func (t trial) collect(binary, data string) error {
	dir, err := os.Open(t.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	probeErr := t.dailyCheck(time.Now())
	pending, err := t.entries(true)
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
			e.poll(binary, data, path)
			if e.Job == "" && (e.Detail == "RESOURCE_BUSY" || e.Detail == "SERVICE_UNAVAILABLE") {
				remaining = 0
			}
		}
		if e != prev {
			_, err = t.db.Exec("UPDATE downloads SET job=?,state=?,detail=?,finished=? WHERE id=? AND finished=0", e.Job, e.State, e.Detail, e.Finished, e.ID)
			if err != nil {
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
	return errors.Join(probeErr, t.report())
}

// dailyCheck exercises the same local copy, submission and verdict path even on idle days.
func (t trial) dailyCheck(now time.Time) error {
	var done bool
	err := t.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM probes JOIN downloads USING(id)
 WHERE created>=?)`, midnight(now).Unix()).Scan(&done)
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
	if _, err = f.WriteString("dejima daily check " + now.Format(time.DateOnly) + "\n"); err != nil {
		return err
	}
	if _, err = f.Seek(0, 0); err != nil {
		return err
	}
	return t.record("txt", f, true)
}

// finish freezes a historical observation, never a release authorization.
func (e *entry) finish(state, detail string) {
	e.State, e.Detail, e.Finished = state, detail, time.Now().Unix()
}

// poll reuses the same submission key if the previous reply was lost.
func (e *entry) poll(binary, data, path string) {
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
		meta, _ := json.Marshal(map[string]string{"source": "download." + e.Ext, "idempotency_key": "trial_" + e.ID, "expected_sha256": e.Hash})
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
		e.pollError(out)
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
	e.Job = job.JobID
	if !job.Terminal() {
		e.State, e.Detail = job.Phase, job.WaitReason
		return
	}
	e.finishJob(job)
}

// pollError distinguishes failed intakes from temporary admission errors.
func (e *entry) pollError(out []byte) {
	var response struct{ Error json.RawMessage }
	var failure broker.Error
	if json.Unmarshal(out, &response) == nil && json.Unmarshal(response.Error, &failure) != nil {
		_ = json.Unmarshal(response.Error, &failure.Code)
	}
	// A conflict returns the other request's receipt.
	if r := failure.Receipt; e.Job == "" && failure.Code != "IDEMPOTENCY_CONFLICT" && r != nil &&
		r.JobID != "" && r.JobID == r.Job.JobID && (r.Job.Phase == "FAILED" || r.Job.Phase == "CANCELLED") {
		e.Job = r.JobID
		e.finishJob(r.Job)
		return
	}
	switch failure.Code {
	case "NOT_FOUND", "IDEMPOTENCY_CONFLICT", "INTAKE_TERMINAL_WITHOUT_INPUT", "KEY_EXPIRED", "INVALID_REQUEST", "LIMIT_EXCEEDED", "INPUT_HASH_MISMATCH":
		e.finish("FAILED", failure.Code)
	case "":
		e.Detail = "SERVICE_UNAVAILABLE"
	default:
		e.Detail = failure.Code
	}
}

// finishJob preserves a confirmed rejection even if shutdown failed or was cancelled.
func (e *entry) finishJob(job broker.Job) {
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
