// Automatic delivery uses the broker's normal release authorization and destination binding.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filegate.local/filegate/internal/broker"
	"golang.org/x/sys/unix"
)

var outputName = regexp.MustCompile(`^release_[0-9a-f]{32}\.[a-z0-9]{1,12}$`)

// A metadata update may change ctime, but the file identity and data modification time must still match.
func (t trial) outputStamp(name string, size int64, previous string) string {
	dir := filepath.Join(t.dir, "dejima-files")
	var st unix.Stat_t
	if !outputName.MatchString(name) || unix.Lstat(dir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
		st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		return ""
	}
	if unix.Lstat(filepath.Join(dir, name), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size != size {
		return ""
	}
	identity := fmt.Sprintf("%d %d %v ", st.Dev, st.Ino, st.Mtim)
	if previous != "" && !strings.HasPrefix(previous, identity) {
		return ""
	}
	return fmt.Sprint(identity, st.Ctim)
}

// Verify published bytes on first use and after metadata changes such as Finder tags.
func (t trial) verifyOutput(e entry, name, previous string) string {
	stamp := t.outputStamp(name, e.Size, previous)
	if stamp == "" || stamp == previous {
		return stamp
	}
	f, err := os.OpenFile(filepath.Join(t.dir, "dejima-files", name), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, e.Size+1))
	if err != nil || n != e.Size || hex.EncodeToString(h.Sum(nil)) != e.Hash || t.outputStamp(name, e.Size, stamp) != stamp {
		return ""
	}
	return stamp
}

// A lost response can hide an accepted release even after the admission retry window.
func retryDelivery(code string, expired bool) bool {
	switch code {
	case "", "SERVICE_UNAVAILABLE", "SERVICE_STOPPING", "STORE_UNAVAILABLE":
		return true
	// Recovery can return INCOMPLETE_REQUIRED_CHECKS even for a job already eligible for release.
	case "INCOMPLETE_REQUIRED_CHECKS", "RESOURCE_BUSY", "VM_SLOT_BUSY", "QUOTA_EXCEEDED",
		"HOST_RESOURCE_PRESSURE", "RESOURCE_MONITOR_FAILED", "DISK_PRESSURE", "UPDATE_CLOCK_UNCERTAIN":
		return !expired
	}
	return false
}

// Reuse one key across collector exits, including a lost reply after publication.
func (t trial) publish(ctx context.Context, binary, data string, e entry) (status, name, stamp string) {
	args := []string{"release", e.Job, "--destination", "ai-downloads", "--idempotency-key", "dejima_" + e.ID}
	expired := time.Since(time.Unix(e.Finished, 0)) >= 24*time.Hour
	for {
		out, err := exec.CommandContext(ctx, binary, append([]string{"--data-dir", data}, args...)...).Output()
		var r broker.ReleaseReceipt
		if err != nil {
			code, receipt := commandError[broker.ReleaseReceipt](out)
			if receipt == nil {
				if args[0] != "release" || retryDelivery(code, expired) {
					return "RETRY", "", ""
				}
				return "FAILED", "", ""
			}
			// An abort can lose the race with publication. Check its receipt like any other result.
			r = *receipt
		} else if json.Unmarshal(out, &r) != nil {
			return "RETRY", "", ""
		}
		if r.JobID != e.Job || r.DestinationID != "ai-downloads" || args[0] != "release" && r.ReleaseID != args[1] ||
			!outputName.MatchString(r.OutputName) || r.OutputName != r.ReleaseID+filepath.Ext(r.OutputName) {
			return "RETRY", "", ""
		}
		if r.ResourcesFinalized {
			if r.State == "COMMITTED" && r.Success && r.PublicationConfirmed && r.CurrentOutputState == "MATCH" {
				if stamp = t.verifyOutput(e, r.OutputName, ""); stamp != "" {
					return "READY", r.OutputName, stamp
				}
			}
			return "FAILED", "", ""
		}
		if args[0] == "release-abort" || r.AbortRequested {
			return "RETRY", "", ""
		}
		if r.State == "REVALIDATION_REQUIRED" || r.State == "RECOVERY_REQUIRED" {
			// Only replaying release can resume a held transfer. Abort an expired one to release its reservation.
			if !expired {
				return "RETRY", "", ""
			}
			args = []string{"release-abort", r.ReleaseID}
			continue
		}
		args = []string{"release-status", r.ReleaseID}
		select {
		case <-ctx.Done():
			return "RETRY", "", ""
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// Leave interrupted deliveries queued without delaying new intake or changing an inspection verdict.
func (t trial) deliver(binary, data string) error {
	rows, err := t.db.Query(`SELECT id,job,digest,bytes,finished FROM deliveries JOIN downloads USING(id)
 WHERE status IN ('PENDING','RETRY') AND state='PASS' AND finished>0 AND id NOT IN (SELECT id FROM probes)
 ORDER BY deliveries.rowid LIMIT 20`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var entries []entry
	for rows.Next() {
		var e entry
		if err = rows.Scan(&e.ID, &e.Job, &e.Hash, &e.Size, &e.Finished); err != nil {
			return err
		}
		entries = append(entries, e)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, e := range entries {
		if ctx.Err() != nil {
			break
		}
		status, output, stamp := t.publish(ctx, binary, data, e)
		// Reinsert retries at the tail so an interrupted batch cannot starve later downloads.
		if _, err = t.db.Exec("INSERT OR REPLACE INTO deliveries(id,status,output,stamp) VALUES(?,?,?,?)", e.ID, status, output, stamp); err != nil {
			return err
		}
	}
	return nil
}
