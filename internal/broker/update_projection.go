// Projection of the current definition update timing into job views.
package broker

import (
	"errors"
	"time"
)

// Queue delays and update timing are projected without changing the stored attempt.
func (b *Broker) projectNextAllowedAt(view *releaseView, jobs ...*Job) error {
	related := false
	for _, job := range jobs {
		job.NextAllowedAt = nil
		if job.Phase == "QUEUED_FOR_SCAN" && job.WaitReason == "" {
			switch {
			case b.recoveryBlocked:
				job.WaitReason = "RECOVERY_REQUIRED"
			case b.slotWaitID == job.JobID:
				job.WaitReason = "VM_SLOT_BUSY"
			}
		}
		related = related || job.UpdateID != "" || job.WaitReason == "DEFINITION_UPDATE"
	}
	if !related {
		return nil
	}
	status, err := b.updateStateLocked(view)
	if err != nil {
		// A refused optional control write leaves the timing unknown, which the job shows as null.
		if denied, ok := errors.AsType[*Error](err); ok && (denied.Code == "UPDATE_CLOCK_UNCERTAIN" || denied.Code == "QUOTA_EXCEEDED") {
			return nil
		}
		return err
	}
	if status.NextAllowedUTC != nil {
		value := time.Unix(*status.NextAllowedUTC, 0).UTC().Format(time.RFC3339)
		for _, job := range jobs {
			if job.UpdateID != "" || job.WaitReason == "DEFINITION_UPDATE" {
				job.NextAllowedAt = &value
			}
		}
	}
	return nil
}
