// Broker scheduling of definition and update artifact retention.
package broker

import (
	"context"
	"database/sql"
	"time"

	updatecontrol "filegate.local/filegate/internal/update"
)

// updateRetention cleans eligible update artifacts under the broker's maintenance budget.
func (b *Broker) updateRetention(ctx context.Context, cutoff time.Time, resumeOnly bool) (updatecontrol.RetentionResult, error) {
	var result updatecontrol.RetentionResult
	if b.updates == nil || !b.updates.initialized {
		return result, nil
	}
	// An open release whose definition is unknown protects every adopted definition.
	ids, err := b.queryIDs(ctx, `WITH open AS (SELECT r.id,s.update_id FROM releases r LEFT JOIN release_authorizations a ON a.release_id=r.id
  LEFT JOIN scan_definition_snapshots s ON s.attempt_id=a.attempt_id
  WHERE r.state NOT IN ('COMMITTED','ABORTED','PUBLISHED_UNVERIFIED') OR r.finalized_at=0)
 SELECT update_id FROM scan_definition_snapshots WHERE active=1 UNION SELECT update_id FROM open WHERE update_id IS NOT NULL
 UNION SELECT update_id FROM update_adoptions WHERE EXISTS(SELECT 1 FROM open WHERE update_id IS NULL)`)
	if err != nil {
		return result, err
	}
	protected := map[string]bool{}
	for _, id := range ids {
		protected[id] = true
	}
	// New retention work is admitted in each writing transaction; owed startup completion (resumeOnly) is not.
	var admit func(*sql.Tx) error
	if !resumeOnly {
		// Admit new retention writes under the maintenance database budget.
		admit = func(tx *sql.Tx) error { return b.maintenanceUnitAdmit(tx, 0) }
	}
	result, err = b.updates.store.Prune(b.config.DataDir, cutoff.Unix(), protected, resumeOnly, admit)
	if maintenanceDeferred(err) {
		return result, err
	}
	if err != nil {
		return result, storageError()
	}
	return result, nil
}
