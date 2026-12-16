// Storage of immutable scan environments and per-attempt release evidence.
package broker

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"filegate.local/filegate/internal/qemuruntime"
)

const scanEnvironmentSchema = `
CREATE TABLE IF NOT EXISTS scan_release_environments (sha256 TEXT PRIMARY KEY NOT NULL CHECK(length(sha256)=64), data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS scan_release_bindings (
 attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES scan_release_snapshots(attempt_id) ON DELETE CASCADE,
 environment_sha256 TEXT NOT NULL REFERENCES scan_release_environments(sha256),
 snapshot_sha256 TEXT NOT NULL CHECK(length(snapshot_sha256)=64));
CREATE INDEX IF NOT EXISTS scan_environment_refs ON scan_release_bindings(environment_sha256);
`

type scanEnvironment struct {
	Pins        map[string]scanReleasePin `json:"pins"`
	QEMURuntime *qemuruntime.Manifest     `json:"qemu_runtime,omitempty"`
}

// Legacy rows have their own pins and no binding. Read all three rows in the same SQLite snapshot.
const scanReleaseQuery = `SELECT s.data,coalesce(b.environment_sha256,''),coalesce(b.snapshot_sha256,''),e.data
 FROM scan_release_snapshots s LEFT JOIN scan_release_bindings b USING(attempt_id)
 LEFT JOIN scan_release_environments e ON e.sha256=b.environment_sha256 AND length(e.data)<=1048576
 WHERE s.attempt_id=? AND length(s.data)<=1048576`

type storedScanRelease struct {
	body, environment           []byte
	environmentSHA, snapshotSHA string
}

// loadScanRelease also works inside the transaction that accepts a scan report.
func loadScanRelease(ctx context.Context, q queryer, attempt string) (storedScanRelease, error) {
	var r storedScanRelease
	err := q.QueryRowContext(ctx, scanReleaseQuery, attempt).Scan(&r.body, &r.environmentSHA, &r.snapshotSHA, &r.environment)
	return r, err
}

// decode restores exactly the original snapshot, including the pins captured at scan time.
func (r storedScanRelease) decode(attempt string) (scanReleaseSnapshot, bool) {
	s, ok := decodeScanRelease(r.body, attempt)
	if r.environmentSHA == "" {
		return s, ok && s.Pins != nil && r.snapshotSHA == ""
	}
	var env scanEnvironment
	if !ok || s.Pins != nil || s.QEMURuntime != nil || releaseDigest(r.environment) != r.environmentSHA ||
		strictJSONKeys(r.environment, &env, 4096) != nil || env.Pins == nil {
		return s, false
	}
	s.Pins, s.QEMURuntime = env.Pins, env.QEMURuntime
	full := encode(s)
	return s, len(full) <= 1<<20 && (s.Schema != 1 || len(full) <= 256<<10) && releaseDigest(full) == r.snapshotSHA
}

// storeScanRelease binds both the shared bytes and the complete snapshot to this attempt in the caller's transaction.
func storeScanRelease(tx *sql.Tx, s scanReleaseSnapshot, insert bool) error {
	env := encode(scanEnvironment{s.Pins, s.QEMURuntime})
	key, digest := releaseDigest(env), releaseDigest(encode(s))
	s.Pins, s.QEMURuntime = nil, nil
	if _, err := tx.Exec("INSERT INTO scan_release_environments(sha256,data) VALUES(?,?) ON CONFLICT(sha256) DO NOTHING", key, env); err != nil {
		return err
	}
	var same bool
	if tx.QueryRow("SELECT data=? FROM scan_release_environments WHERE sha256=?", env, key).Scan(&same) != nil || !same {
		return storageError()
	}
	query := "UPDATE scan_release_snapshots SET data=? WHERE attempt_id=?"
	if insert {
		query = "INSERT INTO scan_release_snapshots(data,attempt_id) VALUES(?,?)"
	}
	if _, err := tx.Exec(query, encode(s), s.AttemptID); err != nil {
		return err
	}
	res, err := tx.Exec(`INSERT INTO scan_release_bindings(attempt_id,environment_sha256,snapshot_sha256) VALUES(?,?,?)
 ON CONFLICT(attempt_id) DO UPDATE SET snapshot_sha256=excluded.snapshot_sha256
 WHERE environment_sha256=excluded.environment_sha256`, s.AttemptID, key, digest)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return storageError()
	}
	return nil
}

// DeduplicateScanReleases converts inline evidence only under the offline compactor's exclusive transaction.
func DeduplicateScanReleases(ctx context.Context, tx *sql.Tx) (int64, error) {
	if _, err := tx.ExecContext(ctx, scanEnvironmentSchema); err != nil {
		return 0, err
	}
	var last, count int64
	for {
		var attempt string
		err := tx.QueryRowContext(ctx, "SELECT rowid,attempt_id FROM scan_release_snapshots WHERE rowid>? ORDER BY rowid LIMIT 1", last).Scan(&last, &attempt)
		if errors.Is(err, sql.ErrNoRows) {
			return count, nil
		}
		if err != nil {
			return 0, err
		}
		row, err := loadScanRelease(ctx, tx, attempt)
		if err != nil {
			return 0, err
		}
		s, ok := row.decode(attempt)
		if !ok {
			return 0, storageError()
		}
		if row.environmentSHA != "" {
			continue
		}
		if !bytes.Equal(encode(s), row.body) || storeScanRelease(tx, s, false) != nil {
			return 0, storageError()
		}
		saved, err := loadScanRelease(ctx, tx, attempt)
		if err != nil || saved.snapshotSHA != releaseDigest(row.body) {
			return 0, storageError()
		}
		if _, ok = saved.decode(attempt); !ok {
			return 0, storageError()
		}
		count++
	}
}

// Expired attempts cascade to their bindings. Keep shared environments until the last reference expires.
const pruneScanEnvironments = `DELETE FROM scan_release_environments WHERE NOT EXISTS
 (SELECT 1 FROM scan_release_bindings WHERE environment_sha256=scan_release_environments.sha256)`
