// Offline review of a first update that failed before the networked VM could start.
package update

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"slices"

	"filegate.local/filegate/internal/hostvm"
)

type PreparationReview struct {
	UpdateID       string `json:"update_id"`
	StartedUTC     int64  `json:"started_utc"`
	EvidenceSHA256 string `json:"evidence_sha256"`
	Applied        bool   `json:"applied"`
	NextAllowedUTC int64  `json:"next_allowed_utc,omitempty"`
}

// RecoverPreparation requires an explicit review. Broker startup never infers a successful update from a stopped process.
func RecoverPreparation(directory, id, reviewed string) (PreparationReview, error) {
	var result PreparationReview
	if !identifier.MatchString(id) || reviewed != "" && !digestPattern.MatchString(reviewed) {
		return result, Invalid
	}
	dir, err := replacementDirectory(directory)
	if err != nil {
		return result, err
	}
	defer dir.Close()
	lock, err := lockOfflineState(dir)
	if err != nil {
		return result, err
	}
	defer lock.Close()
	r, err := RegisteredRuntime(directory)
	if err != nil {
		return result, err
	}
	if _, err = replacementState(directory, r.LibrarySHA256()); err != nil {
		return result, err
	}
	u := url.URL{Scheme: "file", Path: filepath.Join(directory, "state.sqlite"), RawQuery: "mode=ro&immutable=1"}
	if reviewed != "" {
		u.RawQuery = "mode=rw&_txlock=immediate&_synchronous=FULL&_foreign_keys=on"
	}
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return result, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if reviewed != "" {
		if _, err = db.Exec("PRAGMA fullfsync=ON; PRAGMA checkpoint_fullfsync=ON"); err != nil {
			return result, err
		}
		if _, err = Open(db); err != nil {
			return result, err
		}
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	c, err := loadControl(tx)
	if err != nil || c.State != "UNKNOWN" || c.Reason != string(Unknown) || c.LastUpdateID != id || c.Generation != 1 ||
		c.Binding != (Binding{LibrarySHA256: r.LibrarySHA256()}) || c.Definition != nil || c.Snapshot.RetryAfterUTC != 0 || c.Snapshot.MaxRetryAfterUTC != 0 {
		return result, Invalid
	}
	if err = quiescentState(tx, c); err != nil {
		return result, err
	}
	a, err := loadAttempt(tx, id)
	if err != nil || a.State != "FINISHED" || a.Reason != "INTERRUPTED" || a.BaseGeneration != 0 || a.ControlCommitted || a.OriginConfirmed ||
		a.FinalReceived != nil || a.FinalSHA256 != "" || a.AdoptionApproved || !a.StopConfirmed || !a.CleanupConfirmed || a.ReservedBytes != 0 {
		return result, Invalid
	}
	run := filepath.Join(directory, "updates", id)
	var count int
	if tx.QueryRow("SELECT count(*) FROM update_attempts").Scan(&count) != nil || count != 1 ||
		tx.QueryRow("SELECT count(*) FROM update_runtime WHERE update_id=? AND directory=? AND manifest_sha256=? AND state='FINISHED'", id, run, r.digest).Scan(&count) != nil || count != 1 {
		return result, Invalid
	}
	evidence, err := r.preparationEvidence(run, a, c)
	if err != nil {
		return result, err
	}
	result = PreparationReview{UpdateID: id, StartedUTC: a.Started.UTC, EvidenceSHA256: evidence}
	if reviewed == "" {
		return result, nil
	}
	if reviewed != evidence || replacementLocked(dir, lock) != nil || r.current() != nil {
		return result, Invalid
	}
	now, err := ReadClock()
	if err != nil || now.Boot != a.Started.Boot || now.Boot != c.Clock.Boot || now.UTC < a.Started.UTC || now.ContinuousNS < a.Started.ContinuousNS || advance(&c, now) != nil {
		return result, ClockUncertain
	}
	// Preserve the original generation, snapshot and failed attempt. Both clocks must serve the full minimum interval.
	elapsed := int64((now.ContinuousNS - a.Started.ContinuousNS) / 1e9)
	wait := max(c.RemainingSeconds, a.Started.UTC+MinimumInterval-now.UTC, MinimumInterval-elapsed)
	if wait > MaxUTC-now.UTC {
		return result, ClockUncertain
	}
	c.State, c.Reason = "COOLDOWN", ""
	c.NextAllowedUTC, c.RemainingSeconds, c.ContinuousRemainingSeconds, c.WaitFractionNS = now.UTC+wait, wait, wait, 0
	if _, err = tx.Exec("UPDATE update_control SET data=? WHERE scope=?", encoded(c), Scope); err != nil {
		return result, err
	}
	if _, err = loadControl(tx); err != nil {
		return result, err
	}
	if err = tx.Commit(); err != nil {
		return result, err
	}
	result.Applied, result.NextAllowedUTC = true, c.NextAllowedUTC
	return result, nil
}

// Only a failed preparation with a bound stop proof qualifies. Missing network files alone prove nothing.
func (r *Runtime) preparationEvidence(run string, a Attempt, c Control) (string, error) {
	out := filepath.Join(run, "output")
	dir, err := replacementDirectory(out)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	slices.Sort(names)
	if err != nil || !slices.Equal(names, []string{
		"cleanup-complete.json", "cleanup-intent.json", "preparation-intent.json", "preparation-owner.json",
		"preparation.json", "raw-cleanup.json", "resource-intent.json", "runner.lock", "slot-owner.json", "stop-proof.json", "update-complete.json",
	}) {
		return "", Invalid
	}
	body, err := replacementRead(filepath.Join(run, "request.json"), 16384)
	var request normalRuntimeRequest
	restore := RestoreRequest{1, a.ID, a.BaseGeneration, c.Snapshot}
	payload := encoded(restore)
	initial := Attempt{ID: a.ID, Started: a.Started, State: "PREPARING", DeadlineContinuousNS: a.DeadlineContinuousNS, ReservedBytes: WorkspaceReservation}
	want := runtimeRequest{2, normalRuntimeProfile, false, initial, restore, r.LibrarySHA256(), r.digest, "update_" + a.ID, a.ID, sha256Text(payload), int64(len(payload))}
	if err != nil || runtimeJSON(body, &request) != nil || request.runtimeRequest != want || request.DefinitionCache != nil {
		return "", Invalid
	}
	done, err := replacementRead(filepath.Join(out, "update-complete.json"), 16384)
	var receipt fixtureRuntimeReceipt
	if err != nil || runtimeJSON(done, &receipt) != nil || receipt.Schema != 1 || receipt.Profile != normalRuntimeProfile || receipt.FixtureOnly || receipt.UpdateID != a.ID ||
		receipt.BaseGeneration != 0 || receipt.RequestSHA256 != sha256Text(body) || !receipt.StopConfirmed || !receipt.CleanupConfirmed || receipt.FinalSHA256 != "" ||
		!receipt.NetworkEnabled || receipt.AdoptionEnabled || receipt.StartupOnly || validateFixtureCleanup(run, want, receipt.CleanupSHA256) != nil {
		return "", Invalid
	}
	proof, raw, err := hostvm.Read(filepath.Join(out, "stop-proof.json"), 64<<10)
	if err != nil || sha256Text(raw) != receipt.StopProofSHA256 || hostvm.Str(proof, "kind") != "prepare_unstarted" {
		return "", Invalid
	}
	prep, report, err := hostvm.Read(filepath.Join(out, "preparation.json"), 64<<10)
	if err != nil || hostvm.Int(prep, "exit_status") != 2 || !hostvm.Bool(prep, "start_acknowledged") || !hostvm.Bool(prep, "stop_verified") ||
		hostvm.Str(prep, "ownership_sha256") != hostvm.Str(hostvm.Map(proof, "evidence"), "sha256") || hostvm.Str(prep, "ownership_path") != filepath.Join(out, "preparation-owner.json") {
		return "", Invalid
	}
	req, err := hostvm.Decode(body)
	if err != nil {
		return "", Invalid
	}
	vm, err := hostvm.New(r.manifest.Workspace)
	if err != nil {
		return "", err
	}
	// Recheck the exact preparation command and process group against the existing proof.
	if _, err = vm.StopProof(out, req, nil, hostvm.UpdateProfile); err != nil {
		return "", err
	}
	return sha256Text(encoded([]string{sha256Text(encoded(c)), sha256Text(encoded(a)), sha256Text(done), sha256Text(report)})), nil
}
