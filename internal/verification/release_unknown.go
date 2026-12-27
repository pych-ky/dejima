// Verify pending release recovery while publication is unresolved.
package verification

import (
	"os"
	"path/filepath"
)

// release-unknown stops the reviewed prepublish verification broker before the rename, moves only that release's temp to
// a private holding directory, and checks that a restart cannot prove publication; cleanup restores the same temp, lets
// the broker prove no publication, and aborts through the ordinary API.
func init() { Register("release-unknown", runReleaseUnknown) }

type releaseUnknownPlan struct {
	Schema               int                `json:"schema"`
	Kind                 string             `json:"kind"`
	MainPlanSHA256       string             `json:"main_plan_sha256"`
	JobID                string             `json:"job_id"`
	AttemptID            string             `json:"attempt_id"`
	DefinitionUpdateID   string             `json:"definition_update_id"`
	DefinitionGeneration int64              `json:"definition_generation"`
	ReleaseKey           string             `json:"release_key"`
	Destination          releaseDestination `json:"destination"`
	HoldingPath          string             `json:"holding_path"`
	releasePreserved
}

// releaseUnknownIdentity reads the identity and digest of a release artifact.
func releaseUnknownIdentity(path string) Object {
	identity, err := releaseUnknownStat(path)
	Must(err)
	identity["sha256"] = FileDigest(path)
	return identity
}

// releaseUnknownRun is the unknown state reached by the shared driver, handed to the suite-specific continuation.
type releaseUnknownRun struct {
	releaseStopped
	extra                     releaseUnknownPlan
	serve                     []string
	held                      string
	tempIdentity, unknownRows Object
}

// runReleaseUnknown runs the unresolved publication recovery case.
func runReleaseUnknown(h *Harness) {
	releaseUnknownCase(h, "filegate-release-unknown", "unresolved INTENT with neither final nor temp: the reviewed prepublish broker stops before the rename, the release temp is moved to a private holding directory, and a same-boot restart and same-key resend must not publish, copy again or settle; cleanup restores the same temp and aborts through the ordinary API; existing genuine PASS job, dedicated state and private destination", releaseUnknownResendAndAbort)
}

// releaseUnknownCase runs a recovery case with a suite-specific completion check.
func releaseUnknownCase(h *Harness, kind, scope string, settle func(*Harness, *releaseUnknownRun)) {
	h.Record["kind"] = kind
	h.Record["scope"] = scope
	plan := releaseStopPlanChecks(h, releasePrepublishSpec)
	h.Check("unknown_plan_supplied", h.Inputs != "")
	var extra releaseUnknownPlan
	h.Record["unknown_plan_sha256"] = readVerificationPlan(h.Inputs, &extra, "RELEASE_UNKNOWN_PLAN_TRAILING_DATA")
	h.Check("unknown_plan_scope", extra.Schema == 1 && extra.Kind == kind+"-plan" && extra.MainPlanSHA256 == Str(h.Record, "plan_sha256") && deliveryJobID.MatchString(extra.JobID) && attemptIDPattern.MatchString(extra.AttemptID) && extra.ReleaseKey != "" && extra.ReleaseKey != plan.ReleaseKey && releaseDestinationID.MatchString(extra.Destination.ID) && releaseSibling(h, plan, extra.Destination.Path) && releaseSibling(h, plan, extra.HoldingPath) && extra.HoldingPath != extra.Destination.Path && extra.scoped(h, plan, extra.Destination, extra.HoldingPath))

	slot, staging := releaseSlot(h, plan), filepath.Join(extra.Destination.Path, ".filegate-staging")
	defer releaseRecordFailure(h, plan, slot, extra.HoldingPath, staging)
	definition := releaseUseState(h, plan, slot)
	h.Check("same_definition", Str(definition, "update_id") == extra.DefinitionUpdateID && Int(definition, "generation") == extra.DefinitionGeneration)
	releaseEmptyDirectory(h, extra.Destination.Path)
	releaseEmptyDirectory(h, extra.HoldingPath)
	preserved := extra.snapshot(h)
	h.Record["preserved_before"] = preserved
	serve := releaseServe(plan, append([]releaseDestination{extra.Destination}, extra.PreservedDestinations...)...)
	startReleaseStop(h, releasePrepublishSpec, serve)
	status, job := h.Request("GET", "/v1/jobs/"+extra.JobID, nil, nil, nil)
	h.Record["job_before"] = job
	h.Check("existing_genuine_PASS_still_eligible", status == 200 && Str(job, "attempt_id") == extra.AttemptID && releaseEligible(job, definition, plan))

	u := &releaseUnknownRun{releaseStopped: releaseToStop(h, releasePrepublishSpec, extra.JobID, extra.Destination, extra.ReleaseKey), extra: extra, serve: serve}
	u.held = filepath.Join(extra.HoldingPath, filepath.Base(u.temp))
	u.tempIdentity = releaseUnknownIdentity(u.temp)
	h.Record["temp_identity_at_stop"] = u.tempIdentity
	recorded := Map(u.record, "temp_identity")
	h.Check("stop_no_final_real_temp", !Exists(u.final) && Str(u.tempIdentity, "device") == Str(recorded, "device") && Int(u.tempIdentity, "inode") == Int(recorded, "inode") && Str(u.tempIdentity, "birth") == Str(recorded, "birth") && Str(u.tempIdentity, "sha256") == plan.Input.SHA256 && Bool(u.tempIdentity, "regular") && Int(u.tempIdentity, "nlink") == 1 && Int(u.tempIdentity, "uid") == int64(os.Geteuid()) && Int(u.tempIdentity, "mode")&0077 == 0)

	// With the broker stopped, move only this temp, exclusively, to the private holding directory.
	Must(releaseUnknownMove(staging, filepath.Base(u.temp), extra.HoldingPath, filepath.Base(u.temp)))
	h.Record["temp_in_holding"] = true
	h.Check("temp_moved_with_same_identity_and_content", !Exists(u.temp) && Equal(releaseUnknownIdentity(u.held), u.tempIdentity))

	// A same-boot restart cannot prove publication or no publication; nothing is published or settled.
	h.Start(serve...)
	status, unknown := h.Request("GET", "/v1/releases/"+u.id, nil, nil, nil)
	u.unknownRows = u.save(h, "unknown-state.json", status, unknown)
	h.Check("restart_recovery_required_publication_unknown", status == 200 && u.unknown(unknown))
	h.Check("unknown_intent_unresolved_resources_held", u.unsettled(h))
	settle(h, u)
	h.Check("previous_jobs_releases_and_destinations_unchanged", Equal(extra.snapshot(h), preserved))
	h.Stop(false)
	h.Check("shared_runtime_slot_finally_empty", !Exists(slot))
}

// save writes one raw record of the release before any cleanup and returns the delivery rows.
func (u *releaseUnknownRun) save(h *Harness, name string, status int, response Object) Object {
	rows := deliveryRowSnapshot(h)
	WriteJSON(filepath.Join(h.Out, name), Object{"http_status": status, "response": response, "ledger": releaseBoundaryLedger(h, u.id), "release_rows": QueryObjects(h, "SELECT data FROM releases WHERE id=?", u.id), "rows": rows})
	return rows
}

// unknown checks that a receipt still requires recovery because publication cannot be proven either way.
func (u *releaseUnknownRun) unknown(receipt Object) bool {
	return Str(receipt, "release_id") == u.id && Str(receipt, "state") == "RECOVERY_REQUIRED" && Contains(receipt["reason_codes"], "PUBLICATION_UNKNOWN") && Str(receipt, "publication_status") == "UNKNOWN" && Get(receipt, "success") == false && Get(receipt, "resources_finalized") == false
}

// unsettled checks for one unresolved INTENT with held resources, no final or temp and an unchanged held file.
func (u *releaseUnknownRun) unsettled(h *Harness) bool {
	ledger := releaseBoundaryLedger(h, u.id)
	attempts := List(ledger, "attempts")
	return len(attempts) == 1 && Str(attempts[0], "state") == "INTENT" && Int(ledger, "authorizations") == 1 && releaseHeld(ledger, 1, u.open) && releaseFiles(u.extra.Destination.Path) && Equal(releaseUnknownIdentity(u.held), u.tempIdentity)
}

// resend repeats the release request and returns its receipt, which a refused request carries inside the error.
func (u *releaseUnknownRun) resend(h *Harness) (int, Object, Object) {
	status, response := h.Request("POST", "/v1/jobs/"+u.extra.JobID+"/release", Object{"destination_id": u.extra.Destination.ID}, map[string]string{"Idempotency-Key": u.extra.ReleaseKey}, nil)
	if ErrorCode(response) != "" {
		return status, response, Map(response, "error", "receipt")
	}
	return status, response, response
}

// restore returns the held temp to staging unchanged, restarts the broker and reads the release.
func (u *releaseUnknownRun) restore(h *Harness) Object {
	h.Stop(false)
	Must(releaseUnknownMove(u.extra.HoldingPath, filepath.Base(u.temp), filepath.Dir(u.temp), filepath.Base(u.temp)))
	h.Record["temp_in_holding"] = false
	h.Check("cleanup_temp_restored_same_identity", Equal(releaseUnknownIdentity(u.temp), u.tempIdentity) && !Exists(u.held))
	h.Start(u.serve...)
	status, receipt := h.Request("GET", "/v1/releases/"+u.id, nil, nil, nil)
	h.Record["release_after_restore"] = receipt
	h.Check("cleanup_release_available", status == 200)
	return receipt
}

// aborted checks that the release settled once as aborted, never published, and left no files.
func (u *releaseUnknownRun) aborted(h *Harness, receipt Object) bool {
	ledger := releaseBoundaryLedger(h, u.id)
	h.Record["ledger_after_abort"] = ledger
	return Str(receipt, "state") == "ABORTED" && Str(receipt, "abort_outcome") == "ABORTED" && Bool(receipt, "resources_finalized") && Get(receipt, "success") == false &&
		releaseHistory(ledger, [2]string{"NO_PUBLICATION_PROVEN", "same_boot_unchanged_unconsumed_exclusive_temp"}) && Int(ledger, "authorizations") == 1 && releaseHeld(ledger, 0, u.open) &&
		releaseFiles(u.extra.Destination.Path) && len(entryNames(u.extra.HoldingPath)) == 0
}

// releaseUnknownResendAndAbort resends the same key in the unknown state, then restores the temp and aborts.
func releaseUnknownResendAndAbort(h *Harness, u *releaseUnknownRun) {
	status, response, receipt := u.resend(h)
	rows := u.save(h, "unknown-resend.json", status, response)
	h.Check("resend_keeps_recovery_required", u.unknown(receipt))
	h.Check("resend_changes_no_rows_or_files", Equal(rows, u.unknownRows) && u.unsettled(h))

	// Cleanup: restore the same temp and let the broker settle it.
	proven, ledger := u.restore(h), releaseBoundaryLedger(h, u.id)
	h.Check("cleanup_restart_proves_no_publication", Str(proven, "state") == "REVALIDATION_REQUIRED" && Str(proven, "publication_status") == "NOT_PUBLISHED" && releaseHistory(ledger, [2]string{"NO_PUBLICATION_PROVEN", "same_boot_unchanged_unconsumed_exclusive_temp"}) && releaseHeld(ledger, 1, u.open) && Equal(releaseUnknownIdentity(u.temp), u.tempIdentity) && !Exists(u.final))
	status, aborted := h.Request("POST", "/v1/releases/"+u.id+"/abort", nil, nil, nil)
	h.Record["abort"] = Object{"status": status, "response": aborted}
	h.Check("cleanup_abort_settles_once", status == 200 && u.aborted(h, aborted))
}
