// Verify release recovery before publication.
package verification

import "path/filepath"

// release-prepublish stops a separately built verification broker after the INTENT commit and the final authorization
// and capacity checks, just before the exclusive rename; a same-boot restart must prove no publication, then the same
// key re-authorizes and publishes the unchanged temp.
func init() { Register("release-prepublish", runReleasePrepublish) }

var releasePrepublishSpec = releaseStopSpec{"filegate-release-prepublish-plan", "intent_synced_before_rename", "FILEGATE_RELEASE_PREPUBLISH_MARKER", "internal/broker/release_prepublish_stop.go"}

// releasePreserved names the earlier jobs, releases and destinations a trial must leave unchanged.
type releasePreserved struct {
	PreviousJobs          []string             `json:"previous_jobs"`
	PreservedReleases     []string             `json:"preserved_releases"`
	PreservedDestinations []releaseDestination `json:"preserved_destinations"`
}

type releasePrepublishExtra struct {
	Schema               int    `json:"schema"`
	Kind                 string `json:"kind"`
	MainPlanSHA256       string `json:"main_plan_sha256"`
	DefinitionUpdateID   string `json:"definition_update_id"`
	DefinitionGeneration int64  `json:"definition_generation"`
	releasePreserved
}

// releaseSibling checks that a path sits beside the dedicated state and outside the formal directories.
func releaseSibling(h *Harness, plan releaseBoundaryPlan, path string) bool {
	return deliverySafePath(path) && filepath.Dir(path) == filepath.Dir(plan.DataDirectory) && !releaseBoundaryFormal(h, path)
}

// scoped checks that every preserved item is well formed and apart from the trial's own directories.
func (p releasePreserved) scoped(h *Harness, plan releaseBoundaryPlan, destination releaseDestination, holding string) bool {
	valid := len(p.PreservedDestinations) > 0
	for _, id := range p.PreviousJobs {
		valid = valid && deliveryJobID.MatchString(id)
	}
	for _, id := range p.PreservedReleases {
		valid = valid && releaseIDPattern.MatchString(id)
	}
	for _, d := range p.PreservedDestinations {
		valid = valid && d.ID != destination.ID && d.Path != destination.Path && d.Path != holding && releaseSibling(h, plan, d.Path)
	}
	return valid
}

// snapshot records the current state of every preserved item.
func (p releasePreserved) snapshot(h *Harness) Object {
	jobs, releases, directories := Object{}, Object{}, Object{}
	for _, id := range p.PreviousJobs {
		jobs[id] = Digest(Encoded(h.Query("SELECT * FROM jobs WHERE id=?", id)))
	}
	for _, id := range p.PreservedReleases {
		releases[id] = Digest(Encoded([]any{h.Query("SELECT * FROM releases WHERE id=?", id), h.Query("SELECT * FROM release_publication_attempts WHERE release_id=? ORDER BY sequence", id), h.Query("SELECT * FROM release_authorizations WHERE release_id=? ORDER BY sequence", id)}))
	}
	for _, d := range p.PreservedDestinations {
		directories[d.ID] = releaseDirectory(d.Path)
	}
	return Object{"jobs": jobs, "releases": releases, "directories": directories}
}

// runReleasePrepublish verifies prepublication recovery using the reviewed plan.
func runReleasePrepublish(h *Harness) {
	h.Record["kind"] = "filegate-release-prepublish"
	h.Record["scope"] = "one Chapter 13 stop point: verification-overlay broker killed after the synchronized INTENT and the final authorization and capacity checks, before the exclusive rename; same-boot restart proves no publication, then the same key re-authorizes and publishes the unchanged temp; new job on a real VM/ClamAV PASS, dedicated state and private destination"
	plan := releaseStopPlanChecks(h, releasePrepublishSpec)
	h.Check("prepublish_extra_plan_supplied", h.Inputs != "")
	var extra releasePrepublishExtra
	h.Record["extra_plan_sha256"] = readVerificationPlan(h.Inputs, &extra, "RELEASE_PREPUBLISH_PLAN_TRAILING_DATA")
	h.Check("prepublish_extra_plan_scope", extra.Schema == 1 && extra.Kind == "filegate-release-prepublish-extra" && extra.MainPlanSHA256 == Str(h.Record, "plan_sha256") && len(extra.PreviousJobs) > 0 && len(extra.PreservedReleases) > 0 && releaseSibling(h, plan, plan.Destination.Path) && extra.scoped(h, plan, plan.Destination, ""))

	slot := releaseSlot(h, plan)
	defer releaseRecordFailure(h, plan, slot)
	definition := releaseUseState(h, plan, slot)
	h.Check("same_definition", Str(definition, "update_id") == extra.DefinitionUpdateID && Int(definition, "generation") == extra.DefinitionGeneration)
	releaseEmptyDirectory(h, plan.Destination.Path)
	preserved := extra.snapshot(h)
	h.Record["preserved_before"] = preserved
	serve := releaseServe(plan, append([]releaseDestination{plan.Destination}, extra.PreservedDestinations...)...)
	startReleaseStop(h, releasePrepublishSpec, serve)
	jobID := releaseIntake(h, plan, definition, extra.PreviousJobs...)
	stopped := releaseToStop(h, releasePrepublishSpec, jobID, plan.Destination, plan.ReleaseKey)
	tempIdentity := releaseBoundaryIdentity(stopped.temp)
	h.Record["temp_identity_at_stop"] = tempIdentity
	h.Check("stop_no_final_and_synchronized_temp_kept", !Exists(stopped.final) && FileDigest(stopped.temp) == plan.Input.SHA256 && Int(tempIdentity, "inode") == Int(stopped.record, "temp_identity", "inode"))

	h.Start(serve...)
	code, proven := h.CLI("release-status", stopped.id)
	h.Record["release_after_same_boot_recovery"] = proven
	h.Check("same_boot_recovery_revalidation_required", code == 0 && Str(proven, "release_id") == stopped.id && Str(proven, "output_name") == stopped.output && Str(proven, "state") == "REVALIDATION_REQUIRED" && Str(proven, "publication_status") == "NOT_PUBLISHED" && Get(proven, "abort_requested") == false)
	recovered := releaseBoundaryLedger(h, stopped.id)
	h.Record["ledger_after_same_boot_recovery"] = recovered
	unpublished := [2]string{"NO_PUBLICATION_PROVEN", "same_boot_unchanged_unconsumed_exclusive_temp"}
	h.Check("no_publication_proven_same_boot", releaseHistory(recovered, unpublished))
	h.Check("temp_unchanged_and_resources_still_held", !Exists(stopped.final) && Equal(releaseBoundaryIdentity(stopped.temp), tempIdentity) && FileDigest(stopped.temp) == plan.Input.SHA256 && releaseHeld(recovered, 1, stopped.open))

	// Send the same key again and check the release it returns.
	resend := func(name string) {
		code, reply := h.CLI("release", jobID, "--destination", plan.Destination.ID, "--idempotency-key", plan.ReleaseKey)
		h.Record[name] = reply
		h.Check(name, code == 0 && Bool(reply, "replayed") && Str(reply, "release_id") == stopped.id && Str(reply, "output_name") == stopped.output && Str(reply, "state") == "COMMITTED")
	}
	resend("same_key_resend_reauthorizes_and_commits")
	code, committed := h.CLI("release-status", stopped.id)
	h.Record["release_after_resend"] = committed
	h.Check("release_committed_after_resume", code == 0 && releaseCommitted(committed, stopped.id, stopped.output))
	record := QueryObjects(h, "SELECT data FROM releases WHERE id=?", stopped.id)[0]
	resumed := releaseBoundaryLedger(h, stopped.id)
	h.Record["ledger_after_resend"] = resumed
	h.Check("history_no_publication_then_published", Int(record, "generation") == 1 && Str(record, "temp_name") == filepath.Base(stopped.temp) && releaseHistory(resumed, unpublished, [2]string{"PUBLISHED", "exclusive_rename_returned_success"}) && Int(resumed, "authorizations") == 2)
	h.Check("final_is_the_stopped_temp", Equal(releaseBoundaryIdentity(stopped.final), tempIdentity) && FileDigest(stopped.final) == plan.Input.SHA256 && releaseFiles(plan.Destination.Path, stopped.output))
	h.Check("resources_settled_once", releaseHeld(resumed, 0, stopped.open))

	settled, destination := deliveryRowSnapshot(h), releaseDirectory(plan.Destination.Path)
	resend("sequential_resend_returns_committed")
	h.Check("sequential_resend_changes_nothing", Equal(deliveryRowSnapshot(h), settled) && Equal(releaseDirectory(plan.Destination.Path), destination))
	h.Check("previous_jobs_releases_and_destinations_unchanged", Equal(extra.snapshot(h), preserved))
	h.Stop(false)
	h.Check("shared_runtime_slot_finally_empty", !Exists(slot))
}
