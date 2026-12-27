// Verify abort handling for a release awaiting recovery.
package verification

import (
	"maps"
	"os"
	"path/filepath"
)

// release-unknown-abort requests the ordinary abort while the release-unknown state holds: the request must stay PENDING
// with resources held across a same-key resend and a restart; cleanup restores the same temp and the saved request settles.
func init() { Register("release-unknown-abort", runReleaseUnknownAbort) }

// runReleaseUnknownAbort runs the abort case for an unresolved release.
func runReleaseUnknownAbort(h *Harness) {
	releaseUnknownCase(h, "filegate-release-unknown-abort", "abort requested during an unresolved INTENT with neither final nor temp: the reviewed prepublish broker stops before the rename and the release temp is moved to a private holding directory; the ordinary abort, a same-key resend and a restart must keep RECOVERY_REQUIRED with the abort PENDING and resources held; cleanup restores the same temp and the saved abort settles at startup; existing genuine PASS job, dedicated state and private destination", releaseUnknownPendingAbort)
}

// releaseUnknownPendingAbort checks that abort resumes only after recovery resolves publication.
func releaseUnknownPendingAbort(h *Harness, u *releaseUnknownRun) {
	// Check that the release still requires recovery and only remembers the abort request.
	pending := func(receipt Object) bool {
		return u.unknown(receipt) && Get(receipt, "publication_confirmed") == false && Bool(receipt, "abort_requested") && Str(receipt, "abort_outcome") == "PENDING"
	}
	// Read the stored release record.
	stored := func() Object {
		return Map(QueryObjects(h, "SELECT data FROM releases WHERE id=?", u.id)[0])
	}
	// The reused job's original object must survive the abort unchanged.
	receipt := Map(h.Record, "job_before", "input_receipt")
	objectPath := filepath.Join(h.Data, "objects", Str(receipt, "object_id"))
	objectBefore := releaseUnknownIdentity(objectPath)
	h.Record["original_object_before_abort"] = objectBefore
	h.Check("original_object_fixed_before_abort", Get(u.unknownRows, "objects", "rows", Str(receipt, "object_id")) != nil && Bool(objectBefore, "regular") && Int(objectBefore, "nlink") == 1 && Int(objectBefore, "uid") == int64(os.Geteuid()) && Str(objectBefore, "sha256") == Str(receipt, "sha256"))

	// The ordinary abort during the unknown state is only recorded as PENDING; nothing is settled.
	status, requested := h.Request("POST", "/v1/releases/"+u.id+"/abort", nil, nil, nil)
	abortRows := u.save(h, "abort-pending.json", status, requested)
	requestedAt := Str(stored(), "abort_requested_at")
	h.Check("abort_pending_keeps_recovery_required", status == 202 && pending(requested) && requestedAt != "" && Str(stored(), "no_publication_at") == "")
	h.Check("abort_pending_intent_unresolved_resources_held", u.unsettled(h))
	// Only this release's row changes: with it removed, every recorded table is the same.
	before, after := Decode(Encoded(u.unknownRows)), Decode(Encoded(abortRows))
	changed := !Equal(Get(before, "releases", "rows", u.id), Get(after, "releases", "rows", u.id))
	delete(Map(before, "releases", "rows"), u.id)
	delete(Map(after, "releases", "rows"), u.id)
	h.Check("abort_pending_changes_only_this_release_row", changed && Equal(before, after))

	// The same-key resend neither copies, publishes nor settles; the request stays PENDING.
	status, resent, resentReceipt := u.resend(h)
	resendRows := u.save(h, "abort-resend.json", status, resent)
	h.Check("abort_resend_keeps_pending", Bool(resentReceipt, "replayed") && pending(resentReceipt))
	h.Check("abort_resend_changes_no_rows_or_files", Equal(resendRows, abortRows) && u.unsettled(h))

	// After a normal stop, a restart without the temp keeps the saved request PENDING.
	h.Stop(false)
	h.Start(u.serve...)
	status, restarted := h.Request("GET", "/v1/releases/"+u.id, nil, nil, nil)
	restartRows := u.save(h, "abort-restart.json", status, restarted)
	h.Check("abort_restart_keeps_pending", status == 200 && pending(restarted) && Str(stored(), "abort_requested_at") == requestedAt)
	// Only the release tables are compared across the restart; startup work may touch the others.
	same := true
	for _, table := range []string{"releases", "release_publication_attempts", "release_authorizations", "resource_pins", "release_reservations"} {
		same = same && Equal(restartRows[table], resendRows[table])
	}
	h.Check("abort_restart_keeps_release_rows_and_files", same && u.unsettled(h))

	// Cleanup: restore the same temp; the saved request settles at startup.
	settled, record := u.restore(h), stored()
	h.Check("cleanup_restart_settles_saved_abort", u.aborted(h, settled) && Bool(settled, "abort_requested") && Contains(settled["reason_codes"], "RELEASE_ABORTED") && Str(settled, "publication_status") == "NOT_PUBLISHED" && Get(settled, "publication_confirmed") == false && Int(record, "generation") == 1 && Str(record, "abort_requested_at") == requestedAt && Str(record, "no_publication_at") != "" && Str(record, "cleanup_confirmed_at") != "")
	settledRows, objectAfter := deliveryRowSnapshot(h), releaseUnknownIdentity(objectPath)
	h.Record["original_object_after_settle"] = objectAfter
	h.Check("cleanup_original_object_kept", Equal(settledRows["objects"], u.unknownRows["objects"]) && Equal(objectAfter, objectBefore))

	// A terminal same-key resend returns the original receipt with RELEASE_ABORTED and changes no recorded row.
	status, again, returned := u.resend(h)
	h.Record["terminal_resend"] = Object{"http_status": status, "response": again}
	h.Check("terminal_resend_release_aborted", status == 409 && ErrorCode(again) == "RELEASE_ABORTED" && Bool(returned, "replayed"))
	// Compare copies so that the recorded responses keep the flag.
	settled, returned = maps.Clone(settled), maps.Clone(returned)
	delete(settled, "replayed")
	delete(returned, "replayed")
	h.Check("terminal_resend_changes_nothing", Equal(returned, settled) && Equal(deliveryRowSnapshot(h), settledRows) && releaseFiles(u.extra.Destination.Path))
}
