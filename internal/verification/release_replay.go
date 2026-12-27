// Verify repeated release requests using the reviewed plan.
package verification

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// release-replay sends two concurrent ordinary-API releases with one new key for an already genuine PASS job, then the
// same key for another destination; it reuses the reviewed release-boundary plan for every broker and runtime binding.
func init() { Register("release-replay", runReleaseReplay) }

type releaseReplayPlan struct {
	Schema               int    `json:"schema"`
	Kind                 string `json:"kind"`
	BoundaryPlanSHA256   string `json:"boundary_plan_sha256"`
	JobID                string `json:"job_id"`
	AttemptID            string `json:"attempt_id"`
	InputSHA256          string `json:"input_sha256"`
	InputByteSize        int64  `json:"input_byte_size"`
	DefinitionUpdateID   string `json:"definition_update_id"`
	DefinitionGeneration int64  `json:"definition_generation"`
	BoundaryRelease      struct {
		ReleaseID  string `json:"release_id"`
		OutputPath string `json:"output_path"`
	} `json:"boundary_release"`
	ReleaseKey            string             `json:"release_key"`
	ConcurrentDestination releaseDestination `json:"concurrent_destination"`
	ConflictDestination   releaseDestination `json:"conflict_destination"`
}

type releaseReplayResult struct {
	Status         int
	Body           []byte
	Sent, Received time.Time
}

// releaseReplayRequest is one ordinary-API release on its own connection; it never touches shared harness records.
func releaseReplayRequest(socket, jobID, destination, key string) (r releaseReplayResult, err error) {
	c, err := net.DialTimeout("unix", socket, 3*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	req, err := http.NewRequest("POST", "http://filegate/v1/jobs/"+jobID+"/release", bytes.NewReader(Encoded(Object{"destination_id": destination})))
	if err != nil {
		return
	}
	req.Close = true
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", key)
	if err = req.Write(c); err != nil {
		return
	}
	r.Sent = time.Now()
	response, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		return
	}
	defer response.Body.Close()
	r.Status = response.StatusCode
	r.Body, err = io.ReadAll(response.Body)
	r.Received = time.Now()
	return
}

// runReleaseReplay verifies repeated requests preserve the expected release state.
func runReleaseReplay(h *Harness) {
	h.Record["kind"] = "filegate-release-replay"
	h.Record["scope"] = "two ordinary-API scenarios on the isolated stage-0-accepted verification state: two concurrent same-key releases of an existing genuine PASS job to one new private destination, then the same key for another valid private destination; no VM, AV, update, rescan or fault injection"
	boundary := releaseStopPlanChecks(h, releaseBoundarySpec)
	h.Check("replay_plan_supplied", h.Inputs != "")
	var plan releaseReplayPlan
	h.Record["replay_plan_sha256"] = readVerificationPlan(h.Inputs, &plan, "RELEASE_REPLAY_PLAN_TRAILING_DATA")
	first, other := plan.ConcurrentDestination, plan.ConflictDestination
	placed := first.ID != other.ID && first.Path != other.Path
	for _, d := range []releaseDestination{first, other} {
		placed = placed && releaseDestinationID.MatchString(d.ID) && d.ID != boundary.Destination.ID && d.Path != boundary.Destination.Path && releaseSibling(h, boundary, d.Path)
	}
	h.Check("replay_plan_scope", plan.Schema == 1 && plan.Kind == "filegate-release-replay-plan" && plan.BoundaryPlanSHA256 == Str(h.Record, "plan_sha256") && deliveryJobID.MatchString(plan.JobID) && attemptIDPattern.MatchString(plan.AttemptID) && plan.InputSHA256 == boundary.Input.SHA256 && plan.InputByteSize == boundary.Input.ByteSize && plan.ReleaseKey != "" && plan.ReleaseKey != boundary.ReleaseKey && placed)
	h.Check("boundary_output_in_boundary_destination", filepath.Dir(plan.BoundaryRelease.OutputPath) == boundary.Destination.Path && strings.HasPrefix(filepath.Base(plan.BoundaryRelease.OutputPath), plan.BoundaryRelease.ReleaseID+"."))

	slot := releaseSlot(h, boundary)
	defer releaseRecordFailure(h, boundary, slot)
	definition := releaseUseState(h, boundary, slot)
	h.Check("same_definition", Str(definition, "update_id") == plan.DefinitionUpdateID && Int(definition, "generation") == plan.DefinitionGeneration)
	releaseEmptyDirectory(h, first.Path)
	releaseEmptyDirectory(h, other.Path)
	boundaryBefore := releaseDirectory(boundary.Destination.Path)
	h.Check("boundary_output_present", FileDigest(plan.BoundaryRelease.OutputPath) == boundary.Input.SHA256)

	h.Start(releaseServe(boundary, boundary.Destination, first, other)...)
	status, job := h.Request("GET", "/v1/jobs/"+plan.JobID, nil, nil, nil)
	h.Record["job_before"] = job
	h.Check("existing_genuine_PASS_still_eligible", status == 200 && Str(job, "attempt_id") == plan.AttemptID && releaseEligible(job, definition, boundary))
	releasesBefore, openBefore := h.Count("SELECT count(*) FROM releases"), openReleaseCount(h)
	WriteJSON(filepath.Join(h.Out, "rows-before.json"), deliveryRowSnapshot(h))

	// Both requests wait on one start signal; each goroutine fills only its own slot.
	h.Record["publication_attempted"] = true
	results, failures := make([]releaseReplayResult, 2), make([]error, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range results {
		// Issue a concurrent release request and store its reply.
		wg.Go(func() {
			<-start
			results[i], failures[i] = releaseReplayRequest(h.Socket, plan.JobID, first.ID, plan.ReleaseKey)
		})
	}
	close(start)
	wg.Wait()
	requests, values := []Object{}, []Object{}
	for i, r := range results {
		Must(failures[i])
		h.Responses = append(h.Responses, r.Body)
		requests = append(requests, Object{"status": r.Status, "sent": r.Sent.UTC().Format(time.RFC3339Nano), "received": r.Received.UTC().Format(time.RFC3339Nano), "body_sha256": Digest(r.Body)})
		h.Check("concurrent_request_completed_"+string(rune('a'+i)), r.Status == 200 || r.Status == 202)
		values = append(values, Decode(r.Body))
	}
	h.Record["concurrent_requests"] = requests
	h.Check("both_requests_in_flight_together", results[0].Sent.Before(results[1].Received) && results[1].Sent.Before(results[0].Received))
	release, output := Str(values[0], "release_id"), Str(values[0], "output_name")
	h.Record["release_id"] = release
	h.Check("concurrent_same_release_and_name", release != "" && output != "" && Str(values[1], "release_id") == release && Str(values[1], "output_name") == output && Bool(values[0], "replayed") != Bool(values[1], "replayed"))
	var final Object
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) && !slices.Contains(releaseSettledStates, Str(final, "state")) {
		time.Sleep(50 * time.Millisecond)
		status, final = h.Request("GET", "/v1/releases/"+release, nil, nil, nil)
		h.Check("release_status_available", status == 200)
	}
	h.Record["release_after_concurrency"] = final
	h.Check("concurrent_release_committed", releaseCommitted(final, release, output))
	record := QueryObjects(h, "SELECT data FROM releases WHERE id=?", release)[0]
	ledger := releaseBoundaryLedger(h, release)
	h.Record["ledger_after_concurrency"] = ledger
	h.Check("one_release_row_and_one_publication", h.Count("SELECT count(*) FROM releases") == releasesBefore+1 && Int(record, "generation") == 1 && Str(record, "destination", "path") == first.Path && releaseHistory(ledger, [2]string{"PUBLISHED", "exclusive_rename_returned_success"}))
	h.Check("resources_back_to_baseline", releaseHeld(ledger, 0, openBefore))
	h.Check("single_output_matches_input", releaseFiles(first.Path, output) && FileDigest(filepath.Join(first.Path, output)) == plan.InputSHA256)
	h.Check("boundary_output_unchanged_after_concurrency", Equal(releaseDirectory(boundary.Destination.Path), boundaryBefore))
	rowsAfter := deliveryRowSnapshot(h)
	WriteJSON(filepath.Join(h.Out, "rows-after-concurrency.json"), rowsAfter)

	// The same key for another valid destination must be refused without touching rows or files.
	concurrent, conflictBefore := releaseDirectory(first.Path), releaseDirectory(other.Path)
	status, conflict := h.Request("POST", "/v1/jobs/"+plan.JobID+"/release", Object{"destination_id": other.ID}, map[string]string{"Idempotency-Key": plan.ReleaseKey}, nil)
	h.Record["same_key_other_destination"] = Object{"status": status, "response": conflict}
	h.Check("same_key_other_destination_idempotency_conflict", status == 409 && ErrorCode(conflict) == "IDEMPOTENCY_CONFLICT")
	rowsConflict := deliveryRowSnapshot(h)
	WriteJSON(filepath.Join(h.Out, "rows-after-conflict.json"), rowsConflict)
	h.Check("conflict_changes_no_rows", Equal(rowsConflict, rowsAfter))
	h.Check("conflict_changes_no_files", Equal(releaseDirectory(first.Path), concurrent) && Equal(releaseDirectory(other.Path), conflictBefore) && Equal(releaseDirectory(boundary.Destination.Path), boundaryBefore))
	h.Record["directories"] = Object{"boundary": boundaryBefore, "concurrent": concurrent, "conflict_before": conflictBefore}
	h.Stop(false)
	h.Check("shared_runtime_slot_finally_empty", !Exists(slot))
}
