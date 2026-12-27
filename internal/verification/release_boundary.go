// Verify release recovery at a recorded publication boundary.
package verification

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"filegate.local/filegate/internal/hostvm"
	updatecontrol "filegate.local/filegate/internal/update"
	"golang.org/x/sys/unix"
)

// release-boundary stops a separately built verification broker after the exclusive rename succeeded and before any
// success record, then resends the same key; it refuses before intake or publication unless stage 0 is accepted.
func init() { Register("release-boundary", runReleaseBoundary) }

// Broker Close waits up to 10 s for a release, 40 s for a scan and 40 s for an update in sequence; 10 s is margin.
const releaseBoundaryStopTimeout = 100 * time.Second

// releaseStopSpec names one reviewed stop point: its plan kind, marker variable and the overlay file holding the hook.
type releaseStopSpec struct{ PlanKind, StopPoint, Marker, HookFile string }

var releaseBoundarySpec = releaseStopSpec{"filegate-release-boundary-plan", "published_rename_before_record", "FILEGATE_RELEASE_BOUNDARY_MARKER", "internal/broker/release_boundary_stop.go"}

type releaseDestination struct {
	ID   string `json:"destination_id"`
	Path string `json:"path"`
}

type releaseBoundaryPlan struct {
	Schema        int         `json:"schema"`
	Kind          string      `json:"kind"`
	StopPoint     string      `json:"stop_point"`
	DataDirectory string      `json:"data_directory"`
	InputRoot     string      `json:"input_root"`
	Broker        deliveryRef `json:"broker"`
	BuildReceipt  deliveryRef `json:"build_receipt"`
	Scan          struct {
		Runner    deliveryRef `json:"runner"`
		Workspace string      `json:"workspace"`
		Receipt   deliveryRef `json:"receipt"`
		Proof     deliveryRef `json:"proof"`
	} `json:"scan"`
	Registration              deliveryRef `json:"registration"`
	LibrarySHA256             string      `json:"library_sha256"`
	ExpectedSourceDifferences []string    `json:"expected_source_differences"`
	Input                     struct {
		Path           string `json:"path"`
		SHA256         string `json:"sha256"`
		ByteSize       int64  `json:"byte_size"`
		ExpectedType   string `json:"expected_type"`
		IdempotencyKey string `json:"idempotency_key"`
	} `json:"input"`
	Destination releaseDestination `json:"destination"`
	ReleaseKey  string             `json:"release_key"`
}

// releaseBoundaryFormal checks whether the path lies within the formal verification directory.
func releaseBoundaryFormal(h *Harness, path string) bool {
	home, err := os.UserHomeDir()
	Must(err)
	base := filepath.Join(home, "Library", "Application Support", "FileGate")
	for _, protected := range []string{filepath.Join(base, "fg-final"), filepath.Join(base, "application"), filepath.Join(base, "Outbox"), filepath.Join(home, "Downloads"), h.Root} {
		if path == protected || strings.HasPrefix(path, protected+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// releaseBoundaryIdentity reads the filesystem identity of a release path.
func releaseBoundaryIdentity(path string) Object {
	var info unix.Stat_t
	Must(unix.Lstat(path, &info))
	return Object{"device": uint64(info.Dev), "inode": info.Ino, "mode": uint32(info.Mode), "size": info.Size}
}

var (
	releaseDestinationID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	releaseIDPattern     = regexp.MustCompile(`^release_[0-9a-f]{32}$`)
	attemptIDPattern     = regexp.MustCompile(`^attempt_[0-9a-f]{32}$`)
)

// openReleaseCount counts the releases that have not reached a final state.
func openReleaseCount(h *Harness) int64 {
	return h.Count("SELECT count(*) FROM releases WHERE state NOT IN ('COMMITTED','ABORTED','PUBLISHED_UNVERIFIED')")
}

// releaseBoundaryLedger reads the resources and history held for a release.
func releaseBoundaryLedger(h *Harness, release string) Object {
	return Object{
		"release_pins":         h.Count("SELECT count(*) FROM resource_pins WHERE owner_id=?", release),
		"release_reservations": h.Count("SELECT count(*) FROM release_reservations WHERE release_id=?", release),
		"authorizations":       h.Count("SELECT count(*) FROM release_authorizations WHERE release_id=?", release),
		"open_releases":        openReleaseCount(h),
		"attempts":             QueryObjects(h, "SELECT data FROM release_publication_attempts WHERE release_id=? ORDER BY sequence", release),
	}
}

// releaseHeld checks that the ledger holds the resources of count unfinished releases beyond the earlier open ones.
func releaseHeld(ledger Object, count, open int64) bool {
	return Int(ledger, "release_pins") == count && Int(ledger, "release_reservations") == count && Int(ledger, "open_releases") == open+count
}

// releaseHistory checks the state and evidence of every publication attempt in order.
func releaseHistory(ledger Object, want ...[2]string) bool {
	attempts := List(ledger, "attempts")
	valid := len(attempts) == len(want)
	for i := 0; valid && i < len(want); i++ {
		valid = Str(attempts[i], "state") == want[i][0] && Str(attempts[i], "evidence") == want[i][1]
	}
	return valid
}

// releaseCommitted checks that a receipt reports the release as published and settled.
func releaseCommitted(receipt Object, release, output string) bool {
	return Str(receipt, "release_id") == release && Str(receipt, "output_name") == output && Str(receipt, "state") == "COMMITTED" && Str(receipt, "publication_status") == "PUBLISHED" && Bool(receipt, "success") && Str(receipt, "final_validation") == "verified" && Str(receipt, "output_state") == "MATCH" && Bool(receipt, "resources_finalized")
}

// releaseFiles checks that a destination holds only the given outputs and an empty staging directory.
func releaseFiles(destination string, outputs ...string) bool {
	return Equal(entryNames(destination), append([]string{".filegate-staging"}, outputs...)) && len(entryNames(filepath.Join(destination, ".filegate-staging"))) == 0
}

// releaseStopPlanChecks binds the reviewed plan, the overlay build and the scan runtime, then compares the gates of a
// throwaway broker, without a VM or intake, with the build receipt.
func releaseStopPlanChecks(h *Harness, spec releaseStopSpec) releaseBoundaryPlan {
	Must(os.Unsetenv(spec.Marker))
	h.Check("reviewed_plan_and_external_broker_required", h.BinaryProof != "" && h.Binary != "")
	var plan releaseBoundaryPlan
	h.Record["plan_sha256"] = readVerificationPlan(h.BinaryProof, &plan, "RELEASE_BOUNDARY_PLAN_TRAILING_DATA")
	paths := []string{plan.DataDirectory, plan.InputRoot, plan.Broker.Path, plan.BuildReceipt.Path, plan.Scan.Runner.Path, plan.Scan.Workspace, plan.Scan.Receipt.Path, plan.Scan.Proof.Path, plan.Registration.Path, plan.Input.Path, plan.Destination.Path}
	safe := true
	for _, path := range paths {
		safe = safe && deliverySafePath(path)
	}
	digests := true
	for _, value := range []string{plan.Broker.SHA256, plan.BuildReceipt.SHA256, plan.Scan.Runner.SHA256, plan.Scan.Receipt.SHA256, plan.Scan.Proof.SHA256, plan.Registration.SHA256, plan.LibrarySHA256, plan.Input.SHA256} {
		digests = digests && deliveryDigest.MatchString(value)
	}
	h.Check("plan_scope", plan.Schema == 1 && plan.Kind == spec.PlanKind && plan.StopPoint == spec.StopPoint && safe && digests && releaseDestinationID.MatchString(plan.Destination.ID) && plan.ReleaseKey != "" && plan.Input.IdempotencyKey != "" && plan.Input.ByteSize > 0 && (plan.Input.ExpectedType == "zip" || plan.Input.ExpectedType == "txt"))
	h.Check("plan_state_input_and_destination_outside_formal_and_repository", !releaseBoundaryFormal(h, plan.DataDirectory) && !releaseBoundaryFormal(h, plan.InputRoot) && !releaseBoundaryFormal(h, plan.Destination.Path) && strings.HasPrefix(plan.Input.Path, plan.InputRoot+string(os.PathSeparator)))
	h.Check("broker_matches_plan", h.Binary == plan.Broker.Path && FileDigest(h.Binary) == plan.Broker.SHA256)

	receiptBody := deliveryRead(plan.BuildReceipt.Path, 4<<20)
	h.Check("build_receipt_matches_plan", Digest(receiptBody) == plan.BuildReceipt.SHA256)
	receipt := Decode(receiptBody)
	targets := []string{}
	overlayFixed, publishBase := true, ""
	for _, entry := range List(receipt, "overlay") {
		targets = append(targets, Str(entry, "target"))
		replacement := Str(entry, "replacement", "path")
		overlayFixed = overlayFixed && deliverySafePath(replacement) && FileDigest(replacement) == Str(entry, "replacement", "sha256")
		if Str(entry, "target") == "internal/broker/release_publish.go" {
			publishBase = Str(entry, "base_sha256")
		}
	}
	slices.Sort(targets)
	deps := Map(receipt, "dependency_sources_sha256")
	diff := Str(receipt, "overlay_diff", "path")
	overlay := []string{spec.HookFile, "internal/broker/release_publish.go"}
	slices.Sort(overlay)
	h.Check("overlay_recorded_and_unchanged", Equal(targets, overlay) && overlayFixed && deliverySafePath(diff) && FileDigest(diff) == Str(receipt, "overlay_diff", "sha256"))
	h.Check("build_receipt_binds_broker_and_overlay_base", Str(receipt, "kind") == "filegate-release-boundary-broker-build" && Str(receipt, "stop_point") == spec.StopPoint && Str(receipt, "binary", "sha256") == plan.Broker.SHA256 && publishBase != "" && Str(deps, "internal/broker/release_publish.go") == publishBase && deps[spec.HookFile] == nil)
	gates := Map(receipt, "gates")
	h.Record["build_receipt"] = Object{"sha256": plan.BuildReceipt.SHA256, "gates": gates, "overlay_targets": targets, "overlay_diff_sha256": Str(receipt, "overlay_diff", "sha256"), "dependency_files": len(deps)}

	h.Check("scan_runner_fixed_workspace_path", plan.Scan.Runner.Path == filepath.Join(plan.Scan.Workspace, ".build/filegate-vm") && plan.Scan.Receipt.Path == filepath.Join(plan.Scan.Workspace, "experiments/vm/evidence/build.json"))
	h.Check("scan_runtime_matches_plan", FileDigest(plan.Scan.Runner.Path) == plan.Scan.Runner.SHA256 && FileDigest(plan.Scan.Receipt.Path) == plan.Scan.Receipt.SHA256 && FileDigest(plan.Scan.Proof.Path) == plan.Scan.Proof.SHA256)
	registration := Decode(deliveryRead(plan.Registration.Path, 1<<20))
	h.Check("registration_matches_plan", FileDigest(plan.Registration.Path) == plan.Registration.SHA256 && Str(registration, "library_sha256") == plan.LibrarySHA256)
	scanReceipt := ReadJSON(plan.Scan.Receipt.Path)
	scanPins := Map(scanReceipt, "product_sources_sha256")
	h.Check("broker_go_toolchain_and_modules_match_scan_receipt", Str(receipt, "go") != "" && Str(receipt, "go") == Str(scanReceipt, "go") && Str(receipt, "go_mod_sha256") == Str(scanPins, "go.mod") && Str(receipt, "go_sum_sha256") == Str(scanPins, "go.sum"))
	differences := []string{}
	for name, digest := range deps {
		if pinned, ok := scanPins[name]; !ok {
			differences = append(differences, "unpinned:"+name)
		} else if pinned != digest {
			differences = append(differences, name)
		}
	}
	slices.Sort(differences)
	expected := slices.Clone(plan.ExpectedSourceDifferences)
	slices.Sort(expected)
	h.Record["source_differences_from_scan_receipt"] = differences
	h.Check("broker_sources_match_scan_receipt_except_reviewed_differences", Equal(differences, expected))
	info, err := os.Lstat(plan.Input.Path)
	Must(err)
	h.Check("synthetic_input_matches_plan", info.Mode().IsRegular() && info.Size() == plan.Input.ByteSize && FileDigest(plan.Input.Path) == plan.Input.SHA256)

	health := h.Start()
	h.Stop(false)
	h.Record["gate_probe_health"] = health
	h.Check("stage0_accepted_isolated_build", Bool(gates, "stage0_passed") && gates["stage3_completed"] == false && Bool(health, "stage0_passed") && Bool(health, "pass_enabled") && Bool(health, "release_enabled") && health["customer_operation_enabled"] == false)
	return plan
}

// releaseSlot returns the shared VM slot file and gives the broker its full shutdown budget.
func releaseSlot(h *Harness, plan releaseBoundaryPlan) string {
	runtime, err := hostvm.New(plan.Scan.Workspace)
	Must(err)
	h.StopTimeout = releaseBoundaryStopTimeout
	return filepath.Join(runtime.State, "active-vm.json")
}

// releaseRecordFailure is deferred by a trial: after a failed check it stops only this suite's broker and records what
// is still held beside the original failure. It leaves the slot and ownership files untouched.
func releaseRecordFailure(h *Harness, plan releaseBoundaryPlan, slotPath string, directories ...string) {
	failure := recover()
	if failure == nil {
		return
	}
	state := Object{"state_retained": plan.DataDirectory}
	h.Record["failure_state"] = state
	// Run and record a single cleanup observation.
	step := func(name string, run func()) {
		// Record a failed cleanup observation.
		defer func() {
			if failure := recover(); failure != nil {
				state[name+"_failure"] = failureRecord(failure)
			}
		}()
		run()
	}
	// Record the broker state and stop it.
	step("stop", func() {
		state["broker_running_before_stop"] = h.ServiceAlive()
		h.Stop(false)
	})
	state["broker_stopped"] = h.Process == nil
	// Read the VM slot state if available.
	step("slot", func() {
		slot := Object{"present": Exists(slotPath)}
		state["shared_vm_slot"] = slot
		if Exists(slotPath) {
			body := Read(slotPath)
			output := Str(Decode(body), "output_directory")
			slot["sha256"], slot["output_directory"] = Digest(body), output
			slot["owned_by_dedicated_state"] = strings.HasPrefix(output, plan.DataDirectory+string(os.PathSeparator))
		}
	})
	// Read release state from the expected database.
	step("database", func() {
		if h.Data != plan.DataDirectory || !Exists(filepath.Join(h.Data, "state.sqlite")) {
			return
		}
		held, _ := h.Counts("reservations", "scan_queue", "resource_pins", "release_reservations")
		held["open_runtime_runs"] = h.Count("SELECT count(*) FROM runtime_runs WHERE state NOT IN ('FINISHED','PRUNING','REPORT_PRUNING')")
		held["open_releases"] = openReleaseCount(h)
		state["held"] = held
	})
	// Read the files a trial left in its own directories.
	step("files", func() {
		files := Object{}
		state["files"] = files
		for _, path := range directories {
			files[path] = releaseDirectory(path)
		}
	})
	panic(failure)
}

// releaseUseState moves the harness to the plan's idle dedicated state and returns its fresh adopted definition.
func releaseUseState(h *Harness, plan releaseBoundaryPlan, slot string) Object {
	h.Check("shared_runtime_slot_initially_empty", !Exists(slot))
	h.Record["data_identity"] = deliveryPrivate(h, "dedicated_state", plan.DataDirectory)
	deliveryPrivate(h, "dedicated_input_root", plan.InputRoot)
	h.Data, h.InputDirectory = plan.DataDirectory, plan.InputRoot
	h.Socket = filepath.Join(h.Data, "filegate.sock")
	h.Check("dedicated_state_registration", Exists(filepath.Join(h.Data, "state.sqlite")) && plan.Registration.Path == filepath.Join(h.Data, "update-runtime.json"))
	roots := h.Query("SELECT CAST(value AS TEXT) FROM config WHERE name='input_roots'")
	h.Check("recorded_input_roots", len(roots) == 1 && Equal(Decode([]byte(roots[0][0].(string))), Object{"alias": plan.InputRoot, "fixture": plan.InputRoot}))
	_, idle := h.Counts("reservations", "scan_queue", "resource_pins", "release_reservations")
	h.Check("dedicated_state_has_no_inflight_work", idle)
	control := Map(h.updateState(false), "control")
	h.Check("no_active_update", Str(control, "active_update_id") == "")
	definition := deliveryAdoption(h, control, Decode(deliveryRead(plan.Registration.Path, 1<<20)))
	now, err := updatecontrol.ReadClock()
	Must(err)
	h.Check("fresh_existing_definition_no_update", deliveryDefinitionFresh(definition, now))
	return definition
}

// releaseEmptyDirectory creates a private directory when it is absent and checks that it is empty.
func releaseEmptyDirectory(h *Harness, path string) {
	if !Exists(path) {
		Must(os.Mkdir(path, 0700))
	}
	h.Check("empty_private_directory_"+filepath.Base(path), len(entryNames(path)) == 0)
	deliveryPrivate(h, "private_directory_"+filepath.Base(path), path)
}

// releaseServe returns the serve options for the plan's runtime and the given destinations.
func releaseServe(plan releaseBoundaryPlan, destinations ...releaseDestination) []string {
	serve := []string{"--vm-runner", plan.Scan.Runner.Path, "--vm-workspace", plan.Scan.Workspace, "--vm-proof", plan.Scan.Proof.Path, "--update-library-sha256", plan.LibrarySHA256}
	for _, d := range destinations {
		serve = append(serve, "--release-destination", d.ID+"="+d.Path)
	}
	return serve
}

// releaseDirectory records the entries, identities and digests in a release directory.
func releaseDirectory(path string) Object {
	files := Object{}
	for _, name := range entryNames(path) {
		full := filepath.Join(path, name)
		identity := releaseBoundaryIdentity(full)
		if info, err := os.Lstat(full); err == nil && info.Mode().IsRegular() {
			identity["sha256"] = FileDigest(full)
		}
		files[name] = identity
	}
	return Object{"identity": releaseBoundaryIdentity(path), "files": files}
}

// releaseEligible checks for a genuine PASS by this broker and definition that may still be released.
func releaseEligible(job, definition Object, plan releaseBoundaryPlan) bool {
	versions := Map(job, "scan_details", "versions")
	return Str(job, "phase") == "FINISHED" && Str(job, "verdict") == "PASS" && Bool(job, "release", "eligible") && Bool(job, "runtime_cleanup_complete") &&
		Bool(job, "coverage", "required_checks_complete") && Str(job, "coverage", "av_result") == "clean" &&
		Str(job, "input_receipt", "sha256") == plan.Input.SHA256 && Int(job, "input_receipt", "byte_size") == plan.Input.ByteSize &&
		Str(versions, "host_sha256") == plan.Broker.SHA256 && Str(versions, "definition_update_id") == Str(definition, "update_id") && Int(versions, "definition_generation") == Int(definition, "generation")
}

// releaseIntake scans the plan's synthetic input as a new job and returns its ID.
func releaseIntake(h *Harness, plan releaseBoundaryPlan, definition Object, previous ...string) string {
	h.Record["intake_attempted"] = true
	code, submitted := h.Submit("file", plan.Input.Path, Object{"idempotency_key": plan.Input.IdempotencyKey, "expected_type": plan.Input.ExpectedType, "expected_sha256": plan.Input.SHA256}, nil)
	id := Str(submitted, "job_id")
	h.Check("new_job_committed", code == 0 && deliveryJobID.MatchString(id) && !slices.Contains(previous, id) && Str(submitted, "input_receipt", "sha256") == plan.Input.SHA256 && Int(submitted, "input_receipt", "byte_size") == plan.Input.ByteSize)
	code, job := vmWaitCLI(h, id)
	h.Record["job_before_release"] = job
	h.Check("genuine_PASS_before_release", code == 0 && releaseEligible(job, definition, plan))
	return id
}

// releaseStopped is the release left behind when the verification broker stopped itself.
type releaseStopped struct {
	id, output, final, temp string
	record                  Object
	open                    int64
}

// startReleaseStop starts the broker that stops itself at the reviewed point. A later broker runs normally because the
// marker variable is set for this start only.
func startReleaseStop(h *Harness, spec releaseStopSpec, serve []string) {
	Must(os.Setenv(spec.Marker, filepath.Join(h.Out, "stop-marker.json")))
	h.Start(serve...)
	Must(os.Unsetenv(spec.Marker))
}

// releaseToStop releases a job until the broker stops itself, when only INTENT is durable.
func releaseToStop(h *Harness, spec releaseStopSpec, jobID string, destination releaseDestination, key string) releaseStopped {
	pid, open := h.Process.Process.Pid, openReleaseCount(h)
	h.Record["job_id"], h.Record["publication_attempted"] = jobID, true
	requested := Execute(h.Root, []string{h.Binary, "--data-dir", h.Data, "release", jobID, "--destination", destination.ID, "--idempotency-key", key}, nil, 10*time.Second)
	h.Commands = append(h.Commands, Object{"operation": "release", "exit_code": requested.ExitCode})
	h.Responses = append(h.Responses, requested.Stdout, requested.Stderr)
	h.AwaitExit(120 * time.Second)
	h.Stop(true)
	stop := Decode(deliveryRead(filepath.Join(h.Out, "stop-marker.json"), 4096))
	h.Record["stop_marker"] = stop
	id, output, temp := Str(stop, "release_id"), Str(stop, "output_name"), Str(stop, "temp_name")
	h.Record["release_id"] = id
	h.Check("stop_marker_from_same_broker", Str(stop, "stop_point") == spec.StopPoint && Int(stop, "pid") == int64(pid) && releaseIDPattern.MatchString(id) && output != "" && !strings.Contains(output, "/") && temp == id+".1.partial")
	if requested.ExitCode == 0 {
		first := Decode(requested.Stdout)
		h.Check("first_request_same_release", Str(first, "release_id") == id && Get(first, "replayed") == false)
	}

	record := Map(QueryObjects(h, "SELECT data FROM releases WHERE id=?", id)[0])
	h.Check("stop_release_ready_unknown", Str(record, "receipt", "state") == "READY" && Str(record, "receipt", "publication_status") == "UNKNOWN" && Get(record, "receipt", "publication_confirmed") == false && Str(record, "receipt", "output_name") == output && Int(record, "generation") == 1 && Str(record, "temp_name") == temp)
	ledger := releaseBoundaryLedger(h, id)
	h.Record["ledger_at_stop"] = ledger
	attempts := List(ledger, "attempts")
	h.Check("stop_single_intent_and_resources_held", len(attempts) == 1 && Str(attempts[0], "state") == "INTENT" && Int(ledger, "authorizations") == 1 && releaseHeld(ledger, 1, open))
	return releaseStopped{id, output, filepath.Join(destination.Path, output), filepath.Join(destination.Path, ".filegate-staging", temp), record, open}
}

// runReleaseBoundary verifies publication recovery using the reviewed boundary plan.
func runReleaseBoundary(h *Harness) {
	h.Record["kind"] = "filegate-release-boundary"
	h.Record["scope"] = "one Chapter 13 stop point: verification-overlay broker killed after exclusive rename success and before the PUBLISHED record, then same-key resend; dedicated state, synthetic input, real VM/ClamAV PASS only on a stage-0-accepted build"
	plan := releaseStopPlanChecks(h, releaseBoundarySpec)
	slot := releaseSlot(h, plan)
	defer releaseRecordFailure(h, plan, slot)
	definition := releaseUseState(h, plan, slot)
	releaseEmptyDirectory(h, plan.Destination.Path)
	serve := releaseServe(plan, plan.Destination)
	startReleaseStop(h, releaseBoundarySpec, serve)
	jobID := releaseIntake(h, plan, definition)
	stopped := releaseToStop(h, releaseBoundarySpec, jobID, plan.Destination, plan.ReleaseKey)
	h.Check("boundary_final_present_temp_consumed", !Exists(stopped.temp) && FileDigest(stopped.final) == plan.Input.SHA256)
	identity := releaseBoundaryIdentity(stopped.final)

	// The file is published but only INTENT is durable: recovery must prove publication itself.
	h.Start(serve...)
	code, status := h.CLI("release-status", stopped.id)
	h.Record["release_after_recovery"] = status
	h.Check("recovery_converges_committed", code == 0 && releaseCommitted(status, stopped.id, stopped.output))
	recovered := releaseBoundaryLedger(h, stopped.id)
	h.Record["ledger_after_recovery"] = recovered
	h.Check("publication_proven_by_recovery_not_by_success_record", releaseHistory(recovered, [2]string{"PUBLISHED", "matching_final_original_temp_consumed"}))
	h.Check("recovery_settled_resources", releaseHeld(recovered, 0, stopped.open))
	settled := deliveryRowSnapshot(h)
	// Check that the same key returns the published release without another copy, publication or settlement.
	resend := func(name string) {
		code, replay := h.CLI("release", jobID, "--destination", plan.Destination.ID, "--idempotency-key", plan.ReleaseKey)
		h.Record[name] = replay
		h.Check(name, code == 0 && Bool(replay, "replayed") && Str(replay, "release_id") == stopped.id && Str(replay, "output_name") == stopped.output && Str(replay, "state") == "COMMITTED" &&
			releaseFiles(plan.Destination.Path, stopped.output) && Equal(releaseBoundaryIdentity(stopped.final), identity) && FileDigest(stopped.final) == plan.Input.SHA256 && Equal(deliveryRowSnapshot(h), settled))
	}
	resend("same_key_resend_changes_nothing")
	h.Stop(false)
	h.Start(serve...)
	resend("resend_after_second_restart_changes_nothing")
	h.Stop(false)
	h.Check("shared_runtime_slot_finally_empty", !Exists(slot))
}
