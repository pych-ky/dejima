// Verify update behavior with an isolated VM fixture.
package verification

import (
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// init registers the fixture update suite.
func init() { Register("update-fixture", runUpdateFixture) }

// selectedCase returns the first selected case or the fallback.
func selectedCase(h *Harness, fallback string) string {
	if len(h.Cases) == 0 {
		return fallback
	}
	h.Check("single_selected_case", len(h.Cases) == 1)
	return h.Cases[0]
}

// updateDatabase locates an update database for reading and returns a check that a stopped database stays unchanged.
func updateDatabase(path string, stopped bool) (string, func()) {
	source := "file:" + path + "?mode=ro"
	// Look for the files that a live writer keeps beside the database.
	active := func() bool { return Exists(path+"-wal") || Exists(path+"-shm") }
	if !stopped || active() {
		// A live database may change while it is read.
		return source, func() {}
	}
	before := FileDigest(path)
	// Compare the database with its state before reading.
	return source + "&immutable=1", func() {
		if active() || FileDigest(path) != before {
			panic(Failure{"UPDATE_DATABASE_CHANGED_AFTER_STOP"})
		}
	}
}

// SnapshotUpdate reads the recorded state of the update database.
func SnapshotUpdate(path string, normal, stopped bool) Object {
	source, unchanged := updateDatabase(path, stopped)
	// Read the single value that a query returns.
	value := func(query string) any { _, rows := readRows(source, query); return rows[0][0] }
	result := Object{
		"control":        dataRows(source, "SELECT data FROM update_control")[0],
		"attempts":       dataRows(source, "SELECT data FROM update_attempts ORDER BY rowid"),
		"reserved_bytes": value("SELECT coalesce(sum(reserved_bytes),0) FROM update_attempts"),
		"integrity":      value("PRAGMA integrity_check"),
	}
	if normal {
		result["runtime"] = namedRows(source, "SELECT update_id,directory,manifest_sha256,state FROM update_runtime ORDER BY rowid")
		waiters := []any{}
		_, rows := readRows(source, "SELECT job_id,attempt_id,update_id FROM update_waiters ORDER BY rowid")
		for _, row := range rows {
			waiters = append(waiters, row)
		}
		result["waiters"] = waiters
		result["pins"] = value("SELECT count(*) FROM resource_pins")
	}
	unchanged()
	return result
}

// updateState reads the update records of the test broker's database.
func (h *Harness) updateState(stopped bool) Object {
	return SnapshotUpdate(filepath.Join(h.Data, "state.sqlite"), true, stopped)
}

// FixtureRegistration loads and check the registered update fixture.
func FixtureRegistration(h *Harness) Object {
	workspace := h.Paths["vm-workspace"]
	if workspace == "" {
		workspace = h.Workspace
	}
	h.Check("fixture_workspace_supplied", workspace != "")
	workspace, err := filepath.EvalSymlinks(workspace)
	Must(err)
	proof := h.Proof
	if proof == "" {
		proof = h.Paths["vm-proof"]
	}
	h.Check("fixture_proof_supplied", proof != "")
	proof, err = filepath.EvalSymlinks(proof)
	Must(err)
	library := h.Paths["library-sha256"]
	h.Check("fixture_library_digest", len(library) == 64 && strings.Trim(library, "0123456789abcdef") == "")
	receiptPath := filepath.Join(workspace, "experiments/vm/evidence/build.json")
	receipt := ReadJSON(receiptPath)
	pins := Object{receiptPath: FileDigest(receiptPath), proof: FileDigest(proof)}
	for group, directory := range receiptGroups(workspace) {
		for name, want := range Map(receipt, group) {
			path := filepath.Join(directory, name)
			h.Check("fixture_source_"+name, FileDigest(path) == want)
			pins[path] = want
		}
	}
	runner, helper := filepath.Join(workspace, ".build/filegate-update"), filepath.Join(workspace, ".build/filegate-fixture-bridge")
	h.Check("fixture_runner_receipt", Str(receipt, "host_update_runner", "path") == runner && FileDigest(runner) == Str(receipt, "host_update_runner", "sha256"))
	h.Check("fixture_helper_receipt", FileDigest(helper) == Str(receipt, "artifacts", ".build/filegate-fixture-bridge"))
	pins[runner] = FileDigest(runner)
	pins[helper] = FileDigest(helper)
	h.Check("fixture_pin_bounds", len(pins) >= 12 && len(pins) <= 512)
	return Object{"schema": 2, "profile": "filegate-update-fixture-v1", "fixture_only": true, "library_sha256": library, "workspace": workspace, "runner": runner, "helper": helper, "proof": proof, "sha256": pins}
}

// fixtureHelperOverlay builds an isolated helper for the selected update fixture.
func fixtureHelperOverlay(h *Harness, manifest Object, mode string) {
	workspace := Str(manifest, "workspace")
	source := filepath.Join(workspace, "internal/fixturebridge/exchange.go")
	body := string(Read(source))
	marker := `if _, err = hostvm.WriteNew(filepath.Join(out, "final.json"), report); err != nil {`
	injection := ""
	if mode == "deadline" {
		injection = "for {\n" +
			"deadlineRecord, deadlineErr := receive()\n" +
			"if deadlineErr != nil { return deadlineErr }\n" +
			"deadlineWorkspace, deadlineErr := vmbridge.NormalizeWorkspace(deadlineRecord)\n" +
			"if deadlineErr != nil || deadlineWorkspace[\"reason\"] != nil || relay(deadlineWorkspace) != nil { return invalid }\n" +
			"}\n"
	} else {
		injection = `report["all_network_requests_finished"] = false` + "\n"
	}
	body = ReplaceOnce(body, marker, injection+marker)
	target := filepath.Join(h.Out, "fixture-exchange.go")
	Write(target, []byte(body))
	overlay := filepath.Join(h.Out, "fixture-overlay.json")
	WriteJSON(overlay, Object{"Replace": Object{source: target}})
	helper := filepath.Join(h.Out, "fixture-helper")
	h.goBuild(workspace, helper, "./cmd/filegate-fixture-bridge", "fixture-helper-build.log", "fixture_helper_overlay_build", 3*time.Minute, "-overlay", overlay)
	Must(os.Chmod(helper, 0500))
	pins := Map(manifest, "sha256")
	delete(pins, Str(manifest, "helper"))
	pins[helper] = FileDigest(helper)
	manifest["helper"] = helper
	h.Record["fixture_overlay"] = Object{"mode": mode, "source_sha256": FileDigest(source), "replacement_sha256": FileDigest(target), "helper_sha256": FileDigest(helper), "real_adapter_used": true, "deadline_shortened": false, "live_guest_workspace_relay_maintained": mode == "deadline", "synthetic_heartbeat_or_resources": false}
}

// runUpdateFixture runs the selected VM update fixture and record its results.
func runUpdateFixture(h *Harness) {
	name := selectedCase(h, "bridge")
	h.Check("fixture_case", slices.Contains([]string{"bridge", "preparation-cancel", "driver-death", "deadline", "invalid-final"}, name))
	interrupted := name == "preparation-cancel" || name == "driver-death"
	h.Record["case"] = name
	h.Record["kind"] = "go-update-nic-free-fixed-bridge"
	h.Record["fixture_only"] = true
	h.Record["product_adoption_enabled"] = false
	h.Record["external_network_enabled"] = false
	h.Record["not_demonstrated"] = []string{"product broker waiting jobs", "official definition acquisition or adoption", "OS reboot or sleep", "customer material or PASS/release"}
	manifest := FixtureRegistration(h)
	if name == "deadline" || name == "invalid-final" {
		fixtureHelperOverlay(h, manifest, name)
	}
	path := filepath.Join(h.Out, "build/update-runtime.json")
	WriteJSON(path, manifest)
	h.Record["manifest_sha256"] = FileDigest(path)
	driver := h.Driver
	if driver == "" {
		driver = filepath.Join(h.Out, "update-driver")
		h.goBuild(h.Root, driver, "./experiments/productupdate/driver", "build-driver.log", "driver_build", 90*time.Second)
	}
	h.Record["driver_sha256"] = FileDigest(driver)
	if h.PrepareOnly {
		h.Record["scope"] = "Go fixture registration and helper build only; no runtime execution"
		h.Record["runtime_executed"] = false
		return
	}
	h.Record["runtime_executed"] = true
	var identity [16]byte
	_, err := rand.Read(identity[:])
	Must(err)
	id := fmt.Sprintf("update_%x", identity[:])
	state := filepath.Join(h.Out, "state")
	runtime := filepath.Join(state, "runtime-"+id)
	arguments := []string{driver, "--state", state, "--manifest", path, "--update-id", id}
	// Reconcile the stored attempt after its driver has exited and keep the output.
	recovered := func(label string) int {
		result := Execute(h.Root, append(slices.Clone(arguments), "--recover"), nil, 45*time.Second)
		Write(filepath.Join(h.Out, label+".stdout"), result.Stdout)
		Write(filepath.Join(h.Out, label+".stderr"), result.Stderr)
		return result.ExitCode
	}
	stdout, err := os.Create(filepath.Join(h.Out, "driver.stdout"))
	Must(err)
	defer stdout.Close()
	stderr, err := os.Create(filepath.Join(h.Out, "driver.stderr"))
	Must(err)
	defer stderr.Close()
	cmd := exec.Command(arguments[0], arguments[1:]...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	Must(cmd.Start())
	done := make(chan error, 1)
	// Collect the fixture driver's exit status.
	go func() { done <- cmd.Wait() }()
	exited := false
	observations := Object{"driver_pid": cmd.Process.Pid}
	// Stop the fixture driver and retain its observations.
	defer func() {
		if !exited {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
				exited = true
			case <-time.After(45 * time.Second):
				observations["driver_still_active"] = true
			}
		}
		if exited && Exists(filepath.Join(state, "fixture.sqlite")) {
			observations["final_recovery_exit"] = recovered("final-recovery")
		}
		WriteJSON(filepath.Join(h.Out, "observations.json"), observations)
	}()
	started := time.Now()
	signaled := false
	for !exited && time.Since(started) < 650*time.Second {
		select {
		case <-done:
			exited = true
		default:
		}
		if Exists(filepath.Join(runtime, "request.json")) && observations["pending"] == nil {
			observations["pending"] = SnapshotUpdate(filepath.Join(state, "fixture.sqlite"), false, false)
		}
		if !signaled {
			if name == "preparation-cancel" && Exists(filepath.Join(runtime, "output/preparation-owner.json")) {
				Must(cmd.Process.Signal(syscall.SIGTERM))
				observations["signal"] = "SIGTERM after durable preparation owner"
				signaled = true
			}
			if name == "driver-death" && Exists(filepath.Join(runtime, "output/vm-started.json")) {
				Must(cmd.Process.Kill())
				observations["signal"] = "SIGKILL after durable native MONITOR_READY identities"
				signaled = true
			}
		}
		if !exited {
			time.Sleep(50 * time.Millisecond)
		}
	}
	h.Check("driver_total_deadline", exited)
	observations["driver_exit"] = cmd.ProcessState.ExitCode()
	observations["elapsed_seconds"] = time.Since(started).Seconds()
	if interrupted {
		h.Check("requested_interruption_boundary_observed", signaled)
	}
	pending := Map(observations, "pending")
	h.Check("reservation_observed", Int(pending, "reserved_bytes") == 6<<30)
	h.Check("single_active_attempt", len(List(pending, "attempts")) == 1)
	attempt := Map(List(pending, "attempts")[0])
	h.Check("deadline_starts_at_reservation", Int(attempt, "deadline_continuous_ns")-Int(attempt, "started", "continuous_ns") == 600000000000)
	h.Check("recovery_process", recovered("recover") == 0)
	after := SnapshotUpdate(filepath.Join(state, "fixture.sqlite"), false, true)
	observations["after"] = after
	h.Check("sqlite_integrity", Str(after, "integrity") == "ok")
	h.Check("reservation_reclaimed", Int(after, "reserved_bytes") == 0)
	h.Check("single_update_identity", len(List(after, "attempts")) == 1 && Str(List(after, "attempts")[0], "update_id") == id)
	finished := Map(List(after, "attempts")[0])
	h.Check("processes_confirmed_stopped", Bool(finished, "stop_confirmed"))
	h.Check("cleanup_confirmed", Bool(finished, "cleanup_confirmed"))
	h.Check("vm_slot_released", Str(after, "control", "active_update_id") == "")
	h.Check("definitions_not_adopted", Get(after, "control", "definition") == nil)
	h.Check("adoption_never_approved", Get(finished, "adoption_approved") == false)
	if name == "bridge" {
		h.Check("normal_driver_exit", cmd.ProcessState.ExitCode() == 0)
		h.Check("normal_attempt_has_no_interruption", Str(finished, "reason") == "")
		report := ReadJSON(filepath.Join(runtime, "output/final.json"))
		observations["final"] = report
		h.Check("control_committed_before_stop", Bool(finished, "control_committed"))
		h.Check("fixture_binding_preserved", Bool(after, "control", "binding", "fixture_only"))
		h.Check("cooldown_preserved", Str(after, "control", "state") == "COOLDOWN")
		h.Check("no_second_case_request", Int(report, "request_count") == 1)
		h.Check("fixed_429_response", Int(report, "response", "http_status") == 429)
		h.Check("final_all_network_requests_finished", Bool(report, "all_network_requests_finished"))
		h.Check("official_origin_not_confirmed", Get(finished, "origin_confirmed") == false)
		h.Check("snapshot_digest_preserved", Str(after, "control", "snapshot_sha256") == Str(report, "snapshot_sha256"))
	} else {
		h.Check("missing_or_invalid_final_keeps_unknown", Str(after, "control", "state") == "UNKNOWN")
		if name == "invalid-final" {
			report := ReadJSON(filepath.Join(runtime, "output/final.json"))
			h.Check("invalid_real_final_refused", report["all_network_requests_finished"] == false && Get(finished, "control_committed") == false && cmd.ProcessState.ExitCode() != 0)
		}
		if interrupted {
			h.Check("interruption_recorded", Str(finished, "reason") == "INTERRUPTED")
		}
	}
	nativeExists := Exists(filepath.Join(runtime, "output/watchdog/config.json"))
	if name != "preparation-cancel" {
		h.Check("native_fixture_reached", nativeExists)
	}
	if nativeExists {
		config := ReadJSON(filepath.Join(runtime, "output/watchdog/config.json"))
		h.Check("native_update_profile", Str(config, "owner_kind") == "update")
		h.Check("native_deadline_not_reset", Equal(Get(config, "continuous_start_ns"), Get(attempt, "started", "continuous_ns")) && Equal(config["continuous_deadline_ns"], attempt["deadline_continuous_ns"]))
		h.Check("native_nic_none", networkDisabled(List(config, "vm_argv")))
		native := ReadJSON(filepath.Join(runtime, "output/watchdog/results.json"))
		h.Check("guardian_stop_verified", Bool(native, "guardian_result_verified"))
		if name == "bridge" || name == "deadline" || name == "invalid-final" {
			h.Check("guest_preflight_before_transfer", Bool(native, "qemu_started") && slices.Contains(column(List(native, "broker_events"), "event"), "TRANSFER_ALLOWED"))
		}
		if name == "deadline" {
			h.Check("real_600_seconds_elapsed", time.Since(started) >= 600*time.Second)
			h.Check("native_original_deadline_timeout", Str(native, "terminal", "reason") == "UPDATE_TIMEOUT" && !Exists(filepath.Join(runtime, "output/final.json")))
		}
	}
	h.Check("owned_external_directories_absent", directoriesAbsent(ReadJSON(filepath.Join(runtime, "output/cleanup-intent.json"))))
	h.Check("repeat_recovery_process", recovered("repeat-recovery") == 0)
	h.Check("finished_attempt_not_rewritten", Equal(List(SnapshotUpdate(filepath.Join(state, "fixture.sqlite"), false, true), "attempts")[0], finished))
}
