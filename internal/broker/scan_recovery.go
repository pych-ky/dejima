// Validation and recovery of persisted scan runtime evidence.
package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// validateScanRequest checks the recovered scan request against the saved attempt.
func (b *Broker) validateScanRequest(run *scanRun) error {
	body, err := readPrivate(filepath.Join(run.directory, "request.json"), 16<<10)
	var request scanRequest
	if err != nil || strictObject(body, &request) != nil || run.job.InputReceipt == nil {
		return failure("VM_STOP_FAILED", 503)
	}
	input := run.job.InputReceipt
	definition, err := b.readScanDefinition(run.job.AttemptID)
	if err != nil || !bytes.Equal(encode(definition), encode(request.Definition)) {
		return failure("VM_STOP_FAILED", 503)
	}
	run.definition = definition
	version := 2
	if definition != nil {
		version = 3
	}
	if request.SchemaVersion != version || request.PolicyDigest != formatPolicy || request.JobID != run.job.JobID || request.AttemptID != run.job.AttemptID || request.InputPath != filepath.Join(b.config.DataDir, "objects", input.ObjectID) || request.ExpectedSHA256 != input.SHA256 || request.ByteSize != input.ByteSize {
		return failure("VM_STOP_FAILED", 503)
	}
	return nil
}

// recoverRuntime reconciles a scan runtime that was left incomplete.
func (b *Broker) recoverRuntime(run *scanRun) error {
	vm := b.config.VM
	if vm == nil || b.validateScanRequest(run) != nil || !b.runnerUnchanged() {
		return failure("VM_STOP_FAILED", 503)
	}
	// This mode only resumes owned cleanup; its timeout never signals native VM processes.
	ctx, cancel := context.WithTimeout(context.Background(), 39*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, vm.RunnerPath, "--recover", "--request", filepath.Join(run.directory, "request.json"), "--out", filepath.Join(run.directory, "output"), "--proof", vm.Proof)
	cmd.Dir = vm.Workspace
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil {
		return failure("VM_STOP_FAILED", 503)
	}
	_, err := readRuntimeSummary(run)
	return err
}

type evidenceIdentity struct {
	JobID       string `json:"job_id"`
	AttemptID   string `json:"attempt_id"`
	InputSHA256 string `json:"input_sha256"`
	ByteSize    int64  `json:"byte_size"`
}

// identity returns the attempt and original that every piece of runtime evidence must repeat.
func (r *scanRun) identity() evidenceIdentity {
	if r.job.InputReceipt == nil {
		return evidenceIdentity{}
	}
	return evidenceIdentity{r.job.JobID, r.job.AttemptID, r.job.InputReceipt.SHA256, r.job.InputReceipt.ByteSize}
}

type cleanupComplete struct {
	Schema int `json:"schema"`
	evidenceIdentity
	Kind                         string `json:"kind"`
	CleanupIntentSHA256          string `json:"cleanup_intent_sha256"`
	StopProofSHA256              string `json:"stop_proof_sha256"`
	RawReclaimed                 bool   `json:"raw_reclaimed"`
	ExternalDirectoriesReclaimed bool   `json:"external_directories_reclaimed"`
}

type cleanupIntent struct {
	Schema int `json:"schema"`
	evidenceIdentity
	Kind            string          `json:"kind"`
	StopProofSHA256 string          `json:"stop_proof_sha256"`
	SlotOwnerSHA256 string          `json:"slot_owner_sha256"`
	Directories     json.RawMessage `json:"directories"`
}

type runtimeStopProof struct {
	Schema int `json:"schema"`
	evidenceIdentity
	Kind     string          `json:"kind"`
	Stopped  bool            `json:"stopped"`
	Evidence runtimeEvidence `json:"evidence"`
	Checks   map[string]bool `json:"checks"`
}

// recoveryProofs lists the evidence file and the checks that prove each kind of stop.
var recoveryProofs = map[string]struct {
	path   string
	checks []string
}{
	"native_guardian":      {"watchdog/results.json", []string{"identities_stopped", "service_absent", "guardian_verified"}},
	"native_stopped_group": {"watchdog/results.json", []string{"identities_stopped", "group_empty", "service_absent"}},
	"native_unstarted":     {"watchdog/results.json", []string{"terminal_empty", "transfer_disabled", "watchdog_stopped", "service_absent"}},
	"native_prelaunch":     {"native-recovery.json", []string{"producer_stopped", "bootstrap_not_started", "service_absent"}},
	"native_previous_boot": {"native-previous-boot.json", []string{"boot_changed", "producer_stopped", "service_absent"}},
	"prepare_unstarted":    {"preparation-owner.json", []string{"leader_stopped", "group_empty"}},
	"resources_unstarted":  {"resource-intent.json", []string{"producer_stopped", "prepare_not_started"}},
}

// readRuntimeEvidence reads and verifies the digest of one bounded runtime artifact.
func readRuntimeEvidence(run *scanRun, path, digest string, limit int64) ([]byte, error) {
	if !validDigest(digest) {
		return nil, failure("VM_STOP_FAILED", 503)
	}
	body, err := readPrivate(filepath.Join(run.directory, "output", path), limit)
	if err != nil || hashBytes(body) != digest {
		return nil, failure("VM_STOP_FAILED", 503)
	}
	return body, nil
}

// validateRecoveryEvidence verifies that saved recovery proof matches the current scan attempt.
func validateRecoveryEvidence(run *scanRun, summary runtimeSummary, complete *cleanupComplete) error {
	invalid := failure("VM_STOP_FAILED", 503)
	body, err := readRuntimeEvidence(run, "cleanup-complete.json", summary.RecoveryEvidence.SHA256, 64<<10)
	if err != nil || strictObject(body, complete) != nil || summary.RecoveryEvidence.Path != "cleanup-complete.json" || complete.Schema != 1 ||
		complete.evidenceIdentity != run.identity() || !complete.RawReclaimed || !complete.ExternalDirectoriesReclaimed {
		return invalid
	}
	body, err = readRuntimeEvidence(run, "cleanup-intent.json", complete.CleanupIntentSHA256, 64<<10)
	var intent cleanupIntent
	if err != nil || strictObject(body, &intent) != nil || intent.Schema != 1 || intent.evidenceIdentity != complete.evidenceIdentity ||
		intent.Kind != complete.Kind || intent.StopProofSHA256 != complete.StopProofSHA256 || !validDigest(intent.SlotOwnerSHA256) {
		return invalid
	}
	body, err = readRuntimeEvidence(run, "stop-proof.json", complete.StopProofSHA256, 64<<10)
	var proof runtimeStopProof
	if err != nil || strictObject(body, &proof) != nil || proof.Schema != 1 || proof.evidenceIdentity != complete.evidenceIdentity ||
		proof.Kind != complete.Kind || !proof.Stopped {
		return invalid
	}
	expected, known := recoveryProofs[complete.Kind]
	native := complete.Kind == "native_guardian" || complete.Kind == "native_stopped_group"
	if !known || proof.Evidence.Path != expected.path || len(proof.Checks) != len(expected.checks) ||
		native != (summary.NativeEvidence != nil) || native && *summary.NativeEvidence != proof.Evidence ||
		complete.Kind == "native_previous_boot" && (summary.Passed || summary.ReportAccepted || summary.ReportSHA256 != nil) {
		return invalid
	}
	for _, name := range expected.checks {
		if !proof.Checks[name] {
			return invalid
		}
	}
	body, err = readPrivate(filepath.Join(run.directory, "output", "raw-cleanup.json"), 64<<10)
	var cleanup struct {
		Reclaimed                    bool   `json:"reclaimed"`
		ReservationChargeBytes       int64  `json:"reservation_charge_bytes"`
		ClosedFDEvidence             string `json:"closed_fd_evidence"`
		ExternalDirectoriesReclaimed bool   `json:"external_directories_reclaimed"`
	}
	if err != nil || strictObject(body, &cleanup) != nil || !cleanup.Reclaimed || cleanup.ReservationChargeBytes != 0 || cleanup.ClosedFDEvidence != "identity-bound stop-proof.json" || !cleanup.ExternalDirectoriesReclaimed {
		return invalid
	}
	body, err = readRuntimeEvidence(run, expected.path, proof.Evidence.SHA256, controlReservation)
	if err != nil {
		return err
	}
	switch complete.Kind {
	case "native_unstarted":
		return validateNativeUnstarted(body)
	case "native_prelaunch":
		return validateNativePrelaunch(body, run)
	case "native_previous_boot":
		return validateNativePreviousBoot(body, run, intent.Directories)
	case "prepare_unstarted":
		return validateControlOwner(body, "prepare_process_group")
	case "resources_unstarted":
		return validateResourceIntent(body, run)
	}
	return nil
}

// validateNativePrelaunch checks the native evidence recorded before launch.
func validateNativePrelaunch(body []byte, run *scanRun) error {
	invalid := failure("VM_STOP_FAILED", 503)
	var proof struct {
		Schema int `json:"schema"`
		evidenceIdentity
		Kind                     string                   `json:"kind"`
		NativeIntentSHA256       string                   `json:"native_intent_sha256"`
		BootstrapOwnerSHA256     *string                  `json:"bootstrap_owner_sha256"`
		ControlDirectory         string                   `json:"control_directory"`
		ControlDirectoryIdentity *nativeDirectoryIdentity `json:"control_directory_identity"`
		BootstrapNotStarted      bool                     `json:"bootstrap_not_started"`
		ServiceAbsent            bool                     `json:"service_absent"`
	}
	if strictObject(body, &proof) != nil || proof.Schema != 1 || proof.Kind != "native_prelaunch" || proof.evidenceIdentity != run.identity() ||
		!proof.BootstrapNotStarted || !proof.ServiceAbsent || proof.ControlDirectoryIdentity != nil && proof.ControlDirectoryIdentity.Inode == 0 {
		return invalid
	}
	intent, err := readNativeIntent(run, proof.NativeIntentSHA256)
	if err != nil || intent.ControlDirectory != proof.ControlDirectory {
		return invalid
	}
	absent := []string{"native-bootstrap-dispatched.json", "native-start.json"}
	if proof.BootstrapOwnerSHA256 != nil {
		owner, err := readRuntimeEvidence(run, "native-bootstrap-owner.json", *proof.BootstrapOwnerSHA256, 16<<10)
		if err != nil || validateControlOwner(owner, "native_bootstrap_group") != nil {
			return invalid
		}
	} else {
		absent = append(absent, "native-bootstrap-owner.json")
	}
	for _, name := range absent {
		if _, err := os.Lstat(filepath.Join(run.directory, "output", name)); !os.IsNotExist(err) {
			return invalid
		}
	}
	return nil
}

// validateResourceIntent checks the recorded resource ownership and reservation for a scan.
func validateResourceIntent(body []byte, run *scanRun) error {
	var intent struct {
		Schema int `json:"schema"`
		evidenceIdentity
		RunDirectory string `json:"run_directory"`
		SlotValue    struct {
			Schema          int    `json:"schema"`
			BrokerPID       int64  `json:"broker_pid"`
			OutputDirectory string `json:"output_directory"`
			Status          string `json:"status"`
		} `json:"slot_value"`
		SlotSHA256  string `json:"slot_sha256"`
		SlotPending string `json:"slot_pending"`
	}
	if strictObject(body, &intent) != nil || intent.Schema != 1 || intent.evidenceIdentity != run.identity() || !validDigest(intent.SlotSHA256) || intent.SlotValue.Schema != 1 || intent.SlotValue.BrokerPID <= 1 || intent.SlotValue.OutputDirectory != filepath.Join(run.directory, "output") || intent.SlotValue.Status != "ACTIVE" || filepath.Dir(intent.RunDirectory) != "/private/tmp" || filepath.Base(intent.SlotPending) != "active-vm."+run.job.AttemptID+".pending" {
		return failure("VM_STOP_FAILED", 503)
	}
	return nil
}

// validateNativeUnstarted checks the evidence that native launch never started.
func validateNativeUnstarted(body []byte) error {
	var native struct {
		QEMUStarted            *bool `json:"qemu_started"`
		CleanupAllExited       bool  `json:"cleanup_all_exited"`
		TemporaryServiceAbsent bool  `json:"temporary_service_absent"`
		EmergencyOwnedCleanup  *bool `json:"emergency_owned_cleanup"`
		Terminal               struct {
			AllExited       bool               `json:"all_exited"`
			TransferAllowed *bool              `json:"transfer_allowed"`
			Processes       *[]json.RawMessage `json:"processes"`
		} `json:"terminal"`
	}
	if strictJSON(body, new(any)) != nil || json.Unmarshal(body, &native) != nil || native.QEMUStarted == nil || *native.QEMUStarted || !native.CleanupAllExited || !native.TemporaryServiceAbsent || (native.EmergencyOwnedCleanup != nil && *native.EmergencyOwnedCleanup) || !native.Terminal.AllExited || native.Terminal.TransferAllowed == nil || *native.Terminal.TransferAllowed || native.Terminal.Processes == nil || len(*native.Terminal.Processes) != 0 {
		return failure("VM_STOP_FAILED", 503)
	}
	return nil
}

// validateControlOwner checks the ownership record for the scan control files.
func validateControlOwner(body []byte, kind string) error {
	var owner struct {
		Schema int    `json:"schema"`
		Kind   string `json:"kind"`
		Leader struct {
			PID          int64  `json:"pid"`
			StartAbstime uint64 `json:"start_abstime"`
			ProcessGroup int64  `json:"process_group"`
			UID          int64  `json:"uid"`
		} `json:"leader"`
		CommandSHA256 string `json:"command_sha256"`
	}
	if strictObject(body, &owner) != nil || owner.Schema != 1 || owner.Kind != kind || !validDigest(owner.CommandSHA256) || owner.Leader.PID <= 1 || owner.Leader.PID >= 1<<31 || owner.Leader.ProcessGroup != owner.Leader.PID || owner.Leader.StartAbstime == 0 || owner.Leader.UID != int64(os.Getuid()) {
		return failure("VM_STOP_FAILED", 503)
	}
	return nil
}
