// Validation of recovery evidence from the previous OS boot.
package broker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
)

var nativeBootUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var nativeControlDirectory = regexp.MustCompile(`^/private/tmp/fgw-[0-9a-f]{32}$`)
var nativeRunDirectory = regexp.MustCompile(`^/private/tmp/filegate-vm-[0-9a-f]{32}$`)

type nativeDirectoryIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// valid checks the shape of the persisted native-run identity evidence.
func (identity nativeDirectoryIdentity) valid() bool {
	return identity.Device != 0 && identity.Inode != 0
}

type nativeIntent struct {
	Schema int `json:"schema"`
	evidenceIdentity
	ControlDirectory   string          `json:"control_directory"`
	Config             json.RawMessage `json:"config"`
	NativeBinarySHA256 string          `json:"native_binary_sha256"`
	NativeSourceSHA256 string          `json:"native_source_sha256"`
	BootSessionUUID    string          `json:"boot_session_uuid"`
}

// readNativeIntent reads the recorded native intent of this attempt with strict field checks.
func readNativeIntent(run *scanRun, digest string) (nativeIntent, error) {
	var intent nativeIntent
	invalid := failure("VM_STOP_FAILED", 503)
	body, err := readRuntimeEvidence(run, "native-intent.json", digest, 64<<10)
	if err != nil || strictJSONKeys(body, &intent, 4096) != nil || completeFields(body, reflect.TypeOf(intent)) != nil ||
		intent.Schema != 2 || intent.evidenceIdentity != run.identity() || !nativeBootUUID.MatchString(intent.BootSessionUUID) ||
		!nativeControlDirectory.MatchString(intent.ControlDirectory) || !validDigest(intent.NativeBinarySHA256) || !validDigest(intent.NativeSourceSHA256) {
		return intent, invalid
	}
	var config map[string]json.RawMessage
	var pins map[string]string
	if json.Unmarshal(intent.Config, &config) != nil || json.Unmarshal(config["helper_pins"], &pins) != nil || len(pins) < 2 || len(pins) > 8 {
		return intent, invalid
	}
	for path, digest := range pins {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) || len(path) > 4096 || !validDigest(digest) {
			return intent, invalid
		}
	}
	// Only canonical helper pin paths use the native argv path budget.
	delete(config, "helper_pins")
	if strictJSON(encode(config), new(any)) != nil {
		return intent, invalid
	}
	return intent, nil
}

// validateNativePreviousBoot checks whether native evidence identifies a stopped run from an earlier boot.
func validateNativePreviousBoot(body []byte, run *scanRun, directories json.RawMessage) error {
	var proof struct {
		Schema int `json:"schema"`
		evidenceIdentity
		Kind                     string                   `json:"kind"`
		NativeIntentSHA256       string                   `json:"native_intent_sha256"`
		PreparationIntentSHA256  string                   `json:"preparation_intent_sha256"`
		PreparedIdentitySHA256   string                   `json:"prepared_identity_sha256"`
		NativeDirectorySHA256    *string                  `json:"native_directory_sha256"`
		PreviousBootUUID         string                   `json:"previous_boot_uuid"`
		ObservedBootUUID         string                   `json:"observed_boot_uuid"`
		ControlDirectory         string                   `json:"control_directory"`
		ControlDirectoryIdentity *nativeDirectoryIdentity `json:"control_directory_identity"`
		RunDirectory             string                   `json:"run_directory"`
		RunDirectoryIdentity     nativeDirectoryIdentity  `json:"run_directory_identity"`
		BootChanged              bool                     `json:"boot_changed"`
		ServiceAbsent            bool                     `json:"service_absent"`
	}
	boot, err := releaseBootID()
	boot = strings.ToLower(boot)
	if strictObject(body, &proof) != nil || proof.Schema != 1 || proof.Kind != "native_previous_boot" || proof.evidenceIdentity != run.identity() || !proof.BootChanged || !proof.ServiceAbsent || !nativeBootUUID.MatchString(proof.ObservedBootUUID) || proof.PreviousBootUUID == proof.ObservedBootUUID || err != nil || !nativeBootUUID.MatchString(boot) || boot == proof.PreviousBootUUID || !nativeRunDirectory.MatchString(proof.RunDirectory) || !proof.RunDirectoryIdentity.valid() || (proof.NativeDirectorySHA256 == nil) != (proof.ControlDirectoryIdentity == nil) || proof.ControlDirectoryIdentity != nil && !proof.ControlDirectoryIdentity.valid() {
		return failure("VM_STOP_FAILED", 503)
	}
	intent, err := readNativeIntent(run, proof.NativeIntentSHA256)
	if err != nil || intent.ControlDirectory != proof.ControlDirectory || intent.BootSessionUUID != proof.PreviousBootUUID {
		return failure("VM_STOP_FAILED", 503)
	}
	var config struct {
		Schema     int    `json:"schema"`
		Mode       string `json:"mode"`
		OwnerKind  string `json:"owner_kind"`
		Control    string `json:"control_directory"`
		Run        string `json:"run_directory"`
		StartNS    uint64 `json:"continuous_start_ns"`
		DeadlineNS uint64 `json:"continuous_deadline_ns"`
	}
	if json.Unmarshal(intent.Config, &config) != nil || config.Schema != 1 || config.Mode != "qemu" || config.OwnerKind != "scan" || config.Control != proof.ControlDirectory || config.Run != proof.RunDirectory || config.DeadlineNS < config.StartNS || config.DeadlineNS-config.StartNS != 300*1e9 {
		return failure("VM_STOP_FAILED", 503)
	}
	preparation, err := readRuntimeEvidence(run, "preparation-intent.json", proof.PreparationIntentSHA256, 64<<10)
	var prep struct {
		Schema      int                     `json:"schema"`
		JobID       string                  `json:"job_id"`
		AttemptID   string                  `json:"attempt_id"`
		Run         string                  `json:"run_directory"`
		Identity    nativeDirectoryIdentity `json:"run_directory_identity"`
		Reservation int64                   `json:"reservation_charge_bytes"`
	}
	if err != nil || strictObject(preparation, &prep) != nil || prep.Schema != 1 || prep.JobID != proof.JobID || prep.AttemptID != proof.AttemptID || prep.Run != proof.RunDirectory || prep.Identity != proof.RunDirectoryIdentity || prep.Reservation != 4294967296 {
		return failure("VM_STOP_FAILED", 503)
	}
	prepared, err := readRuntimeEvidence(run, "prepared-identity.json", proof.PreparedIdentitySHA256, 64<<10)
	var raw struct {
		Run      string                  `json:"run_directory"`
		Identity nativeDirectoryIdentity `json:"raw_identity"`
	}
	if err != nil || strictObject(prepared, &raw) != nil || raw.Run != proof.RunDirectory || !raw.Identity.valid() {
		return failure("VM_STOP_FAILED", 503)
	}
	if proof.NativeDirectorySHA256 != nil {
		owner, e := readRuntimeEvidence(run, "native-directory.json", *proof.NativeDirectorySHA256, 64<<10)
		var record struct {
			Schema int `json:"schema"`
			evidenceIdentity
			nativeDirectoryIdentity
		}
		if e != nil || strictObject(owner, &record) != nil || record.Schema != 1 || record.evidenceIdentity != proof.evidenceIdentity || record.nativeDirectoryIdentity != *proof.ControlDirectoryIdentity {
			return failure("VM_STOP_FAILED", 503)
		}
	} else if _, err = os.Lstat(filepath.Join(run.directory, "output", "native-directory.json")); !os.IsNotExist(err) {
		return failure("VM_STOP_FAILED", 503)
	}
	var records []struct {
		Path string `json:"path"`
		nativeDirectoryIdentity
		Files json.RawMessage `json:"files"`
	}
	if strictJSON(directories, &records) != nil || records == nil || len(records) > 2 {
		return failure("VM_STOP_FAILED", 503)
	}
	seen := make(map[string]bool)
	for _, record := range records {
		identity := &proof.RunDirectoryIdentity
		if record.Path == proof.ControlDirectory {
			identity = proof.ControlDirectoryIdentity
		} else if record.Path != proof.RunDirectory {
			return failure("VM_STOP_FAILED", 503)
		}
		if identity == nil || record.nativeDirectoryIdentity != *identity || seen[record.Path] || len(record.Files) == 0 || string(record.Files) == "null" {
			return failure("VM_STOP_FAILED", 503)
		}
		seen[record.Path] = true
	}
	for _, path := range []string{proof.RunDirectory, proof.ControlDirectory} {
		if _, err = os.Lstat(path); !os.IsNotExist(err) {
			return failure("VM_STOP_FAILED", 503)
		}
	}
	return nil
}
