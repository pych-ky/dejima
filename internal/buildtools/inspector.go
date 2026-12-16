// Source and image replacement rules for an inspector-only build.
package buildtools

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// build-inspector may replace only the guest binaries that compile the ZIP inspector and the installed ZIP contract.
var inspectorReplaceable = map[string]string{"/filegate-worker": "filegate-worker", "/filegate-av-fixture": "filegate-av-fixture", "/filegate-fixtures": "filegate-fixtures"}

// The guest-image sources build-inspector accepts besides the fixture-only ones build-guest already allows.
var inspectorSources = map[string]bool{"internal/inspect/zip.go": true, "internal/inspect/zip_extra.go": true}

// Only the reviewed module pair for the PDF inspector may change with the worker.
func pdfInspectorModules(before map[string]any, after map[string]string) bool {
	return before["go.mod"] == "fa59532c3e27331c701f4e6e2c4f229f8969739d9663ee4b95b64d89f4a65e60" &&
		before["go.sum"] == "c8b944ccb9e830502b1829da231f35b5dc203b95ebe388585135f8478c537889" &&
		after["go.mod"] == "904658e02bb5849f94337e9d0cd9114fca4b60912c99bb65392735941be48564" &&
		after["go.sum"] == "fb0d3f48f1bb83423d6164cae7f59fdaac4072bb01290c3f28a50304be926a22"
}

// The reviewed ZIP32 Profile 2 contract keeps the Profile 1 file name and installed path; both byte versions are pinned.
const (
	zipContract          = "experiments/contracts/zip32-v1.json"
	zipContractImagePath = "/contracts/zip32-v1.json"
	zipContractV1        = "b30a17d426ef64f8c0d4f027835a09a4a50543614eb3c71f13e113266bbcb5b5"
	zipContractV2        = "766efa5895192529f1d32e4d8a042d43db7e62f2f6f457a0b880b23ac3006a53"
)

// guestChange returns "inspector" for approved build-inspector and build-worker inputs.
// Only sources outside the image read solely by replaceable build-guest binaries qualify as "guest".
func guestChange(name string, imageInput bool, targetInputs map[string]map[string]bool, options BuildOptions) (string, error) {
	if options.Worker && !imageInput {
		switch name {
		case "cmd/filegate-worker/main.go", "internal/inspect/inspect.go", "internal/inspect/archive.go", "internal/inspect/zip.go", "internal/inspect/ooxml.go", "internal/inspect/pdf.go", "internal/av/scan.go":
			return "inspector", inspectorReaders(name, targetInputs)
		}
	}
	if options.Inspector && (inspectorSources[name] || name == zipContract) {
		return "inspector", inspectorReaders(name, targetInputs)
	}
	replaceable := options.GuestFixtures && !imageInput
	for _, target := range hostGuestTargets {
		if targetInputs[target.name][name] && guestReplaceable["/"+target.name] == "" {
			replaceable = false
		}
	}
	if !replaceable {
		return "", fmt.Errorf("changed source is a guest image input: %s", name)
	}
	return "guest", nil
}

// inspectorReaders requires every guest target reading a changed inspector source to be one build-inspector replaces.
func inspectorReaders(name string, targetInputs map[string]map[string]bool) error {
	for _, target := range hostGuestTargets {
		if targetInputs[target.name][name] && inspectorReplaceable["/"+target.name] == "" {
			return fmt.Errorf("changed inspector source is read by a fixed guest binary: %s", name)
		}
	}
	return nil
}

// inspectorContract accepts only the reviewed Profile 1 to Profile 2 contract bytes and records that policy change.
func inspectorContract(oldPath, oldSHA, newPath, newSHA string) (map[string]any, error) {
	if oldSHA != zipContractV1 || newSHA != zipContractV2 {
		return nil, errors.New("INSPECTOR_CONTRACT_NOT_APPROVED")
	}
	profiles := []string{}
	for _, item := range []struct{ path, sha string }{{oldPath, oldSHA}, {newPath, newSHA}} {
		body, err := os.ReadFile(item.path)
		if err != nil {
			return nil, err
		}
		var contract struct {
			ProfileID string `json:"profile_id"`
		}
		if digest(body) != item.sha || json.Unmarshal(body, &contract) != nil {
			return nil, fmt.Errorf("pinned source/artifact changed: %s", item.path)
		}
		profiles = append(profiles, contract.ProfileID)
	}
	if profiles[0] != "filegate-zip32-v1" || profiles[1] != "filegate-zip32-v2" {
		return nil, errors.New("INSPECTOR_CONTRACT_NOT_APPROVED")
	}
	return map[string]any{"path": zipContract, "image_path": zipContractImagePath, "superseded_profile_id": profiles[0], "superseded_sha256": oldSHA, "profile_id": profiles[1], "sha256": newSHA, "contract_change": true}, nil
}
