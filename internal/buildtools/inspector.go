// Source and image replacement rules for an inspector-only build.
package buildtools

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"filegate.local/filegate/internal/av"
)

// build-inspector may replace only the guest binaries that compile the ZIP inspector and the installed ZIP contract.
var inspectorReplaceable = map[string]string{"/filegate-worker": "filegate-worker", "/filegate-av-fixture": "filegate-av-fixture", "/filegate-fixtures": "filegate-fixtures"}

// The guest-image sources build-inspector accepts besides the fixture-only ones build-guest already allows.
var inspectorSources = map[string]bool{"internal/inspect/zip.go": true, "internal/inspect/zip_extra.go": true}

// Pin both sides of the reviewed module, ZIP contract, inspector and VM guest changes.
var workerUpgradeSources = map[string][2]string{
	"go.mod":                       {"904658e02bb5849f94337e9d0cd9114fca4b60912c99bb65392735941be48564", "0a90c26ae4b315225930917375c09d301b2fd6fcfa5080112caae40e400f98d6"},
	"go.sum":                       {"fb0d3f48f1bb83423d6164cae7f59fdaac4072bb01290c3f28a50304be926a22", "020fc3b67cedd4dfe4d83f2a3b50e8df403d4d821621d9b9a4a79787dc62da40"},
	"experiments/contracts/go.mod": {"bda09a41aa3548bffbb016a9bdc378d32bb75e4dbd68ec65e92fa73ed5230269", "982c3e75ebbdb16500882bbeb679310e020150a0e596979778dc6006ea2c3093"},
	"experiments/contracts/go.sum": {"223a00fa76af00dea42243bc0c388d029397572e5f613ab9022d44f25f049955", "c32676029631e3713e74d89ab615cd5d78b3c377bf7d20cab48c677587f70d4b"},
	"experiments/contracts/image_fixture/main.go": {"6b2d5774007a7293caef9b781321e3204cfca3502a2c643f764c8b3af388b77d", "191a4a339bb99b823c5add740c718382dfed3735bc10dec80fe87161e8ec1ee5"},
	zipContract:                                   {zipContractV2, "5cb983a0b814369d530ae750cebdb968387297a2e90348a01be5f3b8453a86d3"},
	"experiments/vm/product_av_linux.go":          {"ec273db4331faef915c1ae92c8c5b7c41b868b1ba989a5560a4651c4339a7d79", "b0a33d62652eb559d62c6ba88c87f8ca4bd8d0d318924023196d4332fa446758"},
	"experiments/vm/product_definitions_linux.go": {"72fc7050c631bd77a07e54e6c38509310cce5a02603ce7322a7709a880716698", "8223afd3e91536ff43e85036f30fbb72572d511bfce0379a43cd0f61ae28bd8a"},
	"experiments/vm/product_linux.go":             {"e616763fbade02781531151a1bcb37f06e2d0fd6261a470e293c2f08b2373dbf", "eca765b59caa4f194d1ed0b669ee5fb3b2b83a79f833e763c5c3d5ca63378ad1"},
	"experiments/vm/workspace_linux.go":           {"22215771bb2c5787015e0aedba99f116bb53e296565f94facbbce6f213a93f17", "27d8c184c7744848e9f25bc2a29ca3e711dbacb1acfdf955f34b3c3c6f074d78"},
	"internal/av/fixtures.go":                     {"eb4eb1ff13fdfb101f6861bfb3aa6c54cd6904affd49ebfdf15b8e1a9f9b9927", "81978187706b9548c1f5ed6301cd05c4d8cb886baa529deb6633e19ea7122623"},
	"internal/inspect/image_jpeg.go":              {"044a65086b2eb27634cd4b573f8f142a99131cd413556a3c3ba99ee4a967387c", "28c1d208a71ef2569364487e33256ecb7edb140eb9f10955a219c3845f601bd2"},
}

// workerUpgrade requires every reviewed change together with the definition profile it replaces.
func workerUpgrade(before map[string]any, after map[string]string, fixture map[string]any) bool {
	var revision av.Revision
	body, err := json.Marshal(fixture["source_profile"])
	if err != nil || json.Unmarshal(body, &revision) != nil || revision != av.PreviousProfile() {
		return false
	}
	for name, pins := range workerUpgradeSources {
		if before[name] != pins[0] || after[name] != pins[1] {
			return false
		}
	}
	return true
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
		case "cmd/filegate-worker/main.go", "internal/inspect/inspect.go", "internal/inspect/archive.go", "internal/inspect/zip.go", "internal/inspect/ooxml.go", "internal/inspect/pdf.go",
			"internal/av/scan.go", "internal/av/normalize.go", "internal/av/types.go", "internal/av/profile.go", "internal/av/revision.go":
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
