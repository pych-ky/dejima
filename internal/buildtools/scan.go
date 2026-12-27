// Image installation, source pins and receipts shared by the scan and update builds.
package buildtools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// quoteDebugfs quotes a path that can safely be passed as a debugfs argument.
func quoteDebugfs(path string) (string, error) {
	if strings.ContainsAny(path, "\"\\\n\r") {
		return "", errors.New("unsupported debugfs path")
	}
	return "\"" + path + "\"", nil
}

var statRootOwner = regexp.MustCompile(`User:\s+0\s+Group:\s+0`)

// statMode checks a debugfs stat response for the expected mode.
func statMode(metadata, mode string) bool {
	return statRootOwner.MatchString(metadata) && regexp.MustCompile(`Type:\s+regular\s+Mode:\s+0*`+strings.TrimLeft(mode, "0")+`\b`).MatchString(metadata)
}

// toolVersion checks the pinned filesystem tool version.
func toolVersion(ctx context.Context, path, name string) error {
	out, stderr, err := command(ctx, "", nil, path, "-V")
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(out)+string(stderr), name+" 1.47.4 ") {
		return fmt.Errorf("fixed %s1.47.4 required", name)
	}
	return nil
}

// installImage applies the allowed image file changes and checks what was installed.
func installImage(ctx context.Context, debugfs, image, staging string, installs map[string]string, executables map[string]bool, remove []string) error {
	commands := []string{}
	for _, name := range remove {
		q, err := quoteDebugfs(name)
		if err != nil {
			return err
		}
		commands = append(commands, "rm "+q)
	}
	names := slices.Sorted(maps.Keys(installs))
	// Executables are installed as 0755 and every other file as 0444.
	mode := func(name string) string {
		if executables[name] {
			return "0755"
		}
		return "0444"
	}
	for _, name := range names {
		q, err := quoteDebugfs(name)
		if err != nil {
			return err
		}
		source, err := quoteDebugfs(installs[name])
		if err != nil {
			return err
		}
		commands = append(commands, "rm "+q, "write "+source+" "+q, "set_inode_field "+q+" uid 0", "set_inode_field "+q+" gid 0", "set_inode_field "+q+" mode 010"+mode(name))
	}
	batch := filepath.Join(staging, "install-"+filepath.Base(image)+".txt")
	if err := os.WriteFile(batch, []byte(strings.Join(commands, "\n")+"\n"), 0600); err != nil {
		return err
	}
	if _, _, err := command(ctx, "", nil, debugfs, "-w", "-f", batch, image); err != nil {
		return err
	}
	for i, name := range names {
		q, _ := quoteDebugfs(name)
		recovered := filepath.Join(staging, fmt.Sprintf("readback-%s-%d", filepath.Base(image), i))
		dump, _ := quoteDebugfs(recovered)
		if _, _, err := command(ctx, "", nil, debugfs, "-R", "dump "+q+" "+dump, image); err != nil {
			return err
		}
		before, err := SHA(installs[name])
		if err != nil {
			return err
		}
		after, err := SHA(recovered)
		if err != nil || before != after {
			return errors.New("image content readback mismatch")
		}
		metadata, _, err := command(ctx, "", nil, debugfs, "-R", "stat "+q, image)
		if err != nil {
			return err
		}
		if !statMode(string(metadata), mode(name)) {
			return errors.New("image inode owner or mode mismatch")
		}
	}
	return nil
}

// relativePins rewrites absolute artifact paths as keys relative to the receipt base.
func relativePins(pins map[string]string, base string) (map[string]string, error) {
	result := map[string]string{}
	for path, value := range pins {
		name, err := filepath.Rel(base, path)
		if err != nil {
			return nil, err
		}
		result[filepath.ToSlash(name)] = value
	}
	return result, nil
}

// scanSourcePins groups receipt hashes by their path base: the VM directory or experiments.
func scanSourcePins(sources map[string]string, vm, experiments string) (vmSources, externalSources map[string]string) {
	vmSources = map[string]string{}
	externalSources = map[string]string{}
	for path, hash := range sources {
		if within(path, vm) {
			name, _ := filepath.Rel(vm, path)
			vmSources[filepath.ToSlash(name)] = hash
		} else {
			name, _ := filepath.Rel(experiments, path)
			externalSources[filepath.ToSlash(name)] = hash
		}
	}
	return vmSources, externalSources
}

// saveScanReceipt writes the new receipt before syncing the scan build directory.
func saveScanReceipt(vm, build string, output map[string]any) (string, error) {
	evidence := filepath.Join(vm, "evidence")
	if err := os.MkdirAll(evidence, 0700); err != nil {
		return "", err
	}
	receipt := filepath.Join(evidence, "build.json")
	if err := saveNewJSON(receipt, output); err != nil {
		return "", err
	}
	if err := syncDirectory(build); err != nil {
		return "", err
	}
	return receipt, nil
}

// mustSHA returns the file hash or aborts receipt construction on a read failure.
func mustSHA(path string) string {
	hash, err := SHA(path)
	if err != nil {
		panic(err)
	}
	return hash
}

// cloneJSON copies the build manifest as generic JSON values.
func cloneJSON(value map[string]any) map[string]any {
	body, _ := json.Marshal(value)
	result := map[string]any{}
	json.Unmarshal(body, &result)
	return result
}
