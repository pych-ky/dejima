// Run local acquisition end-to-end verification.
package verification

import (
	"bytes"
	"path/filepath"
	"time"
)

// init registers the acquisition suite.
func init() { Register("acquire", runAcquire) }

// runAcquire runs the selected acquisition checks and keeps their log.
func runAcquire(h *Harness) {
	selection := "all"
	if len(h.Cases) > 0 {
		selection = h.Cases[0]
	}
	pattern := map[string]string{"all": "E2E$", "total-deadline": "^TestTotalDeadlineE2E$", "idle-deadline": "^TestIdleBodyDeadlineE2E$"}[selection]
	h.Check("known_acquisition_case", pattern != "")
	overlay := filepath.Join(h.Out, "acquire-overlay.json")
	WriteJSON(overlay, Object{"Replace": Object{filepath.Join(h.Root, "internal/acquire/acquire_e2e_test.go"): filepath.Join(h.Root, "experiments/product/acquire_e2e_test.go")}})
	result := Execute(h.Root, []string{"go", "test", "-overlay", overlay, "-tags=filegate_e2e", "-count=1", "-timeout=4m", "-v", "./internal/acquire", "-run", pattern}, nil, 5*time.Minute)
	Write(filepath.Join(h.Out, "acquisition.log"), append(result.Stdout, result.Stderr...))
	h.Check("go_acquisition_e2e", result.ExitCode == 0 && bytes.Contains(result.Stdout, []byte("--- PASS: Test")))
}
